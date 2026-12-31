package executor

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/stackedapp/stacked/agent/internal/client"
	"github.com/stackedapp/stacked/agent/internal/heartbeat"
	"github.com/stackedapp/stacked/agent/internal/logs"
	"github.com/stackedapp/stacked/agent/internal/slots"
)

// deployRolling executes a rolling deploy for a service that has opted
// into deploy_strategy=rolling. It branches on whether the service has
// volumes attached:
//
//   - No volumes: blue/green. Bring up the inactive slot alongside the
//     live one, health-gate, flip Caddy, drain the old slot.
//
//   - Volumes attached: fast stop-start. Pre-pull the image so the gap
//     doesn't include a slow registry fetch, stop old, start new with
//     the same container_name (so the volume isn't shared between two
//     concurrently running containers), health-gate, done.
//
// The "fast stop-start when volumes are attached" rule mirrors what
// Railway, Fly, and Kubernetes RWO do: nobody offers true zero-downtime
// for host-volume-attached services because the volume can't be safely
// shared between two writers, and the platform can't introspect what's
// inside it (SQLite vs. uploads dir vs. RO config) to know if sharing
// would be safe.
func (e *Executor) deployRolling(op client.Operation, streamer *logs.Streamer) (map[string]interface{}, error) {
	serviceID := getStringPayload(op.Payload, "serviceId")
	if serviceID == "" {
		return nil, fmt.Errorf("rolling deploy requires serviceId in payload")
	}

	// Parse once — the slice length picks the sub-strategy, and the
	// parsed entries are reused by deployBlueGreen / deployFastRestart
	// (via generateCompose) so we don't re-walk the payload further
	// down. This branch is purely about whether blue and green can
	// coexist safely; the actual mounting is owned by generateCompose.
	if requiresFastRestart(len(parseVolumes(op.Payload)) > 0, hasFileMounts(op.Payload)) {
		streamer.AddLine("Rolling mode: fast restart (storage attached, can't run two slots concurrently).")
		streamer.Flush()
		return e.deployFastRestart(op, streamer, serviceID)
	}
	streamer.AddLine("Rolling mode: zero-downtime blue/green.")
	streamer.Flush()
	return e.deployBlueGreen(op, streamer, serviceID)
}

// requiresFastRestart selects exclusive storage semantics for rolling deploys.
// Managed files are read-only, but they still require a current materialized
// source and therefore follow the same conservative path as host volumes.
func requiresFastRestart(hasVolumes, hasFileMounts bool) bool {
	return hasVolumes || hasFileMounts
}

// deployBlueGreen brings up the inactive slot, health-gates it, flips
// Caddy upstream to the new slot, drains the old slot, and removes it.
// Failures pre-flip leave the old slot serving untouched.
func (e *Executor) deployBlueGreen(op client.Operation, streamer *logs.Streamer, serviceID string) (map[string]interface{}, error) {
	dir := serviceDir(serviceID)
	if err := ensureDir(dir); err != nil {
		return nil, fmt.Errorf("create service dir: %w", err)
	}

	fail := func(err error) error {
		streamer.AddLine("ERROR: " + err.Error())
		streamer.Flush()
		return err
	}

	currentSlot := slots.Active(serviceID)
	if currentSlot == "" {
		// First rolling deploy of a service that previously ran in
		// recreate mode. The existing container (if any) is named
		// <serviceID> with no slot label — treat it as the Legacy
		// slot so the post-flip drain targets the right container
		// name and the Caddyfile keeps pointing at it until the flip.
		currentSlot = slots.Legacy
	}
	newSlot := currentSlot.Other()
	streamer.AddLine(fmt.Sprintf("Active slot: %q \u2192 deploying to %q.", string(currentSlot), string(newSlot)))
	streamer.Flush()

	// Memory-headroom precheck. Blue/green runs two copies briefly, so
	// we need enough free RAM for a second copy of the *live*
	// container's actual RSS. memoryLimitMb is a Docker cap, not a
	// reservation — MemAvailable already excludes the live container,
	// and requiring 2× the ceiling blocked deploys of services that
	// were nowhere near their cap. Unmeasurable usage fails open
	// rather than treating the cap as reserved.
	liveName := containerNameForSlot(serviceID, currentSlot)
	liveUsageMB := int(heartbeat.ContainerMemoryMB(liveName))
	limitMB := getIntPayloadOr(op.Payload, "memoryLimitMb", 0)
	availMB := heartbeat.AvailableMemoryMB()
	if err := blueGreenHeadroomError(liveUsageMB, limitMB, availMB); err != nil {
		return nil, fail(err)
	}
	if liveUsageMB > 0 {
		streamer.AddLine(fmt.Sprintf(
			"Memory headroom: live container using %d MB, %d MB available (limit is a cap, not reserved).",
			liveUsageMB, availMB,
		))
		streamer.Flush()
	}

	// Phase 1: resolve image (pull or build). This may have been done
	// already by the release op; the pull/build is idempotent and the
	// docker layer cache makes a repeat near-instant.
	creds, err := e.Client.GetCredentials(serviceID)
	if err != nil {
		return nil, fail(fmt.Errorf("get credentials: %w", err))
	}
	if creds.NetworkAliases, err = resolveNetworkAliases(creds.NetworkAliases); err != nil {
		return nil, fail(err)
	}
	imageName, pulled, err := e.resolveImage(op, serviceID, dir, creds, streamer)
	if err != nil {
		return nil, fail(err)
	}

	// Phase 2: write env file (shared by both slots). Single-line values
	// go in stacked.env (0600); multi-line values reach `docker run`
	// through its process env (`-e KEY`), never argv.
	env, envWarnings := serviceEnv(creds.EnvVars)
	addEnvWarnings(streamer, envWarnings)
	addLiteralEnvWarning(streamer, env)
	runEnv, envPath, err := writeServiceEnvFile(dir, env)
	if err != nil {
		return nil, fail(err)
	}
	// docker-compose.yml is only regenerated after the flip
	// (refreshBlueGreenCompose), so until then an older one may still
	// reference `.env`; keep it current (see syncLegacyEnvFile).
	if err := syncLegacyEnvFile(dir, env); err != nil {
		return nil, fail(fmt.Errorf("update legacy .env: %w", err))
	}

	// Phase 3: ensure the network exists.
	_, _ = runCommandSilent("", "docker", "network", "create", "stacked")

	// Phase 4: bring up the new slot. We use `docker run` directly
	// rather than compose so the slots are independently managed
	// without per-slot compose-file juggling. The `com.stacked.slot`
	// label drives the runtimelogs / heartbeat filtering so only the
	// active slot's logs and metrics surface to the dashboard.
	newContainer := serviceID + "-" + string(newSlot)
	streamer.SetProgress(70)
	streamer.AddLine("Starting new slot " + newContainer + "...")
	streamer.Flush()

	// Defensive: if a previous failed deploy left a stopped container
	// of the same name behind, remove it before starting fresh.
	_, _ = cleanupCommand(cleanupTimeout, "docker", "rm", "-f", newContainer)

	if err := runRollingContainer(streamer, newContainer, serviceID, string(newSlot), imageName, runEnv, envPath, op, creds.NetworkAliases); err != nil {
		return nil, fail(err)
	}

	// Phase 5: health gate. We probe the new container's bridge IP on
	// the configured port. Failures here abort BEFORE the Caddy flip,
	// so the live slot keeps serving — this is the whole point of
	// blue/green.
	// Honor an explicit port (incl. 0 for workers). Fall back to 3000
	// only when the server omits the field (older server).
	probePort := 3000
	if creds.Port != nil {
		probePort = *creds.Port
	}
	healthPath := getStringPayload(op.Payload, "healthCheckPath")
	timeoutSec := getIntPayloadOr(op.Payload, "healthCheckTimeoutSec", 60)
	// Worker services (port <= 0) expose no port — there's nothing to
	// gate on. Skip straight to the Caddy flip (which is a no-op for a
	// service with no domains) rather than abort on an impossible probe.
	if probePort <= 0 {
		streamer.SetProgress(85)
		streamer.AddLine("Health gate: worker service — no port to probe, skipping.")
		streamer.Flush()
	} else {
		streamer.SetProgress(85)
		streamer.AddLine(fmt.Sprintf("Health gate: probing %s:%d (timeout=%ds)...", newContainer, probePort, timeoutSec))
		streamer.Flush()
		if err := HealthGate(streamer, newContainer, "stacked", probePort, healthPath, time.Duration(timeoutSec)*time.Second); err != nil {
			// Tear down the failed slot so the next deploy starts clean.
			_, _ = cleanupCommand(cleanupTimeout, "docker", "rm", "-f", newContainer)
			return nil, fail(fmt.Errorf("health gate: %w", err))
		}
	}

	// Phase 6: flip Caddy. We persist the new slot in state FIRST,
	// then ask the Caddyfile generator to rewrite. Order matters: if
	// Caddy reload fails, slot state already says new — but Caddy is
	// still serving old. We back the state out in that case so the
	// system stays consistent.
	streamer.SetProgress(92)
	streamer.AddLine("Flipping traffic to new slot...")
	streamer.Flush()
	prevSlot := currentSlot
	if err := slots.SetActive(serviceID, newSlot); err != nil {
		_, _ = cleanupCommand(cleanupTimeout, "docker", "rm", "-f", newContainer)
		return nil, fail(fmt.Errorf("persist slot state: %w", err))
	}
	if err := RegenerateCaddyfile(); err != nil {
		// Roll back state. Old slot keeps serving — Caddy never moved.
		// prevSlot is always non-empty here (Legacy on first rolling
		// deploy, Blue/Green afterwards) so SetActive is enough.
		_ = slots.SetActive(serviceID, prevSlot)
		_, _ = cleanupCommand(cleanupTimeout, "docker", "rm", "-f", newContainer)
		return nil, fail(fmt.Errorf("caddy reload: %w", err))
	}
	streamer.AddLine("Caddy reloaded; traffic now on " + newContainer + ".")
	streamer.Flush()

	// Keep docker-compose.yml (if a recreate deploy left one) in step
	// with what is now live, so a Restart that falls back to `compose up`
	// doesn't start the service with stale env/settings. Traffic has
	// already moved, so a failure here is a warning, not a failed deploy.
	if err := refreshBlueGreenCompose(dir, serviceID, imageName, op.Payload, creds.NetworkAliases, env); err != nil {
		streamer.AddLine("WARN: failed to update docker-compose.yml: " + err.Error())
		streamer.Flush()
	}

	// Phase 7: drain and remove the old slot. `docker stop --time=N`
	// sends SIGTERM, waits up to N seconds for graceful shutdown, then
	// SIGKILLs. The grace period is the user's `stop_grace_sec`.
	graceSec := getIntPayloadOr(op.Payload, "stopGraceSec", 10)
	oldContainer := containerNameForSlot(serviceID, prevSlot)
	streamer.AddLine(fmt.Sprintf("Draining old container %s (grace=%ds)...", oldContainer, graceSec))
	streamer.Flush()
	// `docker stop` returns nonzero when the target doesn't exist; that's
	// fine for the first rolling deploy of a service that never had a
	// recreate-mode container running, or for retries where the old
	// slot was already removed.
	//
	// Traffic is already on the new slot, so draining the old one is
	// cleanup: it runs on its own deadline even if the op deadline
	// expired during the flip.
	_, _ = cleanupCommand(stopCleanupTimeout(graceSec), "docker", "stop", "--time="+strconv.Itoa(graceSec), oldContainer)
	_, _ = cleanupCommand(cleanupTimeout, "docker", "rm", "-f", oldContainer)

	// Phase 8: post-flip probe (informational, matches recreate's
	// post-deploy probe so the dashboard's port-mismatch banner still
	// works for rolling deploys).
	probeRes := e.HealthProbe(streamer, newContainer, probePort)

	streamer.SetProgress(100)
	streamer.AddLine("Rolling deploy complete.")
	streamer.Flush()

	result := map[string]interface{}{
		"probeOk":             probeRes.Ok,
		"exposedPorts":        probeRes.ExposedPorts,
		"exposedPortsUnknown": probeRes.ExposedPortsUnknown,
		"activeSlot":          string(newSlot),
	}
	if probeRes.Error != "" {
		result["probeError"] = probeRes.Error
	}
	addImageDigest(streamer, result, newContainer, getStringPayload(op.Payload, "dockerImage"), pulled)
	return result, nil
}

// refreshBlueGreenCompose regenerates <dir>/docker-compose.yml after a
// blue/green deploy with the current image, env and settings, using the
// same renderer as the recreate path. Compose is not run: the slot
// containers are managed with `docker run`; the file only matters to a
// later Restart that falls back to `compose up -d`. Without this, a
// compose file written by an earlier recreate deploy keeps its old
// `environment:` map forever. Written atomically (0600, it holds env
// values). A service that never had a compose file is left without one,
// so Restart's "redeploy required" behaviour for pure blue/green services
// is unchanged. Once the new file is in place, a legacy `.env` that only
// an older template referenced is removed (see cleanupLegacyEnvFile).
// Blue/green never has volumes or file mounts (requiresFastRestart).
func refreshBlueGreenCompose(dir, serviceID, imageName string, payload map[string]interface{}, aliases []string, env map[string]string) error {
	composePath := filepath.Join(dir, "docker-compose.yml")
	if _, err := os.Lstat(composePath); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	compose := generateCompose(serviceID, imageName, nil, resourceLimitsFromPayload(payload), aliases, dockerCommandOverride(payload), env)
	if err := writeFileAtomic(composePath, []byte(compose), 0o600); err != nil {
		return err
	}
	return cleanupLegacyEnvFile(dir)
}

// blueGreenMemoryNeedMB is the extra RAM a second slot is expected to
// consume. Limits are caps, not reservations: we budget the live
// container's actual RSS (plus a small boot-spike buffer), never 2×
// the configured ceiling. Zero live usage means we cannot estimate
// and the caller should skip the check.
func blueGreenMemoryNeedMB(liveUsageMB, limitMB int) int {
	if liveUsageMB <= 0 {
		return 0
	}
	need := liveUsageMB + 64
	if limitMB > 0 && need > limitMB {
		need = limitMB
	}
	return need
}

// blueGreenHeadroomError fails the deploy when the host does not have
// enough free RAM for a second copy of the live container. availMB == 0
// means /proc/meminfo was unreadable; fail open in that case.
func blueGreenHeadroomError(liveUsageMB, limitMB int, availMB uint64) error {
	need := blueGreenMemoryNeedMB(liveUsageMB, limitMB)
	if need <= 0 || availMB == 0 {
		return nil
	}
	if availMB < uint64(need) {
		return fmt.Errorf(
			"insufficient memory for blue/green: live container is using %d MB, need %d MB free for a second copy, have %d MB available; raise the VPS size or switch to recreate mode",
			liveUsageMB, need, availMB,
		)
	}
	return nil
}

// deployFastRestart implements the volume-aware path: pre-pull the
// image while old container keeps serving, stop old, start new with
// the same container_name (so volumes are exclusive), health-gate.
//
// We deliberately do NOT preserve old-on-failure here in v1 — getting
// reliable rollback when the volume is mid-migrated is its own thing.
// Failure leaves the user on the new container; if it's broken, they
// see a clear failure log and can redeploy a known-good image.
func (e *Executor) deployFastRestart(op client.Operation, streamer *logs.Streamer, serviceID string) (map[string]interface{}, error) {
	dir := serviceDir(serviceID)
	if err := ensureDir(dir); err != nil {
		return nil, fmt.Errorf("create service dir: %w", err)
	}

	fail := func(err error) error {
		streamer.AddLine("ERROR: " + err.Error())
		streamer.Flush()
		return err
	}

	creds, err := e.Client.GetCredentials(serviceID)
	if err != nil {
		return nil, fail(fmt.Errorf("get credentials: %w", err))
	}
	if creds.NetworkAliases, err = resolveNetworkAliases(creds.NetworkAliases); err != nil {
		return nil, fail(err)
	}
	if creds.EnvVars == nil {
		creds.EnvVars = map[string]string{}
	}
	if _, ok := creds.EnvVars["HOST"]; !ok {
		creds.EnvVars["HOST"] = "0.0.0.0"
	}
	env, envWarnings := serviceEnv(creds.EnvVars)
	addEnvWarnings(streamer, envWarnings)
	addLiteralEnvWarning(streamer, env)

	// Pre-pull / pre-build BEFORE stopping the old container so the
	// outage window doesn't include a slow registry fetch. The deploy
	// op may have been preceded by a release op that already populated
	// the layer cache; this is then near-instant.
	imageName, pulled, err := e.resolveImage(op, serviceID, dir, creds, streamer)
	if err != nil {
		return nil, fail(err)
	}

	// Generate the compose file targeting the historical container_name
	// `<serviceID>` so volumes mount exclusively (only one writer at
	// a time). Reuses the existing compose template — the recreate
	// path's container shape — so logs/metrics keying is unchanged.
	volumeMounts, err := prepareVolumeHostDirs(serviceID, parseVolumes(op.Payload))
	if err != nil {
		return nil, fail(err)
	}
	fileMounts, err := e.prepareFileMounts(op, serviceID)
	if err != nil {
		return nil, fail(err)
	}
	mounts, err := mergeFileMounts(volumeMounts, fileMounts)
	if err != nil {
		return nil, fail(err)
	}
	startCommand := dockerCommandOverride(op.Payload)
	compose := generateCompose(serviceID, imageName, mounts, resourceLimitsFromPayload(op.Payload), creds.NetworkAliases, startCommand, env)
	if err := writeFile(filepath.Join(dir, "docker-compose.yml"), compose); err != nil {
		return nil, fail(fmt.Errorf("write docker-compose.yml: %w", err))
	}
	if err := cleanupLegacyEnvFile(dir); err != nil {
		log.Printf("cleanup legacy .env for %s: %v", serviceID, err)
	}

	_, _ = runCommandSilent("", "docker", "network", "create", "stacked")

	// Stop the old container with the user's grace window, then bring
	// up the new one. `docker compose up -d` recreates the container
	// in place because the image changed — we explicitly stop first
	// so SIGTERM has the configured grace, and so the gap window is
	// bounded by `stopGraceSec + container start + health gate`.
	graceSec := getIntPayloadOr(op.Payload, "stopGraceSec", 10)
	streamer.SetProgress(70)
	streamer.AddLine(fmt.Sprintf("Stopping old container (grace=%ds)...", graceSec))
	streamer.Flush()
	_, _ = runCommandSilent(dir, "docker", "stop", "--time="+strconv.Itoa(graceSec), serviceID)

	streamer.AddLine("Starting new container...")
	streamer.Flush()
	if err := e.runCommandWithStreamer(streamer, dir, "docker", composeArgs(dir, "up", "-d", "--force-recreate", "--remove-orphans")...); err != nil {
		return nil, fail(fmt.Errorf("docker compose up: %w", err))
	}

	// Honor an explicit port (incl. 0 for workers); 3000 only when absent.
	probePort := 3000
	if creds.Port != nil {
		probePort = *creds.Port
	}
	healthPath := getStringPayload(op.Payload, "healthCheckPath")
	timeoutSec := getIntPayloadOr(op.Payload, "healthCheckTimeoutSec", 60)
	// Workers expose no port — nothing to gate on.
	if probePort <= 0 {
		streamer.SetProgress(90)
		streamer.AddLine("Health gate: worker service — no port to probe, skipping.")
		streamer.Flush()
	} else {
		streamer.SetProgress(90)
		streamer.AddLine(fmt.Sprintf("Health gate: probing %s:%d (timeout=%ds)...", serviceID, probePort, timeoutSec))
		streamer.Flush()
		if err := HealthGate(streamer, serviceID, "stacked", probePort, healthPath, time.Duration(timeoutSec)*time.Second); err != nil {
			return nil, fail(fmt.Errorf("health gate: %w", err))
		}
	}

	// Fast-restart never uses slot state. Reconcile away any leftover
	// blue/green state from a previous volumeless rolling run: clear the
	// slot entry, point Caddy back at the bare <serviceID> container, and
	// tear down the stale <serviceID>-blue/-green containers. Without this
	// the Caddyfile keeps routing HTTP to the old slot container even
	// though this deploy already swapped <serviceID> underneath it.
	reconcileUnslotted(streamer, serviceID, getIntPayloadOr(op.Payload, "stopGraceSec", 10))

	probeRes := e.HealthProbe(streamer, serviceID, probePort)
	streamer.SetProgress(100)
	streamer.AddLine("Fast-restart deploy complete.")
	streamer.Flush()

	result := map[string]interface{}{
		"probeOk":             probeRes.Ok,
		"exposedPorts":        probeRes.ExposedPorts,
		"exposedPortsUnknown": probeRes.ExposedPortsUnknown,
		"activeSlot":          "",
	}
	if probeRes.Error != "" {
		result["probeError"] = probeRes.Error
	}
	addImageDigest(streamer, result, serviceID, getStringPayload(op.Payload, "dockerImage"), pulled)
	return result, nil
}

// resolveImage returns the image tag the rolling deploy will run. For
// docker-image services it's the configured image (after `docker pull`),
// with the digest docker reported for the pull.
// For git-based services it's `stacked-<serviceID>` (after a Nixpacks
// build). The release op, if it ran, already populated either path's
// cache, so this is near-instant on the second call.
func (e *Executor) resolveImage(op client.Operation, serviceID, dir string, creds *client.Credentials, streamer *logs.Streamer) (imageName, pulled string, err error) {
	dockerImage := getStringPayload(op.Payload, "dockerImage")
	if dockerImage != "" {
		streamer.SetProgress(20)
		streamer.AddLine("Pulling image " + dockerImage + "...")
		streamer.Flush()

		if creds.RegistryToken != "" {
			cmd := opCommand("docker", "login", "ghcr.io", "-u", "x-access-token", "--password-stdin")
			cmd.Stdin = strings.NewReader(creds.RegistryToken)
			if out, err := cmd.CombinedOutput(); err != nil {
				log.Printf("ghcr login failed (non-fatal): %s", string(out))
			}
		}
		pulled, err = e.pullImage(streamer, dir, dockerImage)
		return dockerImage, pulled, err
	}
	imageName, err = e.buildFromSource(op, serviceID, dir, creds, streamer)
	return imageName, "", err
}

// runRollingContainer starts a per-slot container directly via
// `docker run -d`. We don't use compose for slot containers because
// each slot needs to be independently start/stop-able, and compose's
// orphan handling within a single project gets in the way of running
// blue and green simultaneously.
//
// The `--network-alias <serviceID>` is what gives blue/green services a
// stable internal hostname. The per-slot container is named
// `<serviceID>-blue` / `<serviceID>-green`, which flips every deploy —
// useless as a fixed address for sibling services. Aliasing every slot
// to the bare `<serviceID>` means another container on the `stacked`
// network can always reach the live service at `<serviceID>:<port>`
// regardless of which slot is active. During the brief blue/green
// overlap both slots carry the alias and Docker DNS round-robins between
// them (standard scaled-service behaviour, both are healthy by then);
// steady state resolves to the single running slot. recreate /
// fast-restart already get this for free via `container_name`.
func runRollingContainer(streamer *logs.Streamer, containerName, serviceID, slot, imageName string, runEnv dockerRunEnv, envPath string, op client.Operation, aliases []string) error {
	startCommand := dockerCommandOverride(op.Payload)
	args := rollingContainerArgs(containerName, serviceID, slot, imageName, runEnv.Args(envPath), resourceLimitsFromPayload(op.Payload), aliases, startCommand)
	cmd := opCommand("docker", args...)
	cmd.Env = runEnv.CommandEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		streamer.AddLine(strings.TrimSpace(string(out)))
		return fmt.Errorf("docker run %s: %w", containerName, err)
	}
	return nil
}

// rollingContainerArgs builds the `docker run` argv for a rolling slot
// container. Pure (no side effects) so the flag contract — notably the
// stable `--network-alias` — can be unit-tested without invoking docker.
func rollingContainerArgs(containerName, serviceID, slot, imageName string, envArgs []string, limits resourceLimits, aliases []string, startCommand string) []string {
	startCommand = strings.TrimSpace(startCommand)
	args := []string{
		"run", "-d",
		"--name", containerName,
		"--network=stacked",
		"--network-alias=" + serviceID,
		"--restart=" + limits.restartPolicy,
	}
	// Additional friendly internal hostnames (current + retained slugs).
	// The `<serviceID>` alias above is always present as the floor; these
	// are additive. Skip anything that isn't a valid DNS label.
	for _, a := range aliases {
		if validNetworkAlias(a) {
			args = append(args, "--network-alias="+a)
		}
	}
	args = append(args, envArgs...)
	args = append(args,
		"--label", "com.docker.compose.project="+serviceID,
		"--label", "com.stacked.kind=service",
		"--label", "com.stacked.slot="+slot,
	)
	// Resource caps applied only when configured; an unset limit leaves
	// the container unconstrained (historical behaviour).
	if limits.memoryMB > 0 {
		args = append(args, fmt.Sprintf("--memory=%dm", limits.memoryMB))
	}
	if c := limits.cpus(); c != "" {
		args = append(args, "--cpus="+c)
	}
	args = append(args, imageName)
	// Docker-image start commands are shell commands. Passing them after the
	// image preserves its ENTRYPOINT while supplying its command arguments.
	if startCommand != "" {
		args = append(args, "sh", "-lc", startCommand)
	}
	return args
}

// reconcileUnslotted tears down any leftover blue/green state for a
// service that is now deploying in a non-blue/green mode (recreate or
// fast-restart) and repoints Caddy at the bare <serviceID> container.
//
// It runs only when there is something to reconcile: either slot state
// records a slot for this service, or a <serviceID>-blue/-green container
// is still present. Checking container presence (not just slot state)
// self-heals installs left half-broken by an older fast-restart that
// cleared slot state but never removed the slot container or fixed the
// Caddyfile.
//
// Ordering matters to avoid a 502 gap: we clear slot state and regenerate
// the Caddyfile FIRST (so the upstream resolves to the now-healthy
// <serviceID> container), and only THEN drain and remove the old slot
// containers. Caddy reload failures are logged, not fatal — the new
// container is already up; a stale Caddyfile self-heals on the next
// proxy_config op, and we still proceed to remove the dead slots.
func reconcileUnslotted(streamer *logs.Streamer, serviceID string, graceSec int) {
	blueContainer := serviceID + "-" + string(slots.Blue)
	greenContainer := serviceID + "-" + string(slots.Green)

	hadSlot := slots.Active(serviceID) != ""
	blueExists := containerExists(blueContainer)
	greenExists := containerExists(greenContainer)

	if !needsUnslottedReconcile(hadSlot, blueExists, greenExists) {
		return
	}

	streamer.AddLine("Reconciling leftover blue/green state (slot containers + Caddy upstream)...")
	streamer.Flush()

	// 1. Repoint traffic at the bare <serviceID> container before we
	// remove anything: clear slot state, then regenerate the Caddyfile
	// (which reads slot state and now resolves to <serviceID>).
	if hadSlot {
		if err := slots.Clear(serviceID); err != nil {
			streamer.AddLine("WARN: failed to clear slot state: " + err.Error())
			streamer.Flush()
		}
	}
	if err := RegenerateCaddyfile(); err != nil {
		streamer.AddLine("WARN: failed to regenerate Caddyfile after slot cleanup: " + err.Error())
		streamer.Flush()
	}

	// 2. Now that Caddy no longer points at the slot containers, drain
	// and remove them. `docker stop`/`rm` return nonzero when the target
	// is absent — expected for whichever slot isn't present; ignored.
	for _, name := range []string{blueContainer, greenContainer} {
		_, _ = cleanupCommand(stopCleanupTimeout(graceSec), "docker", "stop", "--time="+strconv.Itoa(graceSec), name)
		_, _ = cleanupCommand(cleanupTimeout, "docker", "rm", "-f", name)
	}
}

// needsUnslottedReconcile is the pure decision for whether
// reconcileUnslotted has anything to do. Factored out so the trigger
// rule can be unit-tested without invoking docker or touching slot state.
func needsUnslottedReconcile(hadSlot, blueExists, greenExists bool) bool {
	return hadSlot || blueExists || greenExists
}

// containerExists reports whether a container with the given name is
// present (running or stopped). Uses `docker inspect`, which exits
// nonzero when no such container exists.
func containerExists(name string) bool {
	_, err := runCommandSilent("", "docker", "inspect", name)
	return err == nil
}

// containerNameForSlot returns the container name for a service's slot.
// Legacy resolves to the bare serviceID — that's the no-slot-label
// container left behind from a recreate-mode deploy, kept stable so the
// post-flip stop targets the right thing during the first rolling deploy.
func containerNameForSlot(serviceID string, slot slots.Slot) string {
	if slot == slots.Legacy {
		return serviceID
	}
	return serviceID + "-" + string(slot)
}

// getIntPayloadOr is like database.go's getIntPayload but with a caller-
// supplied fallback for unset / wrong-type values. Rolling-deploy fields
// (healthCheckTimeoutSec, stopGraceSec) all have meaningful defaults that
// shouldn't collapse to 0 when the field is absent on older agents'
// payloads, hence the explicit fallback parameter.
func getIntPayloadOr(payload map[string]interface{}, key string, fallback int) int {
	v, ok := payload[key]
	if !ok || v == nil {
		return fallback
	}
	switch n := v.(type) {
	case float64:
		if n == 0 {
			return fallback
		}
		return int(n)
	case int:
		if n == 0 {
			return fallback
		}
		return n
	case int64:
		if n == 0 {
			return fallback
		}
		return int(n)
	}
	return fallback
}
