package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/stackedapp/stacked/agent/internal/logs"
)

// Image cleanup.
//
// Every deploy pulls (or builds) a new image and nothing used to remove the
// old ones, so a service deployed a few times a day filled the disk within
// weeks. Two passes keep it in check:
//
//   - After a successful deploy, pruneAfterDeploy removes old images of
//     that service's repository, keeping the image now running and the
//     newest `keep_previous` others (rollback targets).
//   - SweepDanglingImages (daily, from cmd/agent) runs `docker image prune`
//     for dangling images older than DanglingImageMaxAge. That catches what
//     the first pass can't attribute to a repository: old Nixpacks builds
//     (`stacked-<id>` is re-tagged on every build, leaving the previous one
//     untagged) and images orphaned by older agents.
//
// Safety rules for the per-service pass:
//
//   - Only images whose tags or digests are in the deployed image's
//     repository are candidates, so other services' and databases' images
//     are never touched.
//   - An image used by any container, running or stopped, is never removed.
//     If the container list can't be read, nothing is removed.
//   - A repository that a database container or the proxy runs from is
//     skipped entirely (a service deployed from `postgres:16` must not
//     remove the image a managed database needs).
//   - An image that is also tagged in another repository is skipped.
//   - `docker image rm` runs without `-f`, so docker itself refuses to
//     remove anything a container still references.
//   - Cleanup never fails the deploy: errors go to the deploy log and the
//     agent log.

// DefaultImageKeepPrevious is how many images besides the running one are
// kept per service repository.
const DefaultImageKeepPrevious = 1

// DanglingImageMaxAge is how old (by image creation time) a dangling image
// must be before the sweep removes it.
const DanglingImageMaxAge = 24 * time.Hour

// imageCommandTimeout bounds each docker command the cleanup runs. Cleanup
// is best effort and detached from the op deadline, like other cleanup
// commands (see cleanupCommand).
const imageCommandTimeout = 2 * time.Minute

var (
	imageRetentionMu  sync.Mutex
	imagePruneEnabled = true
	imageKeepPrevious = DefaultImageKeepPrevious

	// imagePruneMu keeps the deploy pass and the daily sweep from running
	// at the same time.
	imagePruneMu sync.Mutex

	// imageDockerClient is swapped for a fake in tests.
	imageDockerClient imageDocker = dockerImageCLI{}
)

// SetImageRetention applies the `[images]` settings from agent.toml.
// keepPrevious below zero is treated as zero.
func SetImageRetention(enabled bool, keepPrevious int) {
	if keepPrevious < 0 {
		keepPrevious = 0
	}
	imageRetentionMu.Lock()
	defer imageRetentionMu.Unlock()
	imagePruneEnabled = enabled
	imageKeepPrevious = keepPrevious
}

func imageRetention() (bool, int) {
	imageRetentionMu.Lock()
	defer imageRetentionMu.Unlock()
	return imagePruneEnabled, imageKeepPrevious
}

// localImage is the part of `docker image inspect` the cleanup reads.
type localImage struct {
	ID          string    `json:"Id"`
	RepoTags    []string  `json:"RepoTags"`
	RepoDigests []string  `json:"RepoDigests"`
	Created     time.Time `json:"Created"`
	Size        int64     `json:"Size"`
}

// imageContainer is the part of `docker container inspect` the cleanup
// reads: the image ID the container runs, the reference it was created
// from, and its `com.stacked.kind` label.
type imageContainer struct {
	ImageID string
	Image   string
	Kind    string
}

type imageDocker interface {
	ListImages() ([]localImage, error)
	ListContainers() ([]imageContainer, error)
	ImageID(ref string) (string, error)
	RemoveImage(refs []string) error
	PruneDangling(olderThan time.Duration) (string, error)
}

// imagePruneResult is what one per-service pass did.
type imagePruneResult struct {
	Removed    int
	BytesFreed int64 // sum of the removed images' sizes; layers still used by kept images stay on disk
	Failed     int
	Kept       int
}

var errImageRepoProtected = errors.New("repository is also used by a database or the proxy")

// pruneServiceImages removes old images of imageRef's repository. It keeps
// the image imageRef points to now, the keepPrevious newest other images,
// and every image a container uses. A failed removal is counted, not
// returned; an error means nothing was removed.
func pruneServiceImages(d imageDocker, imageRef string, keepPrevious int) (imagePruneResult, error) {
	var res imagePruneResult
	repo := imageRepository(imageRef)
	if repo == "" {
		return res, fmt.Errorf("can't tell the repository of %q", imageRef)
	}
	currentID, err := d.ImageID(imageRef)
	if err != nil {
		return res, fmt.Errorf("find current image: %w", err)
	}
	if currentID == "" {
		return res, fmt.Errorf("find current image: no ID for %q", imageRef)
	}

	containers, err := d.ListContainers()
	if err != nil {
		return res, fmt.Errorf("list containers: %w", err)
	}
	inUse := map[string]bool{currentID: true}
	for _, c := range containers {
		if c.ImageID != "" {
			inUse[c.ImageID] = true
		}
		if c.Kind == "database" && imageRepository(c.Image) == repo {
			return res, errImageRepoProtected
		}
	}
	if imageRepository(CaddyImage) == repo {
		return res, errImageRepoProtected
	}

	images, err := d.ListImages()
	if err != nil {
		return res, fmt.Errorf("list images: %w", err)
	}
	var candidates []localImage
	for _, img := range images {
		if img.ID == currentID || !imageInRepository(img, repo) || taggedElsewhere(img, repo) {
			continue
		}
		candidates = append(candidates, img)
	}
	// Newest first; the first keepPrevious are the rollback targets.
	sort.SliceStable(candidates, func(i, j int) bool {
		return candidates[i].Created.After(candidates[j].Created)
	})
	for i, img := range candidates {
		if i < keepPrevious || inUse[img.ID] {
			res.Kept++
			continue
		}
		refs := img.RepoTags
		if len(refs) == 0 {
			refs = []string{img.ID}
		}
		if err := d.RemoveImage(refs); err != nil {
			log.Printf("image cleanup: remove %s (%s): %v", shortImageID(img.ID), strings.Join(refs, ", "), err)
			res.Failed++
			continue
		}
		res.Removed++
		res.BytesFreed += img.Size
	}
	return res, nil
}

// pruneAfterDeploy runs the per-service pass after a successful deploy and
// reports it in the deploy log. It never returns an error: a failed cleanup
// must not fail the deploy.
func pruneAfterDeploy(streamer *logs.Streamer, serviceID, imageRef string) {
	enabled, keep := imageRetention()
	if !enabled {
		return
	}
	defer func() {
		if r := recover(); r != nil {
			log.Printf("image cleanup for %s panicked: %v", serviceID, r)
		}
	}()
	imagePruneMu.Lock()
	res, err := pruneServiceImages(imageDockerClient, imageRef, keep)
	imagePruneMu.Unlock()

	if err != nil {
		log.Printf("image cleanup for %s skipped: %v", serviceID, err)
		streamer.AddLine("Old image cleanup skipped: " + err.Error())
		streamer.Flush()
		return
	}
	log.Printf("image cleanup for %s (%s): removed %d, kept %d, failed %d, freed up to %s",
		serviceID, imageRepository(imageRef), res.Removed, res.Kept, res.Failed, formatBytes(res.BytesFreed))
	if res.Removed > 0 {
		streamer.AddLine(fmt.Sprintf("Removed %d old %s, freed up to %s",
			res.Removed, plural(res.Removed, "image", "images"), formatBytes(res.BytesFreed)))
	}
	if res.Failed > 0 {
		streamer.AddLine(fmt.Sprintf("Could not remove %d old %s (see the agent log)",
			res.Failed, plural(res.Failed, "image", "images")))
	}
	streamer.Flush()
}

// SweepDanglingImages removes dangling images older than
// DanglingImageMaxAge. Images used by a container are never removed
// (`docker image prune` skips them). Safe to call while an op runs.
func SweepDanglingImages() {
	enabled, _ := imageRetention()
	if !enabled {
		return
	}
	imagePruneMu.Lock()
	out, err := imageDockerClient.PruneDangling(DanglingImageMaxAge)
	imagePruneMu.Unlock()
	if err != nil {
		log.Printf("dangling image sweep failed: %v: %s", err, strings.TrimSpace(out))
		return
	}
	deleted, reclaimed := parseImagePruneOutput(out)
	log.Printf("dangling image sweep: removed %d images, reclaimed %s", deleted, reclaimed)
}

// parseImagePruneOutput reads `docker image prune` output: the number of
// `deleted:` lines and the "Total reclaimed space" value.
func parseImagePruneOutput(out string) (int, string) {
	deleted := 0
	reclaimed := "0B"
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "deleted:") {
			deleted++
		}
		if v, ok := strings.CutPrefix(line, "Total reclaimed space:"); ok {
			reclaimed = strings.TrimSpace(v)
		}
	}
	return deleted, reclaimed
}

// imageRepository returns the repository part of an image reference, tag
// or digest (`ghcr.io/acme/app:sha-1` and `ghcr.io/acme/app@sha256:…` both
// give `ghcr.io/acme/app`). Docker Hub names are normalised to the short
// form docker prints (`docker.io/library/nginx` → `nginx`).
func imageRepository(ref string) string {
	ref = strings.TrimSpace(ref)
	if i := strings.Index(ref, "@"); i >= 0 {
		ref = ref[:i]
	}
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		ref = ref[:i]
	}
	for _, p := range []string{"docker.io/library/", "index.docker.io/library/", "docker.io/", "index.docker.io/"} {
		if rest, ok := strings.CutPrefix(ref, p); ok {
			ref = rest
			break
		}
	}
	if strings.HasPrefix(ref, "sha256") {
		return ""
	}
	return ref
}

func imageInRepository(img localImage, repo string) bool {
	for _, r := range img.RepoTags {
		if imageRepository(r) == repo {
			return true
		}
	}
	for _, r := range img.RepoDigests {
		if imageRepository(r) == repo {
			return true
		}
	}
	return false
}

func taggedElsewhere(img localImage, repo string) bool {
	for _, r := range img.RepoTags {
		if imageRepository(r) != repo {
			return true
		}
	}
	return false
}

func shortImageID(id string) string {
	id = strings.TrimPrefix(id, "sha256:")
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// formatBytes renders a byte count in decimal units, like docker does.
func formatBytes(n int64) string {
	const unit = 1000
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "kMGTPE"[exp])
}

// dockerImageCLI implements imageDocker with the docker CLI.
type dockerImageCLI struct{}

func (dockerImageCLI) ListImages() ([]localImage, error) {
	out, err := cleanupCommand(imageCommandTimeout, "docker", "image", "ls", "-q", "--no-trunc")
	if err != nil {
		return nil, fmt.Errorf("%s: %w", strings.TrimSpace(out), err)
	}
	ids := uniqueFields(out)
	if len(ids) == 0 {
		return nil, nil
	}
	raw, err := inspectJSON(append([]string{"image", "inspect"}, ids...))
	if err != nil {
		return nil, err
	}
	var images []localImage
	if err := json.Unmarshal(raw, &images); err != nil {
		return nil, fmt.Errorf("decode image inspect: %w", err)
	}
	return images, nil
}

func (dockerImageCLI) ListContainers() ([]imageContainer, error) {
	out, err := cleanupCommand(imageCommandTimeout, "docker", "ps", "-aq", "--no-trunc")
	if err != nil {
		return nil, fmt.Errorf("%s: %w", strings.TrimSpace(out), err)
	}
	ids := uniqueFields(out)
	if len(ids) == 0 {
		return nil, nil
	}
	raw, err := inspectJSON(append([]string{"container", "inspect"}, ids...))
	if err != nil {
		return nil, err
	}
	var inspected []struct {
		Image  string `json:"Image"`
		Config struct {
			Image  string            `json:"Image"`
			Labels map[string]string `json:"Labels"`
		} `json:"Config"`
	}
	if err := json.Unmarshal(raw, &inspected); err != nil {
		return nil, fmt.Errorf("decode container inspect: %w", err)
	}
	// A container removed between `ps` and `inspect` is missing from the
	// result, which is fine: it no longer holds an image. `docker image rm`
	// without -f is the backstop for anything else.
	containers := make([]imageContainer, 0, len(inspected))
	for _, c := range inspected {
		containers = append(containers, imageContainer{
			ImageID: c.Image,
			Image:   c.Config.Image,
			Kind:    c.Config.Labels["com.stacked.kind"],
		})
	}
	return containers, nil
}

func (dockerImageCLI) ImageID(ref string) (string, error) {
	out, err := cleanupCommand(imageCommandTimeout, "docker", "image", "inspect", "--format", "{{.Id}}", ref)
	if err != nil {
		return "", fmt.Errorf("%s: %w", strings.TrimSpace(out), err)
	}
	return strings.TrimSpace(out), nil
}

func (dockerImageCLI) RemoveImage(refs []string) error {
	out, err := cleanupCommand(imageCommandTimeout, "docker", append([]string{"image", "rm"}, refs...)...)
	if err != nil {
		return fmt.Errorf("%s: %w", strings.TrimSpace(out), err)
	}
	return nil
}

func (dockerImageCLI) PruneDangling(olderThan time.Duration) (string, error) {
	return cleanupCommand(imageCommandTimeout, "docker", "image", "prune", "-f",
		"--filter", "dangling=true", "--filter", fmt.Sprintf("until=%dm", int(olderThan.Minutes())))
}

// inspectJSON runs `docker <args>` and returns its stdout JSON array. An
// object removed between listing and inspecting makes docker exit non-zero
// while still printing the others, so a parseable array is accepted.
func inspectJSON(args []string) ([]byte, error) {
	out, err := cleanupCommandStdout(imageCommandTimeout, "docker", args...)
	trimmed := strings.TrimSpace(string(out))
	if strings.HasPrefix(trimmed, "[") {
		return []byte(trimmed), nil
	}
	if err != nil {
		return nil, fmt.Errorf("docker %s %s: %w", args[0], args[1], err)
	}
	return nil, fmt.Errorf("docker %s %s: unexpected output", args[0], args[1])
}

// cleanupCommandStdout is cleanupCommand returning stdout only, so a JSON
// document isn't mixed with stderr warnings.
func cleanupCommandStdout(timeout time.Duration, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return opCommandContext(ctx, name, args...).Output()
}

func uniqueFields(s string) []string {
	seen := map[string]bool{}
	var out []string
	for _, f := range strings.Fields(s) {
		if !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	return out
}
