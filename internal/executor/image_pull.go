package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/stackedapp/stacked/agent/internal/logs"
)

// Image pulls and the registry digest of what a deploy runs.
//
// Every `docker pull` goes through pullImage, which retries failures that
// can clear up by themselves (see classifyPullError). Anything it doesn't
// recognise fails at once, so a wrong tag or missing access is reported
// without delay.

// pullRetryWaits are the pauses between pull attempts: five attempts and a
// minute of waiting in total.
var pullRetryWaits = []time.Duration{4 * time.Second, 8 * time.Second, 16 * time.Second, 32 * time.Second}

// pullWait is waitContext, swappable in tests.
var pullWait = waitContext

// waitContext sleeps for d, or until ctx is done.
func waitContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// pullImage runs `docker pull ref` with its output streamed, retrying
// transient failures. It returns the digest docker reported for the pull
// ("" if it printed none).
func (e *Executor) pullImage(streamer *logs.Streamer, dir, ref string) (string, error) {
	ctx := currentOpContext()
	for attempt := 0; ; attempt++ {
		var out tailBuffer
		cmd := opCommandContext(ctx, "docker", "pull", ref)
		cmd.Dir = dir
		err := runStreamedCmdTee(streamer, cmd, "docker", &out)
		if err == nil {
			return pulledDigest(out.String()), nil
		}
		err = fmt.Errorf("docker pull %s: %w", ref, err)
		if ctx.Err() != nil {
			return "", err
		}
		reason, transient := classifyPullError(out.String())
		if !transient {
			return "", err
		}
		if attempt == len(pullRetryWaits) {
			return "", fmt.Errorf("%w (gave up after %d attempts: %s)", err, attempt+1, reason)
		}
		wait := pullRetryWaits[attempt]
		if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= wait {
			return "", fmt.Errorf("%w (%s; no time left to retry before the operation's deadline)", err, reason)
		}
		streamer.AddLine(fmt.Sprintf("Image pull failed: %s. Retrying in %s (attempt %d of %d)...",
			reason, wait, attempt+2, len(pullRetryWaits)+1))
		streamer.Flush()
		if waitErr := pullWait(ctx, wait); waitErr != nil {
			return "", fmt.Errorf("%w (stopped before retrying: %v)", err, waitErr)
		}
	}
}

// pullPermanentPattern matches failures a retry can't fix. It wins over the
// transient patterns. Phrases here and below contain a space or `: `, so an
// image name (which docker repeats in its errors) can't match them.
var pullPermanentPattern = regexp.MustCompile(`(?i)` + strings.Join([]string{
	`access denied`,
	`\bdenied: `,
	`: denied\b`,
	`\bunauthorized: `,
	`: unauthorized\b`,
	`: 40[13]\b`,
	`authentication required`,
	`no basic auth credentials`,
	`manifest unknown`,
	`name unknown`,
	`repository does not exist`,
	`invalid reference format`,
	`no matching manifest for`,
}, "|"))

// pullTransientFailures maps docker's output to the reason shown in the
// deploy log.
//
// "not found" alone is not transient: a tag that doesn't exist reads
// `failed to resolve reference "<ref>": <ref>: not found`. Only content the
// registry's own manifest pointed to and then failed to serve, always named
// by digest, is worth another try.
var pullTransientFailures = []struct {
	pattern *regexp.Regexp
	reason  string
}{
	{
		regexp.MustCompile(`(?i)could not fetch content descriptor sha256:.*not found|content at \S+/sha256:\S+ not found`),
		"the registry could not find content this image refers to (it may still be publishing)",
	},
	{
		regexp.MustCompile(`(?i)(?:: |status |status code )5\d\d\b|internal server error|bad gateway|service unavailable|gateway time-?out`),
		"the registry returned a server error",
	},
	{
		regexp.MustCompile(`(?i)i/o timeout|tls handshake timeout|client\.timeout exceeded|context deadline exceeded|timeout awaiting response headers|(?:connection|operation) timed out`),
		"the connection to the registry timed out",
	},
	{
		regexp.MustCompile(`(?im)connection reset by peer|write: broken pipe|unexpected eof|: eof\s*$`),
		"the connection to the registry was interrupted",
	},
}

// classifyPullError reads the output of a failed `docker pull` and reports
// whether a retry could succeed, with the reason to show.
func classifyPullError(output string) (reason string, transient bool) {
	if pullPermanentPattern.MatchString(output) {
		return "", false
	}
	for _, f := range pullTransientFailures {
		if f.pattern.MatchString(output) {
			return f.reason, true
		}
	}
	return "", false
}

// tailBuffer keeps the last tailBufferBytes written to it. docker prints
// the error, and on success the digest, at the end of its output.
type tailBuffer struct{ b []byte }

const tailBufferBytes = 16 << 10

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	if extra := len(t.b) - tailBufferBytes; extra > 0 {
		t.b = append(t.b[:0], t.b[extra:]...)
	}
	return len(p), nil
}

func (t *tailBuffer) String() string { return string(t.b) }

var (
	pulledDigestPattern   = regexp.MustCompile(`(?m)^Digest: (sha256:[0-9a-f]{64})\s*$`)
	registryDigestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

func pulledDigest(output string) string {
	if m := pulledDigestPattern.FindStringSubmatch(output); m != nil {
		return m[1]
	}
	return ""
}

// digestLookupTimeout bounds each docker command of the digest lookup, so a
// slow daemon can't hold up a deploy that already succeeded.
const digestLookupTimeout = 10 * time.Second

// addImageDigest sets result["imageDigest"] to the registry digest of the
// image containerName runs. dockerImage is the configured image; it is
// empty for images built on this machine, which have no registry digest. A
// failed lookup is logged and leaves the field out.
func addImageDigest(streamer *logs.Streamer, result map[string]interface{}, containerName, dockerImage, pulled string) {
	if dockerImage == "" {
		return
	}
	digest, err := runningImageDigest(containerName, dockerImage, pulled)
	if err != nil {
		log.Printf("Image digest of %s: %v", containerName, err)
		streamer.AddLine("WARN: could not read the image digest: " + err.Error())
		streamer.Flush()
		return
	}
	result["imageDigest"] = digest
}

// runningImageDigest starts from the container rather than the tag, which a
// later pull may have moved to another image.
func runningImageDigest(containerName, dockerImage, pulled string) (string, error) {
	imageID, err := dockerLookup("container", "inspect", "--format", "{{.Image}}", containerName)
	if err != nil {
		return "", err
	}
	out, err := dockerLookup("image", "inspect", "--format", "{{json .RepoDigests}}", imageID)
	if err != nil {
		return "", err
	}
	var repoDigests []string
	if err := json.Unmarshal([]byte(out), &repoDigests); err != nil {
		return "", fmt.Errorf("parse RepoDigests: %w", err)
	}
	digest := registryDigest(repoDigests, dockerImage, pulled)
	if digest == "" {
		return "", fmt.Errorf("image %s has no registry digest for %s", imageID, dockerImage)
	}
	return digest, nil
}

// dockerLookup returns a docker command's trimmed stdout.
func dockerLookup(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(currentOpContext(), digestLookupTimeout)
	defer cancel()
	out, err := opCommandContext(ctx, "docker", args...).Output()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && len(exitErr.Stderr) > 0 {
			err = fmt.Errorf("%w: %s", err, strings.TrimSpace(string(exitErr.Stderr)))
		}
		return "", fmt.Errorf("docker %s %s: %w", args[0], args[1], err)
	}
	return strings.TrimSpace(string(out)), nil
}

// registryDigest picks the digest of ref's repository from RepoDigests
// (`repo@sha256:...`), or "" if there is none. One image can have several
// for the same repository, when rebuilds published the same content under a
// new index; the one just pulled is preferred.
func registryDigest(repoDigests []string, ref, pulled string) string {
	repo := familiarRepository(ref)
	first := ""
	for _, rd := range repoDigests {
		_, digest, _ := strings.Cut(rd, "@")
		if familiarRepository(rd) != repo || !registryDigestPattern.MatchString(digest) {
			continue
		}
		if digest == pulled {
			return digest
		}
		if first == "" {
			first = digest
		}
	}
	return first
}

// familiarRepository strips the tag and digest from an image reference and
// shortens Docker Hub names the way docker does in RepoDigests
// (`docker.io/library/nginx:1` is `nginx`).
func familiarRepository(ref string) string {
	repo, _, _ := strings.Cut(ref, "@")
	if i := strings.LastIndexByte(repo, ':'); i > strings.LastIndexByte(repo, '/') {
		repo = repo[:i]
	}
	repo = strings.TrimPrefix(repo, "index.docker.io/")
	repo = strings.TrimPrefix(repo, "docker.io/")
	return strings.TrimPrefix(repo, "library/")
}
