package executor

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stackedapp/stacked/agent/internal/client"
	"github.com/stackedapp/stacked/agent/internal/logs"
)

const (
	testDigestA = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testDigestB = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

	missingDescriptor = "failed to copy: httpReadSeeker: failed open: could not fetch content descriptor sha256:... from remote: not found"
	missingManifest   = "Error response from daemon: failed to copy: httpReadSeeker: failed open: content at https://ghcr.io/v2/.../manifests/sha256:... not found: not found"
	missingTag        = `Error response from daemon: failed to resolve reference "ghcr.io/acme/app:nope": ghcr.io/acme/app:nope: not found`
)

func TestClassifyPullError(t *testing.T) {
	cases := []struct {
		name, output string
		wantReason   string // "" means permanent
	}{
		{"missing descriptor", missingDescriptor, "still be publishing"},
		{"missing manifest", missingManifest, "still be publishing"},
		{"missing descriptor, full digest and media type",
			"failed to copy: httpReadSeeker: failed open: could not fetch content descriptor " + testDigestA + " (application/vnd.oci.image.config.v1+json) from remote: not found", "still be publishing"},
		{"missing content after layer progress", "latest: Pulling from acme/app\n25f1d6b1951a: Pulling fs layer\n" + missingManifest + "\n", "still be publishing"},
		{"503", "Error response from daemon: received unexpected HTTP status: 503 Service Unavailable", "server error"},
		{"502 from a GET", "Error response from daemon: unexpected status from GET request to https://ghcr.io/v2/acme/app/manifests/latest: 502 Bad Gateway", "server error"},
		{"500 without text", "Error response from daemon: unexpected status code 500", "server error"},
		{"i/o timeout while resolving", `Error response from daemon: failed to resolve reference "ghcr.io/acme/app:latest": failed to do request: Head "https://ghcr.io/v2/acme/app/manifests/latest": dial tcp 140.82.121.34:443: i/o timeout`, "timed out"},
		{"TLS timeout", `Error response from daemon: Get "https://ghcr.io/v2/": net/http: TLS handshake timeout`, "timed out"},
		{"client timeout", `Error response from daemon: Get "https://ghcr.io/v2/": net/http: request canceled while waiting for connection (Client.Timeout exceeded while awaiting headers)`, "timed out"},
		{"connection reset", "Error response from daemon: read tcp 10.0.0.2:51234->140.82.121.34:443: read: connection reset by peer", "interrupted"},
		{"EOF", `Error response from daemon: Get "https://ghcr.io/v2/": EOF` + "\n", "interrupted"},

		{"tag does not exist", missingTag, ""},
		{"pinned digest does not exist", `Error response from daemon: failed to resolve reference "docker.io/library/alpine@` + testDigestA + `": docker.io/library/alpine@` + testDigestA + `: not found`, ""},
		{"manifest unknown", "Error response from daemon: manifest for ghcr.io/acme/app:nope not found: manifest unknown: manifest unknown", ""},
		{"repository does not exist", "Error response from daemon: pull access denied for acme/app, repository does not exist or may require 'docker login'", ""},
		{"denied", "Error response from daemon: error from registry: denied\ndenied", ""},
		{"unauthorized", `Error response from daemon: Head "https://ghcr.io/v2/acme/app/manifests/latest": unauthorized: authentication required`, ""},
		{"403", "Error response from daemon: unexpected status from HEAD request to https://ghcr.io/v2/acme/app/manifests/latest: 403 Forbidden", ""},
		{"invalid reference", "invalid reference format: repository name (library/Bad) must be lowercase", ""},
		{"wrong platform", "Error response from daemon: no matching manifest for linux/arm64/v8 in the manifest list entries", ""},
		{"image named like a transient error", `Error response from daemon: failed to resolve reference "localhost:5000/503/gateway-timeout:502": localhost:5000/503/gateway-timeout:502: not found`, ""},
		{"disk full", "failed to register layer: write /usr/lib/x: no space left on device", ""},
		{"no output", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reason, transient := classifyPullError(tc.output)
			if transient != (tc.wantReason != "") {
				t.Fatalf("transient = %v (%q)", transient, reason)
			}
			if !strings.Contains(reason, tc.wantReason) {
				t.Fatalf("reason = %q, want it to contain %q", reason, tc.wantReason)
			}
		})
	}
}

// scriptedPulls puts a `docker` stub first on PATH. Its Nth `pull` prints
// outputs[N]; every one fails except an output that starts with "Digest: ".
// The returned func reports how many pulls ran.
func scriptedPulls(t *testing.T, outputs ...string) func() int {
	t.Helper()
	state, bin := t.TempDir(), t.TempDir()
	for i, out := range outputs {
		if err := os.WriteFile(filepath.Join(state, "out"+strconv.Itoa(i)), []byte(out+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	script := `#!/bin/sh
s="$FAKE_PULL_STATE"
n=$(cat "$s/count" 2>/dev/null || echo 0)
echo $((n + 1)) > "$s/count"
cat "$s/out$n"
grep -q '^Digest: ' "$s/out$n"
`
	installFakeDocker(t, bin, script)
	t.Setenv("FAKE_PULL_STATE", state)
	return func() int {
		b, _ := os.ReadFile(filepath.Join(state, "count"))
		n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
		return n
	}
}

func installFakeDocker(t *testing.T, bin, script string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// recordPullWaits replaces the pause between attempts with fn and returns
// the waits it was asked for.
func recordPullWaits(t *testing.T, fn func(context.Context) error) *[]time.Duration {
	t.Helper()
	prev := pullWait
	t.Cleanup(func() { pullWait = prev })
	waits := &[]time.Duration{}
	pullWait = func(ctx context.Context, d time.Duration) error {
		*waits = append(*waits, d)
		return fn(ctx)
	}
	return waits
}

func noWait(context.Context) error { return nil }

// pullLog returns an executor and streamer whose uploaded log lines can be
// read back.
func pullLog(t *testing.T) (*Executor, *logs.Streamer, func() string) {
	t.Helper()
	var mu sync.Mutex
	var lines []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Lines []string `json:"lines"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		lines = append(lines, body.Lines...)
		mu.Unlock()
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)
	c := client.New(srv.URL, "tok")
	return New(c), logs.NewStreamer(c, "op-pull"), func() string {
		mu.Lock()
		defer mu.Unlock()
		return strings.Join(lines, "\n")
	}
}

func TestPullImageRetriesUntilItSucceeds(t *testing.T) {
	pulls := scriptedPulls(t, missingDescriptor, missingManifest, "Digest: "+testDigestA)
	waits := recordPullWaits(t, noWait)
	e, streamer, logged := pullLog(t)

	digest, err := e.pullImage(streamer, "", "ghcr.io/acme/app:latest")
	if err != nil || digest != testDigestA {
		t.Fatalf("pullImage = %q, %v", digest, err)
	}
	if pulls() != 3 || !slices.Equal(*waits, pullRetryWaits[:2]) {
		t.Fatalf("pulls = %d, waits = %v", pulls(), *waits)
	}
	for _, want := range []string{
		missingDescriptor,
		missingManifest,
		"Image pull failed: the registry could not find content this image refers to (it may still be publishing). Retrying in 4s (attempt 2 of 5)...",
		"Retrying in 8s (attempt 3 of 5)...",
	} {
		if !strings.Contains(logged(), want) {
			t.Errorf("deploy log misses %q:\n%s", want, logged())
		}
	}
}

func TestPullImageGivesUpAfterFixedAttempts(t *testing.T) {
	pulls := scriptedPulls(t, slices.Repeat([]string{missingManifest}, 10)...)
	waits := recordPullWaits(t, noWait)
	e, streamer, _ := pullLog(t)

	_, err := e.pullImage(streamer, "", "ghcr.io/acme/app:latest")
	if err == nil {
		t.Fatal("expected an error")
	}
	for _, want := range []string{"docker pull ghcr.io/acme/app:latest: docker exited with error: exit status 1", "gave up after 5 attempts"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q misses %q", err, want)
		}
	}
	if pulls() != 5 {
		t.Fatalf("pulls = %d, want 5", pulls())
	}
	var total time.Duration
	for i, w := range *waits {
		if i > 0 && w <= (*waits)[i-1] {
			t.Errorf("waits don't grow: %v", *waits)
		}
		total += w
	}
	if total != time.Minute {
		t.Errorf("total wait = %s, want 1m", total)
	}
}

func TestPullImageStopsOnPermanentError(t *testing.T) {
	pulls := scriptedPulls(t, missingManifest, missingTag, "Digest: "+testDigestA)
	waits := recordPullWaits(t, noWait)
	e, streamer, _ := pullLog(t)

	_, err := e.pullImage(streamer, "", "ghcr.io/acme/app:nope")
	if err == nil || err.Error() != "docker pull ghcr.io/acme/app:nope: docker exited with error: exit status 1" {
		t.Fatalf("err = %v", err)
	}
	if pulls() != 2 || len(*waits) != 1 {
		t.Fatalf("pulls = %d, waits = %v", pulls(), *waits)
	}
}

func TestPullImageStopsWhenCancelledWhileWaiting(t *testing.T) {
	pulls := scriptedPulls(t, missingManifest, "Digest: "+testDigestA)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer setOpContext(ctx)()
	// The real wait, cut short by the cancellation.
	recordPullWaits(t, func(ctx context.Context) error {
		cancel()
		return waitContext(ctx, time.Hour)
	})
	e, streamer, _ := pullLog(t)

	_, err := e.pullImage(streamer, "", "ghcr.io/acme/app:latest")
	if err == nil || !strings.Contains(err.Error(), "context canceled") {
		t.Fatalf("err = %v", err)
	}
	if pulls() != 1 {
		t.Fatalf("pulls = %d, want 1", pulls())
	}
}

func TestPullImageDoesNotWaitPastTheDeadline(t *testing.T) {
	pulls := scriptedPulls(t, slices.Repeat([]string{missingManifest}, 10)...)
	waits := recordPullWaits(t, noWait)
	// Room for the first waits only: the last one is 32s.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	defer setOpContext(ctx)()
	e, streamer, _ := pullLog(t)

	_, err := e.pullImage(streamer, "", "ghcr.io/acme/app:latest")
	if err == nil || !strings.Contains(err.Error(), "no time left to retry") {
		t.Fatalf("err = %v", err)
	}
	if pulls() != 4 || len(*waits) != 3 {
		t.Fatalf("pulls = %d, waits = %v", pulls(), *waits)
	}
}

func TestWaitContextReturnsWhenCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := waitContext(ctx, time.Hour); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
}

func TestTailBufferKeepsTheEnd(t *testing.T) {
	var b tailBuffer
	_, _ = b.Write([]byte(strings.Repeat("x", tailBufferBytes)))
	_, _ = b.Write([]byte("the error"))
	if s := b.String(); len(s) != tailBufferBytes || !strings.HasSuffix(s, "xthe error") {
		t.Fatalf("len = %d, end = %q", len(s), s[len(s)-20:])
	}
}

func TestRegistryDigest(t *testing.T) {
	cases := []struct {
		name        string
		repoDigests []string
		ref, pulled string
		want        string
	}{
		{"one", []string{"ghcr.io/acme/app@" + testDigestA}, "ghcr.io/acme/app:latest", testDigestA, testDigestA},
		{"none", nil, "ghcr.io/acme/app:latest", testDigestA, ""},
		{"other repositories are skipped", []string{"ghcr.io/acme/mirror@" + testDigestB, "ghcr.io/acme/app@" + testDigestA}, "ghcr.io/acme/app:latest", "", testDigestA},
		{"only another repository", []string{"ghcr.io/acme/mirror@" + testDigestB}, "ghcr.io/acme/app:latest", testDigestB, ""},
		{"several for the repository: the pulled one", []string{"ghcr.io/acme/app@" + testDigestA, "ghcr.io/acme/app@" + testDigestB}, "ghcr.io/acme/app:latest", testDigestB, testDigestB},
		{"several, pulled one unknown", []string{"ghcr.io/acme/app@" + testDigestA, "ghcr.io/acme/app@" + testDigestB}, "ghcr.io/acme/app", "", testDigestA},
		{"Docker Hub short name", []string{"nginx@" + testDigestA}, "docker.io/library/nginx:1.29", "", testDigestA},
		{"registry with a port", []string{"localhost:5000/app@" + testDigestA}, "localhost:5000/app", "", testDigestA},
		{"pinned reference", []string{"ghcr.io/acme/app@" + testDigestA}, "ghcr.io/acme/app:v1@" + testDigestA, "", testDigestA},
		{"malformed", []string{"ghcr.io/acme/app", "ghcr.io/acme/app@sha256:short", "<none>@<none>"}, "ghcr.io/acme/app", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := registryDigest(tc.repoDigests, tc.ref, tc.pulled); got != tc.want {
				t.Fatalf("registryDigest = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestAddImageDigest(t *testing.T) {
	// The container runs image "sha256:ran"; anything else is unknown.
	const inspect = `#!/bin/sh
case "$1 $5" in
"container svc") echo sha256:ran ;;
"image sha256:ran") echo "$FAKE_REPO_DIGESTS" ;;
*) echo "Error: No such object: $5" >&2; exit 1 ;;
esac
`
	cases := []struct {
		name, container, dockerImage, repoDigests string
		want                                      string
		wantWarning                               bool
	}{
		{"pulled image", "svc", "ghcr.io/acme/app:latest", `["ghcr.io/acme/app@` + testDigestA + `"]`, testDigestA, false},
		{"built image", "svc", "", `[]`, "", false},
		{"no registry digest", "svc", "ghcr.io/acme/app:latest", `null`, "", true},
		{"container lookup fails", "gone", "ghcr.io/acme/app:latest", `[]`, "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			installFakeDocker(t, t.TempDir(), inspect)
			t.Setenv("FAKE_REPO_DIGESTS", tc.repoDigests)
			_, streamer, logged := pullLog(t)
			result := map[string]interface{}{"probeOk": true}

			addImageDigest(streamer, result, tc.container, tc.dockerImage, "")

			got, present := result["imageDigest"]
			if present != (tc.want != "") || (present && got != tc.want) {
				t.Fatalf("imageDigest = %v (present %v), want %q", got, present, tc.want)
			}
			if warned := strings.Contains(logged(), "WARN: could not read the image digest"); warned != tc.wantWarning {
				t.Fatalf("warned = %v, log:\n%s", warned, logged())
			}
		})
	}
}
