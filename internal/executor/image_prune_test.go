package executor

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stackedapp/stacked/agent/internal/client"
	"github.com/stackedapp/stacked/agent/internal/logs"
)

// fakeImageDocker is an in-memory docker: images, containers and the
// tag → ID map ImageID resolves through. RemoveImage records the refs and
// drops the image.
type fakeImageDocker struct {
	images     []localImage
	containers []imageContainer
	tags       map[string]string // ref -> image ID
	removed    [][]string
	failRemove map[string]bool // image ID -> RemoveImage fails
	listErr    error
	pruneOut   string
	pruned     []time.Duration
}

func (f *fakeImageDocker) ListImages() ([]localImage, error) { return f.images, nil }

func (f *fakeImageDocker) ListContainers() ([]imageContainer, error) {
	return f.containers, f.listErr
}

func (f *fakeImageDocker) ImageID(ref string) (string, error) {
	id, ok := f.tags[ref]
	if !ok {
		return "", errors.New("no such image")
	}
	return id, nil
}

func (f *fakeImageDocker) RemoveImage(refs []string) error {
	for _, img := range f.images {
		if img.ID == refs[0] || (len(img.RepoTags) > 0 && img.RepoTags[0] == refs[0]) {
			if f.failRemove[img.ID] {
				return errors.New("conflict")
			}
		}
	}
	f.removed = append(f.removed, refs)
	return nil
}

func (f *fakeImageDocker) PruneDangling(olderThan time.Duration) (string, error) {
	f.pruned = append(f.pruned, olderThan)
	return f.pruneOut, nil
}

var pruneBase = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

// img builds an image created `day` days after pruneBase, 1 GB in size.
func img(id string, day int, tags []string, digests ...string) localImage {
	return localImage{ID: id, RepoTags: tags, RepoDigests: digests, Created: pruneBase.AddDate(0, 0, day), Size: 1_000_000_000}
}

// atlasFixture mirrors the machine this was written for: a service
// repository with many sha-tagged images, a second service's repository,
// a database image and an untagged pull of the same repository.
func atlasFixture() *fakeImageDocker {
	const repo = "ghcr.io/perierhq/atlas"
	return &fakeImageDocker{
		images: []localImage{
			img("sha256:a1", 1, []string{repo + ":sha-1"}, repo+"@sha256:d1"),
			img("sha256:a2", 2, []string{repo + ":sha-2"}, repo+"@sha256:d2"),
			img("sha256:a3", 3, nil, repo+"@sha256:d3"), // re-pulled :latest left it untagged
			img("sha256:a4", 4, []string{repo + ":sha-4"}, repo+"@sha256:d4"),
			img("sha256:a5", 5, []string{repo + ":latest", repo + ":sha-5"}, repo+"@sha256:d5"),
			img("sha256:w1", 1, []string{repo + "-worker:sha-1"}, repo+"-worker@sha256:e1"),
			img("sha256:p1", 0, []string{"postgres:16"}, "postgres@sha256:f1"),
		},
		containers: []imageContainer{
			{ImageID: "sha256:a5", Image: repo + ":latest", Kind: "service"},
			{ImageID: "sha256:w1", Image: repo + "-worker:sha-1", Kind: "service"},
			{ImageID: "sha256:p1", Image: "postgres:16", Kind: "database"},
		},
		tags: map[string]string{repo + ":latest": "sha256:a5", repo + ":sha-5": "sha256:a5"},
	}
}

func removedIDs(f *fakeImageDocker) []string {
	var out []string
	for _, refs := range f.removed {
		out = append(out, strings.Join(refs, ","))
	}
	sort.Strings(out)
	return out
}

func TestPruneServiceImagesKeepsCurrentAndPrevious(t *testing.T) {
	f := atlasFixture()
	res, err := pruneServiceImages(f, "ghcr.io/perierhq/atlas:latest", 1)
	if err != nil {
		t.Fatal(err)
	}
	// a5 is current, a4 is the newest other (rollback). a3 has no tag and
	// goes by ID; a1/a2 by tag. The worker and postgres are untouched.
	want := []string{"ghcr.io/perierhq/atlas:sha-1", "ghcr.io/perierhq/atlas:sha-2", "sha256:a3"}
	if got := removedIDs(f); !reflect.DeepEqual(got, want) {
		t.Fatalf("removed %v, want %v", got, want)
	}
	if res.Removed != 3 || res.Kept != 1 || res.Failed != 0 || res.BytesFreed != 3_000_000_000 {
		t.Fatalf("result = %+v", res)
	}
}

func TestPruneServiceImagesKeepCount(t *testing.T) {
	for keep, wantRemoved := range map[int]int{0: 4, 1: 3, 2: 2, 4: 0, 10: 0} {
		f := atlasFixture()
		res, err := pruneServiceImages(f, "ghcr.io/perierhq/atlas:sha-5", keep)
		if err != nil {
			t.Fatal(err)
		}
		if res.Removed != wantRemoved {
			t.Errorf("keep=%d: removed %d, want %d (%v)", keep, res.Removed, wantRemoved, removedIDs(f))
		}
		for _, refs := range f.removed {
			if strings.Contains(refs[0], "sha-5") || refs[0] == "sha256:a5" {
				t.Fatalf("keep=%d removed the current image", keep)
			}
		}
	}
}

// An image any container uses (a stopped one too: the fake doesn't
// distinguish, and neither does the real listing, which is `ps -a`) stays,
// even beyond keep_previous.
func TestPruneServiceImagesNeverRemovesImagesInUse(t *testing.T) {
	f := atlasFixture()
	f.containers = append(f.containers, imageContainer{ImageID: "sha256:a1", Image: "ghcr.io/perierhq/atlas:sha-1", Kind: "service"})
	if _, err := pruneServiceImages(f, "ghcr.io/perierhq/atlas:latest", 0); err != nil {
		t.Fatal(err)
	}
	for _, refs := range f.removed {
		if refs[0] == "ghcr.io/perierhq/atlas:sha-1" {
			t.Fatal("removed an image a container uses")
		}
	}
}

func TestPruneServiceImagesSkipsImagesTaggedInAnotherRepo(t *testing.T) {
	f := atlasFixture()
	f.images[0].RepoTags = append(f.images[0].RepoTags, "my-fork:old")
	if _, err := pruneServiceImages(f, "ghcr.io/perierhq/atlas:latest", 0); err != nil {
		t.Fatal(err)
	}
	for _, refs := range f.removed {
		if strings.Contains(strings.Join(refs, ","), "sha-1") {
			t.Fatal("removed an image also tagged in another repository")
		}
	}
}

// A service deployed from a database image must not remove the images a
// managed database runs from, and the proxy's repository is off limits.
func TestPruneServiceImagesSkipsDatabaseAndProxyRepos(t *testing.T) {
	f := atlasFixture()
	f.images = append(f.images, img("sha256:p0", -5, []string{"postgres:15"}))
	f.tags["postgres:16"] = "sha256:p1"
	_, err := pruneServiceImages(f, "postgres:16", 0)
	if !errors.Is(err, errImageRepoProtected) || len(f.removed) != 0 {
		t.Fatalf("err = %v, removed %v", err, f.removed)
	}

	f = atlasFixture()
	f.tags["caddy:2-alpine"] = "sha256:c1"
	_, err = pruneServiceImages(f, "caddy:2-alpine", 0)
	if !errors.Is(err, errImageRepoProtected) || len(f.removed) != 0 {
		t.Fatalf("caddy: err = %v, removed %v", err, f.removed)
	}
}

// If containers can't be listed, the in-use set is unknown: remove nothing.
func TestPruneServiceImagesFailsClosed(t *testing.T) {
	f := atlasFixture()
	f.listErr = errors.New("daemon down")
	if _, err := pruneServiceImages(f, "ghcr.io/perierhq/atlas:latest", 0); err == nil || len(f.removed) != 0 {
		t.Fatalf("err = %v, removed %v", err, f.removed)
	}
	f = atlasFixture()
	if _, err := pruneServiceImages(f, "ghcr.io/perierhq/atlas:missing", 0); err == nil || len(f.removed) != 0 {
		t.Fatalf("unknown current image: err = %v, removed %v", err, f.removed)
	}
}

func TestPruneServiceImagesContinuesPastFailures(t *testing.T) {
	f := atlasFixture()
	f.failRemove = map[string]bool{"sha256:a2": true}
	res, err := pruneServiceImages(f, "ghcr.io/perierhq/atlas:latest", 1)
	if err != nil {
		t.Fatal(err)
	}
	if res.Removed != 2 || res.Failed != 1 || res.BytesFreed != 2_000_000_000 {
		t.Fatalf("result = %+v", res)
	}
}

// pruneAfterDeploy reports in the deploy log and never panics or fails,
// and does nothing when cleanup is turned off.
func TestPruneAfterDeploy(t *testing.T) {
	origClient := imageDockerClient
	t.Cleanup(func() {
		imageDockerClient = origClient
		SetImageRetention(true, DefaultImageKeepPrevious)
	})
	rec := logServer(t)
	streamer := logs.NewStreamer(client.New(rec.url, "stk_test"), "op-1")

	f := atlasFixture()
	imageDockerClient = f
	SetImageRetention(false, 1)
	pruneAfterDeploy(streamer, testServiceID, "ghcr.io/perierhq/atlas:latest")
	if len(f.removed) != 0 {
		t.Fatalf("cleanup ran while disabled: %v", f.removed)
	}

	SetImageRetention(true, 1)
	pruneAfterDeploy(streamer, testServiceID, "ghcr.io/perierhq/atlas:latest")
	if len(f.removed) != 3 {
		t.Fatalf("removed %v", f.removed)
	}
	if !rec.hasLogLine("Removed 3 old images, freed up to 3.0 GB") {
		t.Fatalf("deploy log missing cleanup line: %q", rec.logLines())
	}

	// A failure is logged, not returned or panicked.
	imageDockerClient = &fakeImageDocker{listErr: errors.New("daemon down"), tags: map[string]string{"x:1": "sha256:x"}}
	pruneAfterDeploy(streamer, testServiceID, "x:1")
	if !rec.hasLogLine("Old image cleanup skipped: list containers: daemon down") {
		t.Fatalf("deploy log missing skip line: %q", rec.logLines())
	}
}

// deployLogRecorder is a Stacked server that keeps the op log lines the
// agent posts.
type deployLogRecorder struct {
	url   string
	mu    sync.Mutex
	lines []string
}

func logServer(t *testing.T) *deployLogRecorder {
	t.Helper()
	rec := &deployLogRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/logs") {
			var b client.LogBatch
			_ = json.NewDecoder(r.Body).Decode(&b)
			rec.mu.Lock()
			rec.lines = append(rec.lines, b.Lines...)
			rec.mu.Unlock()
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)
	rec.url = srv.URL
	return rec
}

func (r *deployLogRecorder) logLines() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.lines...)
}

func (r *deployLogRecorder) hasLogLine(want string) bool {
	for _, l := range r.logLines() {
		if strings.HasSuffix(l, "] "+want) { // lines carry a "[hh:mm:ss] " prefix
			return true
		}
	}
	return false
}

func TestSweepDanglingImages(t *testing.T) {
	origClient := imageDockerClient
	t.Cleanup(func() {
		imageDockerClient = origClient
		SetImageRetention(true, DefaultImageKeepPrevious)
	})
	f := &fakeImageDocker{}
	imageDockerClient = f
	SetImageRetention(false, 1)
	SweepDanglingImages()
	if len(f.pruned) != 0 {
		t.Fatal("sweep ran while disabled")
	}
	SetImageRetention(true, 1)
	SweepDanglingImages()
	if !reflect.DeepEqual(f.pruned, []time.Duration{24 * time.Hour}) {
		t.Fatalf("pruned %v", f.pruned)
	}
}

func TestParseImagePruneOutput(t *testing.T) {
	out := "Deleted Images:\nuntagged: ghcr.io/a/b@sha256:1\ndeleted: sha256:aa\ndeleted: sha256:bb\n\nTotal reclaimed space: 1.234GB\n"
	if n, r := parseImagePruneOutput(out); n != 2 || r != "1.234GB" {
		t.Fatalf("got %d %q", n, r)
	}
	if n, r := parseImagePruneOutput("Total reclaimed space: 0B\n"); n != 0 || r != "0B" {
		t.Fatalf("empty: got %d %q", n, r)
	}
}

func TestImageRepository(t *testing.T) {
	cases := map[string]string{
		"ghcr.io/perierhq/atlas:latest":                    "ghcr.io/perierhq/atlas",
		"ghcr.io/perierhq/atlas@sha256:abc":                "ghcr.io/perierhq/atlas",
		"ghcr.io/perierhq/atlas:sha-1@sha256:abc":          "ghcr.io/perierhq/atlas",
		"localhost:5000/app:v1":                            "localhost:5000/app",
		"localhost:5000/app":                               "localhost:5000/app",
		"nginx":                                            "nginx",
		"docker.io/library/nginx:1.27":                     "nginx",
		"docker.io/acme/app:1":                             "acme/app",
		"stacked-" + testServiceID:                         "stacked-" + testServiceID,
		"caddy@sha256:d8542f48d34a9cf4e4c11a478865229840e": "caddy",
		"sha256:abc":                                       "",
		"":                                                 "",
	}
	for in, want := range cases {
		if got := imageRepository(in); got != want {
			t.Errorf("imageRepository(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDeployImageName(t *testing.T) {
	if got := deployImageName(testServiceID, map[string]interface{}{"dockerImage": "ghcr.io/a/b:1"}); got != "ghcr.io/a/b:1" {
		t.Fatal(got)
	}
	if got := deployImageName(testServiceID, map[string]interface{}{}); got != "stacked-"+testServiceID {
		t.Fatal(got)
	}
}

func TestFormatBytes(t *testing.T) {
	for n, want := range map[int64]string{0: "0 B", 999: "999 B", 1500: "1.5 kB", 26_000_000_000: "26.0 GB"} {
		if got := formatBytes(n); got != want {
			t.Errorf("formatBytes(%d) = %q, want %q", n, got, want)
		}
	}
}
