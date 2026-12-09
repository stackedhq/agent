package executor

import (
	"fmt"
	"os/exec"
	"strings"
	"testing"
)

// TestDockerPruneServiceImages runs the per-service pass against a real
// docker daemon with throwaway images (opt in with STACKED_DOCKER_TESTS=1).
// It checks what the fake can't: that the CLI calls parse, that an image
// with two tags goes, and that docker keeps an image a stopped container
// uses.
func TestDockerPruneServiceImages(t *testing.T) {
	requireDocker(t)
	repo := "stacked-prune-test-" + randSuffix(t)
	t.Cleanup(func() {
		out, _ := exec.Command("docker", "ps", "-aq", "--filter", "label=stacked-prune-test="+repo).Output()
		for _, id := range strings.Fields(string(out)) {
			_ = exec.Command("docker", "rm", "-f", id).Run()
		}
		out, _ = exec.Command("docker", "image", "ls", "-q", "--no-trunc", repo).Output()
		for _, id := range uniqueFields(string(out)) {
			_ = exec.Command("docker", "image", "rm", "-f", id).Run()
		}
	})
	build := func(n int, tags ...string) {
		args := []string{"build", "-q"}
		for _, tag := range tags {
			args = append(args, "-t", repo+":"+tag)
		}
		args = append(args, "-")
		cmd := exec.Command("docker", args...)
		cmd.Stdin = strings.NewReader(fmt.Sprintf("FROM scratch\nLABEL stacked-prune-test=%s n=%d\n", repo, n))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("docker build: %v\n%s", err, out)
		}
	}
	build(1, "v1")
	build(2, "v2", "v2-alias")
	build(3, "v3")
	build(4, "v4")
	// A stopped container keeps v1 alive.
	if out, err := exec.Command("docker", "create", "--label", "stacked-prune-test="+repo, repo+":v1", "/none").CombinedOutput(); err != nil {
		t.Fatalf("docker create: %v\n%s", err, out)
	}

	res, err := pruneServiceImages(dockerImageCLI{}, repo+":v4", 1)
	if err != nil {
		t.Fatal(err)
	}
	if res.Removed != 1 || res.Failed != 0 {
		t.Fatalf("result = %+v", res)
	}
	out := dockerOut(t, "", nil, "image", "ls", "--format", "{{.Tag}}", repo)
	got := strings.Fields(out)
	want := map[string]bool{"v1": true, "v3": true, "v4": true}
	if len(got) != len(want) {
		t.Fatalf("tags left %v, want v1 v3 v4", got)
	}
	for _, tag := range got {
		if !want[tag] {
			t.Fatalf("tags left %v, want v1 v3 v4", got)
		}
	}
}
