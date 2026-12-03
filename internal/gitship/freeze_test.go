// Tests of the direct-mode freezer against a fake docker that keeps a container's state in a file.
// Why: a commit is only safe while the fence is frozen, and a fence must never be left frozen.
package gitship

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/landovsky/cc-sandbox/internal/start"
)

// fakeDocker: <dir>/<name> holds "running paused" for each container that exists; pause/unpause
// rewrite it; every call is logged.
func fakeDocker(t *testing.T) (bin, dir string) {
	dir = t.TempDir()
	bin = filepath.Join(dir, "docker")
	os.WriteFile(bin, []byte(`#!/bin/sh
d=$(dirname "$0"); echo "$*" >> "$d/calls"
name=$(eval echo \${$#})
case "$1" in
  inspect) [ -f "$d/$name" ] || { echo "Error: No such object: $name" >&2; exit 1; }; cat "$d/$name";;
  pause) [ -f "$d/c-nopause" ] && exit 1; echo "true true" > "$d/$name";;
  unpause) echo "true false" > "$d/$name";;
esac
`), 0o755)
	return
}

func state(dir, name string) string {
	b, _ := os.ReadFile(filepath.Join(dir, name))
	return strings.TrimSpace(string(b))
}

// context: the container of the record's generation is frozen and verified; thaw undoes it.
func TestDockerFreezerPausesTheGenerationsContainer(t *testing.T) {
	bin, dir := fakeDocker(t)
	os.WriteFile(filepath.Join(dir, "ccsbx-s0abc-g2"), []byte("true false\n"), 0o644)
	f := DockerFreezer{Docker: bin}
	if err := f.Freeze("s0abc", 2); err != nil {
		t.Fatal(err)
	}
	if state(dir, "ccsbx-s0abc-g2") != "true true" {
		t.Fatal("not paused")
	}
	if err := f.Thaw("s0abc", 2); err != nil || state(dir, "ccsbx-s0abc-g2") != "true false" {
		t.Fatalf("thaw: %v", err)
	}
	if err := f.Thaw("s0abc", 2); err != nil {
		t.Fatal("thawing a running fence again must be a no-op")
	}
}

// context: the generation before can still write the same worktree: no freeze, no commit.
func TestDockerFreezerRefusesWhileThePreviousGenerationRuns(t *testing.T) {
	bin, dir := fakeDocker(t)
	os.WriteFile(filepath.Join(dir, "ccsbx-s0abc-g1"), []byte("true false\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "ccsbx-s0abc-g2"), []byte("true false\n"), 0o644)
	if err := (DockerFreezer{Docker: bin}).Freeze("s0abc", 2); err == nil {
		t.Fatal("froze although g1 still runs")
	}
}

// context: a fence with no running container (gone, or never started) is not "frozen".
func TestDockerFreezerRefusesAMissingContainer(t *testing.T) {
	bin, _ := fakeDocker(t)
	if err := (DockerFreezer{Docker: bin}).Freeze("s0abc", 1); err == nil {
		t.Fatal("froze a container that does not exist")
	}
}

// context: docker said pause worked but the container is not paused: that is not a proof.
func TestDockerFreezerVerifiesThePause(t *testing.T) {
	bin, dir := fakeDocker(t)
	os.WriteFile(filepath.Join(dir, "ccsbx-s0abc-g1"), []byte("true false\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "c-nopause"), nil, 0o644)
	if err := (DockerFreezer{Docker: bin}).Freeze("s0abc", 1); err == nil {
		t.Fatal("a failed pause was taken as frozen")
	}
}

// context: hostd died mid-commit; at startup every live docker fence is thawed, ended ones and pods untouched.
func TestThawLiveUnfreezesAfterACrash(t *testing.T) {
	bin, dir := fakeDocker(t)
	os.WriteFile(filepath.Join(dir, "ccsbx-s0abc-g1"), []byte("true true\n"), 0o644)
	ThawLive(DockerFreezer{Docker: bin}, []*start.Record{{Sid: "s0abc", Gen: 1}, {Sid: "s0pod", Gen: 1, Backend: "k8s"}}, t.Logf)
	if state(dir, "ccsbx-s0abc-g1") != "true false" {
		t.Fatal("left frozen")
	}
	calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
	if strings.Contains(string(calls), "s0pod") {
		t.Fatal("a pod session was touched")
	}
}
