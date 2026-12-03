// commondir_test.go: a fence on a LINKED worktree (<repo>/.git/worktrees/<name>) gets the main
// repository's gitdir (the commondir) mounted read-only next to its own gitdir. It exists because e2e
// 07-workday (F2) found git dead in such a fence ("fatal: not a git repository": refs, objects and config
// live in the commondir, which was checked but never mounted), while host commit/push refuse a gitdir
// inside the worktree, so a real day needs exactly this layout. The other half of the contract: the
// fence still cannot write refs, objects, hooks or config of the repository.
//
// TestFenceGitOnALinkedWorktree runs a real container (docker and a fence image are needed; it skips
// otherwise). CCSBX_FENCE_TEST_IMAGE names the image (default ccsbx-fence:dev; "skip" skips it). Run:
//
//	go test -run TestFenceGitOnALinkedWorktree -v ./internal/backend
package backend

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// linkedSpec is a Spec for the linked worktree layout cc-flow creates, with its commondir.
func linkedSpec(t *testing.T) (s Spec, repo, wt, gd string) {
	t.Helper()
	repo, wt = linked(t)
	gd, err := ResolveGitDir(wt, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	cd, err := CommonDirOf(gd)
	if err != nil {
		t.Fatal(err)
	}
	s = spec(t)
	s.Workdir, s.WorktreeRoot, s.GitDir, s.CommonDir, s.Uid = wt, filepath.Dir(wt), gd, cd, os.Getuid()
	return s, repo, wt, gd
}

func TestLinkedWorktreeGetsItsRepositoryReadOnly(t *testing.T) {
	t.Run("git writes ../.. in the gitdir's commondir file, which names <repo>/.git: that is what is mounted", func(t *testing.T) {
		s, repo, _, _ := linkedSpec(t)
		if s.CommonDir != filepath.Join(repo, ".git") {
			t.Fatalf("commondir %q", s.CommonDir)
		}
		a := s.RunArgs()
		ro := "type=bind,src=" + s.CommonDir + ",dst=" + s.CommonDir + ",readonly"
		if !has(a, "--mount", ro) {
			t.Fatalf("the commondir is not mounted read-only: %v", a)
		}
		for _, m := range a {
			if strings.Contains(m, "dst="+s.CommonDir) && !strings.HasSuffix(m, ",readonly") {
				t.Errorf("a writable mount inside the commondir: %s", m)
			}
			// the gitdir is inside the commondir mount: a second mount's target would be resolved through
			// the owner's directory (a symlink at worktrees/<name> would land it elsewhere)
			if strings.Contains(m, "dst="+s.GitDir) {
				t.Errorf("the gitdir is mounted on its own as well: %s", m)
			}
		}
	})
	t.Run("a plain repository has no commondir: nothing beyond its own .git is mounted", func(t *testing.T) {
		repo, _ := linked(t)
		if cd, err := CommonDirOf(filepath.Join(repo, ".git")); err != nil || cd != "" {
			t.Fatalf("%q %v", cd, err)
		}
	})
	t.Run("ccsbx-root stages the commondir: docker mounts the staging path at the repository's own path", func(t *testing.T) {
		s, _, _, _ := linkedSpec(t)
		s.MountCommonDir = "/run-dir/s/x/g1/cd"
		if !has(s.RunArgs(), "--mount", "type=bind,src=/run-dir/s/x/g1/cd,dst="+s.CommonDir+",readonly") {
			t.Fatal("the staged commondir is not what docker mounts")
		}
	})
}

// Prepare holds the commondir to what the gitdir names: a caller (or a stale record) cannot get some
// other directory mounted under that name, and a linked worktree without it would start a fence where
// git cannot work.
func TestPrepareHoldsTheCommonDirToTheGitdir(t *testing.T) {
	s, _, _, _ := linkedSpec(t)
	if err := s.Prepare(); err != nil {
		t.Fatalf("the real layout was refused: %v", err)
	}
	other := vt(t)
	os.WriteFile(filepath.Join(other, "HEAD"), []byte("ref: refs/heads/x\n"), 0o644)
	for name, cd := range map[string]string{"no commondir for a linked worktree": "", "another directory": other} {
		s, _, _, _ := linkedSpec(t)
		s.CommonDir = cd
		if err := s.Prepare(); err == nil || !strings.Contains(err.Error(), "is not the one the gitdir") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The gitdir's commondir file is the owner's to write (the fence sees it read-only), so it is input:
// whatever it names other than <repo>/.git is refused, never mounted.
func TestACommondirFileNamingElsewhereIsRefused(t *testing.T) {
	_, otherWt := linked(t)
	otherCommon := filepath.Join(filepath.Dir(otherWt), "repo", ".git")
	for name, content := range map[string]string{
		"another repository's .git": otherCommon + "\n",
		"/etc":                      "/etc\n",
		"one level too high":        "../../..\n",
		"empty":                     "\n",
	} {
		_, _, _, gd := linkedSpec(t)
		os.WriteFile(filepath.Join(gd, "commondir"), []byte(content), 0o644)
		if cd, err := CommonDirOf(gd); err == nil {
			t.Errorf("%s: mounted %q", name, cd)
		}
	}
	// a commondir file in a gitdir of the wrong shape (a plain repository's .git) is not followed
	repo, _ := linked(t)
	os.WriteFile(filepath.Join(repo, ".git", "commondir"), []byte(".\n"), 0o644)
	if cd, err := CommonDirOf(filepath.Join(repo, ".git")); err == nil {
		t.Errorf("a plain repository's commondir file was followed: %q", cd)
	}
}

// The workdir is mounted rw: one inside the commondir would make git metadata writable (a worktree at
// <repo>/.git/refs/x lets the fence create refs).
func TestAWorkdirOverlappingTheCommonDirIsRefused(t *testing.T) {
	t.Run("a workdir inside the commondir would make refs writable", func(t *testing.T) {
		s, repo, _, _ := linkedSpec(t)
		in := filepath.Join(repo, ".git", "refs", "wt")
		os.MkdirAll(in, 0o755)
		s.Workdir, s.WorktreeRoot = in, filepath.Dir(repo)
		if err := s.Prepare(); err == nil || !strings.Contains(err.Error(), "overlap") {
			t.Errorf("%v", err)
		}
	})
	t.Run("a workdir that contains the commondir has it writable already", func(t *testing.T) {
		s, repo, _, _ := linkedSpec(t)
		s.Workdir = repo
		if err := s.Prepare(); err == nil || !strings.Contains(err.Error(), "overlap") {
			t.Errorf("%v", err)
		}
	})
	t.Run("a symlinked workdir is judged by what docker really mounts", func(t *testing.T) {
		s, repo, _, _ := linkedSpec(t)
		ln := filepath.Join(filepath.Dir(repo), "ln")
		os.Symlink(repo, ln)
		s.Workdir = ln
		if err := s.Prepare(); err == nil || !strings.Contains(err.Error(), "overlap") {
			t.Errorf("%v", err)
		}
	})
}

// The real thing: the git mounts exactly as RunArgs makes them, in a fence image. Reads work; every
// write into the repository's metadata fails, and it fails because of the mount: the container runs
// as the OWNER's uid here, so file modes would allow the write and only the read-only mount stops it.
// (In a fence, uid 10001 is not the owner either; this proves the mount, not the modes.)
func TestFenceGitOnALinkedWorktree(t *testing.T) {
	img := os.Getenv("CCSBX_FENCE_TEST_IMAGE")
	if img == "" {
		img = "ccsbx-fence:dev"
	}
	if img == "skip" {
		t.Skip("CCSBX_FENCE_TEST_IMAGE=skip")
	}
	if err := exec.Command("docker", "image", "inspect", img).Run(); err != nil {
		t.Skipf("no docker or no image %s (set CCSBX_FENCE_TEST_IMAGE): %v", img, err)
	}
	s, _, wt, gd := linkedSpec(t)
	os.WriteFile(filepath.Join(wt, "f"), []byte("changed\n"), 0o644)
	gitMounts := func(s Spec) []string {
		var m []string
		a := s.RunArgs()
		for i := 0; i+1 < len(a); i++ {
			if a[i] == "--mount" && (strings.Contains(a[i+1], "dst="+s.Workdir+",") || strings.HasSuffix(a[i+1], "dst="+s.Workdir) ||
				strings.Contains(a[i+1], "dst="+s.GitDir+",") || (s.CommonDir != "" && strings.Contains(a[i+1], "dst="+s.CommonDir+","))) {
				m = append(m, "--mount", a[i+1])
			}
		}
		return m
	}
	run := func(s Spec, script string) (string, error) {
		args := append([]string{"run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL",
			"--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()), "--tmpfs", "/tmp", "-e", "HOME=/tmp",
			"-e", "CD=" + s.CommonDir, "-e", "GD=" + s.GitDir, "--workdir", s.Workdir, "--entrypoint", "sh"},
			gitMounts(s)...)
		args = append(args, img, "-c", "G=/usr/lib/git-core/git; "+script)
		b, err := exec.Command("docker", args...).CombinedOutput()
		return string(b), err
	}

	t.Run("without the commondir (the F2 bug) git finds no repository", func(t *testing.T) {
		bare := s
		bare.CommonDir = ""
		if out, err := run(bare, "$G log --oneline -1"); err == nil {
			t.Errorf("git worked without the commondir, so this test proves nothing: %s", out)
		}
	})
	t.Run("git status, log and diff work in the fence", func(t *testing.T) {
		out, err := run(s, "$G status --short && $G log --oneline -1 && $G diff --stat")
		if err != nil || !strings.Contains(out, " i") || !strings.Contains(out, "f") {
			t.Fatalf("%v\n%s", err, out)
		}
	})
	t.Run("no write into the repository's refs, objects, hooks, config or the gitdir gets through", func(t *testing.T) {
		script := `for p in "$CD/refs/heads/evil" "$CD/hooks/pre-commit" "$CD/config" "$CD/packed-refs" "$CD/objects/evil" "$CD/HEAD" "$CD/worktrees/evil" "$GD/HEAD" "$GD/evil"; do
			(echo x >> "$p") 2>/dev/null && echo "WROTE $p"
		done
		$G branch evil 2>/dev/null && echo "WROTE branch"
		$G update-ref refs/heads/evil2 HEAD 2>/dev/null && echo "WROTE update-ref"
		echo blob | $G hash-object -w --stdin 2>/dev/null && echo "WROTE object"
		$G config user.name evil 2>/dev/null && echo "WROTE config"
		echo done`
		out, err := run(s, script)
		if err != nil || strings.Contains(out, "WROTE") || !strings.Contains(out, "done") {
			t.Fatalf("%v\n%s", err, out)
		}
		if _, err := os.Stat(filepath.Join(gd, "..", "..", "refs", "heads", "evil")); err == nil {
			t.Error("a branch appeared in the repository")
		}
	})
}
