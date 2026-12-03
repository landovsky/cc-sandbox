// Tests of the git-commit / git-push / git-pr verbs. Why: they run git with an owner-side credential
// for a caller who may be hostile (the service user, or anyone who can sudo the verb), so each case
// names what it keeps that caller from doing: choosing the repository, the credential or the text's
// channel, committing a live fence, or getting the owner's full credentials by accident.
package rootcmd

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func realGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	c := exec.Command("/usr/bin/git", args...)
	c.Dir = dir
	c.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1", "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
	out, err := c.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// gitFx: the record's workdir is a real linked worktree (branch feat) of a repo inside the allowed
// root, the fence (gen 2) is running, git is a trusted wrapper, and the creds are the given config.
func gitFx(t *testing.T, cfgExtra string) *fx {
	t.Helper()
	f := newFx(t)
	repo := filepath.Join(f.roots, "git", "repo")
	realGit(t, f.dir, "init", "-q", "-b", "main", repo)
	os.WriteFile(filepath.Join(repo, "README"), []byte("hi\n"), 0o644)
	realGit(t, repo, "add", "README")
	realGit(t, repo, "commit", "-qm", "init")
	wt := filepath.Join(f.roots, "git", "wt3")
	realGit(t, repo, "worktree", "add", "-q", "-b", "feat", wt)
	put(t, filepath.Join(f.dir, "bin", "git"), "#!/bin/sh\nexec /usr/bin/git \"$@\"\n", 0o755)
	f.writeConfig(fmt.Sprintf("git = %q\n%s", filepath.Join(f.dir, "bin", "git"), cfgExtra))
	f.rec.Spec.Workdir.Path = wt
	f.rec.GitDir = filepath.Join(repo, ".git", "worktrees", "wt3")
	f.writeRecord()
	f.fb.running = map[int]bool{2: true}
	f.d.OwnerGid = func(uid int) (int, error) { return 7777, nil }
	return f
}

func (f *fx) gitCall(stdin string, args ...string) (int, string) {
	f.d.Stdin = strings.NewReader(stdin)
	return f.call(args...)
}

func replyOf(t *testing.T, out string) map[string]any {
	t.Helper()
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "{") {
			var m map[string]any
			if json.Unmarshal([]byte(l), &m) == nil {
				return m
			}
		}
	}
	t.Fatalf("no JSON reply in %q", out)
	return nil
}

// context: helper mode, hostd cannot reach the owner's gitdir: root commits a FROZEN fence's worktree
// as the owner (it drops to the record's uid first) and answers the sha.
func TestGitCommitCommitsAFrozenFenceAsTheOwner(t *testing.T) {
	f := gitFx(t, "git_creds = \"owner\"\n")
	os.WriteFile(filepath.Join(f.rec.Spec.Workdir.Path, "a.txt"), []byte("work\n"), 0o644)
	if c, out := f.call("freeze", "--", sid); c != 0 {
		t.Fatalf("freeze: %d %s", c, out)
	}
	c, out := f.gitCall(`{"type":"git.commit","message":"from the fence"}`, "git-commit", "--", sid)
	r := replyOf(t, out)
	if c != 0 || r["status"] != "ok" {
		t.Fatalf("%d %s", c, out)
	}
	if len(f.dropped) != 1 || f.dropped[0] != [2]int{os.Getuid(), 7777} {
		t.Fatalf("must drop to the record's owner before any git: %v", f.dropped)
	}
	msg := realGit(t, f.rec.Spec.Workdir.Path, "log", "-1", "--format=%B")
	if !strings.Contains(msg, "from the fence") || !strings.Contains(msg, "Fenced-Session: tomas/hp-ubuntu/"+sid+"/g2") {
		t.Fatalf("commit: %q", msg)
	}
}

// context: the freeze is the commit's proof: no marker for this generation, or a container docker does
// not see paused, and nothing is read from the worktree (no drop, no git).
func TestGitCommitRefusesALiveFence(t *testing.T) {
	f := gitFx(t, "git_creds = \"owner\"\n")
	c, out := f.gitCall(`{"type":"git.commit","message":"m"}`, "git-commit", "--", sid)
	if r := replyOf(t, out); c != 0 || r["result"].(map[string]any)["code"] != "not_frozen" || len(f.dropped) != 0 {
		t.Fatalf("%d %s dropped=%v", c, out, f.dropped)
	}
	f.call("freeze", "--", sid)
	delete(f.fb.paused, 2) // someone unpaused it behind root's back
	c, out = f.gitCall(`{"type":"git.commit","message":"m"}`, "git-commit", "--", sid)
	if r := replyOf(t, out); r["result"].(map[string]any)["code"] != "not_frozen" || len(f.dropped) != 0 {
		t.Fatalf("an unpaused fence was committed: %s", out)
	}
}

// context: 3trd — the credential is a scoped token unless the root config says owner: with neither a
// token file nor git_creds = "owner" the verb is refused, never run with the owner's full credentials.
func TestTheTokenIsRequiredUnlessTheConfigSaysOwner(t *testing.T) {
	f := gitFx(t, fmt.Sprintf("git_token_file = %q\n", filepath.Join(f0dir(t), "missing")))
	f.d.Stdin = strings.NewReader(`{"type":"git.push"}`)
	f.wantRefusedMsg("no token file", "git_token_file", "git-push", "--", sid)
	if len(f.dropped) != 0 {
		t.Fatal("ran without a credential")
	}
	tok := filepath.Join(f.dir, "etc", "github-token")
	f = gitFx(t, fmt.Sprintf("git_token_file = %q\n", tok))
	put(t, tok, "github_pat_X\n", 0o640) // e.g. root:ccsbx 0440: the service user could read it
	f.d.Stdin = strings.NewReader(`{"type":"git.push"}`)
	f.wantRefusedMsg("a token file its group can read", "readable by its group", "git-push", "--", sid)
	if _, err := LoadConfigFromString(t, "git_creds = \"both\"\n"); err == nil {
		t.Fatal("an unknown git_creds was accepted")
	}
}

// context (review M1): a hostile caller's plain thaw during git-commit would let the fence race git
// again; while the commit holds its lock, a plain thaw is refused (only the watchdog, at its deadline,
// may thaw).
func TestAPlainThawCannotUnpauseACommit(t *testing.T) {
	f := gitFx(t, "git_creds = \"owner\"\n")
	f.call("freeze", "--", sid)
	held, err := (&env{cfg: f.cfg, d: f.d}).commitLock(sid)
	if err != nil {
		t.Fatal(err)
	}
	f.fb.thaws = nil
	if c, out := f.call("thaw", "--", sid); c != 2 || !strings.Contains(out, "commit of session") {
		t.Fatalf("a thaw under a commit: %d %s", c, out)
	}
	if len(f.fb.thaws) != 0 || !f.fb.paused[2] {
		t.Fatal("thawed under a commit")
	}
	nonce := f.spawned[0][3]
	if c, _ := f.call("thaw", "--if-nonce", nonce, "--after", "1s", "--", sid); c != 0 || f.fb.paused[2] {
		t.Fatal("the watchdog must still thaw at its deadline")
	}
	held.Close()
	// and git-commit itself refuses while another commit holds it
	f.call("freeze", "--", sid)
	held, _ = (&env{cfg: f.cfg, d: f.d}).commitLock(sid)
	f.d.Stdin = strings.NewReader(`{"type":"git.commit","message":"m"}`)
	if c, out := f.call("git-commit", "--", sid); c != 2 || !strings.Contains(out, "commit of session") || len(f.dropped) != 0 {
		t.Fatalf("two commits at once: %d %s", c, out)
	}
	held.Close()
}

// context (review M2): a record alone is not a session: push and PR need the generation's container,
// so a forged record cannot publish an owner's branch.
func TestPushNeedsTheSessionsContainer(t *testing.T) {
	f := gitFx(t, "git_creds = \"owner\"\n")
	f.fb.running = map[int]bool{}
	c, out := f.gitCall(`{"type":"git.push"}`, "git-push", "--", sid)
	if r := replyOf(t, out); c != 0 || r["result"].(map[string]any)["code"] != "session_not_running" || len(f.dropped) != 0 {
		t.Fatalf("%d %s", c, out)
	}
}

// context: the caller chooses nothing but the sid: another user's session is "no such session", extra
// arguments are a usage error, the text arrives on stdin only, and an unknown field is refused.
func TestGitVerbsTakeOnlyTheSid(t *testing.T) {
	f := gitFx(t, "git_creds = \"owner\"\n")
	f.env["SUDO_UID"] = fmt.Sprint(os.Getuid() + 7)
	f.wantRefusedMsg("another user's session", "no such session", "git-push", "--", sid)
	for _, a := range [][]string{{"git-push"}, {"git-push", sid, "main"}, {"git-pr", "--title", "x", "--", sid}} {
		if c, _ := gitFx(t, "git_creds = \"owner\"\n").call(a...); c != 64 {
			t.Errorf("%v: exit %d, want 64", a, c)
		}
	}
	f = gitFx(t, "git_creds = \"owner\"\n")
	c, out := f.gitCall(`{"type":"git.push","branch":"main"}`, "git-push", "--", sid)
	if r := replyOf(t, out); c != 0 || r["result"].(map[string]any)["code"] != "bad_request" || len(f.dropped) != 0 {
		t.Fatalf("%d %s", c, out)
	}
}

// context: the record is hostd's and hostd may be hostile: a gitdir that is not the one the worktree
// itself names is refused (the rule run applies), so no other repository of the owner's is touched.
func TestGitVerbsRefuseARecordGitdirTheWorktreeDoesNotName(t *testing.T) {
	f := gitFx(t, "git_creds = \"owner\"\n")
	other := filepath.Join(f.roots, "git", "repo", ".git")
	f.rec.GitDir = other
	f.writeRecord()
	f.d.Stdin = strings.NewReader(`{"type":"git.push"}`)
	f.wantRefused("a record naming another gitdir", "git-push", "--", sid)
	if len(f.dropped) != 0 {
		t.Fatal("ran on a gitdir the worktree does not name")
	}
}

// context: the git verbs act with a credential: they are on only when listed, not implied by stop.
func TestGitVerbsAreOnOnlyWhenListed(t *testing.T) {
	f := gitFx(t, "git_creds = \"owner\"\nverbs = [\"stop\", \"freeze\", \"thaw\"]\n")
	f.wantRefusedMsg("not listed", "not enabled", "git-push", "--", sid)
}

func f0dir(t *testing.T) string { return t.TempDir() }

// LoadConfigFromString writes a minimal config with extra and loads it.
func LoadConfigFromString(t *testing.T, extra string) (*Config, error) {
	t.Helper()
	d := vtmp(t)
	p := filepath.Join(d, "c.toml")
	put(t, p, extra, 0o644)
	return LoadConfig(p, os.Getuid())
}
