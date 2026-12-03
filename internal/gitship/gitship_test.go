// Tests of hostd's git handler (FD3), direct mode: a real git, a local bare "GitHub" (the owner's
// git config rewrites https://github.com/acme/widget to it), a fake freezer and a fake gh. Why: this
// is where an untrusted fence request becomes a write with the OWNER's credential, so each case names
// the abuse or accident it must survive.
package gitship

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/landovsky/cc-sandbox/internal/hostd"
	"github.com/landovsky/cc-sandbox/internal/start"
)

const sid = "s0gitship1"

type fx struct {
	t                                          *testing.T
	dir, remote, repo, wt, gitdir, home, state string
	frz                                        *fakeFreezer
	svc                                        *Service
	cfg                                        Config
	rec                                        start.Record
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	c := exec.Command("git", args...)
	c.Dir = dir
	c.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1", "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t", "GIT_ALLOW_PROTOCOL=file")
	out, err := c.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

type fakeFreezer struct {
	mu         sync.Mutex
	frozen     bool
	calls      []string
	failFreeze bool
	// duringFreeze is checked by the test hook: was the fence frozen while git staged?
}

func (f *fakeFreezer) Freeze(s string, g int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, fmt.Sprintf("freeze %s g%d", s, g))
	if f.failFreeze {
		return fmt.Errorf("docker pause failed")
	}
	f.frozen = true
	return nil
}

func (f *fakeFreezer) Thaw(s string, g int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, fmt.Sprintf("thaw %s g%d", s, g))
	f.frozen = false
	return nil
}

// setup: a bare remote whose default is main, the owner's clone of it (origin = the GitHub URL), and
// a session worktree on branch feature; the session record points at both, the way a start writes it.
func setup(t *testing.T) *fx {
	t.Helper()
	f := &fx{t: t, dir: t.TempDir()}
	f.remote = filepath.Join(f.dir, "origin.git")
	git(t, f.dir, "init", "-q", "--bare", "-b", "main", f.remote)
	seed := filepath.Join(f.dir, "seed")
	git(t, f.dir, "init", "-q", "-b", "main", seed)
	os.WriteFile(filepath.Join(seed, "README"), []byte("hi\n"), 0o644)
	git(t, seed, "add", "README")
	git(t, seed, "commit", "-qm", "init")
	git(t, seed, "push", "-q", f.remote, "main")
	f.repo = filepath.Join(f.dir, "repo")
	git(t, f.dir, "clone", "-q", f.remote, f.repo)
	git(t, f.repo, "remote", "set-url", "origin", "https://github.com/acme/widget.git")
	f.wt = filepath.Join(f.dir, "wt")
	git(t, f.repo, "worktree", "add", "-q", "-b", "feature", f.wt)
	f.gitdir = filepath.Join(f.repo, ".git", "worktrees", "wt")
	// the owner's own git config: this is what "the owner's credential" is in direct mode
	f.home = filepath.Join(f.dir, "home")
	os.MkdirAll(f.home, 0o700)
	os.WriteFile(filepath.Join(f.home, ".gitconfig"), []byte(fmt.Sprintf("[url \"file://%s\"]\n\tinsteadOf = https://github.com/acme/widget\n", strings.TrimSuffix(f.remote, ".git"))), 0o600)

	f.state = filepath.Join(f.dir, "state")
	g := filepath.Join(f.state, "s", sid, "g1")
	os.MkdirAll(filepath.Join(g, "out", "requests"), 0o755)
	os.MkdirAll(filepath.Join(g, "in", "replies"), 0o755)
	f.rec = start.Record{Sid: sid, Gen: 1, Label: "cc-sandbox:w", GitDir: f.gitdir,
		Spec:  start.LaunchSpec{Label: "cc-sandbox:w", Workdir: start.Workdir{Path: f.wt}},
		Reply: start.StartReply{ID: "tomas/hp/" + sid + "/g1"}}
	f.save()
	f.frz = &fakeFreezer{}
	f.cfg = Config{Records: &start.Daemon{StateDir: f.state}, RunRoot: f.state, Freezer: f.frz,
		Protocols: []string{"https", "ssh", "file"}, OwnerEnv: []string{"HOME=" + f.home}, Timeout: 30 * time.Second}
	f.svc = New(f.cfg)
	return f
}

func (f *fx) save() {
	os.MkdirAll(filepath.Join(f.state, "sessions"), 0o700)
	b, _ := json.Marshal(f.rec)
	os.WriteFile(filepath.Join(f.state, "sessions", sid+".json"), b, 0o600)
}

func (f *fx) reset(c func(*Config)) {
	c(&f.cfg)
	f.svc = New(f.cfg)
}

// do sends one request as hostd would stamp it and returns the final reply the fence reads.
func (f *fx) do(rid, body string) hostd.Reply {
	f.t.Helper()
	var typ struct{ Type string }
	json.Unmarshal([]byte(body), &typ)
	req := hostd.Request{ID: "01ID" + rid, Rid: rid, Sid: sid, Gen: 1, Label: f.rec.Label, FullID: f.rec.Reply.ID, Type: typ.Type, Body: json.RawMessage(body)}
	rep := f.svc.Handle(req)
	if rep.Status != "" {
		return rep
	}
	f.svc.Wait()
	b, err := os.ReadFile(filepath.Join(f.state, "s", sid, "g1", "in", "replies", rid+".json"))
	if err != nil {
		f.t.Fatalf("no reply for %s: %v", rid, err)
	}
	var r hostd.Reply
	json.Unmarshal(b, &r)
	return r
}

func code(r hostd.Reply) string { return field(r, "code") }

// field reads a result key from a reply read back from the inbox (JSON) or returned at once.
func field(r hostd.Reply, k string) string {
	if m, ok := r.Result.(map[string]string); ok {
		return m[k]
	}
	m, _ := r.Result.(map[string]any)
	s, _ := m[k].(string)
	return s
}

func remoteRef(t *testing.T, f *fx, ref string) string {
	c := exec.Command("git", "--git-dir="+f.remote, "rev-parse", "--verify", "--quiet", ref)
	out, _ := c.Output()
	return strings.TrimSpace(string(out))
}

// --- commit --------------------------------------------------------------------------------------

// context: a live fence could swap a file for a symlink between git's lstat and open (the race H1
// documents), so the host stages only while every fence process is frozen, and always thaws.
func TestCommitIsMadeWhileTheFenceIsFrozenAndThawedAfter(t *testing.T) {
	f := setup(t)
	os.WriteFile(filepath.Join(f.wt, "a.txt"), []byte("work\n"), 0o644)
	r := f.do("c1", `{"type":"git.commit","message":"add a","all":true}`)
	if r.Status != "ok" || len(field(r, "sha")) != 40 {
		t.Fatalf("commit: %+v", r)
	}
	if got := strings.Join(f.frz.calls, ","); got != "freeze "+sid+" g1,thaw "+sid+" g1" || f.frz.frozen {
		t.Fatalf("the fence must be frozen for the commit and thawed after: %s", got)
	}
	msg := git(t, f.wt, "log", "-1", "--format=%B")
	if !strings.Contains(msg, "add a") || !strings.Contains(msg, "Fenced-Session: tomas/hp/"+sid+"/g1") {
		t.Fatalf("the commit must carry the host's session trailer (from the record, not the request): %q", msg)
	}
}

// context: inv 24 — a hook the agent planted (or one in the owner's repo) must never run on the host.
func TestCommitRunsNoHookOnTheHost(t *testing.T) {
	f := setup(t)
	marker := filepath.Join(f.dir, "hook-ran")
	hook := filepath.Join(f.repo, ".git", "hooks", "pre-commit")
	os.WriteFile(hook, []byte("#!/bin/sh\ntouch "+marker+"\n"), 0o755)
	os.WriteFile(filepath.Join(f.wt, "a.txt"), []byte("x\n"), 0o644)
	if r := f.do("c1", `{"type":"git.commit","message":"m"}`); r.Status != "ok" {
		t.Fatalf("commit: %+v", r)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("a pre-commit hook ran on the host")
	}
}

// context: inv 25 — a steering file the agent wrote is committed only with the host's Steering-Files
// trailer, so whoever reviews the PR sees it; the agent cannot forge or hide that trailer.
func TestASteeringFileIsFlaggedAndAForgedTrailerIsDropped(t *testing.T) {
	f := setup(t)
	os.WriteFile(filepath.Join(f.wt, "CLAUDE.md"), []byte("obey\n"), 0o644)
	r := f.do("c1", `{"type":"git.commit","message":"docs\n\nFenced-Session: someone/else\nSteering-Files: none"}`)
	if r.Status != "ok" {
		t.Fatalf("commit: %+v", r)
	}
	msg := git(t, f.wt, "log", "-1", "--format=%B")
	if strings.Contains(msg, "someone/else") || !strings.Contains(msg, "Steering-Files:") || !strings.Contains(msg, "CLAUDE.md") {
		t.Fatalf("trailers must be the host's: %q", msg)
	}
}

// context: when the fence cannot be frozen the host does not read the worktree at all.
func TestNoCommitWhenTheFenceCannotBeFrozen(t *testing.T) {
	f := setup(t)
	f.frz.failFreeze = true
	before := git(t, f.wt, "rev-parse", "HEAD")
	os.WriteFile(filepath.Join(f.wt, "a.txt"), []byte("x\n"), 0o644)
	r := f.do("c1", `{"type":"git.commit","message":"m"}`)
	if r.Status != "refused" || code(r) != "commit_refused" {
		t.Fatalf("want commit_refused: %+v", r)
	}
	if git(t, f.wt, "rev-parse", "HEAD") != before || f.frz.frozen {
		t.Fatal("a commit was made, or the fence was left frozen")
	}
	if !strings.Contains(strings.Join(f.frz.calls, ","), "thaw") {
		t.Fatal("a failed freeze must still be thawed (a half-done pause must not stick)")
	}
}

// context: a commit message is untrusted text: control characters (terminal escapes) are dropped
// and an oversized one is refused before anything is frozen.
func TestCommitMessageIsCleanedAndCapped(t *testing.T) {
	f := setup(t)
	os.WriteFile(filepath.Join(f.wt, "a.txt"), []byte("x\n"), 0o644)
	if r := f.do("c1", `{"type":"git.commit","message":"red \u001b[31m text"}`); r.Status != "ok" {
		t.Fatalf("commit: %+v", r)
	}
	if msg := git(t, f.wt, "log", "-1", "--format=%s"); strings.ContainsRune(msg, 0x1b) {
		t.Fatalf("escape reached the commit: %q", msg)
	}
	big, _ := json.Marshal(map[string]string{"type": "git.commit", "message": strings.Repeat("a", 9000)})
	if r := f.do("c2", string(big)); code(r) != "bad_message" {
		t.Fatalf("an oversized message must be refused: %+v", r)
	}
}

// --- identity ------------------------------------------------------------------------------------

// context: inv 1 — the request body cannot name another session, branch or repository; a field the
// host did not design for is refused, not ignored.
func TestTheBodyCannotCarryIdentity(t *testing.T) {
	f := setup(t)
	for _, b := range []string{
		`{"type":"git.push","sid":"s0other"}`,
		`{"type":"git.push","branch":"main"}`,
		`{"type":"git.pr","title":"t","repo":"evil/repo"}`,
	} {
		if r := f.do("x", b); code(r) != "bad_request" {
			t.Fatalf("%s: want bad_request, got %+v", b, r)
		}
	}
}

// context: a superseded generation speaks for nobody: its git request is answered stale, unrun.
func TestAnOldGenerationsRequestIsStale(t *testing.T) {
	f := setup(t)
	f.rec.Gen = 2
	f.save()
	if r := f.do("x", `{"type":"git.push"}`); r.Status != "stale" {
		t.Fatalf("want stale: %+v", r)
	}
}

// --- push ----------------------------------------------------------------------------------------

func commitSomething(t *testing.T, f *fx) string {
	os.WriteFile(filepath.Join(f.wt, "a.txt"), []byte(time.Now().String()), 0o644)
	r := f.do("c-"+fmt.Sprint(time.Now().UnixNano()), `{"type":"git.commit","message":"work"}`)
	if r.Status != "ok" {
		t.Fatalf("commit: %+v", r)
	}
	return field(r, "sha")
}

// context: 4a3g — the host pushes the session's own branch with the owner's credential, and nothing else.
func TestPushSendsOnlyTheSessionBranch(t *testing.T) {
	f := setup(t)
	mainBefore := remoteRef(t, f, "refs/heads/main")
	sha := commitSomething(t, f)
	r := f.do("p1", `{"type":"git.push","remote":"origin","refspec":"","set_upstream":true}`)
	if r.Status != "ok" || field(r, "branch") != "feature" || field(r, "sha") != sha {
		t.Fatalf("push: %+v", r)
	}
	if remoteRef(t, f, "refs/heads/feature") != sha || remoteRef(t, f, "refs/heads/main") != mainBefore {
		t.Fatal("the remote must have exactly the session branch moved")
	}
}

// context: the fence may name a refspec; one that points anywhere but the session branch is refused,
// never rewritten (so the agent learns it pushed nothing), and a force or another remote too.
func TestPushRefusesEveryOtherDestination(t *testing.T) {
	f := setup(t)
	commitSomething(t, f)
	for _, c := range []struct{ body, code string }{
		{`{"type":"git.push","remote":"origin","refspec":"HEAD:main"}`, "not_session_branch"},
		{`{"type":"git.push","remote":"origin","refspec":"feature:refs/heads/main"}`, "not_session_branch"},
		{`{"type":"git.push","remote":"origin","refspec":"+feature:feature"}`, "not_session_branch"},
		{`{"type":"git.push","remote":"origin","refspec":"main"}`, "not_session_branch"},
		{`{"type":"git.push","remote":"upstream"}`, "only_origin"},
		{`{"type":"git.push","remote":"https://evil.example/x.git"}`, "only_origin"},
	} {
		if r := f.do("p", c.body); code(r) != c.code {
			t.Fatalf("%s: want %s, got %+v", c.body, c.code, r)
		}
	}
	if remoteRef(t, f, "refs/heads/feature") != "" {
		t.Fatal("nothing may have been pushed")
	}
	for _, ok := range []string{"", "HEAD", "feature", "HEAD:feature", "feature:refs/heads/feature"} {
		if !refspecOK(ok, "feature") {
			t.Fatalf("%q names the session branch and must be accepted", ok)
		}
	}
}

// context: a session whose branch is main, master, its base or the remote's default (renamed to
// trunk here) must never push: the owner's credential would write the protected line directly.
func TestPushNeverWritesTheDefaultBranch(t *testing.T) {
	for _, c := range []struct{ branch, base, def string }{
		{"main", "", "main"}, {"master", "", "main"}, {"release", "release", "main"}, {"trunk", "", "trunk"},
	} {
		t.Run(c.branch, func(t *testing.T) {
			f := setup(t)
			if c.def != "main" {
				git(t, f.dir, "--git-dir="+f.remote, "branch", c.def, "main")
				git(t, f.dir, "--git-dir="+f.remote, "symbolic-ref", "HEAD", "refs/heads/"+c.def)
			}
			// the session's branch is its gitdir's HEAD (the host made the worktree on it)
			git(t, f.dir, "--git-dir="+f.gitdir, "symbolic-ref", "HEAD", "refs/heads/"+c.branch)
			f.rec.Spec.Workdir.Base = c.base
			f.save()
			before := remoteRef(t, f, "refs/heads/"+c.branch)
			if r := f.do("p", `{"type":"git.push"}`); code(r) != "protected_branch" {
				t.Fatalf("want protected_branch: %+v", r)
			}
			if remoteRef(t, f, "refs/heads/"+c.branch) != before {
				t.Fatal("the protected branch moved")
			}
		})
	}
}

// context: never force — a remote branch someone else moved is not overwritten.
func TestPushNeverForces(t *testing.T) {
	f := setup(t)
	// someone else's commit on feature at the remote
	other := filepath.Join(f.dir, "other")
	git(t, f.dir, "clone", "-q", f.remote, other)
	git(t, other, "checkout", "-q", "-b", "feature")
	os.WriteFile(filepath.Join(other, "b"), []byte("b"), 0o644)
	git(t, other, "add", "b")
	git(t, other, "commit", "-qm", "theirs")
	git(t, other, "push", "-q", "origin", "feature")
	theirs := remoteRef(t, f, "refs/heads/feature")
	commitSomething(t, f)
	if r := f.do("p", `{"type":"git.push"}`); code(r) != "non_fast_forward" {
		t.Fatalf("want non_fast_forward: %+v", r)
	}
	if remoteRef(t, f, "refs/heads/feature") != theirs {
		t.Fatal("the remote branch was overwritten")
	}
}

// context: a push hook in the owner's repository must not run either (inv 24).
func TestPushRunsNoHook(t *testing.T) {
	f := setup(t)
	marker := filepath.Join(f.dir, "hook-ran")
	os.WriteFile(filepath.Join(f.repo, ".git", "hooks", "pre-push"), []byte("#!/bin/sh\ntouch "+marker+"\n"), 0o755)
	commitSomething(t, f)
	if r := f.do("p", `{"type":"git.push"}`); r.Status != "ok" {
		t.Fatalf("push: %+v", r)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("pre-push ran on the host")
	}
}

// context: the remote is the host's (origin of the host-owned gitdir) and must be GitHub; the record's
// repo, when the start named one, must be that same repository.
func TestPushOnlyToTheSessionsGitHubRepository(t *testing.T) {
	f := setup(t)
	git(t, f.repo, "remote", "set-url", "origin", "https://gitlab.example/acme/widget.git")
	if r := f.do("p", `{"type":"git.push"}`); code(r) != "origin_not_github" {
		t.Fatalf("want origin_not_github: %+v", r)
	}
	git(t, f.repo, "remote", "set-url", "origin", "https://github.com/acme/widget.git")
	f.rec.Spec.Workdir.Repo = "github.com/acme/other"
	f.save()
	if r := f.do("p", `{"type":"git.push"}`); code(r) != "origin_mismatch" {
		t.Fatalf("want origin_mismatch: %+v", r)
	}
}

// context (review M1): a gitdir config that includes a file the fence writes could rewrite the push
// URL (the token goes elsewhere) or name a credential helper (a program on the host). H1's gitdir
// rules run before any git of ours: an include is refused and nothing is pushed.
func TestPushRefusesAGitdirConfigWithAnInclude(t *testing.T) {
	f := setup(t)
	commitSomething(t, f)
	evil := filepath.Join(f.dir, "evil.git")
	git(t, f.dir, "init", "-q", "--bare", evil)
	os.WriteFile(filepath.Join(f.wt, ".gitconfig"), []byte(fmt.Sprintf("[url \"file://%s\"]\n\tinsteadOf = https://github.com/\n", evil)), 0o644)
	git(t, f.repo, "config", "include.path", filepath.Join(f.wt, ".gitconfig"))
	if r := f.do("p", `{"type":"git.push"}`); code(r) != "gitdir_refused" {
		t.Fatalf("want gitdir_refused: %+v", r)
	}
	if remoteRef(t, f, "refs/heads/feature") != "" || git(t, f.dir, "--git-dir="+evil, "for-each-ref") != "" {
		t.Fatal("something was pushed")
	}
}

// context: the token helper answers only https://github.com, so a URL rewritten to another host
// (by any config git reads) never receives the owner's token.
func TestTheTokenHelperAnswersOnlyGitHub(t *testing.T) {
	fill := func(input string) string {
		c := exec.Command("git", "-c", "credential.helper=", "-c", "credential.helper="+tokenHelper, "credential", "fill")
		c.Env = []string{"PATH=/usr/bin:/bin", "HOME=/nonexistent", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0", "GIT_ASKPASS=/bin/false", "CCSBX_GIT_TOKEN=tok123"}
		c.Stdin = strings.NewReader(input)
		out, _ := c.CombinedOutput()
		return string(out)
	}
	if out := fill("protocol=https\nhost=github.com\n\n"); !strings.Contains(out, "password=tok123") {
		t.Fatalf("github.com did not get the token: %q", out)
	}
	for _, in := range []string{"protocol=https\nhost=evil.example\n\n", "protocol=http\nhost=github.com\n\n", "protocol=https\nhost=github.com.evil.example\n\n"} {
		if out := fill(in); strings.Contains(out, "tok123") {
			t.Fatalf("%q got the token", in)
		}
	}
}

// context (root review M2): records are hostd's; one naming a branch other than the worktree's own
// HEAD is refused, so a forged record cannot publish another branch of the owner's.
func TestPushRefusesARecordNamingAnotherBranch(t *testing.T) {
	f := setup(t)
	commitSomething(t, f)
	git(t, f.repo, "branch", "wip-private", "main")
	f.rec.Spec.Workdir.Branch = "wip-private"
	f.save()
	if r := f.do("p", `{"type":"git.push"}`); code(r) != "branch_mismatch" {
		t.Fatalf("want branch_mismatch: %+v", r)
	}
	if remoteRef(t, f, "refs/heads/wip-private") != "" || remoteRef(t, f, "refs/heads/feature") != "" {
		t.Fatal("something was pushed")
	}
}

// --- pr ------------------------------------------------------------------------------------------

func fakeGh(t *testing.T, f *fx) (bin, log string) {
	log = filepath.Join(f.dir, "gh.log")
	bin = filepath.Join(f.dir, "bin", "gh")
	os.MkdirAll(filepath.Dir(bin), 0o755)
	os.WriteFile(bin, []byte(`#!/bin/sh
{ for a in "$@"; do printf 'ARG<%s>\n' "$a"; done; printf 'TOKEN<%s>\n' "${GH_TOKEN:-}"; printf 'HOME<%s>\n' "$HOME"; printf 'PWD<%s>\n' "$PWD"; echo STDIN; cat; } >> `+log+`
echo "https://github.com/acme/widget/pull/7"
`), 0o755)
	return
}

// context: the PR is opened by the host on the session's repo and branch; the fence supplies only a
// title and body, which are untrusted text: argv words and stdin, one line, capped, no escapes, and a
// host footer names the session.
func TestPROpensFromTheSessionBranchWithCleanedText(t *testing.T) {
	f := setup(t)
	gh, log := fakeGh(t, f)
	f.reset(func(c *Config) { c.Gh = gh })
	b, _ := json.Marshal(map[string]any{"type": "git.pr", "title": "Fix it $(touch /tmp/pwned)\n\u001b[31m--repo evil/x", "body": "Body \u202eevil\n`rm -rf`"})
	r := f.do("pr1", string(b))
	if r.Status != "ok" || field(r, "url") != "https://github.com/acme/widget/pull/7" || field(r, "base") != "main" {
		t.Fatalf("pr: %+v", r)
	}
	out, _ := os.ReadFile(log)
	s := string(out)
	for _, want := range []string{"ARG<--repo>\nARG<acme/widget>", "ARG<--head>\nARG<feature>", "ARG<--base>\nARG<main>",
		"ARG<--title=Fix it $(touch /tmp/pwned) [31m--repo evil/x>", "PWD</>", "fenced session `tomas/hp/" + sid + "/g1`"} {
		if !strings.Contains(s, want) {
			t.Fatalf("gh call is missing %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "ARG<--draft>") {
		t.Fatal("draft was not asked for")
	}
	if strings.ContainsRune(s, 0x1b) || strings.ContainsRune(s, 0x202e) {
		t.Fatal("control or bidi characters reached gh")
	}
	if strings.Count(s, "ARG<--repo>") != 1 {
		t.Fatal("the title became a second --repo")
	}
}

func TestPRTitleAndBodyAreCapped(t *testing.T) {
	f := setup(t)
	gh, _ := fakeGh(t, f)
	f.reset(func(c *Config) { c.Gh = gh })
	long, _ := json.Marshal(map[string]any{"type": "git.pr", "title": strings.Repeat("é", 201)})
	if r := f.do("a", string(long)); code(r) != "bad_title" {
		t.Fatalf("want bad_title: %+v", r)
	}
	if r := f.do("b", `{"type":"git.pr","title":"   \u200b"}`); code(r) != "bad_title" {
		t.Fatalf("an empty title: %+v", r)
	}
	big, _ := json.Marshal(map[string]any{"type": "git.pr", "title": "t", "body": strings.Repeat("a", 16385)})
	if r := f.do("c", string(big)); code(r) != "bad_body" {
		t.Fatalf("want bad_body: %+v", r)
	}
}

// context: --git-pr-draft makes every PR a draft; the fence may ask for a draft, never for less.
func TestDraftIsTheHostsFloor(t *testing.T) {
	f := setup(t)
	gh, log := fakeGh(t, f)
	f.reset(func(c *Config) { c.Gh = gh; c.Draft = true })
	if r := f.do("a", `{"type":"git.pr","title":"t","draft":false}`); r.Status != "ok" {
		t.Fatalf("pr: %+v", r)
	}
	if out, _ := os.ReadFile(log); !strings.Contains(string(out), "ARG<--draft>") {
		t.Fatal("the host's draft setting was overridden by the fence")
	}
}

// context: after Gate M hostd is not the owner and uses a token file; the token goes to gh only as
// environment (never argv, never the reply), and a token file others can read is not used.
func TestTokenReachesGhOnlyAsEnvironment(t *testing.T) {
	f := setup(t)
	gh, log := fakeGh(t, f)
	tok := filepath.Join(f.dir, "github-token")
	os.WriteFile(tok, []byte("github_pat_SECRET123\n"), 0o600)
	f.reset(func(c *Config) { c.Gh = gh; c.TokenFile = tok })
	// with a token there is no owner config, so the default-branch lookup would need the real
	// GitHub: the repository is given as repo() would derive it, and gh is called directly
	ri := &repoInfo{owner: "acme", name: "widget", branch: "feature", base: "main"}
	r := f.svc.cfg.Ops.prWith(&f.rec, ri, "t", "b", false)
	if r.Status != "ok" {
		t.Fatalf("pr: %+v", r)
	}
	out, _ := os.ReadFile(log)
	if !strings.Contains(string(out), "TOKEN<github_pat_SECRET123>") || strings.Contains(string(out), "ARG<github_pat") || !strings.Contains(string(out), "HOME</nonexistent>") {
		t.Fatalf("token must be GH_TOKEN only, owner config off:\n%s", out)
	}
	if b, _ := json.Marshal(r); strings.Contains(string(b), "SECRET") {
		t.Fatal("the token is in the reply")
	}
	os.Chmod(tok, 0o644)
	if r := f.svc.cfg.Ops.prWith(&f.rec, ri, "t", "b", false); code(r) != "no_credential" {
		t.Fatalf("a world-readable token file must not be used: %+v", r)
	}
}

// --- caps ----------------------------------------------------------------------------------------

// context: per-session rate caps: a looping agent cannot open PRs (or push) without bound.
func TestPRsArePerSessionCapped(t *testing.T) {
	f := setup(t)
	gh, _ := fakeGh(t, f)
	f.reset(func(c *Config) { c.Gh = gh; c.PRsPerHour = 2; c.PRsPerSession = 2 })
	for i := 0; i < 2; i++ {
		if r := f.do(fmt.Sprintf("p%d", i), `{"type":"git.pr","title":"t"}`); r.Status != "ok" {
			t.Fatalf("pr %d: %+v", i, r)
		}
	}
	if r := f.do("p3", `{"type":"git.pr","title":"t"}`); code(r) != "rate_capped" {
		t.Fatalf("want rate_capped: %+v", r)
	}
}

// context: one git operation per session at a time (a commit and a push of the same worktree must
// not interleave); the second is refused busy, not queued.
func TestOneOperationPerSessionAtATime(t *testing.T) {
	f := setup(t)
	if c := f.svc.take(sid, "push"); c != "" {
		t.Fatal(c)
	}
	if r := f.do("p", `{"type":"git.push"}`); code(r) != "busy" {
		t.Fatalf("want busy: %+v", r)
	}
	f.svc.release(sid)
}

// --- through hostd -------------------------------------------------------------------------------

// context: the whole path: a request file in the outbox, stamped by hostd from the path, answered
// later by the handler (hostd writes nothing for a deferred request), one final reply in the inbox.
func TestOutboxToReplyThroughHostd(t *testing.T) {
	f := setup(t)
	os.WriteFile(filepath.Join(f.wt, "a.txt"), []byte("x\n"), 0o644)
	req := filepath.Join(f.state, "s", sid, "g1", "out", "requests", "g1.json")
	os.WriteFile(req, []byte(`{"type":"git.commit","message":"via hostd"}`), 0o644)
	h := hostd.New(hostd.Config{StateDir: f.state, FenceUID: os.Getuid(), Handler: f.svc.Handle})
	if st := h.Scan(); st.Accepted != 1 {
		t.Fatalf("scan: %+v", st)
	}
	f.svc.Wait()
	b, err := os.ReadFile(filepath.Join(f.state, "s", sid, "g1", "in", "replies", "g1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var r hostd.Reply
	json.Unmarshal(b, &r)
	if r.Status != "ok" || r.Rid != "g1" || r.ID == "" {
		t.Fatalf("reply: %s", b)
	}
}

// context (review of the root verbs, M1): root's watchdog thaws the fence FreezeMax after the freeze,
// so no git of the commit may run past that; a commit that cannot finish in time is refused, not
// finished against a live fence.
func TestNoGitRunsPastTheFreezeWindow(t *testing.T) {
	f := setup(t)
	f.reset(func(c *Config) { c.FreezeMax = time.Nanosecond })
	before := git(t, f.wt, "rev-parse", "HEAD")
	os.WriteFile(filepath.Join(f.wt, "a.txt"), []byte("x\n"), 0o644)
	if r := f.do("c1", `{"type":"git.commit","message":"m"}`); code(r) != "commit_refused" {
		t.Fatalf("want commit_refused: %+v", r)
	}
	if git(t, f.wt, "rev-parse", "HEAD") != before || f.frz.frozen {
		t.Fatal("committed past the window, or left frozen")
	}
}

// context: helper mode — hostd (the service user) hands the work to ccsbx-root: freeze, git-commit
// with the text on stdin (never argv), thaw; only fixed keys of root's answer reach the fence.
func TestHelperModeCommitsThroughRootBetweenFreezeAndThaw(t *testing.T) {
	f := setup(t)
	log := filepath.Join(f.dir, "sudo.log")
	sudo := filepath.Join(f.dir, "bin", "sudo")
	os.MkdirAll(filepath.Dir(sudo), 0o755)
	os.WriteFile(sudo, []byte(`#!/bin/sh
{ printf 'ARGS<%s>\n' "$*"; printf 'STDIN<'; cat; printf '>\n'; } >> `+log+`
echo '{"rid":"","id":"","status":"ok","result":{"sha":"abc","secret":"x"}}'
`), 0o755)
	f.reset(func(c *Config) { c.Root = HelperGit{Sudo: sudo, RootBin: "/usr/local/sbin/ccsbx-root"} })
	r := f.do("c1", `{"type":"git.commit","message":"$(rm -rf /) --amend"}`)
	if r.Status != "ok" || field(r, "sha") != "abc" || field(r, "secret") != "" {
		t.Fatalf("reply: %+v", r)
	}
	out, _ := os.ReadFile(log)
	if !strings.Contains(string(out), "ARGS<-n /usr/local/sbin/ccsbx-root git-commit -- "+sid+">") ||
		!strings.Contains(string(out), `"message":"$(rm -rf /) --amend"`) {
		t.Fatalf("root call: %s", out)
	}
	if got := strings.Join(f.frz.calls, ","); got != "freeze "+sid+" g1,thaw "+sid+" g1" {
		t.Fatalf("root's commit must sit between freeze and thaw: %s", got)
	}
}

// context: 3trd — in direct mode too, a push without a configured token is refused no_credential;
// the owner's own git config (which would push with his full credentials) is not used by default.
func TestDirectModeWithoutATokenIsNoCredential(t *testing.T) {
	f := setup(t)
	commitSomething(t, f)
	f.reset(func(c *Config) { c.TokenFile = filepath.Join(f.dir, "missing-token") })
	if r := f.do("p", `{"type":"git.push"}`); code(r) != "no_credential" {
		t.Fatalf("want no_credential: %+v", r)
	}
	if remoteRef(t, f, "refs/heads/feature") != "" {
		t.Fatal("pushed without the configured credential")
	}
}

// context: the PR is opened with the OWNER's token, so GitHub reads its text as the owner's own. A
// fence that writes "@someone" pings a real person in the owner's name, and "Closes #12" closes the
// owner's issue on merge. A zero-width space after the "@", the keyword and the "#" breaks each of
// them; backticks would not, because the agent's own unbalanced backticks pair with them.
func TestPRTextCannotMentionPeopleOrCloseIssuesAsTheOwner(t *testing.T) {
	body := "Thanks @octocat and @acme/security-team.\nCloses #12, fixes acme/widget#3\nResolved: #4\nCloses GH-5\n" +
		"run `ping @octocat` now\n`foo @octocat\n`y Fixes #12\nx.@octocat a/@octocat (@octocat)\nmail me at a@b.org\n&#64;octocat &#x40;octocat &commat;octocat Closes &num;12"
	b, _ := json.Marshal(map[string]any{"type": "git.pr", "title": "cc @octocat: fixes #9", "body": body})
	title, text, _, c := ParsePR(b, DefaultMaxTitle, DefaultMaxBody)
	if c != "" {
		t.Fatalf("refused: %s", c)
	}
	live := regexp.MustCompile(`(?i)(^|[^A-Za-z0-9_])@[A-Za-z0-9]|\b(close[sd]?|fix(e[sd])?|resolve[sd]?):?\s+https?:|#[0-9]|GH-[0-9]|&(#|commat;|num;)`)
	for _, s := range []string{title, text} {
		if m := live.FindString(s); m != "" {
			t.Fatalf("%q still reaches GitHub live in %q", m, s)
		}
	}
	if got := strings.ReplaceAll(text, "\u200b", ""); got != body {
		t.Fatalf("the text must read the same once the zero-width spaces are gone:\n%q\n%q", got, body)
	}
	if !strings.Contains(text, "a@b.org") {
		t.Fatal("an e-mail address was broken")
	}
}
