// gitverbs.go: git-commit, git-push and git-pr, hostd's git work in helper mode. hostd runs as the
// service user there and cannot reach the owner's gitdir (the owner's home is not its to read, and
// H1 and git refuse a gitdir another user owns), so root does it AS THE SESSION'S OWNER: it validates
// everything, then drops to the record's uid for good and runs the same code hostd runs in direct
// mode (gitship.Ops).
//
// SOLO-ONLY / COMPANY-TIER (decision 4a3g): the push and the PR carry an owner-side credential. The
// company path is the egress door with short-lived GitHub App tokens.
//
// The caller is hostile (the service user, or the owner, through sudo):
//   - each verb takes only the sid; the worktree and gitdir come from the record and pass the rules
//     `run` applies (inside an allowed root, owned by the owner, no hidden home dir, the gitdir derived
//     from the worktree through a pinned descriptor and equal to the record's);
//   - the untrusted text (commit message, PR title and body) comes on stdin, capped and parsed by the
//     same rules hostd uses (gitship.ParseCommit/ParsePush/ParsePR), never as arguments;
//   - git-commit runs only while the fence is frozen by `freeze` (its marker names the record's
//     generation and docker says paused), and every git process ends before the watchdog thaws;
//   - the push is only the session branch, never main/master/base/the remote default, never forced,
//     hooks off (gitship.Ops and gitroute);
//   - the credential is the root config's choice, never the caller's: git_creds = "token" (default)
//     reads git_token_file as root, before the drop, and hands it to git/gh as environment only (the
//     owner's own git/gh config is ignored); git_creds = "owner" uses the owner's own configuration
//     and must be written explicitly. A missing token is a refusal, not a fallback to the owner's.
//
// Output: one JSON line {status, result} on stdout (hostd puts it in the session's reply).
package rootcmd

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/landovsky/cc-sandbox/internal/backend"
	"github.com/landovsky/cc-sandbox/internal/cli"
	"github.com/landovsky/cc-sandbox/internal/gitroute"
	"github.com/landovsky/cc-sandbox/internal/gitship"
	"github.com/landovsky/cc-sandbox/internal/hostd"
)

// commitMargin: git stops this long before the freeze's watchdog thaws the fence.
const commitMargin = 30 * time.Second

const maxGitStdin = 64 << 10

func (e *env) gitCmd(verb, summary string) *cli.Command {
	return &cli.Command{
		Name:    verb,
		Summary: summary,
		Recipes: `  printf '{"type":"git.commit","message":"msg"}' | sudo -n /usr/local/sbin/ccsbx-root git-commit -- s0k1dry66qg
  printf '{"type":"git.push"}' | sudo -n /usr/local/sbin/ccsbx-root git-push -- s0k1dry66qg
  printf '{"type":"git.pr","title":"T","body":"B"}' | sudo -n /usr/local/sbin/ccsbx-root git-pr -- s0k1dry66qg
  Takes only the sid; the request JSON on stdin (at most 64 KiB). git-commit needs the fence frozen
  (ccsbx-root freeze). Runs as the session's owner. The credential is git_creds in the root config:
  "token" (default; git_token_file, default /etc/ccsbx/github-token: root:root 0400, one line, a scoped
  fine-grained PAT) or "owner" (the owner's own git/gh configuration, only when written). gh is the
  gh key (default /usr/bin/gh, root-owned). Prints one JSON line {status, result}.`,
		Run: func(_ *cli.Flags, args []string, stdout, stderr io.Writer) int {
			sid, ok := oneSid(verb, args, stderr)
			if !ok {
				return cli.ExitUsage
			}
			rep, err := e.gitVerb(verb, sid, stderr)
			if err != nil {
				return fail(stderr, verb, err)
			}
			b, _ := json.Marshal(rep)
			fmt.Fprintln(stdout, string(b))
			return cli.ExitOK
		},
	}
}

func gitRefused(code string) hostd.Reply {
	return hostd.Reply{Status: "refused", Result: map[string]string{"code": code}}
}

// gitVerb returns the reply, or an error for a refusal of the caller itself (exit non-zero).
func (e *env) gitVerb(verb, sid string, stderr io.Writer) (hostd.Reply, error) {
	w, err := e.prelude(verb)
	if err == nil {
		err = e.hostNS()
	}
	if err != nil {
		return hostd.Reply{}, err
	}
	rec, err := e.session(w, sid)
	if err != nil {
		return hostd.Reply{}, err
	}
	if rec.Ended != nil {
		return hostd.Reply{Status: "stale", Result: map[string]string{"code": "stale_generation"}}, nil
	}
	in := e.d.Stdin
	if in == nil {
		in = os.Stdin
	}
	payload, err := io.ReadAll(io.LimitReader(in, maxGitStdin+1))
	if err != nil || len(payload) > maxGitStdin {
		return gitRefused("bad_request"), nil
	}
	// the request, parsed again here by the same rules hostd uses (the caller may not be hostd)
	var msg, refspec, title, body string
	var draft bool
	code := ""
	switch verb {
	case "git-commit":
		msg, code = gitship.ParseCommit(payload, gitship.DefaultMaxMessage)
	case "git-push":
		refspec, code = gitship.ParsePush(payload)
	case "git-pr":
		title, body, draft, code = gitship.ParsePR(payload, gitship.DefaultMaxTitle, gitship.DefaultMaxBody)
	}
	if code != "" {
		return gitRefused(code), nil
	}
	// the worktree and gitdir: the rules run applies, the gitdir derived from the worktree itself
	home, err := e.d.HomeOf(rec.Uid)
	if err != nil {
		return hostd.Reply{}, refuse("no home directory for uid %d: %v", rec.Uid, err)
	}
	wd, _, err := e.cfg.workdir(rec.Spec.Workdir.Path, rec.Uid, home)
	if err != nil {
		return hostd.Reply{}, err
	}
	wpin, err := pin(e.d.OpenDir, wd, rec.Uid)
	if err != nil {
		return hostd.Reply{}, err
	}
	defer wpin.close()
	gd, gpin, err := e.deriveGitDir(rec, wd, wpin, home)
	if err != nil {
		return hostd.Reply{}, err
	}
	defer gpin.close()
	gitBin, err := e.cfg.binary(e.cfg.Git)
	if err != nil {
		return hostd.Reply{}, err
	}
	ops := gitship.Ops{Git: gitBin, Logf: func(f string, a ...any) { fmt.Fprintf(stderr, "ccsbx-root "+verb+": "+f+"\n", a...) }}
	if verb == "git-pr" {
		if e.cfg.Gh == "" {
			return hostd.Reply{Status: "error", Result: map[string]string{"code": "not_built"}}, nil
		}
		if ops.Gh, err = e.cfg.binary(e.cfg.Gh); err != nil {
			return hostd.Reply{}, err
		}
	}
	// the credential: the root config's choice, read as root before the drop
	switch e.cfg.GitCreds {
	case "owner":
		ops.OwnerEnv = []string{"HOME=" + home}
	default:
		tok, err := e.gitToken()
		if err != nil {
			return hostd.Reply{}, err
		}
		ops.Token = tok
	}
	var deadline time.Time
	if verb == "git-commit" {
		// held to the end of the commit (across the drop: the descriptor stays open): no plain thaw
		// can unpause the fence under it
		lf, err := e.commitLock(sid)
		if err != nil {
			return hostd.Reply{}, err
		}
		defer lf.Close()
		// the fence must be frozen by `freeze`, for THIS generation, and stay so until the deadline
		_, gen, until := e.readMarker(sid)
		if gen != rec.Gen || until.IsZero() {
			return gitRefused("not_frozen"), nil
		}
		docker, err := e.cfg.binary(e.cfg.Docker)
		if err != nil {
			return hostd.Reply{}, err
		}
		frozen, err := e.d.NewBackend(docker, e.d.Mounter).Frozen(backend.Spec{Sid: rec.Sid, Gen: rec.Gen})
		if err != nil || !frozen {
			return gitRefused("not_frozen"), nil
		}
		deadline = until.Add(-commitMargin)
		if !e.now().Before(deadline) {
			return gitRefused("not_frozen"), nil
		}
	}
	if verb != "git-commit" {
		// push and PR act for a session that exists: its generation's container is there (running or
		// frozen). A record alone (hostd writes them) is not enough to publish an owner's branch.
		docker, err := e.cfg.binary(e.cfg.Docker)
		if err != nil {
			return hostd.Reply{}, err
		}
		live, err := e.d.NewBackend(docker, e.d.Mounter).Running(backend.Spec{Sid: rec.Sid, Gen: rec.Gen})
		if err != nil {
			return hostd.Reply{}, err
		}
		if !live {
			return gitRefused("session_not_running"), nil
		}
	}
	gid, err := e.d.OwnerGid(rec.Uid)
	if err != nil {
		return hostd.Reply{}, refuse("uid %d: %v", rec.Uid, err)
	}
	// for good: from here on this process has only the owner's power
	if err := e.d.DropPrivs(rec.Uid, gid); err != nil {
		return hostd.Reply{}, fmt.Errorf("cannot become uid %d: %v", rec.Uid, err)
	}
	r := *rec
	r.Spec.Workdir.Path, r.GitDir = wd, gd
	switch verb {
	case "git-commit":
		// the freeze checked above is the proof; it holds until the deadline, which bounds every git
		return ops.Commit(&r, msg, gitroute.StoppedFunc(func() error { return nil }), deadline), nil
	case "git-push":
		return ops.Push(&r, refspec), nil
	default:
		return ops.PR(&r, title, body, draft), nil
	}
}

// gitToken reads git_token_file: root's own file (owned by the trusted uid, in a trusted directory,
// not writable by others) that no one else may read. Its absence refuses the verb: the owner's own
// credentials are used only when the config says git_creds = "owner".
func (e *env) gitToken() (string, error) {
	p := e.cfg.GitTokenFile
	if p == "" || !filepath.IsAbs(p) {
		return "", refuse("git_creds is \"token\" but git_token_file is not set (set it, or git_creds = \"owner\" to use the owner's own git/gh credentials)")
	}
	if err := trustedFile(p, e.cfg.TrustedUID, true); err != nil {
		return "", refuse("git_token_file: %v", err)
	}
	st, err := os.Stat(p)
	if err != nil {
		return "", refuse("git_token_file: %v", err)
	}
	if st.Mode().Perm()&0o077 != 0 {
		return "", refuse("git_token_file %s is readable by its group or everyone (want 0400 or 0600)", p)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return "", refuse("git_token_file: %v", err)
	}
	t := strings.TrimSpace(string(b))
	if t == "" || len(t) > 512 || strings.ContainsAny(t, " \t\r\n\"'`$\\") {
		return "", refuse("git_token_file %s does not hold one token", p)
	}
	return t, nil
}
