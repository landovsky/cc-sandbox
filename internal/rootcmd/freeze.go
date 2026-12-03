// freeze.go: the freeze and thaw verbs. hostd (helper mode: it has no docker) asks root to freeze a
// session's fence while it commits the worktree, because a live fence could swap a file for a symlink
// between git's lstat and open (gitroute.Commit's precondition), and to thaw it right after.
//
// The caller is hostile (it is whoever may sudo the verb: root, the service user, the session's
// owner). So each verb takes ONLY the sid; the container is derived from the validated session record
// (its current generation), and a freeze never outlives its cap: freeze starts a detached watchdog,
// `ccsbx-root thaw --if-nonce N --after D -- <sid>` run as the transient systemd unit ccsbx-thaw-<sid>
// (outside hostd's cgroup: stopping hostd does not kill it; one per session: a newer freeze replaces
// it), that thaws when D has passed unless a thaw or a newer freeze came first (the nonce in
// <run>/freeze/<sid> no longer matches). The watchdog is armed BEFORE the pause, and if it cannot be
// started nothing is paused: a fence is never frozen with nothing to thaw it. The caller (gitship)
// ends every git process of its commit before D, so the watchdog never thaws a commit in progress.
//
// SOLO-ONLY with the rest of FD3: only the host-commit path (internal/gitship) uses it.
package rootcmd

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/landovsky/cc-sandbox/internal/backend"
	"github.com/landovsky/cc-sandbox/internal/cli"
	"github.com/landovsky/cc-sandbox/internal/start"
)

// MaxFreeze is the longest a fence may stay frozen; --max may only lower it.
const MaxFreeze = 10 * time.Minute

const defaultFreeze = 2 * time.Minute

var nonceRe = func(s string) bool {
	if len(s) != 32 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func (e *env) freezeDir() string { return filepath.Join(e.cfg.RunDir, "freeze") }

// commitLock is <run>/freeze/<sid>.lock, held (flock) by git-commit from its freeze check to the end
// of the commit. A plain thaw is refused while it is held, so no caller can unpause the fence under a
// commit; only the watchdog's thaw, at a deadline the commit's git has already passed, ignores it.
func (e *env) commitLock(sid string) (*os.File, error) {
	f, held, err := e.flockIn(sid + ".lock")
	if held {
		return nil, refuse("a commit of session %s is in progress: the fence stays frozen until it ends (or the watchdog's deadline)", sid)
	}
	return f, err
}

// markerLockTries x markerLockWait bounds how long a freeze or a plain thaw waits for another one of the
// same session: each holds the lock only for one docker pause or unpause. The watchdog waits up to
// MaxFreeze instead: its deadline has passed and nothing else will thaw the fence if it gives up.
const (
	markerLockTries = 50
	markerLockWait  = 100 * time.Millisecond
)

// markerLock is <run>/freeze/<sid>.marker.lock, held by freeze from writing its marker to the pause, and
// by every thaw from reading the marker to the unpause. Without it the watchdog's "is this still my
// freeze?" and its unpause are two steps, and a newer freeze landing between them is unpaused at once
// while hostd believes the fence is frozen. It waits a few seconds for the other holder, then refuses.
func (e *env) markerLock(sid string, tries int) (*os.File, error) {
	for i := 0; ; i++ {
		f, held, err := e.flockIn(sid + ".marker.lock")
		if !held {
			return f, err
		}
		if i+1 >= tries {
			return nil, refuse("session %s: another freeze or thaw is running; try again", sid)
		}
		e.sleep(markerLockWait)
	}
}

// flockIn opens <run>/freeze/<name> (root-only directory, never a link) and takes an exclusive flock
// without waiting; held says another holder has it.
func (e *env) flockIn(name string) (f *os.File, held bool, err error) {
	if err := e.ensureRunDir(); err != nil {
		return nil, false, err
	}
	dir := e.freezeDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, false, err
	}
	if err := trustedFile(dir, e.cfg.TrustedUID, false); err != nil {
		return nil, false, refuse("freeze directory: %v", err)
	}
	f, err = os.OpenFile(filepath.Join(dir, name), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, false, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if err == syscall.EWOULDBLOCK {
			return nil, true, nil
		}
		return nil, false, err
	}
	return f, false, nil
}

// writeMarker records "<nonce> <gen> <unix time the watchdog thaws>" for sid: root's file in a root-only directory, never a link.
func (e *env) writeMarker(sid, nonce string, gen int, until time.Time) error {
	if err := e.ensureRunDir(); err != nil {
		return err
	}
	dir := e.freezeDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := trustedFile(dir, e.cfg.TrustedUID, false); err != nil {
		return refuse("freeze directory: %v", err)
	}
	tmp := filepath.Join(dir, "."+sid+".tmp")
	os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	_, werr := fmt.Fprintf(f, "%s %d %d\n", nonce, gen, until.Unix())
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		os.Remove(tmp)
		return werr
	}
	return os.Rename(tmp, filepath.Join(dir, sid))
}

// readMarker returns the nonce, gen and thaw time of sid's freeze, or "" when there is none.
func (e *env) readMarker(sid string) (string, int, time.Time) {
	f, err := os.OpenFile(filepath.Join(e.freezeDir(), sid), os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return "", 0, time.Time{}
	}
	defer f.Close()
	b, _ := io.ReadAll(io.LimitReader(f, 128))
	parts := strings.Fields(string(b))
	if len(parts) != 3 || !nonceRe(parts[0]) {
		return "", 0, time.Time{}
	}
	g, err := strconv.Atoi(parts[1])
	if err != nil || g < 1 {
		return "", 0, time.Time{}
	}
	until, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil || until <= 0 {
		return "", 0, time.Time{}
	}
	return parts[0], g, time.Unix(until, 0)
}

func (e *env) freezeCmd() *cli.Command {
	return &cli.Command{
		Name:    "freeze",
		Summary: "freeze (docker pause) one session's current generation while the host commits its worktree; thawed by `thaw` or after --max",
		Recipes: `  sudo -n /usr/local/sbin/ccsbx-root freeze -- s0k1dry66qg
  sudo -n /usr/local/sbin/ccsbx-root freeze --max 60s -- s0k1dry66qg
  Takes only the sid. Pauses exactly ccsbx-<sid>-g<gen> of the session record, refuses when the
  generation before it still runs, prints "frozen <sid> g<gen>" only once docker reports it paused.
  A detached watchdog thaws it after --max (default 2m, at most 10m) unless thaw came first.`,
		Setup: func(f *cli.Flags) {
			f.String("max", defaultFreeze.String(), "thaw by itself after this long (a Go duration, at most 10m)")
		},
		Run: func(f *cli.Flags, args []string, stdout, stderr io.Writer) int {
			sid, ok := oneSid("freeze", args, stderr)
			if !ok {
				return cli.ExitUsage
			}
			max, err := time.ParseDuration(f.Lookup("max").Value.String())
			if err != nil || max <= 0 || max > MaxFreeze {
				fmt.Fprintf(stderr, "ccsbx-root freeze: --max must be a duration in (0, %s]\n", MaxFreeze)
				return cli.ExitUsage
			}
			w, err := e.prelude("freeze")
			if err == nil {
				err = e.hostNS()
			}
			if err != nil {
				return fail(stderr, "freeze", err)
			}
			// the record is read under the lock: the generation paused is the one current while it is held
			ml, err := e.markerLock(sid, markerLockTries)
			if err != nil {
				return fail(stderr, "freeze", err)
			}
			defer ml.Close()
			rec, err := e.session(w, sid)
			if err != nil {
				return fail(stderr, "freeze", err)
			}
			if rec.Ended != nil {
				return fail(stderr, "freeze", refuse("session %s has ended", sid))
			}
			docker, err := e.cfg.binary(e.cfg.Docker)
			if err != nil {
				return fail(stderr, "freeze", err)
			}
			if e.d.Spawn == nil || e.d.SelfPath == nil {
				return fail(stderr, "freeze", refuse("no way to start the thaw watchdog"))
			}
			self, err := e.d.SelfPath()
			if err != nil {
				return fail(stderr, "freeze", err)
			}
			b := e.d.NewBackend(docker, e.d.Mounter)
			spec := backend.Spec{Sid: rec.Sid, Gen: rec.Gen}
			nb := make([]byte, 16)
			if _, err := rand.Read(nb); err != nil {
				return fail(stderr, "freeze", err)
			}
			nonce := hex.EncodeToString(nb)
			oldNonce, oldGen, oldUntil := e.readMarker(sid) // an earlier freeze not thawed yet (see below)
			// marker, then watchdog, then pause: a pause only ever happens with a watchdog already armed
			// that will recognise it (if this process dies right after the pause, the fence still thaws)
			if err := e.writeMarker(sid, nonce, rec.Gen, e.now().Add(max)); err != nil {
				return fail(stderr, "freeze", err)
			}
			argv := []string{self, "thaw", "--if-nonce", nonce, "--after", max.String(), "--", sid}
			env := []string{"SUDO_UID=" + strconv.Itoa(w.uid)}
			if err := e.d.Spawn("ccsbx-thaw-"+sid, argv, env); err != nil {
				return fail(stderr, "freeze", e.unarmed(b, rec, sid, err, oldNonce, oldGen, oldUntil))
			}
			if err := b.Freeze(spec); err != nil {
				b.Thaw(spec) // a half-done pause must not stick (the watchdog would undo it later anyway)
				return fail(stderr, "freeze", err)
			}
			fmt.Fprintf(stdout, "frozen %s g%d\n", rec.Sid, rec.Gen)
			return cli.ExitOK
		},
	}
}

// unarmed cleans up after a watchdog that did not start. The spawn has already stopped an earlier
// freeze's watchdog, so a pause of that freeze has nothing left to thaw it. Re-arming would use the
// same systemd-run that just failed, so instead: with no commit running (the commit lock is free),
// unpausing is safe, and the fence is thawed and the marker cleared; with a commit running, unpausing
// would race it, so the pause stays and the earlier marker is put back for the commit's own thaw.
// Known limit of that branch: the earlier freeze has lost its watchdog, so --max no longer bounds it; if
// the committer dies without thawing, the fence stays paused until a plain thaw (hostd's ThawLive at its
// next start does one). Called with the marker lock held.
func (e *env) unarmed(b Backend, rec *start.Record, sid string, spawnErr error, oldNonce string, oldGen int, oldUntil time.Time) error {
	// the new nonce was never armed: put the earlier freeze's marker back (a plain thaw then also thaws
	// its generation), or none
	restore := func() {
		if oldNonce == "" {
			os.Remove(filepath.Join(e.freezeDir(), sid))
		} else if werr := e.writeMarker(sid, oldNonce, oldGen, oldUntil); werr != nil {
			e.logf("freeze %s: restoring the earlier marker: %v", sid, werr)
		}
	}
	lf, err := e.commitLock(sid)
	if err != nil {
		restore()
		return fmt.Errorf("the thaw watchdog did not start (%v); nothing new was frozen, and a commit in progress keeps its freeze until its own thaw", spawnErr)
	}
	defer lf.Close()
	gens := []int{rec.Gen}
	if oldGen != 0 && oldGen != rec.Gen {
		gens = append(gens, oldGen)
	}
	for _, g := range gens {
		if err := b.Thaw(backend.Spec{Sid: rec.Sid, Gen: g}); err != nil {
			restore()
			return fmt.Errorf("the thaw watchdog did not start (%v), and thawing an earlier freeze failed (run a plain thaw): %v", spawnErr, err)
		}
	}
	os.Remove(filepath.Join(e.freezeDir(), sid))
	return fmt.Errorf("the thaw watchdog did not start (%v); nothing was frozen", spawnErr)
}

func (e *env) thawCmd() *cli.Command {
	return &cli.Command{
		Name:    "thaw",
		Summary: "thaw (docker unpause) one session's frozen generation; safe to repeat",
		Recipes: `  sudo -n /usr/local/sbin/ccsbx-root thaw -- s0k1dry66qg
  Takes only the sid. Unpauses the generation the last freeze froze and the record's current one; a
  container that is gone or not paused is fine. --if-nonce/--after are the watchdog's own form.`,
		Setup: func(f *cli.Flags) {
			f.String("if-nonce", "", "(watchdog) thaw only if this is still the session's freeze")
			f.String("after", "0s", "(watchdog) wait this long first (a Go duration, at most 10m)")
		},
		Run: func(f *cli.Flags, args []string, stdout, stderr io.Writer) int {
			sid, ok := oneSid("thaw", args, stderr)
			if !ok {
				return cli.ExitUsage
			}
			after, err := time.ParseDuration(f.Lookup("after").Value.String())
			ifNonce := f.Lookup("if-nonce").Value.String()
			if err != nil || after < 0 || after > MaxFreeze || (ifNonce != "" && !nonceRe(ifNonce)) || (after > 0 && ifNonce == "") {
				fmt.Fprintln(stderr, "ccsbx-root thaw: --after needs --if-nonce, at most 10m; the nonce is 32 hex digits")
				return cli.ExitUsage
			}
			w, err := e.prelude("thaw")
			if err == nil {
				err = e.hostNS()
			}
			if err != nil {
				return fail(stderr, "thaw", err)
			}
			rec, err := e.session(w, sid)
			if err != nil {
				return fail(stderr, "thaw", err)
			}
			docker, err := e.cfg.binary(e.cfg.Docker)
			if err != nil {
				return fail(stderr, "thaw", err)
			}
			if after > 0 {
				e.sleep(after)
			}
			if ifNonce == "" {
				// a plain thaw (hostd's, or any caller's) never unpauses a fence under a running commit
				lf, err := e.commitLock(sid)
				if err != nil {
					return fail(stderr, "thaw", err)
				}
				defer lf.Close()
			}
			// the nonce check, the unpause and the marker's removal are one step: a freeze between them
			// would be undone at once
			tries := markerLockTries
			if ifNonce != "" {
				tries = int(MaxFreeze / markerLockWait)
			}
			ml, err := e.markerLock(sid, tries)
			if err != nil {
				return fail(stderr, "thaw", err)
			}
			defer ml.Close()
			if rec, err = e.session(w, sid); err != nil { // again: the watchdog slept, a resume may have moved it
				return fail(stderr, "thaw", err)
			}
			nonce, gen, _ := e.readMarker(sid)
			if ifNonce != "" && nonce != ifNonce {
				fmt.Fprintln(stdout, "nothing to thaw (thawed or frozen again since)")
				return cli.ExitOK
			}
			b := e.d.NewBackend(docker, e.d.Mounter)
			gens := []int{rec.Gen}
			if gen != 0 && gen != rec.Gen {
				gens = append(gens, gen)
			}
			for _, g := range gens {
				if err := b.Thaw(backend.Spec{Sid: rec.Sid, Gen: g}); err != nil {
					return fail(stderr, "thaw", err)
				}
			}
			if nonce != "" {
				if cur, _, _ := e.readMarker(sid); cur == nonce { // not a newer freeze's marker
					os.Remove(filepath.Join(e.freezeDir(), sid))
				}
			}
			fmt.Fprintf(stdout, "thawed %s g%d\n", rec.Sid, rec.Gen)
			return cli.ExitOK
		},
	}
}

func (e *env) sleep(d time.Duration) {
	if e.d.Sleep != nil {
		e.d.Sleep(d)
		return
	}
	time.Sleep(d)
}
