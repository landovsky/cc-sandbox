// Tests of the freeze/thaw verbs. Why: the caller is hostile (anyone who may sudo the verb), a frozen
// fence that nobody thaws is a stuck session, and a thaw in the middle of a commit reopens the race the
// freeze exists to close. Each case names which of those it guards against.
package rootcmd

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// context: hostd commits a live session's worktree; root pauses exactly the record's generation and
// starts the watchdog that thaws it by itself after --max.
func TestFreezePausesTheRecordsGenerationAndArmsTheWatchdog(t *testing.T) {
	f := newFx(t)
	f.fb.running = map[int]bool{2: true}
	c, out := f.call("freeze", "--max", "90s", "--", sid)
	if c != 0 || strings.TrimSpace(out) != "frozen "+sid+" g2" {
		t.Fatalf("%d %q", c, out)
	}
	if len(f.fb.freezes) != 1 || f.fb.freezes[0].Sid != sid || f.fb.freezes[0].Gen != 2 || !f.fb.paused[2] {
		t.Fatalf("froze %+v", f.fb.freezes)
	}
	if len(f.spawned) != 1 {
		t.Fatal("no watchdog: a hung hostd would leave the fence frozen for good")
	}
	w := f.spawned[0]
	nonce, _, _ := (&env{cfg: f.cfg, d: f.d}).readMarker(sid)
	want := []string{"/usr/local/sbin/ccsbx-root", "thaw", "--if-nonce", nonce, "--after", "1m30s", "--", sid}
	if nonce == "" || strings.Join(w[:len(w)-1], " ") != strings.Join(want, " ") {
		t.Fatalf("watchdog argv %q, want %q", w, want)
	}
	if env := w[len(w)-1]; env != "SUDO_UID="+fmt.Sprint(os.Getuid()) {
		t.Fatalf("the watchdog must act as the same caller, with nothing else passed: %q", env)
	}
	if f.units[0] != "ccsbx-thaw-"+sid || f.pausedAtSpawn {
		t.Fatalf("one watchdog unit per session, armed before the pause: %q pausedAtSpawn=%v", f.units, f.pausedAtSpawn)
	}
}

// context: the watchdog fires after hostd already thawed and froze again for a second commit: it must
// not thaw that newer freeze (the commit would race the fence again).
func TestTheWatchdogThawsOnlyItsOwnFreeze(t *testing.T) {
	f := newFx(t)
	f.fb.running = map[int]bool{2: true}
	f.call("freeze", "--", sid)
	first := f.spawned[0][3]
	f.call("freeze", "--", sid) // hostd's next commit (after its own thaw)
	f.fb.thaws = nil
	c, out := f.call("thaw", "--if-nonce", first, "--after", "2m", "--", sid)
	if c != 0 || len(f.fb.thaws) != 0 || !strings.Contains(out, "nothing to thaw") {
		t.Fatalf("the stale watchdog thawed a newer freeze: %d %q %+v", c, out, f.fb.thaws)
	}
	if len(f.slept) != 1 || f.slept[0] != 2*time.Minute {
		t.Fatalf("the watchdog must wait --after first: %v", f.slept)
	}
	second := f.spawned[1][3]
	if c, _ := f.call("thaw", "--if-nonce", second, "--after", "2m", "--", sid); c != 0 || len(f.fb.thaws) != 1 || f.fb.paused[2] {
		t.Fatal("the current freeze's watchdog did not thaw")
	}
}

// context: hostd's own thaw after the commit clears the marker, so the watchdog that fires later is a no-op.
func TestAPlainThawDisarmsTheWatchdog(t *testing.T) {
	f := newFx(t)
	f.fb.running = map[int]bool{2: true}
	f.call("freeze", "--", sid)
	nonce := f.spawned[0][3]
	if c, out := f.call("thaw", "--", sid); c != 0 || f.fb.paused[2] {
		t.Fatalf("thaw: %d %q", c, out)
	}
	if _, err := os.Stat(filepath.Join(f.run, "freeze", sid)); err == nil {
		t.Fatal("the marker outlived the thaw")
	}
	f.fb.thaws = nil
	f.call("thaw", "--if-nonce", nonce, "--after", "1s", "--", sid)
	if len(f.fb.thaws) != 0 {
		t.Fatal("the watchdog acted after a thaw")
	}
	if c, _ := f.call("thaw", "--", sid); c != 0 {
		t.Fatal("thawing again must be fine")
	}
}

// context: never a frozen fence with nothing to thaw it: when the watchdog cannot start, nothing is paused.
func TestNoWatchdogMeansNoFreeze(t *testing.T) {
	f := newFx(t)
	f.fb.running = map[int]bool{2: true}
	f.spawnErr = fmt.Errorf("systemd-run failed")
	if c, _ := f.call("freeze", "--", sid); c == 0 || f.fb.paused[2] || len(f.fb.freezes) != 0 {
		t.Fatal("paused without a watchdog")
	}
}

// context: the marker names the generation that was frozen; a thaw after the record moved on (a
// replace) still unpauses that one, not only the record's current one.
func TestThawUnpausesTheGenerationTheFreezeNamed(t *testing.T) {
	f := newFx(t)
	f.call("freeze", "--", sid) // gen 2
	f.rec.Gen = 3
	f.writeRecord()
	f.call("thaw", "--", sid)
	got := map[int]bool{}
	for _, s := range f.fb.thaws {
		got[s.Gen] = true
	}
	if !got[2] || !got[3] {
		t.Fatalf("thawed %+v, want gens 2 and 3", f.fb.thaws)
	}
}

// context: a pause that docker could not verify is undone, not reported as frozen.
func TestAFailedFreezeIsThawed(t *testing.T) {
	f := newFx(t)
	f.fb.freezeErr = fmt.Errorf("container is not frozen after docker pause")
	if c, out := f.call("freeze", "--", sid); c == 0 || strings.Contains(out, "frozen "+sid) {
		t.Fatalf("%d %q", c, out)
	}
	if len(f.fb.thaws) != 1 || f.fb.paused[2] {
		t.Fatalf("a failed pause must be undone at once: thaws %+v", f.fb.thaws)
	}
}

// context: the caller is hostile: only the sid is accepted, another user's session is "no such
// session", the cap cannot be raised, the verbs follow stop's enablement, and an ended session is not frozen.
func TestFreezeIsRefusedLikeTheOtherVerbs(t *testing.T) {
	f := newFx(t)
	f.env["SUDO_UID"] = fmt.Sprint(os.Getuid() + 7)
	f.wantRefusedMsg("another user's session", "no such session", "freeze", "--", sid)
	f.wantRefusedMsg("another user's session", "no such session", "thaw", "--", sid)
	f = newFx(t)
	f.writeConfig("verbs = [\"run\"]\n")
	f.wantRefusedMsg("neither freeze nor stop enabled", "not enabled", "freeze", "--", sid)
	f = newFx(t)
	now := time.Now()
	f.rec.Ended = &now
	f.writeRecord()
	f.wantRefusedMsg("an ended session", "has ended", "freeze", "--", sid)
	for _, a := range [][]string{{"freeze"}, {"freeze", sid, "x"}, {"freeze", "--", "../x"}, {"freeze", "--max", "11m", "--", sid},
		{"freeze", "--max", "-1s", "--", sid}, {"thaw", "--after", "1m", "--", sid}, {"thaw", "--if-nonce", "zz", "--", sid},
		{"thaw", "--if-nonce", strings.Repeat("a", 32), "--after", "11m", "--", sid}} {
		if c, _ := newFx(t).call(a...); c != 64 {
			t.Errorf("%v: exit %d, want 64", a, c)
		}
	}
}

// context: the watchdog checks its nonce, then unpauses. Without one lock around both, hostd's next
// freeze can land in between: its pause is undone by the old watchdog while hostd believes the fence is
// frozen, and the next commit races a live fence (the lstat/open swap the freeze exists to stop).
func TestANewFreezeCannotLandBetweenTheWatchdogsCheckAndItsUnpause(t *testing.T) {
	f := newFx(t)
	f.fb.running = map[int]bool{2: true}
	f.call("freeze", "--", sid)
	old := f.spawned[0][3]
	var code int
	var out string
	f.fb.beforeThaw = func() { code, out = f.call("freeze", "--", sid) }
	if c, o := f.call("thaw", "--if-nonce", old, "--after", "2m", "--", sid); c != 0 {
		t.Fatalf("watchdog thaw: %d %q", c, o)
	}
	if code == 0 && strings.Contains(out, "frozen") && !f.fb.paused[2] {
		t.Fatalf("a freeze reported %q but the old watchdog unpaused it: the next commit runs against a live fence", out)
	}
	if code == 0 {
		t.Fatalf("a freeze that overlaps the watchdog's thaw must be refused as busy, got %q", out)
	}
	// and once the watchdog is done, the retry freezes for real
	if c, o := f.call("freeze", "--", sid); c != 0 || !f.fb.paused[2] {
		t.Fatalf("retry after the watchdog: %d %q", c, o)
	}
}

// context: the watchdog fires while a plain thaw (or a freeze) holds the marker lock for longer than a
// normal caller would wait. Its deadline has passed and nothing else thaws the fence, so it must keep
// waiting rather than give up and leave the fence paused.
func TestTheWatchdogOutwaitsABusyLock(t *testing.T) {
	f := newFx(t)
	f.fb.running = map[int]bool{2: true}
	f.call("freeze", "--", sid)
	nonce := f.spawned[0][3]
	e := &env{cfg: f.cfg, d: f.d}
	held, busy, err := e.flockIn(sid + ".marker.lock")
	if err != nil || busy {
		t.Fatalf("take the lock: %v %v", err, busy)
	}
	waits := 0
	f.d.Sleep = func(d time.Duration) {
		if d == markerLockWait {
			if waits++; waits == 3*markerLockTries {
				held.Close() // the other holder finishes, well after a plain caller's budget
			}
		}
	}
	if c, out := f.call("thaw", "--if-nonce", nonce, "--after", "1s", "--", sid); c != 0 || f.fb.paused[2] {
		t.Fatalf("the watchdog gave up on a busy lock and left the fence paused: %d %q", c, out)
	}
	if waits < 3*markerLockTries {
		t.Fatalf("waited %d times", waits)
	}
}

// context: hostd freezes twice without a thaw in between, and the second watchdog fails to start. The
// spawn already stopped the first freeze's watchdog, so the first pause has nothing left to thaw it.
// No commit holds the commit lock, so unpausing is safe: the fence is thawed, never left frozen for good.
func TestAFailedRearmThawsAnOrphanedPauseWhenNoCommitRuns(t *testing.T) {
	f := newFx(t)
	f.fb.running = map[int]bool{2: true}
	f.call("freeze", "--", sid)
	f.spawnErr = fmt.Errorf("systemd-run failed")
	if c, _ := f.call("freeze", "--", sid); c == 0 {
		t.Fatal("a freeze without a watchdog reported success")
	}
	if f.fb.paused[2] {
		t.Fatal("the first freeze's pause was left with no watchdog: the fence stays frozen for good")
	}
	if n, _, _ := (&env{cfg: f.cfg, d: f.d}).readMarker(sid); n != "" {
		t.Fatalf("a marker outlived the thaw: %q", n)
	}
}

// context: the same, but a commit is running under the first freeze (it holds the commit lock). Thawing
// would unpause the fence under that commit, so the pause stays and the first freeze's marker is put back:
// the commit's own thaw, when it ends, finds and clears it.
func TestAFailedRearmLeavesARunningCommitFrozen(t *testing.T) {
	f := newFx(t)
	f.fb.running = map[int]bool{2: true}
	f.call("freeze", "--", sid)
	e := &env{cfg: f.cfg, d: f.d}
	first, _, _ := e.readMarker(sid)
	lf, err := e.commitLock(sid)
	if err != nil {
		t.Fatal(err)
	}
	defer lf.Close()
	f.spawnErr = fmt.Errorf("systemd-run failed")
	if c, _ := f.call("freeze", "--", sid); c == 0 {
		t.Fatal("a freeze without a watchdog reported success")
	}
	if !f.fb.paused[2] {
		t.Fatal("the fence was unpaused under a running commit")
	}
	if n, _, _ := e.readMarker(sid); n != first {
		t.Fatalf("the first freeze's marker was not restored: %q, want %q", n, first)
	}
}
