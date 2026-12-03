// freeze.go is the direct-mode Freezer: `docker pause` of the generation's container (the cgroup
// freezer: every process of the fence stops, so none can swap a file for a symlink while the host
// stages), verified with `docker inspect`, and `docker unpause`. Helper mode (hostd has no docker)
// uses ccsbx-root's freeze/thaw verbs instead (HelperFreezer).
package gitship

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/landovsky/cc-sandbox/internal/backend"
	"github.com/landovsky/cc-sandbox/internal/start"
)

// DockerFreezer pauses a generation's container by the exact name derived from sid and gen
// (backend.Runner.Freeze / Thaw).
type DockerFreezer struct {
	Docker string // default "docker"
}

func (d DockerFreezer) Freeze(sid string, gen int) error {
	return (&backend.Runner{Docker: d.Docker}).Freeze(backend.Spec{Sid: sid, Gen: gen})
}

func (d DockerFreezer) Thaw(sid string, gen int) error {
	return (&backend.Runner{Docker: d.Docker}).Thaw(backend.Spec{Sid: sid, Gen: gen})
}

// ThawLive thaws every live docker generation. hostd calls it at startup: a daemon that died in the
// middle of a commit must not leave a fence frozen for good. Thawing a fence that is not frozen is a
// no-op, so this is always safe.
func ThawLive(f Freezer, recs []*start.Record, logf func(string, ...any)) {
	if f == nil {
		return
	}
	for _, r := range recs {
		if r.Ended != nil || r.Backend != "" {
			continue
		}
		if err := f.Thaw(r.Sid, r.Gen); err != nil {
			logf("gitship: %s/g%d: could not make sure the fence is not frozen: %v", r.Sid, r.Gen, err)
		}
	}
}

// HelperFreezer asks ccsbx-root (helper mode: hostd has no docker): `sudo -n ccsbx-root freeze -- <sid>`
// and `thaw -- <sid>`. Root takes only the sid and derives the container from its own record of the
// session's current generation; the gen hostd passes is not sent (it checked it against its record).
type HelperFreezer struct {
	Timeout time.Duration // default 90s (root's freeze: three docker calls of up to 10s each, plus systemd-run)
	Max     time.Duration // freeze --max: root's watchdog thaws after this (gitship's FreezeMax)
}

func (h HelperFreezer) call(verb, sid string) error {
	if !start.ValidSid(sid) {
		return fmt.Errorf("%q is not a session id", sid)
	}
	to := h.Timeout
	if to == 0 {
		to = 90 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), to)
	defer cancel()
	args := []string{"-n", start.RootBin, verb}
	if verb == "freeze" && h.Max > 0 {
		args = append(args, "--max", h.Max.String())
	}
	c := exec.CommandContext(ctx, start.SudoBin, append(args, "--", sid)...)
	c.WaitDelay = time.Second
	c.Env = []string{"PATH=/usr/bin:/bin", "LANG=C.UTF-8"}
	var out bytes.Buffer
	c.Stdout, c.Stderr = &out, &out
	if err := c.Run(); err != nil {
		return fmt.Errorf("ccsbx-root %s: %v: %s", verb, err, strings.TrimSpace(out.String()))
	}
	return nil
}

func (h HelperFreezer) Freeze(sid string, _ int) error { return h.call("freeze", sid) }
func (h HelperFreezer) Thaw(sid string, _ int) error   { return h.call("thaw", sid) }
