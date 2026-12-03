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

// DockerFreezer pauses a generation's container by the exact name derived from sid and gen.
type DockerFreezer struct {
	Docker  string        // default "docker"
	Timeout time.Duration // per docker call (default 10s)
}

func (d DockerFreezer) run(args ...string) (string, error) {
	bin, to := d.Docker, d.Timeout
	if bin == "" {
		bin = "docker"
	}
	if to == 0 {
		to = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), to)
	defer cancel()
	c := exec.CommandContext(ctx, bin, args...)
	c.WaitDelay = time.Second
	var out bytes.Buffer
	c.Stdout, c.Stderr = &out, &out
	err := c.Run()
	return strings.TrimSpace(out.String()), err
}

func (d DockerFreezer) state(name string) (string, error) {
	out, err := d.run("inspect", "--type", "container", "--format", "{{.State.Running}} {{.State.Paused}}", name)
	if err != nil {
		if strings.Contains(out, "No such") {
			return "gone", nil
		}
		return "", fmt.Errorf("docker inspect %s: %v", name, err)
	}
	return out, nil
}

// Freeze refuses when the generation before is still running (it could write the same worktree),
// when this generation's container is not running, and when docker does not report it paused after.
func (d DockerFreezer) Freeze(sid string, gen int) error {
	if gen > 1 {
		prev := backend.Spec{Sid: sid, Gen: gen - 1}.Container()
		st, err := d.state(prev)
		if err != nil {
			return err
		}
		if st != "gone" && strings.HasPrefix(st, "true") {
			return fmt.Errorf("the previous generation's container %s is still running", prev)
		}
	}
	name := backend.Spec{Sid: sid, Gen: gen}.Container()
	st, err := d.state(name)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(st, "true") {
		return fmt.Errorf("container %s is not running (%s)", name, st)
	}
	if st != "true true" {
		if out, err := d.run("pause", name); err != nil {
			return fmt.Errorf("docker pause %s: %v: %s", name, err, out)
		}
	}
	if st, err = d.state(name); err != nil || st != "true true" {
		return fmt.Errorf("container %s is not frozen after docker pause (%q, %v)", name, st, err)
	}
	return nil
}

// Thaw unpauses; a container that is gone or not paused is fine. It retries: a fence must not stay
// frozen because docker was busy once.
func (d DockerFreezer) Thaw(sid string, gen int) error {
	name := backend.Spec{Sid: sid, Gen: gen}.Container()
	var last error
	for i := 0; i < 3; i++ {
		st, err := d.state(name)
		if err == nil && (st == "gone" || !strings.HasSuffix(st, "true")) {
			return nil
		}
		if out, err := d.run("unpause", name); err != nil {
			last = fmt.Errorf("docker unpause %s: %v: %s", name, err, out)
			time.Sleep(time.Duration(i+1) * 200 * time.Millisecond)
			continue
		}
		return nil
	}
	return last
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
	Timeout time.Duration // default 30s (root's freeze waits for the pause and verifies it)
}

func (h HelperFreezer) call(verb, sid string) error {
	if !start.ValidSid(sid) {
		return fmt.Errorf("%q is not a session id", sid)
	}
	to := h.Timeout
	if to == 0 {
		to = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), to)
	defer cancel()
	c := exec.CommandContext(ctx, start.SudoBin, "-n", start.RootBin, verb, "--", sid)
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
