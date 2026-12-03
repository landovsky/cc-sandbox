// freeze.go pauses and unpauses one generation's container (the cgroup freezer: every fence process
// stops), for a host commit that must not race a live fence (gitroute.Commit's precondition). Direct
// mode calls it from hostd (gitship.DockerFreezer), helper mode from ccsbx-root's freeze/thaw verbs.
// Names are derived from sid and gen only, as everywhere in this package.
package backend

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

func (r *Runner) dockerOut(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, r.docker(), args...)
	c.WaitDelay = time.Second
	var out bytes.Buffer
	c.Stdout, c.Stderr = &out, &out
	err := c.Run()
	return strings.TrimSpace(out.String()), err
}

// state is "gone", or "<running> <paused>" as docker reports them ("true false").
func (r *Runner) state(name string) (string, error) {
	out, err := r.dockerOut("inspect", "--type", "container", "--format", "{{.State.Running}} {{.State.Paused}}", name)
	if err != nil {
		if strings.Contains(out, "No such") {
			return "gone", nil
		}
		return "", fmt.Errorf("docker inspect %s: %v", name, err)
	}
	return out, nil
}

// Freeze pauses s's container and returns only once docker reports it paused. It refuses when the
// generation before is still running (it could write the same worktree) and when s's container is
// not running.
func (r *Runner) Freeze(s Spec) error {
	if s.Gen > 1 {
		prev := Spec{Sid: s.Sid, Gen: s.Gen - 1}.Container()
		st, err := r.state(prev)
		if err != nil {
			return err
		}
		if strings.HasPrefix(st, "true") {
			return fmt.Errorf("the previous generation's container %s is still running", prev)
		}
	}
	name := s.Container()
	st, err := r.state(name)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(st, "true") {
		return fmt.Errorf("container %s is not running (%s)", name, st)
	}
	if st != "true true" {
		if out, err := r.dockerOut("pause", name); err != nil {
			return fmt.Errorf("docker pause %s: %v: %s", name, err, out)
		}
	}
	if st, err = r.state(name); err != nil || st != "true true" {
		return fmt.Errorf("container %s is not frozen after docker pause (%q, %v)", name, st, err)
	}
	return nil
}

// Frozen says whether s's container is running and paused (read-only).
func (r *Runner) Frozen(s Spec) (bool, error) {
	st, err := r.state(s.Container())
	return st == "true true", err
}

// Thaw unpauses s's container; one that is gone or not paused is fine. It retries: a fence must not
// stay frozen because docker was busy once.
func (r *Runner) Thaw(s Spec) error {
	name := s.Container()
	var last error
	for i := 0; i < 3; i++ {
		st, err := r.state(name)
		if err == nil && (st == "gone" || !strings.HasSuffix(st, "true")) {
			return nil
		}
		if out, err := r.dockerOut("unpause", name); err != nil {
			last = fmt.Errorf("docker unpause %s: %v: %s", name, err, out)
			time.Sleep(time.Duration(i+1) * 200 * time.Millisecond)
			continue
		}
		return nil
	}
	return last
}
