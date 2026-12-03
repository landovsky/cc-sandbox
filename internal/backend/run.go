// run.go runs a Spec through docker and returns the container's exit code. It exists so the
// backend has one place that shells out, which the tests can replace with a fake docker.

package backend

import (
	"context"
	"fmt"
	"io"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

// Runner runs a generation: prepare dirs, create the internal network, run the container in the
// foreground, and always clean up the container and network it created ("/exit leaves no
// container"). Docker is called as the current user (direct mode).
type Runner struct {
	Docker string // docker binary, default "docker"
	// SessionsDir is where session records live when that is not <stateDir>/sessions (gc only).
	SessionsDir string
	// Stage, when set, runs after the directories exist and before anything is mounted: it makes
	// the host paths docker will mount (Spec.MountWorkdir, MountGitDir) and returns what undoes it.
	Stage func(s Spec) (undo func(), err error)
	// Unstage undoes a staging left behind by a run that died; Stop and Reap call it.
	Unstage func(s Spec)
	Stdin   io.Reader
	Stdout  io.Writer
	Stderr  io.Writer
	// Files written into the generation before the container starts (relative to GenDir).
	Files map[string][]byte
}

func (r *Runner) docker() string {
	if r.Docker != "" {
		return r.Docker
	}
	return "docker"
}

// Run returns the container's exit code (or -1 with an error if it never ran).
func (r *Runner) Run(s Spec) (int, error) {
	if err := s.Prepare(); err != nil {
		return -1, err
	}
	if err := s.writePID(); err != nil {
		return -1, err
	}
	// the directories exist (Prepare made them); each file is created new, never through a link
	for name, b := range r.Files {
		if err := writeGenFile(s.GenDir(), name, b); err != nil {
			return -1, err
		}
	}
	defer s.Close()
	if r.Stage != nil {
		undo, err := r.Stage(s)
		if err != nil {
			return -1, fmt.Errorf("stage mounts: %w", err)
		}
		defer undo()
	}

	// Fail closed: if the home can't be swept, the generation doesn't start.
	var swept []string
	if s.NotEvid {
		out, err := exec.Command(r.docker(), s.SweepArgs()...).CombinedOutput()
		if err != nil {
			return -1, fmt.Errorf("sweep home: %v: %s", err, out)
		}
		swept = moved(string(out))
	} else {
		var err error
		if swept, err = s.sweepHomeGo(); err != nil {
			return -1, fmt.Errorf("sweep home: %w", err)
		}
	}
	if len(swept) > 0 && r.Stderr != nil {
		fmt.Fprintf(r.Stderr, "ccsbx run: moved %d steering file(s) out of the home to %s: %s\n", len(swept), s.QuarantineDir(), strings.Join(swept, " "))
	}

	// Signals are caught from here on, before anything holds a token: a SIGTERM while fwd starts must run the
	// cleanup, not leave a forwarder with a live token behind.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	if s.Fwd != nil { // the shared doors network first: a fence network docker picked must not take its subnet
		if err := s.Fwd.Check(); err != nil {
			return -1, fmt.Errorf("forwarder: %w", err)
		}
		if err := r.ensureDoorsNet(s.Fwd); err != nil {
			return -1, fmt.Errorf("forwarder: %w", err)
		}
	}
	if out, err := exec.Command(r.docker(), s.NetworkArgs()...).CombinedOutput(); err != nil {
		return -1, fmt.Errorf("docker network create: %v: %s", err, out)
	}
	// Cleanup is by the exact names derived from sid and gen, nothing else is ever touched.
	var stopFwd func()
	cleanup := func() {
		_ = exec.Command(r.docker(), "rm", "-f", s.Container()).Run()
		if stopFwd != nil {
			stopFwd() // the token dies with its container
		}
		_ = exec.Command(r.docker(), "network", "rm", s.Network()).Run()
	}
	defer cleanup()
	if s.Fwd != nil {
		ip, stopF, err := r.startFwd(ctx, s)
		if err != nil {
			return -1, fmt.Errorf("forwarder: %w", err)
		}
		stopFwd, s.FwdIP = stopF, ip
	}
	c := exec.CommandContext(ctx, r.docker(), s.RunArgs()...)
	c.Stdin, c.Stdout, c.Stderr = r.Stdin, r.Stdout, r.Stderr
	err := c.Run()
	if ee, ok := err.(*exec.ExitError); ok {
		return ee.ExitCode(), nil
	}
	if err != nil {
		return -1, err
	}
	return 0, nil
}

// Stop removes one generation's container, forwarder and network by the exact names derived from its sid and
// gen, and nothing else. A missing container or network is not an error: stop is idempotent.
func (r *Runner) Stop(s Spec) error {
	if r.Unstage != nil {
		defer r.Unstage(s)
	}
	var errs []string
	for _, a := range [][]string{{"rm", "-f", s.Container()}, {"rm", "-f", s.FwdContainer()}, {"network", "rm", s.Network()}} {
		if out, err := exec.Command(r.docker(), a...).CombinedOutput(); err != nil && !strings.Contains(string(out), "No such") {
			errs = append(errs, fmt.Sprintf("docker %s: %v: %s", a[0], err, strings.TrimSpace(string(out))))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}

// Running asks docker whether this generation's container (the exact name derived from sid and
// gen) is running. A container that does not exist is not running; any other failure is an error,
// never "not running".
func (r *Runner) Running(s Spec) (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, r.docker(), "inspect", "--type", "container", "--format", "{{.State.Running}}", s.Container())
	c.WaitDelay = time.Second // do not wait for a child that keeps the pipe open past the kill
	out, err := c.CombinedOutput()
	o := strings.TrimSpace(string(out))
	if err != nil {
		if strings.Contains(o, "No such object") || strings.Contains(o, "No such container") {
			return false, nil
		}
		return false, fmt.Errorf("docker inspect %s: %v: %s", s.Container(), err, o)
	}
	switch o {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	return false, fmt.Errorf("docker inspect %s: unexpected answer %q", s.Container(), o)
}
