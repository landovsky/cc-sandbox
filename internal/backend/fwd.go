// fwd.go starts the per-generation forwarder of a docker fence (FD1). It exists because the fence's
// network is --internal with no host address on it: the only way out is a container that is on both
// the fence's network and the shared doors network, holds the session token and its generation key,
// and adds them to every door call (docs/architecture.md §2.2).
//
// Topology, per generation:
//
//	fence ──(ccsbx-net-<sid>-g<gen>, --internal, no host address)── fwd ──(ccsbx-doors, --internal)── doors
//
// The fence resolves "fwd" through --add-host (it has no resolver). fwd binds only its address on the
// fence's network (--listen-subnet), so other sessions' forwarders on the doors network never reach it.
// The doors network is --internal too (no NAT, no internet); a door is either a host service listening
// on its gateway address or a container on it, and its URL comes only from root's config. No fence is
// ever attached to the doors network.
//
// The token and key go to fwd on its stdin (docker start -ai), never in argv, env, a file or a label.
package backend

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// FwdUID is the uid and gid the forwarder runs as: the sidecar image's own (image-side), not the fence's.
const FwdUID = 10002

// Forwarder ports inside the fwd container, as the fence addresses them (http://fwd:8080/model, http://fwd:8081).
const (
	FwdPort    = 8080
	FwdWebPort = 8081
)

// Fwd is the forwarder of one generation. Spec.Fwd nil means none (a fence with no way out).
type Fwd struct {
	Image       string   // pinned digest of the image that has `ccsbx fwd` (the sidecar image)
	Doors       []string // NAME=URL, from root's config only
	DoorsNet    string   // the shared doors network, e.g. ccsbx-doors
	DoorsSubnet string   // its subnet (the network is created with it if missing, and must have it if present)
	Web         bool     // start the web route (HTTPS_PROXY): needs an egress door
	Secrets     []byte   // {"token","key"}: written to fwd's stdin, never anywhere else
	// Ready is how long to wait for fwd to say it is serving (default 20 s).
	Ready time.Duration
}

var doorsNetRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

// FwdContainer is the forwarder's container name, derived like the fence's so gc can find it exactly.
func (s Spec) FwdContainer() string { return fmt.Sprintf("ccsbx-fwd-%s-g%d", s.Sid, s.Gen) }

// Check refuses a forwarder configuration that could not be what it says.
func (f *Fwd) Check() error {
	if !strings.Contains(f.Image, "@sha256:") {
		return fmt.Errorf("fwd image %q is not pinned by digest", f.Image)
	}
	if len(f.Doors) == 0 {
		return fmt.Errorf("fwd has no doors")
	}
	egress := false
	for _, d := range f.Doors {
		name, u, ok := strings.Cut(d, "=")
		if !ok || name == "" || !(strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://")) || strings.ContainsAny(d, " \t\n") {
			return fmt.Errorf("fwd door %q is not NAME=http(s)://…", d)
		}
		egress = egress || name == "egress"
	}
	if f.Web && !egress {
		return fmt.Errorf("the fwd web route needs an egress door")
	}
	if !doorsNetRe.MatchString(f.DoorsNet) {
		return fmt.Errorf("doors network name %q is not a plain name", f.DoorsNet)
	}
	if _, n, err := net.ParseCIDR(f.DoorsSubnet); err != nil || n.String() != f.DoorsSubnet || n.IP.To4() == nil {
		return fmt.Errorf("doors subnet %q is not an IPv4 CIDR in canonical form", f.DoorsSubnet)
	}
	if len(f.Secrets) == 0 {
		return fmt.Errorf("fwd has no secrets")
	}
	return nil
}

// DoorsNetArgs creates the shared doors network: --internal (no route out), a fixed subnet so a
// host-service door can listen on its gateway address. Unlike a fence network the host keeps its
// address on it: that address is where host-service doors are.
func (f *Fwd) DoorsNetArgs() []string {
	return []string{"network", "create", "--internal", "--subnet", f.DoorsSubnet, "--label", "ccsbx.doors=1", f.DoorsNet}
}

// FwdCreateArgs is the fixed `docker create` argv of the forwarder. fenceSubnet is the subnet of the
// generation's network: fwd listens only on its own address in it. The container starts on the doors
// network so the door names resolve before fwd pins them; the fence network is connected before start.
func (s Spec) FwdCreateArgs(fenceSubnet string) []string {
	f := s.Fwd
	a := []string{"create", "-i",
		"--name", s.FwdContainer(),
		"--label", "ccsbx.sid=" + s.Sid, "--label", "ccsbx.gen=" + strconv.Itoa(s.Gen), "--label", "ccsbx.role=fwd",
		"--user", fmt.Sprintf("%d:%d", FwdUID, FwdUID),
		"--read-only",
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--pids-limit", "64",
		"--memory", "256m", "--memory-swap", "256m",
		"--network", f.DoorsNet,
		// fwd is on two networks: it must relay HTTP, never route packets between them, whatever the host's default
		"--sysctl", "net.ipv4.ip_forward=0", "--sysctl", "net.ipv6.conf.all.disable_ipv6=1",
		"--entrypoint", "/usr/local/bin/ccsbx",
	}
	if s.Seccomp != "" {
		a = append(a, "--security-opt", "seccomp="+s.Seccomp)
	}
	a = append(a, f.Image, "fwd", "--listen", ":"+strconv.Itoa(FwdPort), "--listen-subnet", fenceSubnet)
	if f.Web {
		a = append(a, "--connect-listen", ":"+strconv.Itoa(FwdWebPort))
	}
	for _, d := range f.Doors {
		a = append(a, "--door", d)
	}
	return a
}

// ensureDoorsNet makes the doors network, or checks the one there is: it must be --internal and have
// the configured subnet, or a network someone else made (with a route out) would carry the token.
func (r *Runner) ensureDoorsNet(f *Fwd) error {
	check := func() (bool, error) {
		out, err := exec.Command(r.docker(), "network", "inspect", "--format", `{{.Internal}} {{range .IPAM.Config}}{{.Subnet}} {{end}}`, f.DoorsNet).CombinedOutput()
		if err != nil {
			if strings.Contains(string(out), "No such network") || strings.Contains(string(out), "not found") {
				return false, nil
			}
			return false, fmt.Errorf("docker network inspect %s: %v: %s", f.DoorsNet, err, strings.TrimSpace(string(out)))
		}
		fs := strings.Fields(string(out))
		if len(fs) != 2 || fs[0] != "true" || fs[1] != f.DoorsSubnet {
			return false, fmt.Errorf("doors network %s is not --internal with subnet %s (it has %q): remove it and run again", f.DoorsNet, f.DoorsSubnet, strings.TrimSpace(string(out)))
		}
		return true, nil
	}
	ok, err := check()
	if err != nil || ok {
		return err
	}
	if out, err := exec.Command(r.docker(), f.DoorsNetArgs()...).CombinedOutput(); err != nil {
		if !strings.Contains(string(out), "already exists") { // a parallel run made it: check what it made
			return fmt.Errorf("docker network create %s: %v: %s", f.DoorsNet, err, strings.TrimSpace(string(out)))
		}
	}
	if ok, err = check(); err == nil && !ok {
		err = fmt.Errorf("doors network %s is missing after create", f.DoorsNet)
	}
	return err
}

// subnetOf reads the IPv4 subnet docker gave a generation's network.
func (r *Runner) subnetOf(network string) (string, error) {
	out, err := exec.Command(r.docker(), "network", "inspect", "--format", `{{range .IPAM.Config}}{{.Subnet}} {{end}}`, network).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("docker network inspect %s: %v: %s", network, err, strings.TrimSpace(string(out)))
	}
	for _, c := range strings.Fields(string(out)) {
		if _, n, err := net.ParseCIDR(c); err == nil && n.IP.To4() != nil {
			return n.String(), nil
		}
	}
	return "", fmt.Errorf("network %s has no IPv4 subnet (%q)", network, strings.TrimSpace(string(out)))
}

// startFwd creates, connects and starts the forwarder, hands it the secrets on stdin and waits until it
// says it is serving. It returns fwd's address on the fence network (for --add-host) and the function
// that stops it. On any error the container is already removed.
func (r *Runner) startFwd(runCtx context.Context, s Spec) (ip string, stop func(), err error) {
	f := s.Fwd
	if err := f.Check(); err != nil {
		return "", nil, err
	}
	// a forwarder that could not be removed keeps a live token: say so, loudly, every time
	rm := func() {
		if out, err := exec.Command(r.docker(), "rm", "-f", s.FwdContainer()).CombinedOutput(); err != nil && !strings.Contains(string(out), "No such") && r.Stderr != nil {
			fmt.Fprintf(r.Stderr, "ccsbx run: the forwarder %s was NOT removed (it holds a live token): %v: %s — run ccsbx-root stop or gc\n", s.FwdContainer(), err, strings.TrimSpace(string(out)))
		}
	}
	subnet, err := r.subnetOf(s.Network())
	if err != nil {
		return "", nil, err
	}
	if out, err := exec.Command(r.docker(), s.FwdCreateArgs(subnet)...).CombinedOutput(); err != nil {
		rm()
		return "", nil, fmt.Errorf("docker create fwd: %v: %s", err, strings.TrimSpace(string(out)))
	}
	if out, err := exec.Command(r.docker(), "network", "connect", s.Network(), s.FwdContainer()).CombinedOutput(); err != nil {
		rm()
		return "", nil, fmt.Errorf("docker network connect fwd: %v: %s", err, strings.TrimSpace(string(out)))
	}
	ctx, cancel := context.WithCancel(context.Background())
	c := exec.CommandContext(ctx, r.docker(), "start", "-a", "-i", s.FwdContainer())
	c.WaitDelay = 2 * time.Second // a child that keeps fwd's output open must not hold up the cleanup
	stdin, err := c.StdinPipe()
	if err != nil {
		cancel()
		rm()
		return "", nil, err
	}
	pr, pw := io.Pipe()
	c.Stdout, c.Stderr = pw, pw
	if err := c.Start(); err != nil {
		cancel()
		rm()
		return "", nil, fmt.Errorf("docker start fwd: %v", err)
	}
	exited := make(chan struct{})
	go func() { c.Wait(); pw.Close(); close(exited) }()
	stop = func() {
		rm()
		cancel()
		<-exited
	}
	_, werr := stdin.Write(f.Secrets)
	stdin.Close()
	if werr != nil {
		stop()
		return "", nil, fmt.Errorf("fwd secrets: %v", werr)
	}
	// Wait for "fwd: serving"; whatever fwd says before that is the reason it did not start. Afterwards
	// its lines (deny lines, never the token) go to the run's stderr.
	ready := make(chan error, 1)
	go func() {
		sc := bufio.NewScanner(pr)
		sc.Buffer(make([]byte, 64<<10), 4<<20) // fwd truncates its own lines; this is the second belt
		var said []string
		served := false
		for sc.Scan() {
			ln := sc.Text()
			if !served {
				if strings.HasPrefix(ln, "fwd: serving") {
					served = true
					ready <- nil
					continue
				}
				if len(said) < 10 {
					said = append(said, ln)
				}
				continue
			}
			if r.Stderr != nil {
				fmt.Fprintln(r.Stderr, ln)
			}
		}
		if !served {
			ready <- fmt.Errorf("fwd exited before serving: %s", strings.Join(said, " | "))
		} else if err := sc.Err(); err != nil && r.Stderr != nil {
			fmt.Fprintf(r.Stderr, "ccsbx run: fwd's log is no longer relayed: %v\n", err)
		}
		io.Copy(io.Discard, pr)
	}()
	wait := f.Ready
	if wait <= 0 {
		wait = 20 * time.Second
	}
	select {
	case err = <-ready:
	case <-runCtx.Done():
		err = fmt.Errorf("interrupted while fwd was starting")
	case <-time.After(wait):
		err = fmt.Errorf("fwd did not start serving within %s", wait)
	}
	if err != nil {
		stop()
		return "", nil, err
	}
	out, err := exec.Command(r.docker(), "inspect", "--type", "container", "--format",
		fmt.Sprintf(`{{(index .NetworkSettings.Networks %q).IPAddress}}`, s.Network()), s.FwdContainer()).CombinedOutput()
	ip = strings.TrimSpace(string(out))
	if err != nil || net.ParseIP(ip) == nil || net.ParseIP(ip).To4() == nil {
		stop()
		return "", nil, fmt.Errorf("fwd has no address on %s: %v %q", s.Network(), err, ip)
	}
	return ip, stop, nil
}
