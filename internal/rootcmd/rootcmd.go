// Package rootcmd is ccsbx-root: the one program tomas and the daemon may run as root through
// sudo (U0). It exists so that the fence can be started, stopped, cleaned up and attached to
// without any caller holding the docker group, and so that every one of those acts is checked by
// root-owned policy, not by the caller.
//
// The model: the caller is hostile. Verbs are fixed (run stop renew gc attach exec-token). A verb
// takes a session id, never a path, an image or a command: those come from the daemon's session
// record, which root re-validates (record.go, paths.go), and from root-owned config and pins.
// The environment is rebuilt; every binary is absolute and root-owned. The caller's identity is
// sudo's SUDO_UID, and a caller may act only on its own sessions (the service uid on all).
package rootcmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/landovsky/cc-sandbox/internal/backend"
	"github.com/landovsky/cc-sandbox/internal/cli"
	"github.com/landovsky/cc-sandbox/internal/k8s"
	"github.com/landovsky/cc-sandbox/internal/start"
	"github.com/landovsky/cc-sandbox/internal/token"
)

// Backend is what run, stop and gc need from docker. Production wraps backend.Runner; tests pass a
// fake, so the suite needs neither root nor docker.
type Backend interface {
	// Run runs one generation. stage makes the mounts docker will use (see run); it runs after the
	// directories exist and before docker is asked for anything.
	Run(s backend.Spec, files map[string][]byte, stage Stager, stdin io.Reader, stdout, stderr io.Writer) (int, error)
	Stop(s backend.Spec) error
	// Running says whether the generation's container (exact name) is running; read-only.
	Running(s backend.Spec) (bool, error)
	// Freeze pauses the generation's container (verified); Thaw unpauses it, idempotent.
	Freeze(s backend.Spec) error
	Thaw(s backend.Spec) error
	Frozen(s backend.Spec) (bool, error)
	Orphans(runDir, sessionsDir string) ([]backend.Orphan, error)
	Reap(runDir string, o []backend.Orphan) error
}

// Stager is backend.Runner.Stage: it returns the function that undoes the staging.
type Stager = func(s backend.Spec) (undo func(), err error)

// Mounter binds an open directory onto a root-owned mountpoint (nosuid, nodev, and read-only when
// asked) and takes it away again. The real one is in pin_linux.go; tests use a fake that records
// what it was handed, and mount_root_test.go is the root-only test of the real one.
type Mounter interface {
	Bind(src *os.File, target string, readonly bool) error
	Unmount(target string) error
}

// Deps is everything outside the policy: the OS facts and the programs. Production fills it with
// the real ones (Real); tests fill it with fakes.
type Deps struct {
	Euid       int
	Getenv     func(string) string // SUDO_UID and TERM only
	LookupUser func(name string) (uid, gid int, err error)
	// NewBackend builds the backend for a validated docker binary.
	NewBackend func(docker string, m Mounter) Backend
	// DropPrivs becomes uid:gid for good (and proves it cannot get root back); Exec replaces the process.
	DropPrivs func(uid, gid int) error
	Exec      func(path string, argv, env []string) error
	Chown     func(path string, uid, gid int) error
	Stdin     io.Reader
	// OpenDir opens a directory without following any symlink; Mounter stages it; HomeOf is a
	// user's passwd home (for the hidden-directory rule, independent of HOME).
	OpenDir func(path string) (*os.File, error)
	// SameMountNS reports whether this process is in the host's mount namespace (pid 1's). The
	// staging mounts and docker's own view of them only agree there.
	SameMountNS func() (bool, error)
	// Strip clears setuid/setgid bits a fence left in a worktree (backend.StripSetid).
	Strip   func(root *os.File, owner int, logf func(string, ...any)) (int, error)
	Mounter Mounter
	HomeOf  func(uid int) (string, error)
	// OwnerGid is a user's primary gid (the git verbs drop to the session's owner).
	OwnerGid func(uid int) (int, error)
	// LivePodUID reads the UID of a session's pod from the API server (called after the drop to the
	// launch user, who alone can read the launcher token).
	LivePodUID func(conn *k8s.ConnConfig, namespace, sid string, gen int) (string, error)
	// NewPod builds the pod API (REST + kubectl) and Mint the sidecar's secrets; both are used only
	// after the drop to the launch user, who holds the token, the kubeconfig and the signer socket.
	NewPod func(cfg *Config, kc *k8sCtx) (PodAPI, error)
	// Mint makes the sidecar's one payload: the session token and its generation key (made here), and the
	// relay token, which register(pub) obtains from the hub for that key's public half.
	Mint func(ctx context.Context, cfg *Config, c token.Claims, register func(pub string) (string, error)) ([]byte, error)
	// MintFwd makes a docker session's forwarder payload {"token","key"} (FD1): the generation key is made
	// here, in root, and the signer (asked as root, --allow-root) signs the claims with its cnf.
	MintFwd func(ctx context.Context, cfg *Config, c token.Claims) ([]byte, error)
	// RevokeToken has the signer sign a revoke for the doors and posts it to revoke_doors.
	RevokeToken func(ctx context.Context, cfg *Config, b token.RevokeBody) error
	Sleep       func(time.Duration)
	Now         func() time.Time
	// Hub is the HTTP client for the hub (no redirects, 10 s); Audit takes one line per relay mint and
	// revoke (never a token or secret). nil: production defaults.
	Hub   *http.Client
	Audit io.Writer
	// HubListeners reads who is LISTENing on a TCP port of this machine (/proc/net/tcp and tcp6).
	HubListeners func(port int) ([]TCPListener, error)
	// LocalAddrs are this host's interface addresses: the hub's address must be one of them.
	LocalAddrs func() ([]net.IP, error)
	// SelfPath is this binary's own path (re-executed as the launch user for a pod attach); AttachSession
	// runs a pod attach: the launch user's kubectl on a pty, the owner's terminal served by a credential-
	// less process through the terminal filter. It returns the session's exit status.
	SelfPath func() (string, error)
	// Spawn starts argv as the transient unit <unit> outside the caller's cgroup, replacing one of the
	// same name: freeze's thaw watchdog.
	Spawn         func(unit string, argv, env []string) error
	AttachSession func(AttachSpec) (int, error)
}

// App builds the command table for a loaded config.
func App(cfg *Config, d *Deps, getenv func(string) string) *cli.App {
	e := &env{cfg: cfg, d: d}
	return &cli.App{
		Name: "ccsbx-root", Summary: "the fixed-verb root door for the fence (U0): run stop renew gc attach exec-token pod-create pod-load pod-stop pod-status relay-mint worktree-check freeze thaw git-commit git-push git-pr",
		Version: "dev", Getenv: getenv, EnvPrefix: "CCSBX_ROOT_",
		Cmds: []*cli.Command{
			e.runCmd(), e.stopCmd(), e.gcCmd(), e.attachCmd(), e.statusCmd(), e.relayMintCmd(), e.worktreeCheckCmd(), e.attachExecCmd(), e.podCreateCmd(), e.podLoadCmd(), e.podStopCmd(), e.podStatusCmd(), e.freezeCmd(), e.thawCmd(),
			e.gitCmd("git-commit", "commit a frozen session's worktree as its owner (hooks off, host trailers)"),
			e.gitCmd("git-push", "push a session's own branch as its owner (never main/base/default, never forced)"),
			e.gitCmd("git-pr", "open a PR from a session's own branch as its owner"),
			e.notWired("renew", "renew the machine's credentials (needs the signer, U0b)"),
			e.notWired("exec-token", "mint an exec token for one session (needs the signer, U0b)"),
		},
	}
}

type env struct {
	cfg *Config
	d   *Deps
}

// who is the validated caller of a verb.
type who struct {
	uid        int // the caller (SUDO_UID, or 0 for a root login)
	service    int // the service user's uid
	serviceGid int // and gid (the outbox group)
}

func (w who) mayAct(rec *start.Record) bool {
	return w.uid == 0 || w.uid == w.service || w.uid == rec.Uid
}

// prelude checks everything every verb needs before it looks at an argument: the verb is switched
// on, the process is root, the caller is known, the service user exists.
func (e *env) prelude(verb string) (who, error) {
	if !e.cfg.Enabled(verb) {
		return who{}, refuse("verb %s is not enabled in the root config", verb)
	}
	if e.d.Euid != 0 {
		return who{}, refuse("must run as root (sudo -n /usr/local/sbin/ccsbx-root %s ...)", verb)
	}
	w := who{}
	if s := e.d.Getenv("SUDO_UID"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 || len(s) > 10 {
			return who{}, refuse("SUDO_UID %q is not a uid", s)
		}
		w.uid = n
	}
	uid, gid, err := e.d.LookupUser(e.cfg.ServiceUser)
	if err != nil {
		return who{}, refuse("service user %s: %v", e.cfg.ServiceUser, err)
	}
	w.service, w.serviceGid = uid, gid
	return w, nil
}

// session loads, validates and authorises one session record for the caller, and refuses a k8s
// session: run, stop, status and gc speak docker, and must not act on a pod's session.
func (e *env) session(w who, sid string) (*start.Record, error) {
	rec, err := e.sessionAny(w, sid)
	if err != nil {
		return nil, err
	}
	if rec.Backend == "k8s" {
		return nil, refuse("session %s runs as a pod; this verb handles docker sessions only", sid)
	}
	return rec, nil
}

// sessionAny is session without the backend rule (attach handles both).
func (e *env) sessionAny(w who, sid string) (*start.Record, error) {
	// one text for "there is no such session" and "it is not yours": the caller learns nothing
	// about another owner's sessions from the difference
	notYours := refuse("no such session %q (or it is not yours)", sid)
	rec, err := loadRecord(e.cfg.StateDir, sid, w.service, e.cfg.TrustedUID)
	if err == errNoRecord {
		return nil, notYours
	}
	if err != nil {
		return nil, refuse("%v", err)
	}
	if !w.mayAct(rec) {
		return nil, notYours
	}
	if rec.Uid < e.cfg.MinUID || rec.Uid == w.service {
		return nil, refuse("session %s belongs to uid %d, which is not a login user (min_uid %d, not the service user)", sid, rec.Uid, e.cfg.MinUID)
	}
	// a pod session is placed on the pod machine (future-two), launched from this one
	wantMachine := e.cfg.Machine
	if rec.Backend == "k8s" {
		wantMachine = e.cfg.K8sMachine
	}
	if rec.Spec.Machine != wantMachine {
		return nil, refuse("session %s is for machine %q, this is %q", sid, rec.Spec.Machine, wantMachine)
	}
	return rec, nil
}

// fail turns an error into an exit code and a message.
func fail(stderr io.Writer, verb string, err error) int {
	var ce *codeError
	if errors.As(err, &ce) {
		fmt.Fprintf(stderr, "ccsbx-root %s: %s\n", verb, ce.msg)
		return ce.code
	}
	if r, ok := err.(*Refusal); ok {
		fmt.Fprintf(stderr, "ccsbx-root %s: refused: %s\n", verb, r.Msg)
		return cli.ExitRefused
	}
	fmt.Fprintf(stderr, "ccsbx-root %s: %v\n", verb, err)
	return cli.ExitFail
}

// oneSid checks the positional arguments are exactly one session id.
func oneSid(verb string, args []string, stderr io.Writer) (string, bool) {
	if len(args) != 1 {
		fmt.Fprintf(stderr, "usage: ccsbx-root %s <sid>   (nothing else is accepted)\n", verb)
		return "", false
	}
	if !start.ValidSid(args[0]) || strings.ContainsRune(args[0], 0) {
		fmt.Fprintf(stderr, "ccsbx-root %s: %q is not a session id\n", verb, args[0])
		return "", false
	}
	return args[0], true
}

// Real returns the production Deps. getenv answers only for the few variables main kept
// (SUDO_UID, TERM), because main clears the rest of the environment.
func Real(getenv func(string) string) *Deps {
	return &Deps{
		Euid: os.Geteuid(), Getenv: getenv, LookupUser: lookupUser,
		NewBackend: func(docker string, m Mounter) Backend { return &dockerBackend{docker: docker, mounter: m} },
		DropPrivs:  dropPrivs, Exec: syscall.Exec, Stdin: os.Stdin,
		OpenDir: OpenDir, Mounter: RealMounter(), HomeOf: homeOf, Strip: backend.StripSetid, SameMountNS: sameMountNS, LivePodUID: livePodUID, NewPod: realPod, Mint: realMint, MintFwd: realMintFwd, RevokeToken: realRevokeToken, Sleep: time.Sleep, Now: time.Now, HubListeners: procListeners, LocalAddrs: localAddrs, SelfPath: selfPath, Spawn: spawnWatchdog, OwnerGid: ownerGid, AttachSession: realAttachSession,
	}
}

func homeOf(uid int) (string, error) {
	u, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		return "", err
	}
	return u.HomeDir, nil
}

func ownerGid(uid int) (int, error) {
	u, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		return 0, err
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil || gid <= 0 {
		return 0, fmt.Errorf("uid %d has gid %q", uid, u.Gid)
	}
	return gid, nil
}

func lookupUser(name string) (int, int, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, 0, err
	}
	uid, err1 := strconv.Atoi(u.Uid)
	gid, err2 := strconv.Atoi(u.Gid)
	if err1 != nil || err2 != nil || uid <= 0 {
		return 0, 0, fmt.Errorf("user %s has uid %q gid %q", name, u.Uid, u.Gid)
	}
	return uid, gid, nil
}

// sameMountNS compares this process's mount namespace with pid 1's.
func sameMountNS() (bool, error) { return sameNS("/proc/self/ns/mnt", "/proc/1/ns/mnt") }

func sameNS(a, b string) (bool, error) {
	la, err := os.Readlink(a)
	if err != nil {
		return false, err
	}
	lb, err := os.Readlink(b)
	if err != nil {
		return false, err
	}
	return la == lb, nil
}

func selfPath() (string, error) {
	p, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(p)
}

// localAddrs are the addresses of the interfaces that are UP: net.InterfaceAddrs also lists an address on an
// interface that is down, where nothing can be listening and the address is not this host's to be reached on.
func localAddrs() ([]net.IP, error) {
	return upAddrs(net.Interfaces, func(i *net.Interface) ([]net.Addr, error) { return i.Addrs() })
}

func upAddrs(list func() ([]net.Interface, error), addrsOf func(*net.Interface) ([]net.Addr, error)) ([]net.IP, error) {
	ifs, err := list()
	if err != nil {
		return nil, err
	}
	var out []net.IP
	for i := range ifs {
		if ifs[i].Flags&net.FlagUp == 0 {
			continue
		}
		as, err := addrsOf(&ifs[i])
		if err != nil {
			return nil, err
		}
		for _, a := range as {
			if n, ok := a.(*net.IPNet); ok {
				out = append(out, n.IP)
			}
		}
	}
	return out, nil
}

// spawnWatchdog runs argv as the transient systemd unit <unit>.service (systemd-run): outside the
// caller's cgroup, so stopping or restarting ccsbx-hostd.service does not kill it, and one per name, so
// a newer freeze of the same session replaces the older watchdog instead of piling up sleeping root
// processes. Not being able to start it is an error (freeze then does not pause).
func spawnWatchdog(unit string, argv, env []string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	base := []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8"}
	stop := exec.CommandContext(ctx, "/usr/bin/systemctl", "stop", unit+".service")
	stop.Env = base
	stop.Run() // none running is fine
	reset := exec.CommandContext(ctx, "/usr/bin/systemctl", "reset-failed", unit+".service")
	reset.Env = base
	reset.Run()
	args := []string{"--unit=" + unit, "--collect", "--quiet", "--no-block", "--property=Type=exec"}
	for _, e := range env {
		args = append(args, "--setenv="+e)
	}
	args = append(append(args, "--"), argv...)
	c := exec.CommandContext(ctx, "/usr/bin/systemd-run", args...)
	c.Env, c.Dir = base, "/"
	if out, err := c.CombinedOutput(); err != nil {
		return fmt.Errorf("systemd-run: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
