// main.go is `ccsbx mcp`: serve, ls and add. It exists so the endpoint runs as a host service on hp
// under its own uid (the doors' pattern, decision 2bv6) with every tunable reachable by a flag or a
// CCSBX_MCP_* variable, and so the registry is read and written by the same code that serves it.

package mcp

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/landovsky/cc-sandbox/internal/door"
	"github.com/landovsky/cc-sandbox/internal/machines"
	"github.com/landovsky/cc-sandbox/profiles"
)

// Usage is the `ccsbx mcp` help text.
const Usage = `ccsbx mcp — the MCP endpoint: one address for every MCP server, a policy check on every tools/call
(docs/mcp-layer-path.md, docs/mcp-endpoint.md)

Usage:
  ccsbx mcp serve [--listen-local 127.0.0.1:PORT] [--listen IP:PORT (--keyring F | --machines-dir D)] [flags]
  ccsbx mcp ls  [--registry DIR]
  ccsbx mcp add NAME --url URL [--key-file FILE --header NAME [--key-prefix P]] [--registry DIR] [--force]
  ccsbx mcp add NAME [--key-file FILE --key-env VAR] [--registry DIR] [--force] -- /abs/cmd ARG...
  ccsbx mcp wrap NAME --allow-uid UID [flags]
  ccsbx mcp <subcommand> --help

serve: a streamable-HTTP reverse proxy at /mcp/<name> for each registered server. Browsers are refused
(an Origin header, or a Host that is not loopback: 403). A POST must be Content-Type application/json,
UTF-8 (any other charset: 415). A POST body must be
one JSON-RPC message with no duplicate key (a batch or an ambiguous body is refused, 400). Only
tools/call, the list/initialize/ping methods and notifications go upstream; any other method is
refused. Every tools/call is first sent to the decider; anything but an explicit allow becomes a
JSON-RPC error (-32001 "denied by policy: <reason>") and nothing goes upstream. The body is never
changed. A url server with a key gets it in its header, read from the key file on every request (a
file that isn't 0600 and owned by this uid: 503, nothing sent). Upstream 401/403 become 502 (no auth
challenge reaches the agent). Each call logs a "decision" line (it must be written, or the call is
refused) and a "done" line: request_id, principal,
uid, server, tool, result (ok, tool-error, rpc-error, unknown, cut, upstream-*), bytes_out, bytes_in,
ms. Argument and result values are never logged.

Callers on --listen-local are the unfenced hp agents: one principal, "hp-host" (D4); the log records
the caller's uid from /proc/net/tcp. Callers on --listen are fenced sessions through their forwarder
(fwd routes /mcp/<name> here as /<name>): each request needs the session pass and its proof (aud
ccsbx-mcp, the doors' check), the principal is the pass's sid/gen/profile, the server must be in that
profile's "mcp" list (profiles built into this binary; else 403), and an open request is cut once its
generation is revoked or superseded (--recheck; POST /_ccsbx/revoke on --owner-listen).

Flags: (serve; each also CCSBX_MCP_<NAME>, e.g. CCSBX_MCP_LISTEN_LOCAL; not --dev-allow-all)
  --listen-local IP:PORT  loopback listener for unfenced hp callers (an IP literal)
  --listen IP:PORT        fenced listener (the ccsbx-doors gateway IP, port 8083; not a wildcard)
                          (at least one of --listen-local and --listen)
  --keyring FILE          --listen: public keys that may sign passes             (default $CCSBX_KEYRING)
  --machines-dir DIR      --listen: the trusted-key list instead, re-read every --machines-poll
  --machines-poll D       (default 15s)
  --machines-max-stale D  trust no key once the last good read is this old      (default 45s)
  --aud NAME              the audience a pass must list                        (default ccsbx-mcp)
  --state FILE            max_gen and revocations; refuses to start if it can't keep them
                          (default $XDG_STATE_HOME/ccsbx/<aud>-<port>.json)
  --owner-listen ADDR     loopback host:port for hostd's POST /_ccsbx/revoke (installer: 127.0.0.1:8093)
  --recheck D             how often an open session request re-checks its generation  (default 5s)
  --local-uids LIST       only these uids may use --listen-local, comma-separated; a caller whose uid
                          can't be read is then refused                       (default: any uid)
  --registry DIR          the registry, <DIR>/<name>.json                     (default /etc/ccsbx/mcp)
  --policy-socket PATH    the policy server's unix socket (POST /v1/decide, /v1/report). Unset: every
                          tools/call is DENIED (reason no_policy_server)     (default: unset, deny all)
  --policy-timeout D      a decide slower than this is a deny (policy_unavailable)       (default 2s)
  --dev-allow-all         allow every tools/call without asking anyone. Development only: flag only
                          (no env var), refused with --policy-socket, logs "decider":"dev-allow-all"
  --upstream-timeout D    wait for an upstream's reply headers                           (default 5m)
  --log FILE              append the JSON lines here too (0600; group/other-readable refused); lines
                          always go to stderr                                 (default: stderr only)

ls: one line per registry file: NAME, SHAPE, TARGET, or NAME invalid: WHY. Never prints a key.
  --registry DIR          (default /etc/ccsbx/mcp, or CCSBX_MCP_REGISTRY)

  --wrap-run-dir DIR       run servers are reached on DIR/ccsbx-mcp-wrap-<name>/mcp.sock   (default /run)

add: write <DIR>/NAME.json (0644, atomically). Refuses to replace an existing file without --force.
  --url URL               a url server: https://..., or http:// to a loopback IP literal
  -- CMD ARG...           a run server (stdio, shape B): CMD an absolute path; give --url or this
  --key-file FILE         run servers: the key file the wrapper reads (0600, owned by its uid).
                          url servers: the key file the endpoint reads on every request (0600, owned
                          by the endpoint's uid, ccsbx-mcp) and sends in --header (shape A)
  --header NAME           url servers: the header that carries the key, e.g. Authorization or
                          X-Api-Key (not Host, Accept*, Content-*, Mcp-*, Proxy-*, X-Ccsbx-*,
                          Sec-*, If-*, Cookie, Origin, Range, Expect, hop-by-hop). https only
  --key-prefix P          url servers: text before the key, e.g. "Bearer " (printable ASCII, <= 32)
  --key-env VAR           run servers: the env var the child gets the key in (not PATH, HOME, LANG,
                          LD_*, LC_*, NODE_*, NPM_CONFIG_*, PYTHON*, PERL*, RUBY*, GIT_*, ...)
  --registry DIR          (default /etc/ccsbx/mcp, or CCSBX_MCP_REGISTRY)
  --force                 replace an existing entry

wrap: run server NAME as a stdio child under this process's uid (on hp: ccsbx-mcp-wrap@NAME.service,
User=ccsbx-mcp-NAME) and serve it as streamable HTTP (POST /mcp) on a unix socket that answers only
--allow-uid (SO_PEERCRED), so the only way to the server is through the endpoint's policy check. The
key file is read once at start (0600, owned by this uid) and given to the child as $KEY_ENV; the child
gets no other variable of ours (PATH, HOME, LANG=C.UTF-8 only). One child serves every caller: ids are
renumbered, the first initialize is kept and replayed (to later callers and to a restarted child),
callers' notifications are dropped (a cancel would reach another caller's call), requests from the
child are refused, a child that exits is restarted with backoff (1 s .. 30 s) and its pending calls
get an error.
  --allow-uid LIST        uids that may connect (the endpoint's; comma-separated)         (required)
  --registry DIR          (default /etc/ccsbx/mcp)
  --socket PATH           (default /run/ccsbx-mcp-wrap-NAME/mcp.sock, the unit's RuntimeDirectory)
  --path P                the child's PATH                          (default /usr/local/bin:/usr/bin:/bin)
  --home DIR              the child's HOME              (default $STATE_DIRECTORY, else /nonexistent)
  --call-timeout D        a call the child doesn't answer in time is an error              (default 5m)
  (each also CCSBX_MCP_WRAP_<NAME>, e.g. CCSBX_MCP_WRAP_ALLOW_UID)

Recipes:
  try it locally:   ccsbx mcp add demo --url http://127.0.0.1:9000/mcp --registry /tmp/reg
                    ccsbx mcp serve --listen-local 127.0.0.1:8095 --registry /tmp/reg --dev-allow-all
                    claude mcp add --transport http demo http://127.0.0.1:8095/mcp/demo
  what's registered: ccsbx mcp ls
  who called what:   journalctl -u ccsbx-mcp | grep '"event":"done"'
  what was denied:   journalctl -u ccsbx-mcp | grep '"result":"denied"'
  a vendor with a key: ccsbx mcp add vend --url https://mcp.vendor.example/mcp --key-file /etc/ccsbx/mcp/vend.key --header Authorization --key-prefix "Bearer "
                    install -o ccsbx-mcp -g ccsbx-mcp -m 0600 /dev/stdin /etc/ccsbx/mcp/vend.key   (type it, ^D)
  wrap a stdio server: ccsbx mcp add k8s-ops --key-file /etc/ccsbx/mcp/k8s-ops.key --key-env KUBE_TOKEN -- /usr/local/bin/ccsbx k8s-ops serve --api-server API
                    units/mcp-install.sh --wrap k8s-ops   (user, key dir, ccsbx-mcp-wrap@k8s-ops.service)
  install on hp:     units/mcp-install.sh --help (dry run by default)
`

func env(name, def string) string {
	if v := os.Getenv("CCSBX_MCP_" + name); v != "" {
		return v
	}
	return def
}

func helpAsked(args []string) bool {
	for _, a := range args {
		if a == "-h" || a == "--help" || a == "-help" {
			return true
		}
	}
	return false
}

// Main is `ccsbx mcp`. It returns the exit code (2 = usage/config error).
func Main(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || helpAsked(args[:1]) {
		fmt.Fprint(stdout, Usage)
		if len(args) == 0 {
			return 2
		}
		return 0
	}
	if helpAsked(args[1:]) {
		fmt.Fprint(stdout, Usage)
		return 0
	}
	switch args[0] {
	case "serve":
		return serve(args[1:], stderr)
	case "ls":
		return ls(args[1:], stdout, stderr)
	case "add":
		return add(args[1:], stdout, stderr)
	case "wrap":
		return wrap(args[1:], stderr)
	}
	fmt.Fprintf(stderr, "mcp: unknown subcommand %q (see ccsbx mcp --help)\n", args[0])
	return 2
}

func envDur(name string, def time.Duration, bad *[]string) time.Duration {
	v := os.Getenv("CCSBX_MCP_" + name)
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		*bad = append(*bad, "CCSBX_MCP_"+name+"="+v)
		return def
	}
	return d
}

// ServeConfig is what serve builds from its flags; exported for tests.
type ServeConfig struct {
	ListenLocal     string
	LocalUIDs       []int
	Registry        string
	PolicySocket    string
	PolicyTimeout   time.Duration
	DevAllowAll     bool
	UpstreamTimeout time.Duration
	LogPath         string
	WrapRunDir      string
	// the fenced listener (step 7)
	Listen      string
	Keyring     string
	MachinesDir string
	Poll        time.Duration
	MaxStale    time.Duration
	Aud         string
	State       string
	OwnerListen string
	Recheck     time.Duration
}

// ParseServe reads serve's flags and environment.
func ParseServe(args []string, stderr io.Writer) (*ServeConfig, error) {
	var bad []string
	c := &ServeConfig{}
	fs := flag.NewFlagSet("mcp serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&c.ListenLocal, "listen-local", env("LISTEN_LOCAL", ""), "")
	uids := fs.String("local-uids", env("LOCAL_UIDS", ""), "")
	fs.StringVar(&c.Registry, "registry", env("REGISTRY", DefaultDir), "")
	fs.StringVar(&c.PolicySocket, "policy-socket", env("POLICY_SOCKET", ""), "")
	fs.DurationVar(&c.PolicyTimeout, "policy-timeout", envDur("POLICY_TIMEOUT", 2*time.Second, &bad), "")
	fs.BoolVar(&c.DevAllowAll, "dev-allow-all", false, "") // deliberately no env var
	fs.DurationVar(&c.UpstreamTimeout, "upstream-timeout", envDur("UPSTREAM_TIMEOUT", 5*time.Minute, &bad), "")
	fs.StringVar(&c.LogPath, "log", env("LOG", ""), "")
	fs.StringVar(&c.WrapRunDir, "wrap-run-dir", env("WRAP_RUN_DIR", DefaultWrapRunDir), "")
	fs.StringVar(&c.Listen, "listen", env("LISTEN", ""), "")
	fs.StringVar(&c.Keyring, "keyring", env("KEYRING", os.Getenv("CCSBX_KEYRING")), "")
	fs.StringVar(&c.MachinesDir, "machines-dir", env("MACHINES_DIR", os.Getenv("CCSBX_MACHINES_DIR")), "")
	fs.DurationVar(&c.Poll, "machines-poll", envDur("MACHINES_POLL", machines.DefaultEvery, &bad), "")
	fs.DurationVar(&c.MaxStale, "machines-max-stale", envDur("MACHINES_MAX_STALE", machines.DefaultMaxStale, &bad), "")
	fs.StringVar(&c.Aud, "aud", env("AUD", DefaultAud), "")
	fs.StringVar(&c.State, "state", env("STATE", ""), "")
	fs.StringVar(&c.OwnerListen, "owner-listen", env("OWNER_LISTEN", ""), "")
	fs.DurationVar(&c.Recheck, "recheck", envDur("RECHECK", 5*time.Second, &bad), "")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if len(bad) > 0 {
		return nil, fmt.Errorf("unparsable environment: %s", strings.Join(bad, " "))
	}
	if fs.NArg() > 0 {
		return nil, fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}
	if *uids != "" {
		for _, u := range strings.Split(*uids, ",") {
			n, err := strconv.Atoi(strings.TrimSpace(u))
			if err != nil || n < 0 {
				return nil, fmt.Errorf("--local-uids: %q is not a uid", u)
			}
			c.LocalUIDs = append(c.LocalUIDs, n)
		}
	}
	if c.ListenLocal == "" && c.Listen == "" {
		return nil, errors.New("give --listen-local (unfenced hp callers), --listen (fenced sessions via fwd), or both")
	}
	if c.ListenLocal != "" {
		if err := loopbackLiteral(c.ListenLocal); err != nil {
			return nil, fmt.Errorf("--listen-local: %w", err)
		}
	}
	if c.Listen != "" {
		h, _, err := net.SplitHostPort(c.Listen)
		a, perr := netip.ParseAddr(h)
		if err != nil || perr != nil || a.IsUnspecified() {
			return nil, fmt.Errorf("--listen must be an IP literal and not a wildcard (the ccsbx-doors gateway on hp), got %q", c.Listen)
		}
		if (c.Keyring == "") == (c.MachinesDir == "") {
			return nil, errors.New("--listen needs exactly one of --keyring and --machines-dir")
		}
		if c.Recheck <= 0 {
			return nil, errors.New("--recheck must be positive")
		}
		if c.OwnerListen != "" {
			if err := loopbackLiteral(c.OwnerListen); err != nil {
				return nil, fmt.Errorf("--owner-listen: %w", err)
			}
		}
	}
	if c.DevAllowAll && c.PolicySocket != "" {
		return nil, errors.New("--dev-allow-all and --policy-socket exclude each other")
	}
	if c.PolicyTimeout <= 0 || c.UpstreamTimeout <= 0 {
		return nil, errors.New("--policy-timeout and --upstream-timeout must be positive")
	}
	return c, nil
}

// Decider is the decider this config selects: deny-all unless told otherwise.
func (c *ServeConfig) Decider() Decider {
	switch {
	case c.DevAllowAll:
		return AllowAll{}
	case c.PolicySocket != "":
		return NewHTTPDecider(c.PolicySocket, c.PolicyTimeout)
	}
	return DenyAll{}
}

func loopbackLiteral(l string) error {
	h, _, err := net.SplitHostPort(l)
	if err != nil {
		return fmt.Errorf("must be IP:PORT, got %q", l)
	}
	if !door.IsLoopback(h) {
		return fmt.Errorf("must be a loopback IP literal, got %q", l)
	}
	return nil
}

// LocalAuth is the --listen-local principal: "hp-host", with the caller's uid when the socket table
// shows it. With uids set, any other or unknown uid is refused.
func LocalAuth(uids []int) AuthFunc {
	return func(r *http.Request, _ []byte) (Principal, int, error) {
		client, err1 := netip.ParseAddrPort(r.RemoteAddr)
		la, _ := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
		if err1 != nil || la == nil || !client.Addr().Unmap().IsLoopback() {
			return Principal{}, http.StatusForbidden, errors.New("not a loopback caller")
		}
		uid := -1
		if server, err := netip.ParseAddrPort(la.String()); err == nil {
			uid = PeerUID(client, server)
		}
		if len(uids) > 0 {
			ok := false
			for _, u := range uids {
				ok = ok || (uid >= 0 && u == uid)
			}
			if !ok {
				return Principal{}, http.StatusForbidden, fmt.Errorf("uid %d is not in --local-uids", uid)
			}
		}
		return Principal{Kind: "hp-host", UID: uid}, 0, nil
	}
}

// LoopbackHost accepts a Host header that names this machine's loopback: an IP literal or
// "localhost", any port. A rebinding attacker's page sends its own name.
func LoopbackHost(h string) bool {
	host := h
	if hh, _, err := net.SplitHostPort(h); err == nil {
		host = hh
	}
	return strings.EqualFold(host, "localhost") || door.IsLoopback(host)
}

func serve(args []string, stderr io.Writer) int {
	c, err := ParseServe(args, stderr)
	if err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(stderr, "mcp:", err)
		}
		return 2
	}
	logf := func(f string, a ...any) { fmt.Fprintf(stderr, f+"\n", a...) }
	lg := &door.Logger{W: []io.Writer{stderr}}
	if c.LogPath != "" {
		f, err := door.OpenLogFile(c.LogPath)
		if err != nil {
			fmt.Fprintln(stderr, "mcp:", err)
			return 2
		}
		defer f.Close()
		lg.W = append(lg.W, f)
	}
	if _, err := os.Stat(c.Registry); err != nil {
		logf("mcp: WARNING registry %s: %v (every server is 'not registered' until it exists)", c.Registry, err)
	}
	dec := c.Decider()
	if c.DevAllowAll {
		logf("mcp: WARNING --dev-allow-all: every tools/call is allowed without a policy check")
	} else if c.PolicySocket == "" {
		logf("mcp: no --policy-socket: every tools/call is denied (no_policy_server)")
	}
	tr := DefaultTransport()
	tr.ResponseHeaderTimeout = c.UpstreamTimeout
	reg := Registry{Dir: c.Registry}
	var servers []*http.Server
	var lns []net.Listener
	if c.ListenLocal != "" {
		ep := &Endpoint{Reg: reg, Decider: dec, Log: lg, Auth: LocalAuth(c.LocalUIDs), Transport: tr, Logf: logf, CheckHost: LoopbackHost, WrapRunDir: c.WrapRunDir}
		ln, err := net.Listen("tcp", c.ListenLocal)
		if err != nil {
			fmt.Fprintln(stderr, "mcp:", err)
			return 1
		}
		lns, servers = append(lns, ln), append(servers, &http.Server{Handler: ep, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10})
		logf("mcp: local endpoint on %s (unfenced callers, principal hp-host)", c.ListenLocal)
	}
	if c.Listen != "" {
		v, err := door.Verifier(c.Keyring, c.MachinesDir, c.Aud, c.Poll, c.MaxStale, logf)
		if err != nil {
			fmt.Fprintln(stderr, "mcp:", err)
			return 2
		}
		if err := door.Persist(v, c.State, c.Aud, c.Listen); err != nil {
			fmt.Fprintln(stderr, "mcp: cannot keep state, refusing to start:", err)
			return 2
		}
		if c.OwnerListen == "" {
			logf("mcp: WARNING no --owner-listen: hostd can't revoke passes here; a dead generation keeps its tools until its pass expires")
		} else if err := door.ServeOwner(c.OwnerListen, v.RevokeHandler(nil), logf); err != nil {
			fmt.Fprintln(stderr, "mcp:", err)
			return 2
		}
		ep := &Endpoint{Reg: reg, Decider: dec, Log: lg, Auth: SessionAuth(v, nil), Transport: tr, Logf: logf, WrapRunDir: c.WrapRunDir,
			Prefix: "/", Grants: ProfileGrants(profiles.Load), Recheck: c.Recheck}
		ln, err := net.Listen("tcp", c.Listen)
		if err != nil {
			fmt.Fprintln(stderr, "mcp:", err)
			return 1
		}
		lns, servers = append(lns, ln), append(servers, &http.Server{Handler: ep, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10})
		logf("mcp: fenced endpoint on %s (session pass, aud %s, profile grants)", c.Listen, c.Aud)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	served := make(chan error, len(servers))
	logf("mcp: registry %s, decider %s", c.Registry, dec.Name())
	for i := range servers {
		go func(i int) { served <- servers[i].Serve(lns[i]) }(i)
	}
	select {
	case err := <-served:
		fmt.Fprintln(stderr, "mcp:", err)
		return 1
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, srv := range servers {
		srv.Shutdown(sctx)
	}
	return 0
}

func ls(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mcp ls", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("registry", env("REGISTRY", DefaultDir), "")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		return 2
	}
	reg := Registry{Dir: *dir}
	names, err := reg.Names()
	if err != nil {
		fmt.Fprintln(stderr, "mcp:", err)
		return 1
	}
	rc := 0
	for _, n := range names {
		s, err := reg.Get(n)
		if err != nil {
			fmt.Fprintf(stdout, "%s\tinvalid: %v\n", n, err)
			rc = 1
			continue
		}
		fmt.Fprintf(stdout, "%s\t%s\t%s\n", s.Name, s.Shape(), s.Target())
	}
	return rc
}

func add(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		fmt.Fprintln(stderr, "mcp add: NAME first (see ccsbx mcp --help)")
		return 2
	}
	name := args[0]
	fs := flag.NewFlagSet("mcp add", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("registry", env("REGISTRY", DefaultDir), "")
	u := fs.String("url", "", "")
	keyFile := fs.String("key-file", "", "")
	keyEnv := fs.String("key-env", "", "")
	header := fs.String("header", "", "")
	keyPrefix := fs.String("key-prefix", "", "")
	force := fs.Bool("force", false, "")
	rest := args[1:]
	var run []string
	for i, a := range rest {
		if a == "--" {
			rest, run = rest[:i], rest[i+1:]
			break
		}
	}
	if err := fs.Parse(rest); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(stderr, "mcp add: unexpected arguments:", strings.Join(fs.Args(), " "), "(a command goes after --)")
		return 2
	}
	s := &Server{Name: name, URL: *u, Run: run, KeyFile: *keyFile, KeyEnv: *keyEnv, Header: *header, KeyPrefix: *keyPrefix}
	if err := s.Validate(); err != nil {
		fmt.Fprintln(stderr, "mcp add:", err)
		return 2
	}
	if err := WriteServer(*dir, s, *force); err != nil {
		fmt.Fprintln(stderr, "mcp add:", err)
		return 1
	}
	fmt.Fprintf(stdout, "registered %s (%s %s) in %s\n", s.Name, s.Shape(), s.Target(), *dir)
	return 0
}

// WriteServer writes <dir>/<name>.json atomically, 0644.
func WriteServer(dir string, s *Server, force bool) error {
	p := filepath.Join(dir, s.Name+".json")
	if _, err := os.Lstat(p); err == nil && !force {
		return fmt.Errorf("%s exists (use --force to replace it)", p)
	}
	b, err := s.marshal()
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+s.Name+".*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), p)
}
