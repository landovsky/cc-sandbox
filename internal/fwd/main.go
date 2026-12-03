// main.go is `ccsbx fwd`: flag parsing, reading the secrets from stdin and serving. It exists so the
// token and key arrive on stdin only, never in a flag or the environment where the fence could read them.

package fwd

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/landovsky/cc-sandbox/internal/token"
)

// Usage is the `ccsbx fwd --help` text (recipes live here, not only in docs).
const Usage = `ccsbx fwd — the per-session forwarder (one per generation, outside the fence)

Usage:
  ccsbx fwd --listen ADDR --door NAME=URL [--door NAME=URL ...] [flags]  < secrets.json

Secrets arrive on STDIN as one JSON object, never as a flag or env var (those are
visible in /proc and ps):
  {"token":"<session JWT>","key":"<base64 32-byte seed of the generation key>"}

The fence calls http://ADDR/<door>/<path>. fwd adds the token and a proof of
possession, and relays to that door only. Anything not in the route allowlist is
refused 403; decision/approval/owner endpoints can never be routed. fwd exits when
the token expires or on SIGTERM. Closing stdin does not stop it.

Flags: (each also settable as CCSBX_FWD_<NAME>, e.g. CCSBX_FWD_LISTEN)
  --listen ADDR     host:port or unix:/path to serve the fence on     (required)
  --listen-subnet CIDR   bind --listen and --connect-listen (given as :PORT) to the one address this
                    host has inside CIDR, never to all addresses: the docker fence's fwd is also on the
                    shared doors network, where other sessions' forwarders must not reach it
  --connect-listen ADDR  the web route (the fence's HTTPS_PROXY): CONNECT only, tunnelled through
                    the door named egress with the token and a proof (see connect.go for the door
                    contract). Needs --door egress=URL. Off when not given.
  --door NAME=URL   a door this session may reach; repeatable        (required)
                    its name is resolved once at start and the addresses are pinned; the
                    proof is bound to audience "ccsbx-<NAME>"
                    e.g. --door model=http://ccsp-model.cc-sandbox-doors:8080
  --routes FILE     JSON allowlist replacing the built-in one: [{"door","methods","path"}]
                    patterns: "*" = one segment, trailing "**" = the rest
  --ca-file FILE    extra root CA for https doors
  --max-body N      request body cap in bytes             (default 33554432)
  --print-routes    print the effective allowlist as JSON and exit (starts nothing)
  --help            this text (starts nothing)

Recipes:
  docker fence (what ccsbx-root run starts, in the fwd container):
                                    ccsbx fwd --listen :8080 --connect-listen :8081 --listen-subnet 172.18.0.0/16 \
                                      --door model=http://172.31.250.1:8443 --door egress=http://172.31.250.1:8444
  check what a fence could reach:   ccsbx fwd --print-routes
  local test with a stub door:      ccsbx token mint … --fwd-secrets | ccsbx fwd \
                                      --listen unix:/run/ccsbx/g1/fwd.sock --door model=http://127.0.0.1:8080
  (use a unix socket, mode 0600, not a loopback port: any local process could use a port)
`

type secrets struct {
	Token string `json:"token"`
	Key   string `json:"key"`
}

func envOr(name, def string) string {
	if v := os.Getenv("CCSBX_FWD_" + name); v != "" {
		return v
	}
	return def
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(s string) error { *m = append(*m, s); return nil }

// Main is `ccsbx fwd`. It returns the exit code (2 = usage/config error).
func Main(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	for _, a := range args {
		if a == "-h" || a == "--help" || a == "-help" {
			fmt.Fprint(stdout, Usage)
			return 0
		}
	}
	fs := flag.NewFlagSet("fwd", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listen := fs.String("listen", envOr("LISTEN", ""), "")
	connectListen := fs.String("connect-listen", envOr("CONNECT_LISTEN", ""), "")
	subnet := fs.String("listen-subnet", envOr("LISTEN_SUBNET", ""), "")
	routesFile := fs.String("routes", envOr("ROUTES", ""), "")
	caFile := fs.String("ca-file", envOr("CA_FILE", ""), "")
	maxBody := fs.Int64("max-body", 0, "")
	printRoutes := fs.Bool("print-routes", false, "")
	var doorFlags multi
	fs.Var(&doorFlags, "door", "")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if len(doorFlags) == 0 && os.Getenv("CCSBX_FWD_DOORS") != "" {
		doorFlags = strings.Fields(os.Getenv("CCSBX_FWD_DOORS"))
	}
	var rules []Rule // nil = the built-in allowlist for the configured doors
	if *routesFile != "" {
		b, err := os.ReadFile(*routesFile)
		if err == nil {
			rules = nil
			err = json.Unmarshal(b, &rules)
		}
		if err != nil {
			fmt.Fprintln(stderr, "fwd:", err)
			return 2
		}
	}
	if *printRoutes {
		if rules == nil {
			rules = DefaultRules
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.Encode(rules)
		return 0
	}
	doors := map[string]*url.URL{}
	for _, d := range doorFlags {
		name, raw, ok := strings.Cut(d, "=")
		u, err := url.Parse(raw)
		if !ok || name == "" || err != nil || u.Host == "" {
			fmt.Fprintf(stderr, "fwd: bad --door %q (want NAME=URL)\n", d)
			return 2
		}
		doors[name] = u
	}
	if *listen == "" || len(doors) == 0 {
		fmt.Fprintln(stderr, "fwd: --listen and at least one --door are required (see --help)")
		return 2
	}
	var sec secrets
	if err := json.NewDecoder(io.LimitReader(stdin, 1<<20)).Decode(&sec); err != nil {
		fmt.Fprintln(stderr, "fwd: secrets on stdin:", err)
		return 2
	}
	seed, err := base64.StdEncoding.DecodeString(sec.Key)
	if err != nil || len(seed) != ed25519.SeedSize {
		fmt.Fprintln(stderr, "fwd: key must be a base64 32-byte seed")
		return 2
	}
	priv := ed25519.NewKeyFromSeed(seed)
	gk := &token.GenKey{Private: priv, Public: priv.Public().(ed25519.PublicKey)}
	f, err := New(Config{Token: sec.Token, Key: gk, Doors: doors, Rules: rules, CAFile: *caFile,
		MaxBody: *maxBody, Logf: func(format string, a ...any) { fmt.Fprintf(stderr, format+"\n", a...) }})
	if err != nil {
		fmt.Fprintln(stderr, "fwd:", err)
		return 2
	}
	if *connectListen != "" && !f.HasEgress() {
		fmt.Fprintln(stderr, "fwd: --connect-listen needs --door egress=URL")
		return 2
	}
	ln, err := listenOn(*listen, *subnet, net.InterfaceAddrs)
	if err != nil {
		fmt.Fprintln(stderr, "fwd:", err)
		return 1
	}
	var cln net.Listener
	if *connectListen != "" {
		if cln, err = listenOn(*connectListen, *subnet, net.InterfaceAddrs); err != nil {
			ln.Close()
			fmt.Fprintln(stderr, "fwd:", err)
			return 1
		}
	}
	srv := &http.Server{Handler: f, ReadHeaderTimeout: 10 * time.Second}
	csrv := &http.Server{Handler: f.ConnectHandler(), ReadHeaderTimeout: 10 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	go func() { // dies with the generation
		select {
		case <-ctx.Done():
		case <-time.After(time.Until(f.Expiry())):
		}
		srv.Close()
		csrv.Close()
	}()
	if cln != nil {
		go func() {
			if err := csrv.Serve(cln); err != nil && err != http.ErrServerClosed {
				fmt.Fprintln(stderr, "fwd: web route:", err)
				srv.Close()
			}
		}()
	}
	web := ""
	if cln != nil {
		web = ", web route on " + cln.Addr().String()
	}
	// ccsbx-root waits for this line: both listeners are bound when it is printed.
	fmt.Fprintf(stderr, "fwd: serving %s for %d door(s)%s; ends %s\n", ln.Addr(), len(doors), web, f.Expiry().UTC().Format(time.RFC3339))
	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		fmt.Fprintln(stderr, "fwd:", err)
		return 1
	}
	return 0
}

// listenOn opens one listener. With a subnet, addr must be ":PORT" and the host part becomes the one
// address of this host inside the subnet: none or several is an error, never a fallback to all addresses.
func listenOn(addr, subnet string, ifAddrs func() ([]net.Addr, error)) (net.Listener, error) {
	if strings.HasPrefix(addr, "unix:") {
		if subnet != "" {
			return nil, fmt.Errorf("--listen-subnet applies to TCP listeners only, not %s", addr)
		}
		return net.Listen("unix", strings.TrimPrefix(addr, "unix:"))
	}
	if subnet != "" {
		ip, err := addrInSubnet(addr, subnet, ifAddrs)
		if err != nil {
			return nil, err
		}
		addr = ip
	}
	return net.Listen("tcp", addr)
}

func addrInSubnet(addr, subnet string, ifAddrs func() ([]net.Addr, error)) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || host != "" {
		return "", fmt.Errorf("with --listen-subnet, give the listener as :PORT, not %q", addr)
	}
	_, n, err := net.ParseCIDR(subnet)
	if err != nil {
		return "", fmt.Errorf("--listen-subnet %q: %v", subnet, err)
	}
	as, err := ifAddrs()
	if err != nil {
		return "", err
	}
	var found []string
	for _, a := range as {
		if ipn, ok := a.(*net.IPNet); ok && n.Contains(ipn.IP) {
			found = append(found, ipn.IP.String())
		}
	}
	if len(found) != 1 {
		return "", fmt.Errorf("--listen-subnet %s: want exactly one address of this host in it, found %v", subnet, found)
	}
	return net.JoinHostPort(found[0], port), nil
}
