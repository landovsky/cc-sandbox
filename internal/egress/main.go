// main.go is `ccsbx egress`: flags, the session listener and the owner (revoke) listener. It exists so
// the egress door's web route runs as a host service on hp under its own uid (decision 2bv6), with
// every tunable reachable by a flag or a CCSBX_EGRESS_* variable.

package egress

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/landovsky/cc-sandbox/internal/door"
	"github.com/landovsky/cc-sandbox/internal/machines"
	"github.com/landovsky/cc-sandbox/internal/profile"
	"github.com/landovsky/cc-sandbox/profiles"
)

// Usage is the `ccsbx egress` help text.
const Usage = `ccsbx egress — the egress door's web route: CONNECT to public hosts on 443, logged (FD4)

Usage:
  ccsbx egress --listen IP:PORT (--keyring FILE | --machines-dir DIR) [flags]
  ccsbx egress --print-deny [--deny-file FILE]
  ccsbx egress --check HOST [--profile NAME] [--deny-file FILE] [--deny-cidr LIST]

The fence's HTTPS_PROXY is fwd's CONNECT listener; fwd opens a CONNECT to this door with the session
token and a proof (aud ccsbx-egress). The door verifies both on every CONNECT, allows only port 443,
refuses the deny list, resolves the name ONCE and refuses unless every address is public (no RFC 1918,
CGNAT/tailnet 100.64/10, loopback, link-local, ULA, the node's own addresses, --deny-cidr), then dials
the checked address and copies bytes raw. It injects nothing. Every CONNECT is logged as a JSON line
with sid, gen, host, ip, result, and bytes up/down when it ends; if the opening line can't be written,
the CONNECT is refused; open tunnels log "progress" lines. A revoked, superseded or expired token is refused, and also cuts open tunnels.

Per-profile web mode (the session's profile, from its signed token, looked up in this build's embedded
profiles; a profile this build doesn't know is refused): no "web" block, or {"mode":"open"}, passes any
public host (decision 455v, every shipped profile today); {"mode":"allowlist","allow":["github.com",
"*.githubusercontent.com"]} passes only those names ("*.x" = any name under x, not x itself) and
refuses IP literals, logged as result "refused-allowlist" with sid, gen and host. The deny list and the
public-address checks apply in both modes. The door judges by ITS OWN build's profiles: a session of a
profile it doesn't carry (a newer ccsbx-root, or 'ccsbx start --profiles DIR') is "refused-profile", so
install the door from the same build as ccsbx-root.

With --policy-socket, each opened tunnel and its bytes are REPORTED to ccsbx-policy's per-session tally
(web_requests, web_bytes_out, web_bytes_in; docs/policy-server.md §3). The door never asks the policy
server whether to open a tunnel, so a policy server that is down changes nothing here; a report it
didn't take is logged as {"egress":"report","result":"report-fail",...} with the numbers ("possibly not
applied": a reply that timed out may have been counted; dedupe on request_id against the policy audit).

Flags: (each also CCSBX_EGRESS_<NAME>, e.g. CCSBX_EGRESS_LISTEN)
  --listen IP:PORT     session listener, an IP literal (not 0.0.0.0 or ::). On hp: the ccsbx-doors
                       gateway IP, port 8081 (fwd's door URL is http://<gw>:8081)       (required)
  --keyring FILE       public keys that may sign tokens ('ccsbx token pubkey')  (default $CCSBX_KEYRING)
  --machines-dir DIR   the trusted-key list instead of a keyring; re-read every --machines-poll
                       (CCSBX_EGRESS_MACHINES_DIR, or CCSBX_MACHINES_DIR)
  --machines-poll D    how often the list is re-read                           (default 15s)
  --machines-max-stale D  trust no key once the last good read is this old     (default 45s)
  --aud NAME           audience the token must list                            (default ccsbx-egress)
  --state FILE         max_gen and revocations; the door refuses to start if it can't keep them
                       (default $XDG_STATE_HOME/ccsbx/<aud>-<port>.json; dir 0700, file 0600)
  --owner-listen ADDR  loopback host:port serving POST /_ccsbx/revoke for hostd (hostd's revoke_doors must
                       list it, or a dead generation's tunnels last until its token expires). Bound
                       at start: a taken port stops the door. Default: off, with a warning
                       (the installer sets 127.0.0.1:8091)
  --log FILE           append the JSON lines here too (created 0600; a group/other-readable file is
                       refused). Lines always go to stderr too, so journald readers (adm,
                       systemd-journal) see hosts and sids                       (default: stderr only)
  --deny-file FILE     host deny list, one name per line, '#' comments; a name matches itself and its
                       subdomains. REPLACES the built-in list (gists, paste sites, URL shorteners).
                       Best effort, not a control: an IP literal or a CDN-fronted name gets past it
  --deny-cidr LIST     extra blocks to refuse, comma-separated (e.g. 203.0.113.0/24,2001:db8::/32)
  --recheck D          how often an open tunnel re-checks its token            (default 5s)
  --dial-timeout D     resolve + connect limit                                 (default 10s)
  --max-tunnels N      open tunnels at once; past it a CONNECT gets 503        (default 256)
  --progress D         an open tunnel logs a "progress" line with its bytes this often, so a crash
                       loses at most this much of the count; SIGTERM writes every closing line (default 60s)
  --policy-socket PATH ccsbx-policy's socket; report web use to its tally. Its --report-uids must
                       list this door's uid (ccsbx-egress)                     (default: off, no reports)
  --report-timeout D   one report's limit; a report never holds a tunnel       (default 2s)
  --print-deny         print the deny list in force and exit (starts nothing)
  --check HOST         say whether HOST:443 would be allowed (resolves it; connects to nothing) and exit
  --profile NAME       with --check: judge as a session of this embedded profile (its web mode too)
  --help               this text (starts nothing)

Answers: 200 tunnel open · 401 token/proof refused · 403 policy (port, deny list, allow list,
unknown profile, private address)
· 502 resolve/upstream failed · 503 busy, or the log or state can't be written.

Recipes:
  run locally:       ccsbx egress --listen 127.0.0.1:8081 --keyring ~/.config/ccsbx/keyring
  see the deny list: ccsbx egress --print-deny > deny.txt   (edit, then --deny-file deny.txt)
  would X pass?      ccsbx egress --check example.com
  ... for a profile: ccsbx egress --check rubygems.org --profile dev-default
  what was refused:  journalctl -u ccsbx-egress | grep refused-allowlist
  report to tally:   ccsbx egress ... --policy-socket /run/ccsbx-policy/policy.sock
                     (and ccsbx-policy serve --report-uids ccsbx-egress)
  who fetched what:  journalctl -u ccsbx-egress | grep '"result":"closed"'
  install on hp:     units/egress-install.sh --help (dry run by default; ufw rule included)
`

func envOr(name, def string) string {
	if v := os.Getenv("CCSBX_EGRESS_" + name); v != "" {
		return v
	}
	return def
}

// envErr collects CCSBX_EGRESS_* values that don't parse; Main refuses to start on any, so a typo
// (RECHECK=30 without a unit) can't silently become the default.
var envErr []string

func envDur(name string, def time.Duration) time.Duration {
	if v := os.Getenv("CCSBX_EGRESS_" + name); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			envErr = append(envErr, "CCSBX_EGRESS_"+name+"="+v)
			return def
		}
		return d
	}
	return def
}

func envInt(name string, def int) int {
	if v := os.Getenv("CCSBX_EGRESS_" + name); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			envErr = append(envErr, "CCSBX_EGRESS_"+name+"="+v)
			return def
		}
		return n
	}
	return def
}

// Main is `ccsbx egress`. It returns the exit code (2 = usage/config error).
func Main(args []string, stdout, stderr io.Writer) int {
	for _, a := range args {
		if a == "-h" || a == "--help" || a == "-help" {
			fmt.Fprint(stdout, Usage)
			return 0
		}
	}
	envErr = nil
	fs := flag.NewFlagSet("egress", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listen := fs.String("listen", envOr("LISTEN", ""), "")
	keyring := fs.String("keyring", envOr("KEYRING", os.Getenv("CCSBX_KEYRING")), "")
	machinesDir := fs.String("machines-dir", envOr("MACHINES_DIR", os.Getenv("CCSBX_MACHINES_DIR")), "")
	poll := fs.Duration("machines-poll", envDur("MACHINES_POLL", machines.DefaultEvery), "")
	maxStale := fs.Duration("machines-max-stale", envDur("MACHINES_MAX_STALE", machines.DefaultMaxStale), "")
	aud := fs.String("aud", envOr("AUD", DefaultAud), "")
	state := fs.String("state", envOr("STATE", ""), "")
	ownerListen := fs.String("owner-listen", envOr("OWNER_LISTEN", ""), "")
	logPath := fs.String("log", envOr("LOG", ""), "")
	denyFile := fs.String("deny-file", envOr("DENY_FILE", ""), "")
	denyCIDR := fs.String("deny-cidr", envOr("DENY_CIDR", ""), "")
	recheck := fs.Duration("recheck", envDur("RECHECK", 5*time.Second), "")
	dialTimeout := fs.Duration("dial-timeout", envDur("DIAL_TIMEOUT", 10*time.Second), "")
	maxTunnels := fs.Int("max-tunnels", envInt("MAX_TUNNELS", 256), "")
	progress := fs.Duration("progress", envDur("PROGRESS", 60*time.Second), "")
	policySocket := fs.String("policy-socket", envOr("POLICY_SOCKET", ""), "")
	reportTimeout := fs.Duration("report-timeout", envDur("REPORT_TIMEOUT", 2*time.Second), "")
	printDeny := fs.Bool("print-deny", false, "")
	check := fs.String("check", "", "")
	checkProfile := fs.String("profile", "", "")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if len(envErr) > 0 {
		fmt.Fprintln(stderr, "egress: unparsable environment:", strings.Join(envErr, " "))
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(stderr, "egress: unexpected arguments:", strings.Join(fs.Args(), " "))
		return 2
	}

	pol := &Policy{Deny: DefaultDeny}
	if *denyFile != "" {
		f, err := os.Open(*denyFile)
		if err != nil {
			fmt.Fprintln(stderr, "egress:", err)
			return 2
		}
		pol.Deny, err = ParseDeny(f)
		f.Close()
		if err != nil {
			fmt.Fprintln(stderr, "egress: --deny-file:", err)
			return 2
		}
	}
	var err error
	if pol.DenyNets, err = ParseCIDRs(*denyCIDR); err != nil {
		fmt.Fprintln(stderr, "egress:", err)
		return 2
	}
	if *printDeny {
		for _, d := range pol.Deny {
			fmt.Fprintln(stdout, d)
		}
		return 0
	}
	if *check != "" {
		var prof *profile.Profile
		if *checkProfile != "" {
			var err error
			if prof, err = profiles.Load(*checkProfile); err != nil {
				fmt.Fprintln(stderr, "egress: --profile:", err)
				return 2
			}
		}
		return checkOne(pol, prof, *check, stdout)
	}
	if *checkProfile != "" {
		fmt.Fprintln(stderr, "egress: --profile goes with --check (a running door takes the profile from each token)")
		return 2
	}

	if *recheck <= 0 || *dialTimeout <= 0 || *maxTunnels <= 0 || *progress <= 0 || *reportTimeout <= 0 {
		fmt.Fprintln(stderr, "egress: --recheck, --dial-timeout, --max-tunnels, --progress and --report-timeout must be positive")
		return 2
	}
	if err := checkListen(*listen); err != nil {
		fmt.Fprintln(stderr, "egress:", err)
		return 2
	}
	if oh, _, err := net.SplitHostPort(*ownerListen); *ownerListen != "" && (err != nil || !door.IsLoopback(oh)) {
		fmt.Fprintln(stderr, "egress: --owner-listen must be a loopback host:port, got", *ownerListen)
		return 2
	}
	if (*keyring == "") == (*machinesDir == "") {
		fmt.Fprintln(stderr, "egress: give exactly one of --keyring and --machines-dir")
		return 2
	}
	logf := func(f string, a ...any) { fmt.Fprintf(stderr, f+"\n", a...) }
	v, err := door.Verifier(*keyring, *machinesDir, *aud, *poll, *maxStale, logf)
	if err != nil {
		fmt.Fprintln(stderr, "egress:", err)
		return 2
	}
	if err := door.Persist(v, *state, *aud, *listen); err != nil {
		fmt.Fprintln(stderr, "egress: cannot keep state, refusing to start:", err)
		return 2
	}
	lg := &Logger{W: []io.Writer{stderr}}
	if *logPath != "" {
		f, err := OpenLogFile(*logPath)
		if err != nil {
			fmt.Fprintln(stderr, "egress:", err)
			return 2
		}
		defer f.Close()
		lg.W = append(lg.W, f)
	}
	if *ownerListen == "" {
		logf("egress: WARNING no --owner-listen: hostd can't revoke tokens here; a dead generation's tunnels last until its token expires")
	} else if err := door.ServeOwner(*ownerListen, v.RevokeHandler(nil), logf); err != nil {
		fmt.Fprintln(stderr, "egress:", err)
		return 2
	}
	d := &Door{V: v, Policy: pol, Log: lg, Recheck: *recheck, DialTimeout: *dialTimeout, MaxTunnels: *maxTunnels, Progress: *progress,
		Profiles: profiles.Load, ReportTimeout: *reportTimeout}
	tallyNote := "no tally reports"
	if *policySocket != "" {
		d.Tally = NewPolicyReporter(*policySocket)
		tallyNote = "web use reported to " + d.Tally.Name()
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		fmt.Fprintln(stderr, "egress:", err)
		return 1
	}
	// IdleTimeout closes keep-alive connections a refused client leaves open (hijacked tunnels are
	// outside the server and end by splice, Shutdown or the token).
	srv := &http.Server{Handler: d, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
	ctx, stopSig := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stopSig()
	served := make(chan error, 1)
	logf("egress: web route on %s (aud %s, %d deny names, port 443 only, %s)", *listen, *aud, len(pol.Deny), tallyNote)
	go func() { served <- srv.Serve(ln) }()
	select {
	case err := <-served:
		fmt.Fprintln(stderr, "egress:", err)
		return 1
	case <-ctx.Done():
	}
	// SIGTERM (systemctl stop/restart): stop taking CONNECTs, cut open tunnels, and write each one's
	// closing line with its bytes before exiting.
	logf("egress: shutting down; cutting open tunnels")
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	srv.Shutdown(sctx)
	if err := d.Shutdown(sctx); err != nil {
		logf("egress: shutdown: some tunnels did not log their close: %v", err)
	}
	return 0
}

// checkListen wants an IP literal that is not a wildcard: the door must listen where fwd reaches it
// (the ccsbx-doors gateway) and nowhere else, so no name and no 0.0.0.0.
func checkListen(l string) error {
	h, _, err := net.SplitHostPort(l)
	if err != nil {
		return fmt.Errorf("--listen must be IP:PORT, got %q", l)
	}
	a, err := netip.ParseAddr(h)
	if err != nil || a.IsUnspecified() {
		return fmt.Errorf("--listen must be an IP literal and not a wildcard (the ccsbx-doors gateway on hp), got %q", l)
	}
	return nil
}

// checkOne is --check: the policy verdict for HOST:443 with the real resolver, no connection. With a
// profile it also applies that profile's web mode, as the door does for its sessions.
func checkOne(pol *Policy, prof *profile.Profile, host string, out io.Writer) int {
	rt := host
	if _, _, err := net.SplitHostPort(host); err != nil {
		rt = net.JoinHostPort(host, "443")
	}
	h, lit, err := Target(rt)
	if err == nil {
		err = pol.CheckHost(h)
	}
	if err == nil && prof != nil {
		err = CheckWeb(prof, h, lit)
	}
	addrs := []netip.Addr{lit}
	if err == nil && !lit.IsValid() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		addrs, err = net.DefaultResolver.LookupNetIP(ctx, "ip", h)
		cancel()
	}
	if err == nil {
		err = pol.CheckAddrs(addrs)
	}
	if err != nil {
		fmt.Fprintln(out, "refused:", err)
		return 1
	}
	fmt.Fprintf(out, "allowed: %s -> %v\n", h, addrs)
	return 0
}
