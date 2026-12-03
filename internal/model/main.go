// main.go is `ccsbx model`: flags, the session listener, the owner (revoke) listener and the two
// Gate M checks (--check-credential, --probe). It exists so the model door runs as a host service on
// hp under its own uid (decision 2bv6), with every tunable a flag or a CCSBX_MODEL_* variable.

package model

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/landovsky/cc-sandbox/internal/door"
	"github.com/landovsky/cc-sandbox/internal/machines"
	"github.com/landovsky/cc-sandbox/internal/redact"
)

// Usage is the `ccsbx model` help text.
const Usage = `ccsbx model — the model door: session token in, subscription or API credential out, redacted, logged (FD2)

Usage:
  ccsbx model --listen IP:PORT (--keyring FILE | --machines-dir DIR) (--setup-token-file F | --api-key-file F) [flags]
  ccsbx model --check-credential [--setup-token-file F] [--api-key-file F]
  ccsbx model --probe subscription|api [--setup-token-file F] [--api-key-file F] [--upstream URL]

The fence's ANTHROPIC_BASE_URL is http://fwd:8080/model; fwd sends /model/v1/... here with the session
token and a proof (aud ccsbx-model). On every call the door verifies both (revoked, superseded and
expired generations get 401), forwards only POST /v1/messages, POST /v1/messages/count_tokens and
GET /v1/models[/<id>], picks the credential by the token's signed billing claim, redacts secret-shaped
strings in the JSON body, and sends the call upstream with anthropic-beta and the body otherwise as
the client sent it. It never retries.

Credentials (re-read on every call, so replacing the file takes effect at once):
  billing subscription -> --setup-token-file, sent as Authorization: Bearer   (a 'claude setup-token')
  billing api          -> --api-key-file, sent as x-api-key
  billing stub, or a billing whose file is not configured -> 403
  The file must be a regular file owned by the door's uid, mode 0600 (no group/other bit), one token.
  Anything else, or a missing file -> 503 for that call (the door still starts, so the unit can be
  installed before the credential). Inbound authorization and x-api-key are always dropped.
  An upstream 401 marks THAT credential dead: an "alert" log line, and 503 without an upstream call
  until the file's content changes. Revoke at claude.ai -> Settings -> Claude Code is the kill switch.

Redaction: the rules of cc-secret-proxy (Gitleaks + tomas packs, vendored in internal/redact) over every
JSON string value (ids and model included); values are replaced by a marker naming the rule, length and
an id. Refused 400 instead (they can't be redacted in place): a body that is not JSON, a secret-shaped
object key, a secret-shaped value in a forwarded header, the query or the path. Only anthropic-version,
anthropic-beta, content-type, accept and user-agent are forwarded (each <= 2 KB); every other header is
dropped. Known limitations: rules only, no known-values index (the door holds no owner secrets), so a
secret with no recognisable shape passes; base64 image/PDF data is not scanned; thinking/signature
blocks are signed and sent unaltered (their hits are counted as signed_hits).

Log: one JSON line per call before it goes upstream ("start"; if it can't be written the call is refused
503) and one when it ends ("done": sid, gen, profile, billing, model, stream, status, tokens_in,
tokens_out, cache_read, cache_create, web_search, redacted, redact_rules, request_id, dur_ms). Refusals
are logged as "refused", a dead credential as "alert". Never a prompt, a reply or a credential.

Flags: (each also CCSBX_MODEL_<NAME>, e.g. CCSBX_MODEL_LISTEN)
  --listen IP:PORT     session listener, an IP literal (not 0.0.0.0 or ::). On hp: the ccsbx-doors
                       gateway IP, port 8082 (root config docker_doors model=http://<gw>:8082)  (required)
  --keyring FILE       public keys that may sign tokens ('ccsbx token pubkey')  (default $CCSBX_KEYRING)
  --machines-dir DIR   the trusted-key list instead of a keyring; re-read every --machines-poll
                       (CCSBX_MODEL_MACHINES_DIR, or CCSBX_MACHINES_DIR)
  --machines-poll D    how often the list is re-read                           (default 15s)
  --machines-max-stale D  trust no key once the last good read is this old     (default 45s)
  --aud NAME           audience the token must list                            (default ccsbx-model)
  --state FILE         max_gen and revocations; the door refuses to start if it can't keep them
                       (default $XDG_STATE_HOME/ccsbx/<aud>-<port>.json; dir 0700, file 0600)
  --owner-listen ADDR  loopback host:port serving POST /_ccsbx/revoke for hostd (hostd's revoke_doors must
                       list it). Bound at start: a taken port stops the door. Default: off, with a
                       warning (the installer sets 127.0.0.1:8092)
  --setup-token-file F the subscription credential (installer: /etc/ccsbx/model/setup-token)
  --api-key-file F     the API credential (installer: /etc/ccsbx/model/api-key)
  --upstream URL       where calls go; https, or http to a loopback address only   (default ` + DefaultUpstream + `)
  --log FILE           append the JSON lines here too (created 0600; a group/other-readable file is
                       refused). Lines always go to stderr too                  (default: stderr only)
  --recheck D          how often a response in flight re-checks its token; a dead one is cut (default 5s)
  --max-inflight N     calls upstream at once; past it a call gets 503          (default 64)
  --check-credential   check each configured credential file (owner, mode, shape) and exit; prints
                       the prefix and length only, never the value
  --probe BILLING      send ONE tiny real call (max_tokens 1, --probe-model) upstream with that billing's
                       credential and print the status and error type; starts no listener. Run it as
                       the door's uid. A subscription probe carries the Claude Code system prompt line
                       (without it upstream answers 429, U4s)
  --probe-model NAME   model for --probe                                       (default claude-haiku-5-5)
  --help               this text (starts nothing)

Answers: upstream's own status, or 401 token/proof refused · 403 billing not served · 404 route ·
400 query/body refused · 502 upstream unreachable · 503 credential unusable or dead, busy, or log/state
can't be written. Door errors use the Anthropic error JSON shape.

Recipes:
  run locally:     ccsbx model --listen 127.0.0.1:8082 --keyring ~/.config/ccsbx/keyring \
                     --setup-token-file ~/.config/ccsbx/setup-token
  is the file ok?  sudo -u ccsbx-model ccsbx model --check-credential --setup-token-file /etc/ccsbx/model/setup-token
  does it work?    sudo -u ccsbx-model ccsbx model --probe subscription --setup-token-file /etc/ccsbx/model/setup-token
  who spent what:  journalctl -u ccsbx-model | grep '"event":"done"'
  revoked?         journalctl -u ccsbx-model | grep '"event":"alert"'
  install on hp:   units/model-install.sh --help (dry run by default; the credential step reads it with echo off)
`

// ProbeSystem is the Claude Code system prompt line; upstream admits a setup-token only with it (U4s).
const ProbeSystem = "You are Claude Code, Anthropic's official CLI for Claude."

func envOr(name, def string) string {
	if v := os.Getenv("CCSBX_MODEL_" + name); v != "" {
		return v
	}
	return def
}

// envErr collects CCSBX_MODEL_* values that don't parse; Main refuses to start on any.
var envErr []string

func envDur(name string, def time.Duration) time.Duration {
	if v := os.Getenv("CCSBX_MODEL_" + name); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			envErr = append(envErr, "CCSBX_MODEL_"+name+"="+v)
			return def
		}
		return d
	}
	return def
}

func envInt(name string, def int) int {
	if v := os.Getenv("CCSBX_MODEL_" + name); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			envErr = append(envErr, "CCSBX_MODEL_"+name+"="+v)
			return def
		}
		return n
	}
	return def
}

// Main is `ccsbx model`. It returns the exit code (2 = usage/config error).
func Main(args []string, stdout, stderr io.Writer) int {
	for _, a := range args {
		if a == "-h" || a == "--help" || a == "-help" {
			fmt.Fprint(stdout, Usage)
			return 0
		}
	}
	envErr = nil
	fs := flag.NewFlagSet("model", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listen := fs.String("listen", envOr("LISTEN", ""), "")
	keyring := fs.String("keyring", envOr("KEYRING", os.Getenv("CCSBX_KEYRING")), "")
	machinesDir := fs.String("machines-dir", envOr("MACHINES_DIR", os.Getenv("CCSBX_MACHINES_DIR")), "")
	poll := fs.Duration("machines-poll", envDur("MACHINES_POLL", machines.DefaultEvery), "")
	maxStale := fs.Duration("machines-max-stale", envDur("MACHINES_MAX_STALE", machines.DefaultMaxStale), "")
	aud := fs.String("aud", envOr("AUD", DefaultAud), "")
	state := fs.String("state", envOr("STATE", ""), "")
	ownerListen := fs.String("owner-listen", envOr("OWNER_LISTEN", ""), "")
	setupFile := fs.String("setup-token-file", envOr("SETUP_TOKEN_FILE", ""), "")
	apiFile := fs.String("api-key-file", envOr("API_KEY_FILE", ""), "")
	upstream := fs.String("upstream", envOr("UPSTREAM", DefaultUpstream), "")
	logPath := fs.String("log", envOr("LOG", ""), "")
	recheck := fs.Duration("recheck", envDur("RECHECK", 5*time.Second), "")
	maxInflight := fs.Int("max-inflight", envInt("MAX_INFLIGHT", 64), "")
	checkCred := fs.Bool("check-credential", false, "")
	probe := fs.String("probe", "", "")
	probeModel := fs.String("probe-model", envOr("PROBE_MODEL", "claude-haiku-5-5"), "")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if len(envErr) > 0 {
		fmt.Fprintln(stderr, "model: unparsable environment:", strings.Join(envErr, " "))
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(stderr, "model: unexpected arguments:", strings.Join(fs.Args(), " "))
		return 2
	}
	creds := map[string]string{}
	if *setupFile != "" {
		creds["subscription"] = *setupFile
	}
	if *apiFile != "" {
		creds["api"] = *apiFile
	}
	if len(creds) == 0 {
		fmt.Fprintln(stderr, "model: give --setup-token-file and/or --api-key-file (the door serves no billing without one)")
		return 2
	}
	up, err := checkUpstream(*upstream)
	if err != nil {
		fmt.Fprintln(stderr, "model:", err)
		return 2
	}
	uid := os.Geteuid()
	if *checkCred {
		return checkCredentials(creds, uid, stdout)
	}
	if *probe != "" {
		return runProbe(creds, *probe, *probeModel, up, uid, stdout, stderr)
	}

	if *recheck <= 0 || *maxInflight <= 0 {
		fmt.Fprintln(stderr, "model: --recheck and --max-inflight must be positive")
		return 2
	}
	if err := checkListen(*listen); err != nil {
		fmt.Fprintln(stderr, "model:", err)
		return 2
	}
	if oh, _, err := net.SplitHostPort(*ownerListen); *ownerListen != "" && (err != nil || !door.IsLoopback(oh)) {
		fmt.Fprintln(stderr, "model: --owner-listen must be a loopback host:port, got", *ownerListen)
		return 2
	}
	if (*keyring == "") == (*machinesDir == "") {
		fmt.Fprintln(stderr, "model: give exactly one of --keyring and --machines-dir")
		return 2
	}
	logf := func(f string, a ...any) { fmt.Fprintf(stderr, f+"\n", a...) }
	// A credential that is present but wrongly owned or readable stops the door at start: that is a
	// mistake to fix now, not on the first call. A missing one is only a warning (installed later).
	for b, p := range creds {
		if _, err := ReadCredential(p, uid); err != nil {
			if strings.HasPrefix(err.Error(), "missing: ") {
				logf("model: WARNING %s credential %s; calls with that billing get 503 until it is installed", b, err)
				continue
			}
			fmt.Fprintf(stderr, "model: %s credential unusable, refusing to start: %v\n", b, err)
			return 2
		}
	}
	v, err := door.Verifier(*keyring, *machinesDir, *aud, *poll, *maxStale, logf)
	if err != nil {
		fmt.Fprintln(stderr, "model:", err)
		return 2
	}
	if err := door.Persist(v, *state, *aud, *listen); err != nil {
		fmt.Fprintln(stderr, "model: cannot keep state, refusing to start:", err)
		return 2
	}
	sc, err := redact.New()
	if err != nil {
		fmt.Fprintln(stderr, "model: redaction rules:", err)
		return 2
	}
	lg := &door.Logger{W: []io.Writer{stderr}}
	if *logPath != "" {
		f, err := door.OpenLogFile(*logPath)
		if err != nil {
			fmt.Fprintln(stderr, "model:", err)
			return 2
		}
		defer f.Close()
		lg.W = append(lg.W, f)
	}
	if *ownerListen == "" {
		logf("model: WARNING no --owner-listen: hostd can't revoke tokens here; a dead generation is served until its token expires")
	} else if err := door.ServeOwner(*ownerListen, v.RevokeHandler(nil), logf); err != nil {
		fmt.Fprintln(stderr, "model:", err)
		return 2
	}
	d := &Door{V: v, Upstream: up, Creds: creds, Redact: sc, Log: lg, Recheck: *recheck, MaxInflight: *maxInflight}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		fmt.Fprintln(stderr, "model:", err)
		return 1
	}
	base, cutAll := context.WithCancel(context.Background())
	defer cutAll()
	srv := &http.Server{Handler: d, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 90 * time.Second, MaxHeaderBytes: 64 << 10,
		BaseContext: func(net.Listener) context.Context { return base }}
	ctx, stopSig := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stopSig()
	served := make(chan error, 1)
	billings := make([]string, 0, 2)
	for b := range creds {
		billings = append(billings, b)
	}
	logf("model: door on %s (aud %s, upstream %s, billing %s, %d redaction rules)", *listen, *aud, up.Redacted(), strings.Join(billings, "+"), sc.Rules())
	go func() { served <- srv.Serve(ln) }()
	select {
	case err := <-served:
		fmt.Fprintln(stderr, "model:", err)
		return 1
	case <-ctx.Done():
	}
	// SIGTERM: stop taking calls and let the ones in flight finish for up to 30 s; then cut the
	// streams still open and wait (10 s more) until each has written its "done" line with the tokens
	// seen so far ("cut-shutdown"). The log file is closed only after that (deferred above).
	logf("model: shutting down")
	sctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil {
		logf("model: shutdown: calls still open after 30s; cutting them")
	}
	dctx, dcancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer dcancel()
	if err := d.Drain(dctx, cutAll); err != nil {
		logf("model: shutdown: some calls did not log their end: %v", err)
	}
	return 0
}

// checkListen wants an IP literal that is not a wildcard (the ccsbx-doors gateway on hp).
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

// checkUpstream wants https, or http to a loopback IP (tests, or a local redaction proxy in front).
func checkUpstream(s string) (*url.URL, error) {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("--upstream must be a URL like https://api.anthropic.com, got %q", s)
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && door.IsLoopback(u.Hostname()):
	default:
		return nil, fmt.Errorf("--upstream must be https (or http to a loopback IP), got %q", s)
	}
	return u, nil
}

func checkCredentials(creds map[string]string, uid int, out io.Writer) int {
	rc := 0
	for _, b := range []string{"subscription", "api"} {
		p, ok := creds[b]
		if !ok {
			continue
		}
		s, err := ReadCredential(p, uid)
		if err != nil {
			fmt.Fprintf(out, "%s: NOT OK: %v\n", b, err)
			rc = 1
			continue
		}
		fmt.Fprintf(out, "%s: ok: %s (%s)\n", b, Shape(s), p)
	}
	return rc
}

// runProbe sends one minimal call upstream with a billing's credential: the Gate M "does the
// installed credential work" check, and the way to see a revoke from the door's side.
func runProbe(creds map[string]string, billing, model string, up *url.URL, uid int, stdout, stderr io.Writer) int {
	p, ok := creds[billing]
	if !ok {
		fmt.Fprintf(stderr, "model: --probe %s needs that billing's credential file\n", billing)
		return 2
	}
	cred, err := ReadCredential(p, uid)
	if err != nil {
		fmt.Fprintf(stdout, "probe %s: NOT OK: %v\n", billing, err)
		return 1
	}
	body, _ := json.Marshal(map[string]any{"model": model, "max_tokens": 1, "system": ProbeSystem,
		"messages": []any{map[string]string{"role": "user", "content": "hi"}}})
	target := *up
	target.Path = strings.TrimSuffix(up.Path, "/") + "/v1/messages"
	req, _ := http.NewRequest(http.MethodPost, target.String(), bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Anthropic-Version", "2023-06-01")
	if billing == "subscription" {
		req.Header.Set("Authorization", "Bearer "+cred)
	} else {
		req.Header.Set("X-Api-Key", cred)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	resp, err := DefaultTransport().RoundTrip(req.WithContext(ctx))
	if err != nil {
		fmt.Fprintf(stdout, "probe %s: NOT OK: upstream unreachable: %s\n", billing, strings.ReplaceAll(err.Error(), cred, "[credential]"))
		return 1
	}
	defer resp.Body.Close()
	u := newUsage(false)
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	u.Write(b)
	u.finish()
	if resp.StatusCode == http.StatusOK {
		fmt.Fprintf(stdout, "probe %s: ok: 200 (%s, credential %s)\n", billing, model, Shape(cred))
		return 0
	}
	fmt.Fprintf(stdout, "probe %s: NOT OK: %d %s: %s\n", billing, resp.StatusCode, u.errType, trunc(strings.ReplaceAll(u.errMsg, cred, "[credential]"), 200))
	return 1
}
