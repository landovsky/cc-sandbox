// Package fwd is the per-session forwarder (build plan §3 P2; `ccsbx fwd`).
//
// It runs OUTSIDE the fence, next to it, and is the only holder of the session
// token and the per-generation key. The fence reaches it over plain HTTP on its
// internal network as http://<fwd>/<door>/<path>; fwd checks the route, strips
// every credential the fence sent, adds `Authorization: Bearer <token>` and the
// proof header (token.SignProof) over the exact method and path the door will
// receive, and relays the call to that door only.
//
// Guarantees (each has a test):
//   - the token and key never appear in a response, a log line, or an error
//   - default deny: only (door, method, path) in the allowlist go out; decision
//     endpoints are refused even if a rules file names them
//   - fwd dials only the configured door addresses; redirects are not followed
//     and proxy env vars are ignored, so a door can't bounce a call elsewhere
//   - it stops when the token expires (dies with the generation)
//
// Secrets arrive on stdin as one JSON object, never as a flag or an env var,
// because both show up in /proc and `ps` (T:no-token-in-fence).
package fwd

import (
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/http/httputil"
	"net/textproto"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/landovsky/cc-sandbox/internal/token"
)

// Config is everything a Forwarder needs.
type Config struct {
	Token   string
	Key     *token.GenKey
	Doors   map[string]*url.URL // name → base URL (scheme://host:port[/base])
	Rules   []Rule
	CAFile  string // extra root CA for https doors ("" = system roots)
	MaxBody int64  // request body cap in bytes (0 = 32 MiB)
	// GitSecret enables GitRules for requests that carry it in GitHeader (the sidecar's own git). Empty: git is
	// never routed. Without the secret every /git/... path is refused whatever the rules say.
	GitSecret string
	Logf      func(format string, a ...any)
	Now       func() time.Time
	// Resolve looks a door name up, once, at New. The addresses are pinned: the dialer connects to
	// those IPs only and never asks DNS again, so a changed answer can't send the token elsewhere.
	// Default: the system resolver.
	Resolve func(host string) ([]net.IP, error)
	pinned  map[string][]string // door host:port → pinned ip:port list
}

// Forwarder is an http.Handler.
type Forwarder struct {
	cfg     Config
	dial    func(ctx context.Context, network, addr string) (net.Conn, error) // pinned door addresses only
	tlsConf *tls.Config
	proxy   *httputil.ReverseProxy
	counts  struct{ ok, denied atomic.Int64 }
	classMu sync.Mutex
	classes map[string]int64
}

// maxDenyClasses bounds the per-reason table; the reasons are a fixed set, this is the belt for the braces.
const maxDenyClasses = 32

// DenyClasses returns how many requests were refused for each fixed reason ("not a door route",
// "refused: <verdict>", ...). The keys never contain request data.
func (f *Forwarder) DenyClasses() map[string]int64 {
	f.classMu.Lock()
	defer f.classMu.Unlock()
	out := make(map[string]int64, len(f.classes))
	for k, v := range f.classes {
		out[k] = v
	}
	return out
}

func (f *Forwarder) countDeny(why string) {
	f.counts.denied.Add(1)
	f.classMu.Lock()
	defer f.classMu.Unlock()
	if f.classes == nil {
		f.classes = map[string]int64{}
	}
	if _, ok := f.classes[why]; !ok && len(f.classes) >= maxDenyClasses {
		why = "other"
	}
	f.classes[why]++
}

// New builds a Forwarder. It refuses an unsafe configuration.
func New(cfg Config) (*Forwarder, error) {
	if cfg.Token == "" || cfg.Key == nil {
		return nil, errors.New("fwd: token and generation key are required")
	}
	if len(cfg.Doors) == 0 {
		return nil, errors.New("fwd: no doors configured")
	}
	if cfg.Rules == nil { // built-in allowlist, limited to the doors this session has
		for _, r := range DefaultRules {
			if _, ok := cfg.Doors[r.Door]; ok {
				cfg.Rules = append(cfg.Rules, r)
			}
		}
	}
	if err := ValidateRules(cfg.Rules, cfg.Doors); err != nil {
		return nil, err
	}
	if cfg.MaxBody == 0 {
		cfg.MaxBody = 32 << 20
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	if cfg.Resolve == nil {
		cfg.Resolve = net.LookupIP
	}
	cfg.pinned = map[string][]string{}
	for name, u := range cfg.Doors {
		if u.Scheme != "http" && u.Scheme != "https" {
			return nil, fmt.Errorf("fwd: door %s: scheme must be http or https", name)
		}
		hp := hostPort(u)
		if _, done := cfg.pinned[hp]; done {
			continue
		}
		var ips []net.IP
		if ip := net.ParseIP(u.Hostname()); ip != nil {
			ips = []net.IP{ip}
		} else {
			var err error
			if ips, err = cfg.Resolve(u.Hostname()); err != nil || len(ips) == 0 {
				return nil, fmt.Errorf("fwd: door %s: cannot resolve %s: %v", name, u.Hostname(), err)
			}
		}
		_, port, _ := net.SplitHostPort(hp)
		for _, ip := range ips {
			cfg.pinned[hp] = append(cfg.pinned[hp], net.JoinHostPort(ip.String(), port))
		}
	}
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		pins, ok := cfg.pinned[addr]
		if !ok { // T:fwd-cannot-reach-non-door
			return nil, fmt.Errorf("fwd: %s is not a configured door", addr)
		}
		var last error
		for _, ip := range pins { // the pinned addresses only; DNS is not consulted again
			c, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, ip)
			if err == nil {
				return c, nil
			}
			last = err
		}
		return nil, last
	}
	tr := &http.Transport{
		Proxy:                 nil, // HTTP_PROXY in the environment must not redirect door calls
		DialContext:           dial,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		ResponseHeaderTimeout: 10 * time.Minute, // model calls are slow
		DisableCompression:    true,
	}
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("fwd: no certificates in %s", cfg.CAFile)
		}
		tr.TLSClientConfig.RootCAs = pool
	}
	f := &Forwarder{cfg: cfg, dial: dial, tlsConf: tr.TLSClientConfig}
	f.proxy = &httputil.ReverseProxy{
		Transport:     &scrubbingTransport{rt: tr, token: cfg.Token},
		FlushInterval: -1, // SSE from the model door
		Rewrite:       f.rewrite,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			cfg.Logf("fwd: upstream error: %s", scrub(err.Error(), cfg.Token))
			http.Error(w, "bad gateway", http.StatusBadGateway)
		},
		// Redirects are responses to the fence; fwd never follows them (a ReverseProxy doesn't), and
		// Location is dropped by scrubbingTransport, together with everything that echoes the token.
	}
	return f, nil
}

func hostPort(u *url.URL) string {
	h := u.Host
	if u.Port() == "" {
		if u.Scheme == "https" {
			return net.JoinHostPort(u.Hostname(), "443")
		}
		return net.JoinHostPort(u.Hostname(), "80")
	}
	return h
}

type ctxKey struct{}

type route struct {
	door, rest string
	body       []byte
}

// splitDoor turns "/model/v1/messages" into ("model", "/v1/messages").
func splitDoor(p string) (string, string) {
	rest := strings.TrimPrefix(p, "/")
	i := strings.IndexByte(rest, '/')
	if i < 0 {
		return rest, "/"
	}
	return rest[:i], rest[i:]
}

func (f *Forwarder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/_fwd/health" && r.Method == http.MethodGet {
		w.Write([]byte("ok\n")) // says nothing about the token, doors or generation
		return
	}
	deny := func(code int, why string) {
		f.countDeny(why)
		f.cfg.Logf(`{"fwd":"deny","method":%q,"path":%q,"why":%q}`, clip(r.Method), clip(r.URL.Path), why)
		http.Error(w, why, code)
	}
	if r.URL.IsAbs() || r.Host == "" && r.URL.Host != "" { // proxy-style request
		deny(http.StatusForbidden, "not a door route")
		return
	}
	if r.Method != strings.ToUpper(r.Method) { // "put" must not slip past a door rule written for PUT
		deny(http.StatusForbidden, "method must be upper case")
		return
	}
	// A protocol switch would turn the connection into a tunnel the door rules never see (the proxy hijacks
	// it and copies bytes both ways), so it is refused here rather than left to the proxy's defaults.
	if r.Header.Get("Upgrade") != "" || headerHasToken(r.Header, "Connection", "upgrade") {
		deny(http.StatusForbidden, "protocol upgrade refused")
		return
	}
	clean, ok := CleanPath(r.URL)
	if !ok {
		deny(http.StatusForbidden, "unclean path")
		return
	}
	door, rest := splitDoor(clean)
	if _, known := f.cfg.Doors[door]; !known {
		deny(http.StatusForbidden, "not a door route")
		return
	}
	// git is the sidecar's own: a request that carries its secret may use GitRules and nothing else; any other
	// request, whatever rules were configured, never reaches a /git/ path (the forwarder injects the token for
	// whoever asks, so a fence that could POST git-receive-pack would skip every check the sidecar makes).
	rules := f.cfg.Rules
	gate := r.Header.Get(GitHeader)
	isGit := isGitPath(rest)
	gated := gate != "" && f.cfg.GitSecret != "" && subtle.ConstantTimeCompare([]byte(gate), []byte(f.cfg.GitSecret)) == 1
	switch {
	case gate != "" && !gated:
		deny(http.StatusForbidden, "not a door route")
		return
	case isGit && !gated, gated && !isGit:
		deny(http.StatusForbidden, "not a door route")
		return
	case gated:
		rules = GitRules
	}
	if v := Check(rules, door, r.Method, rest); v != Allow {
		deny(http.StatusForbidden, "refused: "+v.String())
		return
	}
	if f.cfg.Now().Unix() >= f.expiry() {
		deny(http.StatusServiceUnavailable, "generation ended")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead && QueryHasDecisionWord(r.URL.RawQuery) {
		deny(http.StatusForbidden, "refused: "+DenyDecision.String())
		return
	}
	// The whole body is read here: the proof is bound to its hash, so the door can tell a body
	// the session sent from one an interceptor substituted.
	var body []byte
	if r.Body != nil {
		var err error
		if body, err = io.ReadAll(http.MaxBytesReader(w, r.Body, f.cfg.MaxBody)); err != nil {
			deny(http.StatusRequestEntityTooLarge, "body too large")
			return
		}
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	f.counts.ok.Add(1)
	f.proxy.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, route{door, rest, body})))
}

func (f *Forwarder) expiry() int64 {
	parts := strings.Split(f.cfg.Token, ".")
	if len(parts) != 3 {
		return 0
	}
	b, err := token.B64().DecodeString(parts[1])
	if err != nil {
		return 0
	}
	var c struct {
		Exp int64 `json:"exp"`
	}
	if json.Unmarshal(b, &c) != nil {
		return 0
	}
	return c.Exp
}

// Expiry is when the token (and so this forwarder) ends.
func (f *Forwarder) Expiry() time.Time { return time.Unix(f.expiry(), 0) }

func (f *Forwarder) rewrite(pr *httputil.ProxyRequest) {
	dr := pr.In.Context().Value(ctxKey{}).(route)
	base := f.cfg.Doors[dr.door]
	out := pr.Out
	out.URL.Scheme, out.URL.Host = base.Scheme, base.Host
	// CleanPath checked rest in its escaped form; the door gets exactly those bytes.
	raw := strings.TrimSuffix(base.EscapedPath(), "/") + dr.rest
	out.URL.Path, _ = url.PathUnescape(raw)
	out.URL.RawPath = raw
	out.Host = base.Host

	// Drop everything the fence could use to pose as someone: its own credentials,
	// any proof header, and identity-ish headers. Doors strip them again, but the
	// forwarder must not rely on that.
	for k := range out.Header {
		lk := strings.ToLower(k)
		if lk == "authorization" || lk == "x-api-key" || lk == "proxy-authorization" ||
			lk == "cookie" || lk == strings.ToLower(token.ProofHeader) ||
			strings.HasPrefix(lk, "tailscale-") || strings.HasPrefix(lk, "x-forwarded-") ||
			strings.HasPrefix(lk, "x-ccsbx-") || lk == "forwarded" || lk == "x-real-ip" {
			out.Header.Del(k)
		}
	}
	proof, err := token.SignProof(f.cfg.Key, out.Method, out.URL.RequestURI(), "ccsbx-"+dr.door, f.cfg.Token, dr.body, f.cfg.Now())
	if err != nil {
		out.Header.Set(token.ProofHeader, "")
	}
	out.Header.Set("Authorization", "Bearer "+f.cfg.Token)
	out.Header.Set(token.ProofHeader, proof)
}

// Stats are for tests and the health line, never for the fence.
func (f *Forwarder) Stats() (ok, denied int64) { return f.counts.ok.Load(), f.counts.denied.Load() }

func scrub(s, tok string) string {
	if tok == "" {
		return s
	}
	return strings.ReplaceAll(s, tok, "[token]")
}

// scrubbingTransport removes from every response the fence will see: Location and Set-Cookie, and any
// header or trailer value that holds the session token (a door that echoes Authorization back). It sits
// at the transport, not in ModifyResponse, because ReverseProxy relays 1xx responses (103 Early Hints)
// and trailers WITHOUT calling ModifyResponse. Bodies are not scanned (a stream can't be, cheaply); a
// door that echoes the token in a body is a door bug.
type scrubbingTransport struct {
	rt    http.RoundTripper
	token string
}

func (t *scrubbingTransport) scrub(h map[string][]string) {
	if h == nil {
		return
	}
	delete(h, "Location")
	delete(h, "Set-Cookie")
	if t.token == "" {
		return
	}
	for k, vs := range h {
		for _, v := range vs {
			if strings.Contains(v, t.token) {
				delete(h, k)
				break
			}
		}
	}
}

func (t *scrubbingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// Registered after ReverseProxy's own trace, so this hook runs first and the proxy copies the
	// already-scrubbed 1xx header to the fence.
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		Got1xxResponse: func(_ int, h textproto.MIMEHeader) error { t.scrub(h); return nil },
	}))
	resp, err := t.rt.RoundTrip(req)
	if err != nil {
		return resp, err
	}
	t.scrub(resp.Header)
	// Always wrapped: a door can send a trailer it never announced, and then resp.Trailer is nil here and
	// only filled in at EOF.
	resp.Body = &scrubBody{ReadCloser: resp.Body, resp: resp, t: t}
	return resp, nil
}

// scrubBody scrubs the trailers once the body has been read (they are filled in only then).
type scrubBody struct {
	io.ReadCloser
	resp *http.Response
	t    *scrubbingTransport
}

func (b *scrubBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil {
		b.t.scrub(b.resp.Trailer)
	}
	return n, err
}

func (b *scrubBody) Close() error {
	err := b.ReadCloser.Close()
	b.t.scrub(b.resp.Trailer)
	return err
}

// headerHasToken reports whether any value of header k lists token (comma separated, case-insensitive).
func headerHasToken(h http.Header, k, token string) bool {
	for _, v := range h.Values(k) {
		for _, t := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(t), token) {
				return true
			}
		}
	}
	return false
}

// isGitPath reports whether a door path is under /git, comparing the first segment without regard to case: a door that
// matches paths case-insensitively must not be reachable as /Git/... by a caller without the sidecar's secret.
func isGitPath(rest string) bool {
	first := strings.SplitN(strings.TrimPrefix(rest, "/"), "/", 2)[0]
	return strings.EqualFold(first, "git")
}

// clip bounds a request field in a log line: the fence chooses it, and an unbounded line could break
// whoever reads fwd's log (ccsbx-root relays it line by line).
func clip(v string) string {
	if len(v) > 256 {
		return v[:256] + "…"
	}
	return v
}
