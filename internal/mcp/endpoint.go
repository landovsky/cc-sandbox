// endpoint.go is the endpoint's request path: who is calling, which server, is it a tools/call, ask
// the Decider, forward the body unchanged, log. It exists so there is exactly one place where an
// agent's MCP traffic meets a tool credential, and that place refuses what it can't read.
//
// One request, in order:
//  1. GET /health answers "ok". Everything else must be /mcp/<name> with POST, GET or DELETE (the
//     streamable-HTTP transport's verbs); no query.
//  2. Who: Auth gives the Principal. On the local listener that is "hp-host" plus the caller's uid
//     from the socket table (D4); --local-uids narrows it.
//  3. Which server: the registry file <dir>/<name>.json, re-read now.
//  4. A POST body is parsed strictly (jsonrpc.go). Unparsable, a batch or a duplicate key: 400, not
//     forwarded. A tools/call goes to the Decider; anything but an explicit allow is a JSON-RPC error
//     back to the agent and nothing goes upstream. The "decision" line must be written first.
//  5. The body goes upstream byte for byte with an allowlist of headers (no Authorization, no
//     cookies). An upstream 401/403 becomes 502: a WWW-Authenticate challenge must never reach the
//     agent, or Claude Code would start an OAuth flow inside the fence.
//  6. The reply streams back (JSON or SSE). For a tools/call the endpoint reads the matching
//     response's outcome as it passes and writes the "done" line: sid, gen, server, tool, result,
//     bytes in and out, never argument or result values.

package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/landovsky/cc-sandbox/internal/door"
	"github.com/landovsky/cc-sandbox/internal/model"
	"github.com/landovsky/cc-sandbox/internal/ulid"
)

// MaxBody is the largest request body the endpoint reads (and the proof covers, later).
const MaxBody = 4 << 20

// maxScan bounds how much of one reply message the outcome scanner keeps.
const maxScan = 4 << 20

// AuthFunc says who sent r. status and why are used when err != nil.
type AuthFunc func(r *http.Request, body []byte) (p Principal, status int, err error)

// Endpoint serves /mcp/<name>.
type Endpoint struct {
	Reg       Registry
	Decider   Decider
	Log       *door.Logger
	Auth      AuthFunc
	Transport http.RoundTripper // upstream for url servers; nil = DefaultTransport()
	// WrapRunDir is where run servers' sockets are (WrapSocket); "" = DefaultWrapRunDir.
	WrapRunDir string

	wrapMu sync.Mutex
	wrapTr map[string]*http.Transport
	Logf   func(string, ...any)
	Now    func() time.Time
	// UID owns key files of url servers; nil = os.Geteuid() (tests set it).
	UID *int
	// CheckHost, when set, must accept the request's Host header (DNS-rebinding guard).
	CheckHost func(host string) bool
	// Prefix is the path before <name>: "/mcp/" on the local listener (the default), "/" on the
	// fenced one (fwd strips its /mcp door segment).
	Prefix string
	// Grants, when set, must allow this principal to reach this server (the profile check, step 7).
	Grants func(p Principal, server string) error
	// OAuth holds shape C servers' tokens (step 6); nil = every oauth server answers "needs a login".
	OAuth *Custody
	// Recheck is how often an open request of a session re-checks that its generation is live; a
	// revoked one is cut (default 5s).
	Recheck time.Duration

	reports    chan struct{} // bounds report goroutines
	reportOnce sync.Once
}

// Record is one log line. It never carries argument or result values.
type Record struct {
	TS        string `json:"ts"`
	Event     string `json:"event"` // decision | done | refused
	ID        string `json:"request_id,omitempty"`
	Principal string `json:"principal,omitempty"`
	SID       string `json:"sid,omitempty"`
	Gen       *int   `json:"gen,omitempty"`
	Profile   string `json:"profile,omitempty"`
	UID       *int   `json:"uid,omitempty"`
	Server    string `json:"server,omitempty"`
	Method    string `json:"method,omitempty"`
	Tool      string `json:"tool,omitempty"`
	Result    string `json:"result"`
	Why       string `json:"why,omitempty"`
	Decider   string `json:"decider,omitempty"`
	PolicyID  string `json:"policy_id,omitempty"`
	BytesOut  int    `json:"bytes_out"`          // request body, agent -> server
	BytesIn   int64  `json:"bytes_in,omitempty"` // reply, server -> agent
	Status    int    `json:"status,omitempty"`
	MS        int64  `json:"ms,omitempty"`
}

// DefaultTransport is the upstream transport: no proxy from the environment, bounded header wait.
func DefaultTransport() *http.Transport {
	return &http.Transport{
		Proxy: nil, ForceAttemptHTTP2: true, MaxIdleConns: 32, IdleConnTimeout: 90 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 5 * time.Minute,
	}
}

func (e *Endpoint) uid() int {
	if e.UID != nil {
		return *e.UID
	}
	return os.Geteuid()
}

func (e *Endpoint) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// inHeaders may go upstream; everything else (Authorization, Cookie, X-Ccsbx-*) is dropped.
var inHeaders = []string{"Content-Type", "Accept", "Mcp-Session-Id", "Mcp-Protocol-Version", "Last-Event-Id"}

// outHeaders may come back to the agent.
var outHeaders = []string{"Content-Type", "Mcp-Session-Id", "Cache-Control"}

func writeRPC(w http.ResponseWriter, status int, id json.RawMessage, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	w.Write(rpcError(id, code, msg))
}

// jsonUTF8 accepts exactly one Content-Type: application/json with no parameter but an optional
// charset=utf-8.
func jsonUTF8(v []string) bool {
	if len(v) != 1 {
		return false
	}
	mt, params, err := mime.ParseMediaType(v[0])
	if err != nil || mt != "application/json" {
		return false
	}
	for k, val := range params {
		if k != "charset" || !strings.EqualFold(val, "utf-8") {
			return false
		}
	}
	return true
}

// passMethods go upstream without a decision: they list or negotiate and act on nothing. Every other
// method except tools/call is refused (fail closed): resources/read, prompts/get or
// completion/complete can read or act, and the policy contract covers tools only.
var passMethods = map[string]bool{
	"":           true, // a response or error to a server request (sampling, elicitation, roots)
	"initialize": true, "ping": true, "tools/list": true, "resources/list": true,
	"resources/templates/list": true, "prompts/list": true, "logging/setLevel": true,
}

// Passes reports whether a non-call method goes upstream unchecked.
func Passes(method string) bool {
	return passMethods[method] || strings.HasPrefix(method, "notifications/")
}

// ServerName returns <name> for a path /mcp/<name>, or "".
func ServerName(path string) string { return serverName(path, "/mcp/") }

func serverName(path, prefix string) string {
	if prefix == "" {
		prefix = "/mcp/"
	}
	n, ok := strings.CutPrefix(path, prefix)
	if !ok || strings.Contains(n, "/") {
		return ""
	}
	return n
}

func (e *Endpoint) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet && r.URL.Path == "/health" {
		io.WriteString(w, "ok\n")
		return
	}
	start := e.now()
	rec := Record{ID: ulid.New(), Method: trunc(r.Method, 16)}
	write := func(event, result string) error {
		rec.TS, rec.Event, rec.Result = e.now().UTC().Format(time.RFC3339Nano), event, result
		return e.Log.Write(rec)
	}
	refuse := func(status int, id json.RawMessage, result, why, msg string) {
		rec.Why = why
		if err := write("refused", result); err != nil && status < 500 {
			status, msg = http.StatusServiceUnavailable, "the MCP endpoint cannot log"
		}
		writeRPC(w, status, id, -32600, msg)
	}

	// 1. Route.
	name := serverName(r.URL.Path, e.Prefix)
	rec.Server = trunc(name, 64)
	if name == "" || r.URL.RawQuery != "" {
		refuse(http.StatusNotFound, nil, "refused-route", "not /mcp/<name>", "not an MCP endpoint route")
		return
	}
	switch r.Method {
	case http.MethodPost, http.MethodGet, http.MethodDelete:
	default:
		refuse(http.StatusMethodNotAllowed, nil, "refused-method", "method "+rec.Method, "method not allowed")
		return
	}
	if r.Header.Get("Origin") != "" {
		// A browser page (DNS rebinding, or a cross-site POST) must not become a local caller. MCP clients
		// that aren't browsers send no Origin.
		refuse(http.StatusForbidden, nil, "refused-origin", "request carries an Origin header", "browser requests are refused")
		return
	}
	if e.CheckHost != nil && !e.CheckHost(r.Host) {
		refuse(http.StatusForbidden, nil, "refused-host", "Host is not this endpoint's address", "wrong Host")
		return
	}
	if r.Method == http.MethodPost && !jsonUTF8(r.Header.Values("Content-Type")) {
		// The checker reads UTF-8. A server that honours charset=utf-7 (body-parser does) would read
		// different bytes as a different message, so any other charset is refused.
		refuse(http.StatusUnsupportedMediaType, nil, "refused-content-type", "Content-Type is not application/json in UTF-8", "Content-Type must be application/json (UTF-8)")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBody))
	if err != nil {
		refuse(http.StatusRequestEntityTooLarge, nil, "refused-size", "body over MaxBody", "request too large")
		return
	}
	rec.BytesOut = len(body)

	// 2. Who.
	p, status, err := e.Auth(r, body)
	if err != nil {
		refuse(status, nil, "refused-auth", err.Error(), "caller refused")
		return
	}
	rec.Principal, rec.SID, rec.Profile = p.Key(), p.SID, p.Profile
	if p.Kind == "session" {
		gen := p.Gen
		rec.Gen = &gen
	}
	if p.UID >= 0 {
		uid := p.UID
		rec.UID = &uid
	}

	if e.Grants != nil {
		if err := e.Grants(p, name); err != nil {
			refuse(http.StatusForbidden, nil, "refused-profile", err.Error(), "this session's profile does not grant this MCP server")
			return
		}
	}
	// A session's request is cut the moment its generation is revoked or superseded (an open SSE
	// stream included), not when its token expires.
	var revoked atomic.Bool
	if p.live != nil {
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		every := e.Recheck
		if every <= 0 {
			every = 5 * time.Second
		}
		go func() {
			t := time.NewTicker(every)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					if !p.live() {
						revoked.Store(true)
						cancel()
						return
					}
				}
			}
		}()
		r = r.WithContext(ctx)
	}

	// 3. Which server.
	srv, err := e.Reg.Get(name)
	if errors.Is(err, ErrNotRegistered) {
		refuse(http.StatusNotFound, nil, "refused-server", "not registered", "no such MCP server")
		return
	}
	if err != nil {
		refuse(http.StatusServiceUnavailable, nil, "refused-registry", err.Error(), "the MCP endpoint cannot read its registry")
		return
	}
	key := ""
	if srv.Header != "" {
		// re-read on every request: a new key takes effect at once. CredErr never quotes the content.
		if key, err = model.ReadCredential(srv.KeyFile, e.uid()); err != nil {
			refuse(http.StatusServiceUnavailable, nil, "refused-credential", err.Error(), "the MCP endpoint has no usable key for this server")
			return
		}
	}

	// 4. What, and may it.
	var msg *Msg
	if r.Method == http.MethodPost {
		if msg, err = ParseMsg(body); err != nil {
			why := "not one unambiguous JSON-RPC object" // fixed: parser errors can quote keys or bytes of the body
			if errors.Is(err, ErrBatch) {
				why = "batch"
			}
			refuse(http.StatusBadRequest, nil, "refused-parse", why, "request is not one unambiguous JSON-RPC message")
			return
		}
		rec.Method = trunc(msg.Method, 64)
		if !msg.IsCall() && !Passes(msg.Method) {
			rec.Why = "method not served"
			if err := write("refused", "refused-method"); err != nil {
				writeRPC(w, http.StatusServiceUnavailable, msg.ID, -32603, "the MCP endpoint cannot log")
				return
			}
			writeRPC(w, http.StatusOK, msg.ID, -32601, "method not served by the MCP endpoint (only tools are checked)")
			return
		}
	} else if len(body) != 0 {
		refuse(http.StatusBadRequest, nil, "refused-body", r.Method+" with a body", r.Method+" takes no body")
		return
	}
	call := msg != nil && msg.IsCall()
	var dec Decision
	if call {
		rec.Tool = trunc(msg.Tool, 128)
		rec.Decider = e.Decider.Name()
		dec, err = e.Decider.Decide(r.Context(), &DecideRequest{
			V: 1, Principal: p, Action: "mcp__" + name + "__" + msg.Tool,
			Resource: Resource{Server: name, Tool: msg.Tool}, Arguments: msg.Args,
			Context: DecideContext{BytesOut: len(body)}, RequestID: rec.ID,
		})
		if err != nil {
			if e.Logf != nil {
				e.Logf("mcp: policy server: %v", err)
			}
			dec = Decision{Decision: "deny", Reason: ReasonUnavailable}
		}
		rec.Why, rec.PolicyID = dec.Reason, dec.PolicyID
		if !dec.Allowed() {
			if err := write("decision", "denied"); err != nil {
				writeRPC(w, http.StatusServiceUnavailable, msg.ID, -32603, "the MCP endpoint cannot log")
				return
			}
			writeRPC(w, http.StatusOK, msg.ID, -32001, "denied by policy: "+dec.Reason)
			return
		}
		if err := write("decision", "allowed"); err != nil {
			writeRPC(w, http.StatusServiceUnavailable, msg.ID, -32603, "the MCP endpoint cannot log")
			return
		}
	}

	// A generation revoked while the decision was pending gets nothing: check once more right before
	// anything leaves (the watcher only ticks every Recheck). Checked again before an OAuth retry.
	revokedNow := func() bool {
		if p.live == nil || p.live() {
			return false
		}
		var id json.RawMessage
		if msg != nil {
			id = msg.ID
		}
		rec.Why = "generation revoked or superseded"
		write("refused", "refused-revoked")
		writeRPC(w, http.StatusUnauthorized, id, -32600, "session pass refused")
		return true
	}
	if revokedNow() {
		return
	}

	// 5. Forward. An OAuth server's token comes from the store now (after the decision, so a denied call
	// never makes the endpoint refresh); without one the agent gets a tool error naming the human fix.
	bearer := ""
	if srv.OAuth {
		if bearer, err = e.oauthToken(srv, ""); err != nil {
			e.oauthFail(w, msg, &rec, write, name, err)
			return
		}
		// a refresh can take seconds (--oauth-timeout): a generation revoked meanwhile gets nothing
		if revokedNow() {
			return
		}
	}
	target, tr := srv.URL, e.Transport
	if tr == nil {
		tr = DefaultTransport()
	}
	if len(srv.Run) > 0 {
		target, tr = "http://wrap/mcp", e.wrapTransport(name)
	}
	send := func() (*http.Response, error) {
		up, err := http.NewRequestWithContext(r.Context(), r.Method, target, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		for _, h := range inHeaders {
			if v := r.Header.Values(h); len(v) > 0 {
				up.Header[h] = append([]string(nil), v...)
			}
		}
		if r.Method == http.MethodPost {
			up.Header.Set("Content-Type", "application/json") // the bytes we read are the bytes it reads
		}
		if srv.Header != "" {
			up.Header.Set(srv.Header, srv.KeyPrefix+key) // the only place the key goes; never logged, never back
		}
		if bearer != "" {
			up.Header.Set("Authorization", "Bearer "+bearer) // the same for an OAuth token
		}
		return tr.RoundTrip(up)
	}
	resp, err := send()
	if err == nil && srv.OAuth && resp.StatusCode == http.StatusUnauthorized {
		// The vendor refused the token (revoked, or expired early). It never ran the call, so one refresh
		// and one retry are safe; a second 401 means the login itself is gone. The challenge never passes.
		resp.Body.Close()
		if bearer, err = e.oauthToken(srv, bearer); err != nil {
			e.oauthFail(w, msg, &rec, write, name, err)
			return
		}
		if revokedNow() {
			return
		}
		if resp, err = send(); err == nil && resp.StatusCode == http.StatusUnauthorized {
			resp.Body.Close()
			e.oauthFail(w, msg, &rec, write, name, &OAuthError{Code: "token_refused", Login: true, Detail: "the vendor refused a freshly refreshed token"})
			return
		}
	}
	if err != nil {
		if revoked.Load() {
			e.fail(w, msg, &rec, write, "cut-revoked", "generation revoked or superseded")
			return
		}
		e.fail(w, msg, &rec, write, "upstream-failed", trunc(err.Error(), 200))
		return
	}
	defer resp.Body.Close()
	rec.Status = resp.StatusCode
	switch resp.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusProxyAuthRequired:
		// never pass an auth challenge to the agent (OAuth servers were refreshed and retried above)
		e.fail(w, msg, &rec, write, "upstream-auth", "upstream answered "+resp.Status)
		return
	}

	// 6. Reply.
	for _, h := range outHeaders {
		if v := resp.Header.Values(h); len(v) > 0 {
			w.Header()[h] = append([]string(nil), v...)
		}
	}
	w.WriteHeader(resp.StatusCode)
	var sc *scanner
	if call {
		sc = newScanner(resp.Header.Get("Content-Type"), msg.ID)
	}
	n, cerr := copyFlush(w, resp.Body, sc)
	rec.BytesIn = n
	if !call {
		if revoked.Load() {
			rec.MS = e.now().Sub(start).Milliseconds()
			write("done", "cut-revoked")
		}
		return
	}
	result := sc.result()
	if revoked.Load() && result == "unknown" {
		result = "cut-revoked"
	}
	if resp.StatusCode/100 != 2 {
		result = "upstream-http"
	}
	if cerr != nil && result == "unknown" {
		result = "cut"
	}
	rec.MS = e.now().Sub(start).Milliseconds()
	if err := write("done", result); err != nil && e.Logf != nil {
		e.Logf("mcp: cannot write done line for %s: %v", rec.ID, err)
	}
	e.reportOnce.Do(func() { e.reports = make(chan struct{}, 64) })
	select {
	case e.reports <- struct{}{}:
	default:
		if e.Logf != nil {
			e.Logf("mcp: report %s dropped (64 in flight)", rec.ID)
		}
		return
	}
	go func(rep Report) {
		defer func() { <-e.reports }()
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := e.Decider.Report(ctx, &rep); err != nil && e.Logf != nil {
			e.Logf("mcp: report %s: %v", rep.RequestID, err)
		}
	}(Report{V: 1, RequestID: rec.ID, Principal: p, BytesIn: n})
}

// wrapTransport dials the wrapped server's unix socket (one transport per server, kept).
func (e *Endpoint) wrapTransport(name string) *http.Transport {
	e.wrapMu.Lock()
	defer e.wrapMu.Unlock()
	if t, ok := e.wrapTr[name]; ok {
		return t
	}
	dir := e.WrapRunDir
	if dir == "" {
		dir = DefaultWrapRunDir
	}
	sock := WrapSocket(dir, name)
	t := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		},
		MaxIdleConns: 8, IdleConnTimeout: 60 * time.Second, ResponseHeaderTimeout: 10 * time.Minute,
	}
	if e.wrapTr == nil {
		e.wrapTr = map[string]*http.Transport{}
	}
	e.wrapTr[name] = t
	return t
}

func (e *Endpoint) oauthToken(srv *Server, rejected string) (string, error) {
	if e.OAuth == nil {
		return "", &OAuthError{Code: "no_token_store", Login: false, Detail: "this endpoint was started without a token store"}
	}
	return e.OAuth.Token(srv, rejected)
}

// oauthFail answers an OAuth server's request that has no usable token. Never a 401 and never a
// challenge: a tools/call gets a tool error (isError) whose text names the human fix, another request
// a JSON-RPC error with the same text, so the agent tells the user instead of starting a login.
func (e *Endpoint) oauthFail(w http.ResponseWriter, msg *Msg, rec *Record, write func(string, string) error, name string, err error) {
	var oe *OAuthError
	if !errors.As(err, &oe) {
		oe = &OAuthError{Code: "oauth_failed", Detail: err.Error()}
	}
	rec.Why = oe.Code + ": " + trunc(oe.Detail, 200)
	result := "needs-login"
	if !oe.Login {
		result = "oauth-failed"
	}
	if werr := write("done", result); werr != nil && e.Logf != nil {
		e.Logf("mcp: cannot write done line for %s: %v", rec.ID, werr)
	}
	if e.Logf != nil {
		e.Logf("mcp: oauth %s: %s (%s); the fix: sudo -u ccsbx-mcp ccsbx mcp login %s", name, result, rec.Why, name)
	}
	hint := LoginHint(name, oe)
	switch {
	case msg != nil && msg.IsCall():
		b, _ := json.Marshal(struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      json.RawMessage `json:"id"`
			Result  any             `json:"result"`
		}{"2.0", msg.ID, map[string]any{"content": []map[string]string{{"type": "text", "text": hint}}, "isError": true}})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write(b)
	case msg != nil && len(msg.ID) > 0:
		writeRPC(w, http.StatusOK, msg.ID, -32002, hint)
	default:
		writeRPC(w, http.StatusServiceUnavailable, nil, -32002, hint)
	}
}

// fail answers a request that was allowed (or needed no decision) but could not be served.
func (e *Endpoint) fail(w http.ResponseWriter, msg *Msg, rec *Record, write func(string, string) error, result, why string) {
	rec.Why = why
	write("done", result)
	var id json.RawMessage
	if msg != nil {
		id = msg.ID
	}
	writeRPC(w, http.StatusBadGateway, id, -32603, "the MCP server could not be reached")
}

// copyFlush streams src to w, flushing after each read (SSE must not sit in a buffer), feeding sc.
func copyFlush(w http.ResponseWriter, src io.Reader, sc *scanner) (int64, error) {
	rc := http.NewResponseController(w)
	buf := make([]byte, 32<<10)
	var n int64
	for {
		k, err := src.Read(buf)
		if k > 0 {
			if sc != nil {
				sc.Write(buf[:k])
			}
			if _, werr := w.Write(buf[:k]); werr != nil {
				return n, werr
			}
			n += int64(k)
			rc.Flush()
		}
		if err == io.EOF {
			return n, nil
		}
		if err != nil {
			return n, err
		}
	}
}

// scanner reads the outcome of one call from its reply as it streams past: a JSON body, or an SSE
// stream whose events carry JSON-RPC messages.
type scanner struct {
	sse  bool
	id   json.RawMessage
	buf  []byte // JSON body, or the current SSE line
	data []byte // the current SSE event's data
	over bool
	res  string
}

func newScanner(ct string, id json.RawMessage) *scanner {
	return &scanner{sse: strings.HasPrefix(strings.ToLower(strings.TrimSpace(ct)), "text/event-stream"), id: id}
}

func (s *scanner) Write(p []byte) {
	if s.res != "" {
		return
	}
	if !s.sse {
		if len(s.buf)+len(p) > maxScan {
			s.over = true
			return
		}
		s.buf = append(s.buf, p...)
		return
	}
	for _, c := range p {
		if c != '\n' {
			if len(s.buf) < maxScan {
				s.buf = append(s.buf, c)
			} else {
				s.over = true
			}
			continue
		}
		line := bytes.TrimSuffix(s.buf, []byte("\r"))
		s.buf = s.buf[:0]
		if len(line) == 0 { // end of event
			if r, ok := outcome(s.data, s.id); ok {
				s.res = r
				return
			}
			s.data = s.data[:0]
			continue
		}
		if d, ok := bytes.CutPrefix(line, []byte("data:")); ok {
			d = bytes.TrimPrefix(d, []byte(" "))
			if len(s.data) > 0 {
				s.data = append(s.data, '\n')
			}
			if len(s.data)+len(d) < maxScan {
				s.data = append(s.data, d...)
			} else {
				s.over = true
			}
		}
	}
}

// result is the call's outcome: ok | tool-error | rpc-error | unknown (no matching reply seen, or
// too large to read).
func (s *scanner) result() string {
	if s.res != "" {
		return s.res
	}
	if !s.sse && !s.over {
		if r, ok := outcome(s.buf, s.id); ok {
			return r
		}
	}
	return "unknown"
}
