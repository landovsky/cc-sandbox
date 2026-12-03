// Package model is the model door (FD2, plan U4 "ccsp-model", run as `ccsbx model`). It exists so a
// fenced Claude Code can talk to Anthropic without ever holding the credential: fwd (FD1) sends
// /model/... here with the session token and a proof, and the door is the only process on hp that
// reads the setup-token (or API key) and sends it upstream.
//
// One request, in order:
//  1. Token + proof of possession (internal/token, aud ccsbx-model) over the method, the RequestURI
//     and the body hash. Revoked, superseded or expired generations are refused (401, reason to the
//     log only). A stream in flight is cut once its token stops being live.
//  2. Route: POST /v1/messages, POST /v1/messages/count_tokens, GET /v1/models, GET /v1/models/<id>,
//     with a short query of known keys only (?beta=true). Anything else is 404/400, never forwarded.
//  3. Credential by the token's signed billing claim (invariant 18): "subscription" -> the
//     setup-token file, sent as Authorization: Bearer; "api" -> the API-key file, sent as x-api-key;
//     "stub" or a billing with no file configured -> 403. The file is re-read on every request (a swap
//     takes effect at once), must be a regular file owned by the door's uid with no group/other bits,
//     else 503. Inbound authorization/x-api-key/cookie and the x-ccsbx-* headers are dropped first
//     (U4s: upstream checks x-api-key before the bearer).
//  4. Redaction (internal/redact): every string leaf of the JSON body is scanned and secret-shaped
//     values are replaced before the body leaves. A body that isn't JSON is refused 400.
//  5. A "start" log line must be written or the call is refused 503 (inv 17). The "done" line
//     carries status, token usage, web searches and redaction counts. No prompt or reply text is
//     ever logged.
//  6. The request goes upstream with anthropic-beta and the body otherwise unchanged (U4s: the
//     Claude Code system prompt is what admits a setup-token; a 429 is passed back, never retried).
//     An upstream 401 means the credential is revoked or wrong: the door logs an "alert" line and
//     treats that exact credential as dead (503 at once, no upstream call) until the file changes.
package model

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/landovsky/cc-sandbox/internal/door"
	"github.com/landovsky/cc-sandbox/internal/redact"
	"github.com/landovsky/cc-sandbox/internal/token"
)

// DefaultAud is the model door's audience: fwd signs /model/... proofs for "ccsbx-model".
const DefaultAud = "ccsbx-model"

// DefaultUpstream is Anthropic's API.
const DefaultUpstream = "https://api.anthropic.com"

// MaxCredential bounds a credential file: a setup-token is ~108 bytes, an API key ~108.
const MaxCredential = 4096

// Door is the model door. Set the fields, then serve it with an http.Server.
type Door struct {
	V        *token.Verifier
	Upstream *url.URL
	// Transport sends upstream (default: a Transport with no proxy, TLS 1.2+, 10 min header wait).
	Transport http.RoundTripper
	// Creds maps a billing claim to its credential file: "subscription" and/or "api".
	Creds  map[string]string
	Redact *redact.Scanner
	Log    *door.Logger
	// UID is the owner a credential file must have (default: the door's effective uid).
	UID *int
	// Recheck is how often a response in flight asks whether its token is still live (default 5s).
	Recheck time.Duration
	// MaxInflight caps concurrent upstream calls; past it a call gets 503 (default 64).
	MaxInflight int
	Now         func() time.Time

	inflight atomic.Int64
	calls    sync.WaitGroup // every call in ServeHTTP; Drain waits for their "done" lines
	closing  atomic.Bool    // set by Drain: a call cut now is "cut-shutdown"
	mu       sync.Mutex
	dead     map[string][32]byte // billing -> hash of the credential upstream refused
}

func (d *Door) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

// Record is one log line. Fields that don't apply are left out. It never holds prompt or reply
// text, and never a credential.
type Record struct {
	Door    string `json:"door"`  // always "model"
	Event   string `json:"event"` // start | done | refused | alert
	Result  string `json:"result,omitempty"`
	Why     string `json:"why,omitempty"`
	Sub     string `json:"sub,omitempty"`
	SID     string `json:"sid,omitempty"`
	Gen     *int   `json:"gen,omitempty"`
	Profile string `json:"profile,omitempty"`
	Billing string `json:"billing,omitempty"`
	// UnverifiedSub is the sub a refused token CLAIMED: never trusted, only logged.
	UnverifiedSub string   `json:"unverified_sub,omitempty"`
	Method        string   `json:"method,omitempty"`
	Path          string   `json:"path,omitempty"`
	Model         string   `json:"model,omitempty"`
	Stream        bool     `json:"stream,omitempty"`
	Status        int      `json:"status,omitempty"`
	In            *int64   `json:"tokens_in,omitempty"`
	Out           *int64   `json:"tokens_out,omitempty"`
	CacheRead     *int64   `json:"cache_read,omitempty"`
	CacheCreate   *int64   `json:"cache_create,omitempty"`
	WebSearch     *int64   `json:"web_search,omitempty"`
	ErrType       string   `json:"error_type,omitempty"` // upstream's error.type on a non-2xx
	Redacted      int      `json:"redacted,omitempty"`   // values replaced in the body
	RedactRules   []string `json:"redact_rules,omitempty"`
	SignedHits    int      `json:"signed_hits,omitempty"` // found in thinking/signature, sent as is
	RequestID     string   `json:"request_id,omitempty"`  // upstream request-id, for support
	BytesUp       int      `json:"bytes_up,omitempty"`
	DurMS         *int64   `json:"dur_ms,omitempty"`
	TS            string   `json:"ts"`
}

// trunc bounds a field taken from an unauthenticated or client-chosen value.
func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

var modelID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$`) // no leading dot: "/v1/models/.." is not a model

// route says whether method+path is one the door forwards.
func route(method, path string) bool {
	switch {
	case method == http.MethodPost && (path == "/v1/messages" || path == "/v1/messages/count_tokens"):
		return true
	case method == http.MethodGet && path == "/v1/models":
		return true
	case method == http.MethodGet && strings.HasPrefix(path, "/v1/models/"):
		id := strings.TrimPrefix(path, "/v1/models/")
		return modelID.MatchString(id) && !strings.Contains(id, "..")
	}
	return false
}

var queryKeys = map[string]bool{"beta": true, "limit": true, "after_id": true, "before_id": true}
var queryVal = regexp.MustCompile(`^[A-Za-z0-9._:-]{0,64}$`)

// cleanQuery keeps the query only if every key is known and every value short and plain: the
// query is outside the JSON body the scanner reads, so it must not be able to carry text.
func cleanQuery(raw string) (string, bool) {
	if raw == "" {
		return "", true
	}
	q, err := url.ParseQuery(raw)
	if err != nil || len(q) > 4 {
		return "", false
	}
	for k, vs := range q {
		if !queryKeys[k] || len(vs) != 1 || !queryVal.MatchString(vs[0]) {
			return "", false
		}
	}
	return q.Encode(), true
}

// passIn are the only request headers forwarded (lower case). Everything else is dropped: the fence's
// credentials, the door's own headers, forwarding hints, idempotency keys (they would let Go's
// transport resend a POST) and any header the fence made up to carry text past the body scanner.
// What passes is length-capped and scanned too (forwardHeaders).
var passIn = map[string]bool{"anthropic-version": true, "anthropic-beta": true, "content-type": true, "accept": true, "user-agent": true}

// maxHeaderValue caps a forwarded header value: real ones (a long anthropic-beta list) are < 1 KB.
const maxHeaderValue = 2048

// dropOut are response headers never passed back.
func dropOut(k string) bool {
	switch k {
	case "set-cookie", "connection", "keep-alive", "te", "trailer", "transfer-encoding", "upgrade",
		"content-length", "proxy-authenticate", "www-authenticate", "alt-svc":
		return true
	}
	return false
}

// CredErr is why a credential file can't be used. It never holds the file's content.
type CredErr struct{ Why string }

func (e *CredErr) Error() string { return e.Why }

// ReadCredential reads a credential file the door may use: a regular file of at most
// MaxCredential bytes, owned by uid, mode without any group/other bit, one line of printable
// ASCII. The error never quotes the content.
func ReadCredential(path string, uid int) (string, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", &CredErr{"missing: " + path}
		}
		return "", &CredErr{fmt.Sprintf("cannot open %s: %v", path, errors.Unwrap(err))}
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", &CredErr{"cannot stat " + path}
	}
	if !st.Mode().IsRegular() {
		return "", &CredErr{path + " is not a regular file"}
	}
	if st.Mode().Perm()&0o077 != 0 {
		return "", &CredErr{fmt.Sprintf("%s is mode %o; a credential file must be 0600", path, st.Mode().Perm())}
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok && int(sys.Uid) != uid {
		return "", &CredErr{fmt.Sprintf("%s is owned by uid %d, the door runs as %d", path, sys.Uid, uid)}
	}
	b, err := io.ReadAll(io.LimitReader(f, MaxCredential+1))
	if err != nil {
		return "", &CredErr{"cannot read " + path}
	}
	if len(b) > MaxCredential {
		return "", &CredErr{path + " is too large for a credential"}
	}
	s := strings.TrimSpace(string(b))
	if s == "" {
		return "", &CredErr{path + " is empty"}
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return "", &CredErr{path + " holds more than one printable token (whitespace or control bytes inside)"}
		}
	}
	return s, nil
}

// Shape describes a credential without revealing it: the prefix up to its second '-' and the length.
func Shape(s string) string {
	p, n := "", 0
	for i := 0; i < len(s) && i < 16; i++ {
		if s[i] == '-' {
			if n++; n == 2 {
				p = s[:i+1]
				break
			}
		}
	}
	return fmt.Sprintf("%s… len %d", p, len(s))
}

func (d *Door) uid() int {
	if d.UID != nil {
		return *d.UID
	}
	return os.Geteuid()
}

func (d *Door) isDead(billing string, cred string) bool {
	h := sha256.Sum256([]byte(cred))
	d.mu.Lock()
	defer d.mu.Unlock()
	dh, ok := d.dead[billing]
	return ok && dh == h
}

func (d *Door) markDead(billing, cred string) {
	h := sha256.Sum256([]byte(cred))
	d.mu.Lock()
	if d.dead == nil {
		d.dead = map[string][32]byte{}
	}
	d.dead[billing] = h
	d.mu.Unlock()
}

func (d *Door) transport() http.RoundTripper {
	if d.Transport != nil {
		return d.Transport
	}
	return DefaultTransport()
}

// DefaultTransport ignores HTTP(S)_PROXY (the door's route to Anthropic is direct and fixed),
// wants TLS 1.2+ and waits up to 10 minutes for response headers (model calls are slow).
func DefaultTransport() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil
	t.TLSClientConfig = nil
	t.ForceAttemptHTTP2 = true
	t.ResponseHeaderTimeout = 10 * time.Minute
	t.MaxResponseHeaderBytes = 64 << 10
	return t
}

func (d *Door) recheck() time.Duration {
	if d.Recheck > 0 {
		return d.Recheck
	}
	return 5 * time.Second
}

func writeErr(w http.ResponseWriter, code int, typ, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	b, _ := json.Marshal(map[string]any{"type": "error", "error": map[string]string{"type": typ, "message": msg}})
	w.Write(append(b, '\n'))
}

// Drain is the second half of a shutdown: after http.Server.Shutdown gave calls in flight their grace
// time, cancel (the server's BaseContext cancel) cuts the ones still streaming, and Drain waits until
// each has written its "done" line, so a restart doesn't leave "start" lines with no token count.
func (d *Door) Drain(ctx context.Context, cancel context.CancelFunc) error {
	d.closing.Store(true)
	cancel()
	ok := make(chan struct{})
	go func() { d.calls.Wait(); close(ok) }()
	select {
	case <-ok:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (d *Door) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet && r.URL.Path == "/health" {
		io.WriteString(w, "ok\n")
		return
	}
	d.calls.Add(1)
	defer d.calls.Done()
	start := d.now()
	rec := Record{Door: "model", Method: trunc(r.Method, 16), Path: trunc(r.URL.Path, 128)}
	ts := func() string { return d.now().UTC().Format(time.RFC3339Nano) }
	refuse := func(code int, result, why, typ, msg string) {
		rec.Event, rec.Result, rec.Why, rec.TS = "refused", result, why, ts()
		if err := d.Log.Write(rec); err != nil && code < 500 {
			code, typ, msg = http.StatusServiceUnavailable, "api_error", "the model door cannot log"
		}
		writeErr(w, code, typ, msg)
	}

	// 1. Who is asking. The body is read whole: the proof is bound to its hash.
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, token.MaxBody))
	if err != nil {
		refuse(http.StatusRequestEntityTooLarge, "refused-size", "body over token.MaxBody", "request_too_large", "request too large")
		return
	}
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	c, err := d.V.Verify(tok, r.Header.Get(token.ProofHeader), r.Method, token.ProofPath(r), body, start)
	if err != nil {
		if uc, e := token.UnverifiedClaims(tok); e == nil {
			rec.UnverifiedSub = trunc(uc.Sub, 255)
		}
		refuse(http.StatusUnauthorized, "refused-auth", err.Error(), "authentication_error", "session token refused")
		return
	}
	gen := c.Gen()
	rec.Sub, rec.SID, rec.Gen, rec.Profile, rec.Billing = c.Sub, c.SID(), &gen, c.Profile, c.Billing

	// 2. Where to.
	if !route(r.Method, r.URL.Path) {
		refuse(http.StatusNotFound, "refused-route", "not a model route", "not_found_error", "not a model door route")
		return
	}
	query, ok := cleanQuery(r.URL.RawQuery)
	if !ok {
		refuse(http.StatusBadRequest, "refused-query", "query has unknown keys or long values", "invalid_request_error", "query refused by the model door")
		return
	}
	// Everything that leaves outside the JSON body: the allowlisted headers, the query values and a
	// model id in the path. They can't be redacted in place without breaking the call, so a
	// secret-shaped value in any of them refuses the call (fail closed).
	hdr, why := d.forwardHeaders(r.Header)
	for _, v := range []string{r.URL.RawQuery, r.URL.Path} {
		if why == "" {
			if u, err := url.QueryUnescape(v); err == nil {
				v = u
			}
			if _, ids := d.Redact.Text(v); len(ids) > 0 {
				why = "a secret-shaped value (" + ids[0] + ") in the path or query"
			}
		}
	}
	if why != "" {
		refuse(http.StatusBadRequest, "refused-unscannable", why, "invalid_request_error", "the model door refused a header, path or query value")
		return
	}

	// 3. Which credential: the signed billing claim decides, nothing in the request does.
	path, ok := d.Creds[c.Billing]
	if !ok || path == "" {
		refuse(http.StatusForbidden, "refused-billing", "no credential for billing "+c.Billing, "permission_error", "the model door serves no "+c.Billing+" billing")
		return
	}
	cred, err := ReadCredential(path, d.uid())
	if err != nil {
		refuse(http.StatusServiceUnavailable, "refused-credential", err.Error(), "api_error", "the model door has no usable credential")
		return
	}
	if d.isDead(c.Billing, cred) {
		refuse(http.StatusServiceUnavailable, "refused-credential-dead", "upstream refused this credential (401); install a new one", "api_error", "the model door's credential was refused upstream")
		return
	}

	// 4. Redact what leaves.
	if r.Method == http.MethodGet && len(body) != 0 {
		refuse(http.StatusBadRequest, "refused-body", "GET with a body", "invalid_request_error", "GET takes no body")
		return
	}
	if r.Method == http.MethodPost {
		out, hits, err := d.Redact.Body(body)
		if err != nil {
			refuse(http.StatusBadRequest, "refused-body", "body refused: "+err.Error(), "invalid_request_error", "body must be JSON with no secret-shaped object keys")
			return
		}
		body = out
		for _, h := range hits {
			if h.Altered {
				rec.Redacted++
			} else {
				rec.SignedHits++
			}
			if !contains(rec.RedactRules, h.Rule) && len(rec.RedactRules) < 16 {
				rec.RedactRules = append(rec.RedactRules, h.Rule)
			}
		}
		var meta struct {
			Model  string `json:"model"`
			Stream bool   `json:"stream"`
		}
		json.Unmarshal(body, &meta)
		rec.Model, rec.Stream = trunc(meta.Model, 128), meta.Stream
	} else if strings.HasPrefix(r.URL.Path, "/v1/models/") {
		rec.Model = strings.TrimPrefix(r.URL.Path, "/v1/models/")
	}
	rec.BytesUp = len(body)

	n := d.inflight.Add(1)
	defer d.inflight.Add(-1)
	if max := d.MaxInflight; (max > 0 && n > int64(max)) || (max <= 0 && n > 64) {
		refuse(http.StatusServiceUnavailable, "busy", "too many calls in flight", "overloaded_error", "the model door is busy")
		return
	}

	// 5. No log line, no call.
	rec.Event, rec.TS = "start", ts()
	if err := d.Log.Write(rec); err != nil {
		writeErr(w, http.StatusServiceUnavailable, "api_error", "the model door cannot log")
		return
	}
	done := func(result string, status int, u *usage) {
		dur := d.now().Sub(start).Milliseconds()
		rec.Event, rec.Result, rec.Status, rec.DurMS, rec.TS = "done", result, status, &dur, ts()
		if u != nil {
			rec.In, rec.Out, rec.CacheRead, rec.CacheCreate, rec.WebSearch = u.in, u.out, u.cacheRead, u.cacheCreate, u.web
			rec.ErrType = trunc(u.errType, 64)
		}
		d.Log.Write(rec)
	}

	// 6. Upstream.
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	target := *d.Upstream
	target.Path = strings.TrimSuffix(d.Upstream.Path, "/") + r.URL.Path
	target.RawPath, target.RawQuery = "", query
	out, err := http.NewRequestWithContext(ctx, r.Method, target.String(), bytes.NewReader(body))
	if err != nil {
		done("internal", 0, nil)
		writeErr(w, http.StatusInternalServerError, "api_error", "the model door could not build the call")
		return
	}
	out.Header = hdr
	out.GetBody = nil // the door never resends: no transparent retry on GOAWAY/REFUSED_STREAM either
	if r.Method == http.MethodGet {
		out.Body, out.ContentLength = http.NoBody, 0
	}
	if c.Billing == "subscription" {
		out.Header.Set("Authorization", "Bearer "+cred)
	} else {
		out.Header.Set("X-Api-Key", cred)
	}
	resp, err := d.transport().RoundTrip(out)
	if err != nil {
		why := "upstream-fail"
		if d.closing.Load() {
			why = "cut-shutdown"
		} else if r.Context().Err() != nil {
			why = "cut-client-gone"
		}
		rec.Why = trunc(strings.ReplaceAll(err.Error(), cred, "[credential]"), 200)
		done(why, 0, nil)
		writeErr(w, http.StatusBadGateway, "api_error", "the model door could not reach upstream")
		return
	}
	defer resp.Body.Close()
	rec.RequestID = trunc(resp.Header.Get("Request-Id"), 64)

	for k, vs := range resp.Header {
		lk := strings.ToLower(k)
		if dropOut(lk) {
			continue
		}
		for _, v := range vs {
			if !strings.Contains(v, cred) { // a header echoing the credential is dropped, never relayed
				w.Header().Add(k, v)
			}
		}
	}
	w.WriteHeader(resp.StatusCode)

	// Watch the token while the response flows: a revoked or superseded generation is cut.
	var cutWhy atomic.Value
	stopWatch := make(chan struct{})
	go func() {
		t := time.NewTicker(d.recheck())
		defer t.Stop()
		for {
			select {
			case <-stopWatch:
				return
			case <-t.C:
				if !d.V.Live(c, d.now()) {
					cutWhy.Store("cut-token-not-live")
					cancel()
					return
				}
			}
		}
	}()
	u := newUsage(strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream"))
	rc := http.NewResponseController(w)
	buf := make([]byte, 32<<10)
	result := "ok"
	for {
		nr, rerr := resp.Body.Read(buf)
		if nr > 0 {
			u.Write(buf[:nr])
			if _, werr := w.Write(buf[:nr]); werr != nil {
				result = "cut-client-gone"
				break
			}
			rc.Flush()
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			result = "cut-upstream"
			if d.closing.Load() {
				result = "cut-shutdown"
			} else if v, ok := cutWhy.Load().(string); ok {
				result = v
			} else if r.Context().Err() != nil {
				result = "cut-client-gone"
			}
			break
		}
	}
	close(stopWatch)
	u.finish()
	if result == "ok" && resp.StatusCode >= 300 {
		result = fmt.Sprintf("upstream-%d", resp.StatusCode)
	}
	done(result, resp.StatusCode, u)

	// U4s: a 401 from upstream means the credential is revoked or wrong. Stop using it, say so loudly,
	// and don't retry: revoke at claude.ai is the owner's kill switch.
	if resp.StatusCode == http.StatusUnauthorized {
		d.markDead(c.Billing, cred)
		d.Log.Write(Record{Door: "model", Event: "alert", Result: "credential-refused-upstream", Billing: c.Billing,
			Why: "upstream answered 401 (" + trunc(u.errType, 64) + ": " + trunc(strings.ReplaceAll(u.errMsg, cred, "[credential]"), 160) +
				"); the door refuses this billing until the credential file changes", SID: rec.SID, Gen: rec.Gen, RequestID: rec.RequestID, TS: ts()})
	}
}

// forwardHeaders keeps only passIn headers, each value capped and scanned. A non-empty reason means
// the call must be refused.
func (d *Door) forwardHeaders(in http.Header) (http.Header, string) {
	out := http.Header{}
	for k, vs := range in {
		if !passIn[strings.ToLower(k)] {
			continue
		}
		for _, v := range vs {
			if len(v) > maxHeaderValue {
				return nil, "header " + k + " longer than " + fmt.Sprint(maxHeaderValue)
			}
			if _, ids := d.Redact.Text(v); len(ids) > 0 {
				return nil, "a secret-shaped value (" + ids[0] + ") in header " + k
			}
			out.Add(k, v)
		}
	}
	return out, ""
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// usage reads token counts out of a response as it passes, without keeping the text: for a stream,
// only the SSE data lines that carry "usage" or "error" (bounded); for JSON, the first 16 MB.
type usage struct {
	sse                                  bool
	line                                 []byte
	long                                 bool
	whole                                bytes.Buffer
	in, out, cacheRead, cacheCreate, web *int64
	errType, errMsg                      string
}

func newUsage(sse bool) *usage { return &usage{sse: sse} }

const maxLine = 256 << 10

func (u *usage) Write(p []byte) {
	if !u.sse {
		if u.whole.Len() < 16<<20 {
			u.whole.Write(p[:min(len(p), 16<<20-u.whole.Len())])
		}
		return
	}
	for len(p) > 0 {
		i := bytes.IndexByte(p, '\n')
		chunk := p
		if i >= 0 {
			chunk = p[:i]
		}
		if !u.long {
			if len(u.line)+len(chunk) > maxLine {
				u.long, u.line = true, u.line[:0] // a text delta this long carries no usage
			} else {
				u.line = append(u.line, chunk...)
			}
		}
		if i < 0 {
			return
		}
		u.event(u.line)
		u.line, u.long = u.line[:0], false
		p = p[i+1:]
	}
}

type apiUsage struct {
	InputTokens              *int64 `json:"input_tokens"`
	OutputTokens             *int64 `json:"output_tokens"`
	CacheReadInputTokens     *int64 `json:"cache_read_input_tokens"`
	CacheCreationInputTokens *int64 `json:"cache_creation_input_tokens"`
	ServerToolUse            *struct {
		WebSearchRequests *int64 `json:"web_search_requests"`
	} `json:"server_tool_use"`
}

type apiError struct {
	Type    string `json:"type"`
	Message string `json:"message"`
}

func (u *usage) take(a *apiUsage) {
	if a == nil {
		return
	}
	if a.InputTokens != nil {
		u.in = a.InputTokens
	}
	if a.OutputTokens != nil {
		u.out = a.OutputTokens
	}
	if a.CacheReadInputTokens != nil {
		u.cacheRead = a.CacheReadInputTokens
	}
	if a.CacheCreationInputTokens != nil {
		u.cacheCreate = a.CacheCreationInputTokens
	}
	if a.ServerToolUse != nil && a.ServerToolUse.WebSearchRequests != nil {
		u.web = a.ServerToolUse.WebSearchRequests
	}
}

func (u *usage) event(line []byte) {
	line = bytes.TrimSuffix(line, []byte("\r"))
	if !bytes.HasPrefix(line, []byte("data:")) {
		return
	}
	data := bytes.TrimSpace(line[5:])
	if !bytes.Contains(data, []byte(`"usage"`)) && !bytes.Contains(data, []byte(`"error"`)) {
		return
	}
	var ev struct {
		Type    string `json:"type"`
		Message *struct {
			Usage *apiUsage `json:"usage"`
		} `json:"message"`
		Usage *apiUsage `json:"usage"`
		Error *apiError `json:"error"`
	}
	if json.Unmarshal(data, &ev) != nil {
		return
	}
	if ev.Message != nil {
		u.take(ev.Message.Usage)
	}
	u.take(ev.Usage)
	if ev.Error != nil {
		u.errType, u.errMsg = ev.Error.Type, ev.Error.Message
	}
}

func (u *usage) finish() {
	if u.sse {
		if len(u.line) > 0 && !u.long {
			u.event(u.line)
		}
		return
	}
	var m struct {
		Usage       *apiUsage `json:"usage"`
		InputTokens *int64    `json:"input_tokens"` // count_tokens answers this way
		Error       *apiError `json:"error"`
	}
	if json.Unmarshal(u.whole.Bytes(), &m) != nil {
		return
	}
	u.take(m.Usage)
	if m.InputTokens != nil {
		u.in = m.InputTokens
	}
	if m.Error != nil {
		u.errType, u.errMsg = m.Error.Type, m.Error.Message
	}
}
