// Tests for the model door (FD2). They run the real token checks, the real redaction rules and the
// real proxying; only Anthropic is faked, by an httptest server that records every call it gets. So
// they prove what reaches upstream (the door's credential, never the fence's; redacted bodies;
// anthropic-beta untouched) and what the door logs, without a real setup-token.

package model

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/landovsky/cc-sandbox/internal/door"
	"github.com/landovsky/cc-sandbox/internal/redact"
	"github.com/landovsky/cc-sandbox/internal/token"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// fakeSecret builds a secret-shaped value at run time, so no credential-looking literal sits in the
// source (and a secret scanner on the repo has nothing to flag).
func fakeSecret(prefix string, n int, seed byte) string {
	const al = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	b := []byte(prefix)
	x := uint32(seed) + 7
	for i := 0; i < n; i++ {
		x = x*1103515245 + 12345
		b = append(b, al[(x>>16)%uint32(len(al))])
	}
	return string(b)
}

func base32ish(n int, seed byte) string {
	const al = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	b, x := []byte{}, uint32(seed)+3
	for i := 0; i < n; i++ {
		x = x*1103515245 + 12345
		b = append(b, al[(x>>16)%32])
	}
	return string(b)
}

// seen is one call as the fake Anthropic received it.
type seen struct {
	Method, URI string
	Header      http.Header
	Body        []byte
}

type rig struct {
	t        *testing.T
	door     *Door
	srv      *httptest.Server
	up       *httptest.Server
	key      *token.Key
	gen      *token.GenKey
	logs     *syncBuf
	dir      string
	setup    string // the subscription credential's value
	apiKey   string
	mu       sync.Mutex
	calls    []seen
	answer   func(w http.ResponseWriter, r *http.Request) // what the fake upstream does
	verifier *token.Verifier
}

const okJSON = `{"id":"msg_1","type":"message","role":"assistant","content":[{"type":"text","text":"hi"}],"usage":{"input_tokens":12,"output_tokens":3,"cache_read_input_tokens":100,"cache_creation_input_tokens":7}}`

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{t: t, logs: &syncBuf{}, dir: t.TempDir()}
	var err error
	if r.key, err = token.LoadOrCreateKeyFile(filepath.Join(r.dir, "dev.key")); err != nil {
		t.Fatal(err)
	}
	r.gen, _ = token.NewGenKey()
	r.verifier = token.NewVerifier(r.key.Ring([]string{"tomas"}, []string{"hp-ubuntu"}), DefaultAud)
	if err := r.verifier.PersistTo(filepath.Join(r.dir, "state.json")); err != nil {
		t.Fatal(err)
	}
	r.setup = fakeSecret("sk-ant-oat01-", 95, 1)
	r.apiKey = fakeSecret("sk-ant-api03-", 95, 2)
	r.writeCred("setup-token", r.setup, 0o600)
	r.writeCred("api-key", r.apiKey, 0o600)
	r.answer = func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Request-Id", "req_fake_1")
		io.WriteString(w, okJSON)
	}
	r.up = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		b, _ := io.ReadAll(q.Body)
		r.mu.Lock()
		r.calls = append(r.calls, seen{q.Method, q.RequestURI, q.Header.Clone(), b})
		ans := r.answer
		r.mu.Unlock()
		ans(w, q)
	}))
	t.Cleanup(r.up.Close)
	up, _ := checkUpstream(r.up.URL)
	sc, err := redact.New()
	if err != nil {
		t.Fatal(err)
	}
	r.door = &Door{V: r.verifier, Upstream: up, Redact: sc, Log: &door.Logger{W: []io.Writer{r.logs}},
		Creds:   map[string]string{"subscription": filepath.Join(r.dir, "setup-token"), "api": filepath.Join(r.dir, "api-key")},
		Recheck: 20 * time.Millisecond}
	r.srv = httptest.NewServer(r.door)
	t.Cleanup(r.srv.Close)
	return r
}

func (r *rig) writeCred(name, val string, mode os.FileMode) {
	p := filepath.Join(r.dir, name)
	os.Remove(p)
	if err := os.WriteFile(p, []byte(val+"\n"), mode); err != nil {
		r.t.Fatal(err)
	}
	os.Chmod(p, mode)
}

func (r *rig) mint(sub, billing string, aud ...string) string {
	if len(aud) == 0 {
		aud = []string{DefaultAud}
	}
	tok, err := token.Mint(r.key, token.Claims{Sub: sub, Billing: billing, Profile: "dev-default", Aud: aud,
		Cnf: token.CnfOf(r.gen.Public)}, time.Now())
	if err != nil {
		r.t.Fatal(err)
	}
	return tok
}

// call is a stub fwd: it signs the proof exactly as internal/fwd does (method, RequestURI, aud, body).
func (r *rig) call(tok, method, uri string, body []byte, hdr map[string]string) *http.Response {
	r.t.Helper()
	proof, err := token.SignProof(r.gen, method, uri, DefaultAud, tok, body, time.Now())
	if err != nil {
		r.t.Fatal(err)
	}
	req, _ := http.NewRequest(method, r.srv.URL+uri, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set(token.ProofHeader, proof)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	return resp
}

func (r *rig) callBody(tok, method, uri string, body []byte, hdr map[string]string) (int, string) {
	resp := r.call(tok, method, uri, body, hdr)
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp.StatusCode, string(b)
}

func (r *rig) nCalls() int { r.mu.Lock(); defer r.mu.Unlock(); return len(r.calls) }
func (r *rig) last() seen  { r.mu.Lock(); defer r.mu.Unlock(); return r.calls[len(r.calls)-1] }

// records returns the log lines with the given event.
func (r *rig) records(event string) []Record {
	var out []Record
	for _, l := range strings.Split(strings.TrimSpace(r.logs.String()), "\n") {
		var rec Record
		if json.Unmarshal([]byte(l), &rec) == nil && rec.Event == event {
			out = append(out, rec)
		}
	}
	return out
}

func (r *rig) waitRecord(event, result string) Record {
	r.t.Helper()
	for i := 0; i < 200; i++ {
		for _, rec := range r.records(event) {
			if result == "" || rec.Result == result {
				return rec
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	r.t.Fatalf("no %s/%s record; log:\n%s", event, result, r.logs.String())
	return Record{}
}

// noLeak fails if a credential shows up anywhere the fence or the log can see.
func (r *rig) noLeak(where string, s string) {
	r.t.Helper()
	for _, c := range []string{r.setup, r.apiKey, r.setup[20:60], r.apiKey[20:60]} {
		if strings.Contains(s, c) {
			r.t.Fatalf("a credential (or a 40-byte slice of one) is in %s", where)
		}
	}
}

const ccBody = `{"model":"claude-opus-5-5","max_tokens":10,"system":[{"type":"text","text":"You are Claude Code, Anthropic's official CLI for Claude."}],"messages":[{"role":"user","content":"say hi"}]}`

func TestSubscriptionSessionReachesAnthropicWithTheDoorsSetupTokenAndNothingOfTheFences(t *testing.T) {
	r := newRig(t)
	tok := r.mint("tomas/hp-ubuntu/sA/g1", "subscription")
	code, body := r.callBody(tok, "POST", "/v1/messages?beta=true", []byte(ccBody), map[string]string{
		"X-Api-Key":         "fence-tries-its-own-key",
		"Cookie":            "s=1",
		"Anthropic-Beta":    "claude-code-20250219,oauth-2025-04-20",
		"Anthropic-Version": "2023-06-01",
		"X-Ccsbx-Whatever":  "x",
		"X-Forwarded-For":   "10.0.0.9",
	})
	if code != 200 || !strings.Contains(body, `"text":"hi"`) {
		t.Fatalf("got %d %s", code, body)
	}
	c := r.last()
	t.Run("upstream sees the setup-token as a bearer, because that is how a subscription authenticates", func(t *testing.T) {
		if got := c.Header.Get("Authorization"); got != "Bearer "+r.setup {
			t.Fatalf("authorization upstream is not the door's setup-token (len %d)", len(got))
		}
	})
	t.Run("the fence's x-api-key never reaches upstream, which would check it before the bearer (U4s)", func(t *testing.T) {
		if c.Header.Get("X-Api-Key") != "" || c.Header.Get("Cookie") != "" {
			t.Fatal("fence credential forwarded")
		}
	})
	t.Run("the session token, its proof and the forwarding hints stay at the door", func(t *testing.T) {
		for k := range c.Header {
			lk := strings.ToLower(k)
			if strings.HasPrefix(lk, "x-ccsbx-") || strings.HasPrefix(lk, "x-forwarded-") {
				t.Fatalf("%s forwarded", k)
			}
		}
		if strings.Contains(fmt.Sprint(c.Header), tok) {
			t.Fatal("session token forwarded")
		}
	})
	t.Run("anthropic-beta, the version and ?beta=true pass unchanged, because U4s found the gate is the system prompt, not the betas", func(t *testing.T) {
		if c.Header.Get("Anthropic-Beta") != "claude-code-20250219,oauth-2025-04-20" || c.Header.Get("Anthropic-Version") != "2023-06-01" {
			t.Fatalf("headers changed: %v", c.Header)
		}
		if c.URI != "/v1/messages?beta=true" {
			t.Fatalf("uri %s", c.URI)
		}
	})
	t.Run("a body with no secret goes upstream byte for byte, so prompt caching still matches", func(t *testing.T) {
		if string(c.Body) != ccBody {
			t.Fatalf("body changed:\n%s", c.Body)
		}
	})
	t.Run("the per-session log has sid, gen, model and tokens, and no prompt text", func(t *testing.T) {
		d := r.waitRecord("done", "ok")
		if d.SID != "sA" || d.Gen == nil || *d.Gen != 1 || d.Model != "claude-opus-5-5" || d.Status != 200 ||
			d.In == nil || *d.In != 12 || d.Out == nil || *d.Out != 3 || *d.CacheRead != 100 || *d.CacheCreate != 7 || d.RequestID != "req_fake_1" {
			t.Fatalf("done record: %+v", d)
		}
		if len(r.records("start")) != 1 {
			t.Fatal("no start line before the call")
		}
		if strings.Contains(r.logs.String(), "say hi") || strings.Contains(r.logs.String(), "Claude Code, Anthropic") {
			t.Fatal("prompt text in the log")
		}
	})
	r.noLeak("the log", r.logs.String())
	r.noLeak("the response", body)
}

func TestAPIBillingSendsTheAPIKeyAsXAPIKeyAndNoBearer(t *testing.T) {
	r := newRig(t)
	code, _ := r.callBody(r.mint("tomas/hp-ubuntu/sB/g1", "api"), "POST", "/v1/messages", []byte(ccBody), nil)
	if code != 200 {
		t.Fatal(code)
	}
	c := r.last()
	if c.Header.Get("X-Api-Key") != r.apiKey || c.Header.Get("Authorization") != "" {
		t.Fatal("api billing must authenticate with x-api-key only")
	}
}

func TestBillingTheDoorHasNoCredentialForIsRefusedBeforeAnythingGoesUpstream(t *testing.T) {
	r := newRig(t)
	t.Run("stub billing belongs to the scripted stub's door, never to the real model (inv 18)", func(t *testing.T) {
		code, _ := r.callBody(r.mint("tomas/hp-ubuntu/sC/g1", "stub"), "POST", "/v1/messages", []byte(ccBody), nil)
		if code != 403 || r.nCalls() != 0 {
			t.Fatalf("stub billing: %d, %d upstream calls", code, r.nCalls())
		}
	})
	t.Run("a door installed with only a setup-token refuses api sessions rather than spend on the subscription", func(t *testing.T) {
		delete(r.door.Creds, "api")
		code, _ := r.callBody(r.mint("tomas/hp-ubuntu/sC/g1", "api"), "POST", "/v1/messages", []byte(ccBody), nil)
		if code != 403 || r.nCalls() != 0 {
			t.Fatalf("api billing without a key: %d, %d upstream calls", code, r.nCalls())
		}
	})
	r.waitRecord("refused", "refused-billing")
}

func TestEveryCallNeedsALiveTokenAndProofForTheModelAudience(t *testing.T) {
	r := newRig(t)
	good := r.mint("tomas/hp-ubuntu/sD/g2", "subscription")
	if code, _ := r.callBody(good, "POST", "/v1/messages", []byte(ccBody), nil); code != 200 {
		t.Fatal("g2 should pass", code)
	}
	cases := []struct {
		name string
		do   func() int
	}{
		{"no proof: a stolen token alone is useless", func() int {
			req, _ := http.NewRequest("POST", r.srv.URL+"/v1/messages", strings.NewReader(ccBody))
			req.Header.Set("Authorization", "Bearer "+good)
			resp, _ := http.DefaultClient.Do(req)
			resp.Body.Close()
			return resp.StatusCode
		}},
		{"a token minted for the egress door can't buy model calls", func() int {
			c, _ := r.callBody(r.mint("tomas/hp-ubuntu/sD/g2", "subscription", "ccsbx-egress"), "POST", "/v1/messages", []byte(ccBody), nil)
			return c
		}},
		{"the superseded generation g1 is refused once g2 was seen (T:token-gen-bump)", func() int {
			c, _ := r.callBody(r.mint("tomas/hp-ubuntu/sD/g1", "subscription"), "POST", "/v1/messages", []byte(ccBody), nil)
			return c
		}},
		{"a proof over a different body can't carry this one (no body swap in transit)", func() int {
			proof, _ := token.SignProof(r.gen, "POST", "/v1/messages", DefaultAud, good, []byte(`{}`), time.Now())
			req, _ := http.NewRequest("POST", r.srv.URL+"/v1/messages", strings.NewReader(ccBody))
			req.Header.Set("Authorization", "Bearer "+good)
			req.Header.Set(token.ProofHeader, proof)
			resp, _ := http.DefaultClient.Do(req)
			resp.Body.Close()
			return resp.StatusCode
		}},
		{"a revoked generation is refused at once (hostd's revoke)", func() int {
			if err := r.verifier.Revoke("tomas", "hp-ubuntu", "sD", 2); err != nil {
				t.Fatal(err)
			}
			c, _ := r.callBody(good, "POST", "/v1/messages", []byte(ccBody), nil)
			return c
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := r.nCalls()
			if code := tc.do(); code != 401 {
				t.Fatalf("got %d, want 401", code)
			}
			if r.nCalls() != before {
				t.Fatal("a refused call reached upstream")
			}
		})
	}
	r.waitRecord("refused", "refused-auth")
}

func TestTheCredentialFileFailsClosed(t *testing.T) {
	r := newRig(t)
	tok := r.mint("tomas/hp-ubuntu/sE/g1", "subscription")
	t.Run("a group-readable setup-token is not used, because someone else on hp could read it too", func(t *testing.T) {
		r.writeCred("setup-token", r.setup, 0o640)
		code, body := r.callBody(tok, "POST", "/v1/messages", []byte(ccBody), nil)
		if code != 503 || r.nCalls() != 0 {
			t.Fatalf("got %d with %d upstream calls", code, r.nCalls())
		}
		r.noLeak("the refusal", body)
	})
	t.Run("a missing setup-token (before Gate M installs it) is a 503, not a call without credentials", func(t *testing.T) {
		os.Remove(filepath.Join(r.dir, "setup-token"))
		if code, _ := r.callBody(tok, "POST", "/v1/messages", []byte(ccBody), nil); code != 503 || r.nCalls() != 0 {
			t.Fatalf("got %d", code)
		}
	})
	t.Run("a symlink is refused, so the file the owner checked is the file the door reads", func(t *testing.T) {
		os.WriteFile(filepath.Join(r.dir, "real"), []byte(r.setup), 0o600)
		os.Symlink(filepath.Join(r.dir, "real"), filepath.Join(r.dir, "setup-token"))
		if code, _ := r.callBody(tok, "POST", "/v1/messages", []byte(ccBody), nil); code != 503 {
			t.Fatalf("got %d", code)
		}
		os.Remove(filepath.Join(r.dir, "setup-token"))
	})
	t.Run("a file replaced in place takes effect on the next call, with no restart", func(t *testing.T) {
		r.writeCred("setup-token", r.setup, 0o600)
		if code, _ := r.callBody(tok, "POST", "/v1/messages", []byte(ccBody), nil); code != 200 {
			t.Fatalf("got %d", code)
		}
	})
	r.noLeak("the log", r.logs.String())
}

func TestARevokedSetupTokenStopsTheDoorFromCallingUpstreamUntilANewOneIsInstalled(t *testing.T) {
	r := newRig(t)
	tok := r.mint("tomas/hp-ubuntu/sF/g1", "subscription")
	r.answer = func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(401)
		io.WriteString(w, `{"type":"error","error":{"type":"authentication_error","message":"OAuth access token has been revoked."}}`)
	}
	code, body := r.callBody(tok, "POST", "/v1/messages", []byte(ccBody), nil)
	if code != 401 || !strings.Contains(body, "revoked") {
		t.Fatalf("the client should see upstream's 401 as is: %d %s", code, body)
	}
	al := r.waitRecord("alert", "credential-refused-upstream")
	if !strings.Contains(al.Why, "authentication_error") {
		t.Fatalf("alert: %+v", al)
	}
	t.Run("the next call is refused at the door: no retry against a revoked credential", func(t *testing.T) {
		if code, _ := r.callBody(tok, "POST", "/v1/messages", []byte(ccBody), nil); code != 503 || r.nCalls() != 1 {
			t.Fatalf("got %d with %d upstream calls", code, r.nCalls())
		}
	})
	t.Run("api billing is not collateral: only the refused credential is dead", func(t *testing.T) {
		r.answer = func(w http.ResponseWriter, q *http.Request) { io.WriteString(w, okJSON) }
		if code, _ := r.callBody(r.mint("tomas/hp-ubuntu/sG/g1", "api"), "POST", "/v1/messages", []byte(ccBody), nil); code != 200 {
			t.Fatalf("got %d", code)
		}
	})
	t.Run("installing a new setup-token brings the subscription back", func(t *testing.T) {
		r.writeCred("setup-token", fakeSecret("sk-ant-oat01-", 95, 9), 0o600)
		if code, _ := r.callBody(tok, "POST", "/v1/messages", []byte(ccBody), nil); code != 200 {
			t.Fatalf("got %d", code)
		}
	})
}

func TestA429IsPassedBackOnceAndNeverRetried(t *testing.T) {
	r := newRig(t)
	r.answer = func(w http.ResponseWriter, q *http.Request) {
		w.WriteHeader(429)
		io.WriteString(w, `{"type":"error","error":{"type":"rate_limit_error","message":"Error"}}`)
	}
	code, _ := r.callBody(r.mint("tomas/hp-ubuntu/sH/g1", "subscription"), "POST", "/v1/messages", []byte(ccBody), nil)
	if code != 429 || r.nCalls() != 1 {
		t.Fatalf("got %d after %d upstream calls", code, r.nCalls())
	}
	if d := r.waitRecord("done", "upstream-429"); d.ErrType != "rate_limit_error" {
		t.Fatalf("%+v", d)
	}
}

func TestSecretsInTheConversationAreRedactedBeforeTheyLeave(t *testing.T) {
	r := newRig(t)
	pat := fakeSecret("ghp_", 36, 3)
	aws := "AKIA" + base32ish(16, 4) // the AWS rule wants [A-Z2-7]{16}
	thinkingSecret := fakeSecret("ghp_", 36, 5)
	body := fmt.Sprintf(`{"model":"claude-opus-5-5","max_tokens":10,"messages":[
{"role":"user","content":[{"type":"text","text":"my token is %s ok"}]},
{"role":"assistant","content":[{"type":"thinking","thinking":"the user pasted %s","signature":"sig"},{"type":"tool_use","id":"t1","name":"Bash","input":{"command":"export AWS_ACCESS_KEY_ID=%s"}}]},
{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"done"}]}]}`, pat, thinkingSecret, aws)
	code, _ := r.callBody(r.mint("tomas/hp-ubuntu/sI/g1", "subscription"), "POST", "/v1/messages", []byte(body), nil)
	if code != 200 {
		t.Fatal(code)
	}
	got := string(r.last().Body)
	t.Run("a token in the user's text and in a tool command is replaced by a marker", func(t *testing.T) {
		if strings.Contains(got, pat) || strings.Contains(got, aws) {
			t.Fatalf("secret went upstream:\n%s", got)
		}
		if strings.Count(got, "[REDACTED: ") < 2 {
			t.Fatalf("no markers:\n%s", got)
		}
		if !json.Valid([]byte(got)) {
			t.Fatal("redacted body is not JSON")
		}
	})
	t.Run("a signed thinking block is sent unaltered (changing it is a 400) and counted, so the log says it left", func(t *testing.T) {
		if !strings.Contains(got, thinkingSecret) {
			t.Fatal("thinking was altered")
		}
		d := r.waitRecord("done", "ok")
		if d.Redacted < 2 || d.SignedHits != 1 || len(d.RedactRules) == 0 {
			t.Fatalf("%+v", d)
		}
	})
	t.Run("the log names rules, never values", func(t *testing.T) {
		if strings.Contains(r.logs.String(), pat[4:20]) || strings.Contains(r.logs.String(), aws[4:]) {
			t.Fatal("secret value in the log")
		}
	})
}

func TestWhatTheScannerCantReadDoesNotLeave(t *testing.T) {
	r := newRig(t)
	tok := r.mint("tomas/hp-ubuntu/sJ/g1", "subscription")
	cases := []struct{ name, method, uri, body string }{
		{"a body that isn't JSON", "POST", "/v1/messages", "not json " + fakeSecret("ghp_", 36, 6)},
		{"an unknown query key (text outside the scanned body)", "POST", "/v1/messages?note=" + fakeSecret("ghp_", 36, 7), ccBody},
		{"a route the door doesn't forward (the legacy completions API)", "POST", "/v1/complete", ccBody},
		{"a route the door doesn't forward (files upload)", "POST", "/v1/files", ccBody},
		{"a GET carrying a body", "GET", "/v1/models", `{"x":1}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, _ := r.callBody(tok, tc.method, tc.uri, []byte(tc.body), nil)
			if code < 400 || code >= 500 || r.nCalls() != 0 {
				t.Fatalf("got %d with %d upstream calls", code, r.nCalls())
			}
		})
	}
	t.Run("the model list and one model are readable, Claude Code asks for them", func(t *testing.T) {
		if code, _ := r.callBody(tok, "GET", "/v1/models", nil, nil); code != 200 {
			t.Fatal(code)
		}
		if code, _ := r.callBody(tok, "GET", "/v1/models/claude-opus-5-5", nil, nil); code != 200 {
			t.Fatal(code)
		}
	})
}

const sseOK = "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"m\",\"usage\":{\"input_tokens\":40,\"cache_read_input_tokens\":5,\"output_tokens\":1}}}\n\n" +
	"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"hello\"}}\n\n" +
	"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":9,\"server_tool_use\":{\"web_search_requests\":1}}}\n\n" +
	"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"

func TestAStreamFlowsThroughAndItsUsageIsLogged(t *testing.T) {
	r := newRig(t)
	r.answer = func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Set-Cookie", "cf=1")
		for _, ev := range strings.SplitAfter(sseOK, "\n\n") {
			io.WriteString(w, ev)
			w.(http.Flusher).Flush()
		}
	}
	body := strings.Replace(ccBody, `"max_tokens":10`, `"max_tokens":10,"stream":true`, 1)
	code, got := r.callBody(r.mint("tomas/hp-ubuntu/sK/g1", "subscription"), "POST", "/v1/messages", []byte(body), nil)
	if code != 200 || got != sseOK {
		t.Fatalf("stream changed: %d\n%q", code, got)
	}
	d := r.waitRecord("done", "ok")
	if !d.Stream || *d.In != 40 || *d.Out != 9 || *d.CacheRead != 5 || d.WebSearch == nil || *d.WebSearch != 1 {
		t.Fatalf("%+v", d)
	}
}

func TestAStreamIsCutWhenItsGenerationIsRevoked(t *testing.T) {
	r := newRig(t)
	release := make(chan struct{})
	r.answer = func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "event: ping\ndata: {\"type\":\"ping\"}\n\n")
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-q.Context().Done():
		}
	}
	defer close(release)
	resp := r.call(r.mint("tomas/hp-ubuntu/sL/g1", "subscription"), "POST", "/v1/messages", []byte(ccBody), nil)
	defer resp.Body.Close()
	br := bufio.NewReader(resp.Body)
	if l, _ := br.ReadString('\n'); !strings.HasPrefix(l, "event: ping") {
		t.Fatalf("first line %q", l)
	}
	r.verifier.Revoke("tomas", "hp-ubuntu", "sL", 1)
	done := make(chan struct{})
	go func() { io.Copy(io.Discard, br); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the stream outlived its revoked token")
	}
	r.waitRecord("done", "cut-token-not-live")
}

func TestNoLogLineNoCall(t *testing.T) {
	r := newRig(t)
	r.door.Log = &door.Logger{W: []io.Writer{failWriter{}}}
	code, _ := r.callBody(r.mint("tomas/hp-ubuntu/sM/g1", "subscription"), "POST", "/v1/messages", []byte(ccBody), nil)
	if code != 503 || r.nCalls() != 0 {
		t.Fatalf("got %d with %d upstream calls", code, r.nCalls())
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, fmt.Errorf("disk full") }

func TestAResponseHeaderThatEchoesTheCredentialIsDropped(t *testing.T) {
	r := newRig(t)
	r.answer = func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("X-Debug-Auth", q.Header.Get("Authorization"))
		w.Header().Set("Set-Cookie", "cf=1")
		io.WriteString(w, okJSON)
	}
	resp := r.call(r.mint("tomas/hp-ubuntu/sN/g1", "subscription"), "POST", "/v1/messages", []byte(ccBody), nil)
	resp.Body.Close()
	r.noLeak("response headers", fmt.Sprint(resp.Header))
	if resp.Header.Get("Set-Cookie") != "" {
		t.Fatal("set-cookie relayed")
	}
}

func TestShapeSaysWhatKindOfCredentialWithoutRevealingIt(t *testing.T) {
	s := fakeSecret("sk-ant-oat01-", 95, 1)
	if got := Shape(s); got != "sk-ant-… len 108" {
		t.Fatalf("%q", got)
	}
}

// Review round (FD2): text that leaves outside the scanned JSON string values.
func TestNothingLeavesUnscanned(t *testing.T) {
	r := newRig(t)
	tok := r.mint("tomas/hp-ubuntu/sR/g1", "subscription")
	pat := fakeSecret("ghp_", 36, 21)
	t.Run("a header the fence made up never reaches upstream, so it can't carry text past the scanner", func(t *testing.T) {
		code, _ := r.callBody(tok, "POST", "/v1/messages", []byte(ccBody), map[string]string{"X-Note": "key " + pat, "Idempotency-Key": "k1"})
		if code != 200 {
			t.Fatal(code)
		}
		h := r.last().Header
		if h.Get("X-Note") != "" || h.Get("Idempotency-Key") != "" || strings.Contains(fmt.Sprint(h), pat) {
			t.Fatalf("header forwarded: %v", h)
		}
	})
	t.Run("a secret in a header the door does forward refuses the call", func(t *testing.T) {
		before := r.nCalls()
		if code, _ := r.callBody(tok, "POST", "/v1/messages", []byte(ccBody), map[string]string{"Anthropic-Beta": "x," + pat}); code != 400 || r.nCalls() != before {
			t.Fatalf("got %d", code)
		}
	})
	t.Run("a secret-shaped query value refuses the call", func(t *testing.T) {
		before := r.nCalls()
		if code, _ := r.callBody(tok, "GET", "/v1/models?after_id=AKIA"+base32ish(16, 9), nil, nil); code != 400 || r.nCalls() != before {
			t.Fatalf("got %d", code)
		}
	})
	t.Run("'..' is not a model id", func(t *testing.T) {
		if code, _ := r.callBody(tok, "GET", "/v1/models/..", nil, nil); code != 404 {
			t.Fatalf("got %d", code)
		}
	})
	t.Run("a plain-text document source is scanned; only base64 data is skipped", func(t *testing.T) {
		body := `{"model":"m","max_tokens":1,"messages":[{"role":"user","content":[{"type":"document","source":{"type":"text","media_type":"text/plain","data":"see ` + pat + `"}}]}]}`
		if code, _ := r.callBody(tok, "POST", "/v1/messages", []byte(body), nil); code != 200 || bytes.Contains(r.last().Body, []byte(pat)) {
			t.Fatalf("got %d, secret upstream: %v", code, bytes.Contains(r.last().Body, []byte(pat)))
		}
	})
	t.Run("a client-chosen tool_use id is scanned like any text", func(t *testing.T) {
		body := `{"model":"m","max_tokens":1,"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"` + pat + `","name":"Bash","input":{}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"` + pat + `","content":"x"}]}]}`
		r.callBody(tok, "POST", "/v1/messages", []byte(body), nil)
		if bytes.Contains(r.last().Body, []byte(pat)) {
			t.Fatal("secret id upstream")
		}
	})
	t.Run("a secret-shaped object key can't be redacted in place, so the call is refused", func(t *testing.T) {
		before := r.nCalls()
		body := `{"model":"m","max_tokens":1,"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"Bash","input":{"` + pat + `":1}}]}]}`
		if code, _ := r.callBody(tok, "POST", "/v1/messages", []byte(body), nil); code != 400 || r.nCalls() != before {
			t.Fatalf("got %d", code)
		}
	})
}

// Review round (FD2): a restart during a long stream must still log the call's end with its tokens.
func TestShutdownWritesTheDoneLineOfAStreamItCuts(t *testing.T) {
	r := newRig(t)
	r.srv.Close()
	r.answer = func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":77,\"output_tokens\":1}}}\n\n")
		w.(http.Flusher).Flush()
		<-q.Context().Done()
	}
	base, cutAll := context.WithCancel(context.Background())
	srv := httptest.NewUnstartedServer(r.door)
	srv.Config.BaseContext = func(net.Listener) context.Context { return base }
	srv.Start()
	defer srv.Close()
	r.srv = srv
	resp := r.call(r.mint("tomas/hp-ubuntu/sS/g1", "subscription"), "POST", "/v1/messages", []byte(ccBody), nil)
	defer resp.Body.Close()
	bufio.NewReader(resp.Body).ReadString('\n')
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := r.door.Drain(ctx, cutAll); err != nil {
		t.Fatal("drain did not finish:", err)
	}
	d := r.waitRecord("done", "cut-shutdown")
	if d.In == nil || *d.In != 77 {
		t.Fatalf("%+v", d)
	}
}
