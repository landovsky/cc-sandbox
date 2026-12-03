// fenced_test.go is step 7/8's proof: the real forwarder (internal/fwd, the fence's
// http://fwd:8080/mcp/<name>) in front of the endpoint's fenced listener, in front of a fake MCP
// server. It exists so the wire contract between them (fwd strips the fence's credentials and signs a
// proof for aud ccsbx-mcp; the endpoint verifies it, takes the principal from the pass, checks the
// profile's grant and asks the decider) is checked in one place. The four tests named in
// tests/rules.toml (mcp-*) are the rule twins.

package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/landovsky/cc-sandbox/internal/door"
	"github.com/landovsky/cc-sandbox/internal/fwd"
	"github.com/landovsky/cc-sandbox/internal/profile"
	"github.com/landovsky/cc-sandbox/internal/token"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

type fencedRig struct {
	t      *testing.T
	key    *token.Key
	gen    *token.GenKey
	v      *token.Verifier
	up     *upstream
	dec    *fakeDecider
	log    *syncBuf
	door   *httptest.Server
	ep     *Endpoint
	fence  string // what the fence's managed settings point at: <fwd>/mcp
	stream chan struct{}
}

// testProfiles: "dev-mcp" grants k8s-ops (and the in-image ccf); "plain" grants nothing.
func testProfiles(name string) (*profile.Profile, error) {
	switch name {
	case "dev-mcp":
		return &profile.Profile{Name: name, MCP: []string{"ccf", "k8s-ops"}}, nil
	case "plain":
		return &profile.Profile{Name: name}, nil
	}
	return nil, errors.New("not approved in this build")
}

func newFencedRig(t *testing.T) *fencedRig {
	t.Helper()
	r := &fencedRig{t: t, log: &syncBuf{}, stream: make(chan struct{})}
	dir := t.TempDir()
	var err error
	if r.key, err = token.LoadOrCreateKeyFile(filepath.Join(dir, "dev.key")); err != nil {
		t.Fatal(err)
	}
	r.gen, _ = token.NewGenKey()
	r.v = token.NewVerifier(r.key.Ring([]string{"tomas"}, []string{"hp-ubuntu"}), DefaultAud)
	if err := r.v.PersistTo(filepath.Join(dir, "state.json")); err != nil {
		t.Fatal(err)
	}
	r.up = newUpstream(t, func(w http.ResponseWriter, body []byte) {
		m, _ := ParseMsg(body)
		if m != nil && m.Tool == "follow" { // an SSE stream that stays open until the test ends it
			w.Header().Set("Content-Type", "text/event-stream")
			io.WriteString(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{}}\n\n")
			w.(http.Flusher).Flush()
			<-r.stream
			return
		}
		if m != nil && m.Method == "tools/list" {
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"jsonrpc":"2.0","id":`+string(m.ID)+`,"result":{"tools":[{"name":"logs","inputSchema":{"type":"object"}}]}}`)
			return
		}
		jsonReply(`{"content":[{"type":"text","text":"done"}]}`)(w, body)
	})
	t.Cleanup(func() {
		select {
		case <-r.stream:
		default:
			close(r.stream)
		}
	})
	reg := t.TempDir()
	for _, n := range []string{"k8s-ops", "other"} {
		if err := WriteServer(reg, &Server{Name: n, URL: r.up.srv.URL + "/mcp"}, false); err != nil {
			t.Fatal(err)
		}
	}
	r.dec = &fakeDecider{answer: allow}
	ep := &Endpoint{Reg: Registry{Dir: reg}, Decider: r.dec, Log: &door.Logger{W: []io.Writer{r.log}},
		Auth: SessionAuth(r.v, nil), Prefix: "/", Grants: ProfileGrants(testProfiles), Recheck: time.Hour} // the pre-forward check, not the ticker, must stop a revoked call; TestRevokedSessionIsCut sets its own
	r.ep = ep
	r.door = httptest.NewServer(ep)
	t.Cleanup(r.door.Close)
	return r
}

func (r *fencedRig) mint(sub, prof string) string {
	tok, err := token.Mint(r.key, token.Claims{Sub: sub, Billing: "subscription", Profile: prof, Aud: []string{"ccsbx-model", DefaultAud},
		Cnf: token.CnfOf(r.gen.Public)}, time.Now())
	if err != nil {
		r.t.Fatal(err)
	}
	return tok
}

// fwdFor starts the session's real forwarder with the mcp door and returns the fence's MCP base URL.
func (r *fencedRig) fwdFor(tok string) string {
	du, _ := url.Parse(r.door.URL)
	f, err := fwd.New(fwd.Config{Token: tok, Key: r.gen, Doors: map[string]*url.URL{"mcp": du}, Logf: r.t.Logf})
	if err != nil {
		r.t.Fatal(err)
	}
	s := httptest.NewServer(f)
	r.t.Cleanup(s.Close)
	return s.URL + "/mcp"
}

func fencePost(t *testing.T, u, body string, hdr ...string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest("POST", u, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp.StatusCode, string(b)
}

func (r *fencedRig) records() []Record {
	var out []Record
	for _, l := range strings.Split(strings.TrimSpace(r.log.String()), "\n") {
		var rec Record
		if json.Unmarshal([]byte(l), &rec) == nil {
			out = append(out, rec)
		}
	}
	return out
}

// Rule twin mcp-tool-listed (allow): a fenced session lists the tools of a server its profile grants.
func TestFencedSessionListsGrantedToolsThroughTheForwarder(t *testing.T) {
	r := newFencedRig(t)
	base := r.fwdFor(r.mint("tomas/hp-ubuntu/sA/g1", "dev-mcp"))
	code, body := fencePost(t, base+"/k8s-ops", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, "Authorization", "Bearer fence-dummy")
	if code != 200 || !strings.Contains(body, `"name":"logs"`) {
		t.Fatalf("%d %s\nlog: %s", code, body, r.log.String())
	}
	if got := r.up.hdrs[0]; got.Get("Authorization") != "" || got.Get(token.ProofHeader) != "" {
		t.Fatalf("the pass or proof reached the MCP server: %v", got)
	}
}

// Rule twin mcp-call-logged (allow): an allowed call runs, and the log names the session from its
// pass (sid, gen, profile), the server, the tool and the bytes, never a value.
func TestFencedCallIsDecidedAndLoggedUnderThePassIdentity(t *testing.T) {
	r := newFencedRig(t)
	base := r.fwdFor(r.mint("tomas/hp-ubuntu/sA/g3", "dev-mcp"))
	// the body claims another identity; only the pass counts
	body := `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"logs","arguments":{"app":"pharmacy","sid":"sZ","profile":"admin"}}}`
	code, reply := fencePost(t, base+"/k8s-ops", body)
	if code != 200 || !strings.Contains(reply, `"done"`) {
		t.Fatalf("%d %s\nlog: %s", code, reply, r.log.String())
	}
	if string(r.up.bodies[0]) != body {
		t.Fatal("the call was changed on the way")
	}
	p := r.dec.asked[0].Principal
	if p.Kind != "session" || p.SID != "sA" || p.Gen != 3 || p.Profile != "dev-mcp" {
		t.Fatalf("decider principal %+v", p)
	}
	var done *Record
	for _, rec := range r.records() {
		if rec.Event == "done" {
			rec := rec
			done = &rec
		}
	}
	if done == nil || done.SID != "sA" || done.Gen == nil || *done.Gen != 3 || done.Profile != "dev-mcp" || done.Tool != "logs" || done.Result != "ok" || done.BytesIn == 0 {
		t.Fatalf("done line %+v\n%s", done, r.log.String())
	}
	if strings.Contains(r.log.String(), "pharmacy") {
		t.Fatal("an argument value reached the log")
	}
}

// Rule twin mcp-server-outside-profile (block): a registered server the profile does not grant is
// refused at the endpoint, even though the fence can name it in a URL; so is a call with no pass.
func TestServerOutsideTheProfileIsRefused(t *testing.T) {
	r := newFencedRig(t)
	call := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"logs","arguments":{}}}`
	t.Run("a registered server the session's profile doesn't list", func(t *testing.T) {
		base := r.fwdFor(r.mint("tomas/hp-ubuntu/sA/g1", "dev-mcp"))
		if code, _ := fencePost(t, base+"/other", call); code != 403 {
			t.Fatalf("%d", code)
		}
	})
	t.Run("a profile that grants no MCP server at all", func(t *testing.T) {
		base := r.fwdFor(r.mint("tomas/hp-ubuntu/sB/g1", "plain"))
		if code, _ := fencePost(t, base+"/k8s-ops", call); code != 403 {
			t.Fatalf("%d", code)
		}
	})
	t.Run("straight to the endpoint without a pass (something on the doors network that is not fwd)", func(t *testing.T) {
		if code, _ := fencePost(t, r.door.URL+"/k8s-ops", call, "Authorization", "Bearer x"); code != 401 {
			t.Fatalf("%d", code)
		}
	})
	t.Run("a pass for another audience (the model door's) is not an MCP pass", func(t *testing.T) {
		tok, _ := token.Mint(r.key, token.Claims{Sub: "tomas/hp-ubuntu/sC/g1", Billing: "subscription", Profile: "dev-mcp", Aud: []string{"ccsbx-model"},
			Cnf: token.CnfOf(r.gen.Public)}, time.Now())
		if code, _ := fencePost(t, r.fwdFor(tok)+"/k8s-ops", call); code != 401 {
			t.Fatalf("%d", code)
		}
	})
	if r.up.calls() != 0 || len(r.dec.asked) != 0 {
		t.Fatalf("a refused session reached the server (%d) or the decider (%d)", r.up.calls(), len(r.dec.asked))
	}
}

// Rule twin mcp-revoked-session-cut (block): revoking a generation cuts its open stream at once and
// refuses its next call.
func TestRevokedSessionIsCut(t *testing.T) {
	r := newFencedRig(t)
	r.ep.Recheck = 20 * time.Millisecond
	base := r.fwdFor(r.mint("tomas/hp-ubuntu/sR/g2", "dev-mcp"))
	done := make(chan string, 1)
	go func() {
		_, b := fencePost(t, base+"/k8s-ops", `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"follow","arguments":{}}}`)
		done <- b
	}()
	deadline := time.Now().Add(5 * time.Second)
	for r.up.calls() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if err := r.v.Revoke("tomas", "hp-ubuntu", "sR", 2); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the stream of a revoked generation stayed open")
	}
	found := false
	for _, rec := range r.records() {
		found = found || (rec.Event == "done" && rec.Result == "cut-revoked" && rec.SID == "sR")
	}
	if !found {
		t.Fatalf("no cut-revoked line:\n%s", r.log.String())
	}
	if code, _ := fencePost(t, base+"/k8s-ops", `{"jsonrpc":"2.0","id":6,"method":"tools/list"}`); code != 401 {
		t.Fatalf("a revoked generation's next request got %d", code)
	}
}

// Review of 8bf7dae: a generation revoked while its call waits on the decider must not get the call
// through once the decider answers (the watcher alone ticks only every --recheck).
func TestRevokedWhileTheDecisionIsPendingReachesNoServer(t *testing.T) {
	r := newFencedRig(t)
	release := make(chan struct{})
	r.dec.answer = func(*DecideRequest) (Decision, error) {
		<-release
		return Decision{Decision: "allow", Reason: "ok"}, nil
	}
	base := r.fwdFor(r.mint("tomas/hp-ubuntu/sW/g4", "dev-mcp"))
	done := make(chan int, 1)
	go func() {
		code, _ := fencePost(t, base+"/k8s-ops", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"logs","arguments":{}}}`)
		done <- code
	}()
	for i := 0; i < 500; i++ {
		r.dec.mu.Lock()
		n := len(r.dec.asked)
		r.dec.mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	r.v.Revoke("tomas", "hp-ubuntu", "sW", 4)
	close(release)
	if code := <-done; code != 401 || r.up.calls() != 0 {
		t.Fatalf("revoked mid-decision: %d, upstream calls %d", code, r.up.calls())
	}
}
