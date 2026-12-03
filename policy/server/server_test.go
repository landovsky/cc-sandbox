// server_test.go tests the policy server over a real unix socket, so the caller's uid comes from
// SO_PEERCRED as in production. The *Allow/*Block pairs are the rule twins in tests/rules.toml
// (suite approvals); the Block halves are the "this must be denied" set of Tomas's open question 7.
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type harness struct {
	t      *testing.T
	srv    *Server
	st     *Store
	dir    string
	sock   string
	now    time.Time
	seed   []byte
	client *http.Client
	stop   func()
}

var me = os.Getuid()

func set(uids ...int) map[int]bool {
	m := map[int]bool{}
	for _, u := range uids {
		m[u] = true
	}
	return m
}

// newHarness starts a server on a fresh store and socket; cfg's uid sets default to "this test is
// every caller". The clock is h.now, moved by the test.
func newHarness(t *testing.T, mod func(*Config)) *harness {
	t.Helper()
	base, err := os.MkdirTemp("", "pol")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(base) })
	h := &harness{t: t, dir: filepath.Join(base, "store"), sock: filepath.Join(base, "p.sock"), now: time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)}
	h.open(mod)
	if _, err := Enroll(h.st.SeedPath(), "ccsbx-policy", "tomas", false); err != nil {
		t.Fatal(err)
	}
	h.seed, err = LoadSeed(h.st.SeedPath())
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func (h *harness) open(mod func(*Config)) {
	t := h.t
	st, err := Open(h.dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{AdminUIDs: set(me), ProposeUIDs: set(me), DecideUIDs: set(me), Now: func() time.Time { return h.now }}
	if mod != nil {
		mod(&cfg)
	}
	srv, err := New(st, cfg)
	if err != nil {
		t.Fatal(err)
	}
	os.Remove(h.sock)
	l, err := net.Listen("unix", h.sock)
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(l)
	h.srv, h.st = srv, st
	h.client = &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", h.sock)
	}}}
	h.stop = func() { l.Close(); srv.Close() }
	t.Cleanup(func() { h.stop() })
}

// restart stops the server and opens the same store again (a reboot).
func (h *harness) restart() {
	h.stop()
	h.open(nil)
}

func (h *harness) call(method, path string, body any) (int, map[string]any) {
	h.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, "http://policy"+path, rd)
	resp, err := h.client.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	json.Unmarshal(raw, &out)
	if out == nil {
		out = map[string]any{"_raw": string(raw)}
	}
	return resp.StatusCode, out
}

// code is the phone's code now; codes are single use, so each call moves the clock one step on.
func (h *harness) code() string {
	h.now = h.now.Add(TOTPStep)
	return Code(h.seed, Step(h.now))
}

func sess(sid string, gen int) Principal {
	return Principal{Kind: "session", Sid: sid, Gen: gen, Profile: "dev-default"}
}

func (h *harness) propose(p Principal, policy string) (int, map[string]any) {
	return h.call("POST", "/v1/propose", map[string]any{"v": 1, "principal": p, "policy": policy, "why": "test"})
}

// approved proposes and approves; returns the id.
func (h *harness) approved(p Principal, policy string) string {
	h.t.Helper()
	c, out := h.propose(p, policy)
	if c != 200 || out["state"] != Pending {
		h.t.Fatalf("propose: %d %v", c, out)
	}
	c, out2 := h.call("POST", "/v1/approve", map[string]any{"id": out["id"], "digest": out["digest"], "code": h.code()})
	if c != 200 || out2["state"] != Approved {
		h.t.Fatalf("approve: %d %v", c, out2)
	}
	return out["id"].(string)
}

func (h *harness) decide(p Principal, server, tool string, args string, ctx string) map[string]any {
	h.t.Helper()
	body := fmt.Sprintf(`{"v":1,"principal":%s,"action":"mcp__%s__%s","resource":{"server":%q,"tool":%q},"arguments":%s,"context":%s,"request_id":"r1"}`,
		mustJSON(p), server, tool, server, tool, or(args, "{}"), or(ctx, "{}"))
	req, _ := http.NewRequest("POST", "http://policy/v1/decide", strings.NewReader(body))
	resp, err := h.client.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	out["_status"] = resp.StatusCode
	return out
}

func or(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func mustJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

const logsPolicy = `permit (principal, action == Action::"mcp__k8s-ops__logs", resource);`

func wantDecision(t *testing.T, got map[string]any, decision, reason string) {
	t.Helper()
	if got["decision"] != decision || (reason != "" && got["reason"] != reason) {
		t.Fatalf("want %s/%s, got %v", decision, reason, got)
	}
}

// ---- rule policy-bound-to-session ---------------------------------------------------------------------------

func TestPolicyBoundToSessionAllow(t *testing.T) {
	h := newHarness(t, nil)
	h.approved(sess("sabcd1", 1), logsPolicy)
	wantDecision(t, h.decide(sess("sabcd1", 1), "k8s-ops", "logs", "", ""), "allow", "allowed")
}

// A policy approved for one session must not be usable by another, on purpose or by accident (note §7):
// not another sid, and not the same sid's next generation (a resume proposes again).
func TestPolicyBoundToSessionBlock(t *testing.T) {
	h := newHarness(t, nil)
	h.approved(sess("sabcd1", 1), logsPolicy)
	wantDecision(t, h.decide(sess("sother", 1), "k8s-ops", "logs", "", ""), "deny", "no_policy")
	wantDecision(t, h.decide(sess("sabcd1", 2), "k8s-ops", "logs", "", ""), "deny", "no_policy")
	wantDecision(t, h.decide(Principal{Kind: "hp-host", Uid: me}, "k8s-ops", "logs", "", ""), "deny", "no_policy")
	// a pending (not yet approved) proposal grants nothing
	c, _ := h.propose(sess("spend1", 1), logsPolicy)
	if c != 200 {
		t.Fatal(c)
	}
	wantDecision(t, h.decide(sess("spend1", 1), "k8s-ops", "logs", "", ""), "deny", "no_policy")
}

// ---- rule policy-approve-needs-code -------------------------------------------------------------------------

func TestApproveNeedsCodeAllow(t *testing.T) {
	h := newHarness(t, nil)
	id := h.approved(sess("sabcd1", 1), logsPolicy)
	c, out := h.call("GET", "/v1/proposals/"+id, nil)
	if c != 200 || out["state"] != Approved || !strings.HasPrefix(out["decided_by"].(string), "totp:uid=") {
		t.Fatalf("%d %v", c, out)
	}
}

// Unfenced sessions run as tomas, so the admin uid alone must never approve: a missing, wrong or replayed
// code, a digest other than the one shown, or a non-admin caller each leave the proposal pending.
func TestApproveNeedsCodeBlock(t *testing.T) {
	h := newHarness(t, nil)
	_, p := h.propose(sess("sabcd1", 1), logsPolicy)
	id, dg := p["id"], p["digest"]
	for name, body := range map[string]map[string]any{
		"no code":     {"id": id, "digest": dg},
		"wrong code":  {"id": id, "digest": dg, "code": "000000"},
		"wrong shape": {"id": id, "digest": dg, "code": "12345"},
	} {
		if c, out := h.call("POST", "/v1/approve", body); c == 200 {
			t.Fatalf("%s: approved: %v", name, out)
		}
	}
	if c, out := h.call("POST", "/v1/approve", map[string]any{"id": id, "digest": strings.Repeat("0", 64), "code": h.code()}); c != 409 {
		t.Fatalf("wrong digest: %d %v", c, out)
	}
	// a used code can't approve a second proposal (single use)
	code := h.code()
	if c, out := h.call("POST", "/v1/approve", map[string]any{"id": id, "digest": dg, "code": code}); c != 200 {
		t.Fatalf("right code: %d %v", c, out)
	}
	_, p2 := h.propose(sess("sabcd2", 1), logsPolicy)
	if c, out := h.call("POST", "/v1/approve", map[string]any{"id": p2["id"], "digest": p2["digest"], "code": code}); c != 403 {
		t.Fatalf("replayed code: %d %v", c, out)
	}
	// a caller that is not an admin uid can't approve even with a right code
	h2 := newHarness(t, func(c *Config) { c.AdminUIDs = set(me + 1) })
	h2.st.State.Proposals["x"] = &Proposal{ID: "x", Key: "sabcd1/g1", State: Pending, Digest: "d", Created: h2.now}
	if c, out := h2.call("POST", "/v1/approve", map[string]any{"id": "x", "digest": "d", "code": h2.code()}); c != 403 || out["error"] != "caller_not_allowed" {
		t.Fatalf("non-admin: %d %v", c, out)
	}
}

// Wrong codes are capped: past the limit even a right code is refused until the window passes, so a
// session can't brute-force the 6 digits (it can only lock Tomas out for a while: denial, not a grant).
func TestWrongCodesLock(t *testing.T) {
	h := newHarness(t, nil)
	_, p := h.propose(sess("sabcd1", 1), logsPolicy)
	for i := 0; i < 5; i++ {
		h.call("POST", "/v1/approve", map[string]any{"id": p["id"], "digest": p["digest"], "code": "000000"})
	}
	if c, out := h.call("POST", "/v1/approve", map[string]any{"id": p["id"], "digest": p["digest"], "code": h.code()}); c != 429 {
		t.Fatalf("locked: %d %v", c, out)
	}
	h.restart() // the lock is durable
	if c, _ := h.call("POST", "/v1/approve", map[string]any{"id": p["id"], "digest": p["digest"], "code": h.code()}); c != 429 {
		t.Fatalf("lock lost on restart: %d", c)
	}
	h.now = h.now.Add(16 * time.Minute)
	if c, out := h.call("POST", "/v1/approve", map[string]any{"id": p["id"], "digest": p["digest"], "code": h.code()}); c != 200 {
		t.Fatalf("after the window: %d %v", c, out)
	}
}

// ---- rule policy-caller-uids --------------------------------------------------------------------------------

func TestCallerUIDsAllow(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.AdminUIDs, c.DecideUIDs = set(me+1), set(me+2) })
	if c, out := h.propose(sess("sabcd1", 1), logsPolicy); c != 200 {
		t.Fatalf("hostd proposes: %d %v", c, out)
	}
	h2 := newHarness(t, func(c *Config) { c.AdminUIDs, c.ProposeUIDs = set(me+1), set(me+2) })
	if got := h2.decide(sess("sabcd1", 1), "k8s-ops", "logs", "", ""); got["_status"] != 200 {
		t.Fatalf("endpoint decides: %v", got)
	}
}

// Each caller gets only its verbs: the endpoint can't propose or approve, hostd can't decide or list, and
// a uid in no list (a fence, an agent) gets nothing at all.
func TestCallerUIDsBlock(t *testing.T) {
	endpointOnly := newHarness(t, func(c *Config) { c.AdminUIDs, c.ProposeUIDs = set(me+1), set(me+2) })
	if c, _ := endpointOnly.propose(sess("sabcd1", 1), logsPolicy); c != 403 {
		t.Fatalf("endpoint proposed: %d", c)
	}
	if c, _ := endpointOnly.call("GET", "/v1/proposals", nil); c != 403 {
		t.Fatalf("endpoint listed: %d", c)
	}
	hostdOnly := newHarness(t, func(c *Config) { c.AdminUIDs, c.DecideUIDs = set(me+1), set(me+2) })
	if got := hostdOnly.decide(sess("sabcd1", 1), "k8s-ops", "logs", "", ""); got["_status"] != 403 {
		t.Fatalf("hostd decided: %v", got)
	}
	if c, _ := hostdOnly.propose(Principal{Kind: "hp-host"}, logsPolicy); c != 403 {
		t.Fatalf("hostd proposed for hp-host: %d", c)
	}
	nobody := newHarness(t, func(c *Config) { c.AdminUIDs, c.ProposeUIDs, c.DecideUIDs = set(me+1), set(me+1), set(me+1) })
	for _, path := range []string{"/v1/propose", "/v1/approve", "/v1/decide", "/v1/report", "/v1/bind", "/v1/templates", "/v1/deny", "/v1/revoke", "/v1/status"} {
		if c, _ := nobody.call("POST", path, map[string]any{"v": 1}); c != 403 {
			t.Fatalf("%s: a stranger got %d", path, c)
		}
	}
}

// ---- rule policy-must-deny ----------------------------------------------------------------------------------

func TestMustDenyAllow(t *testing.T) {
	h := newHarness(t, nil)
	h.approved(sess("sabcd1", 1), `permit (principal, action == Action::"mcp__k8s-ops__logs", resource) when { context.args.app == "pharmacy" && context.tally.calls["mcp__k8s-ops__logs"] < 2 };`)
	wantDecision(t, h.decide(sess("sabcd1", 1), "k8s-ops", "logs", `{"app":"pharmacy","since":"1h"}`, `{"bytes_out":10}`), "allow", "allowed")
}

func TestMustDenyBlock(t *testing.T) {
	h := newHarness(t, nil)
	s1 := sess("sabcd1", 1)
	h.approved(s1, `permit (principal, action == Action::"mcp__k8s-ops__logs", resource) when { context.args.app == "pharmacy" && context.tally.calls["mcp__k8s-ops__logs"] < 2 };
permit (principal, action == Action::"mcp__db-ops__query_readonly", resource);
forbid (principal, action == Action::"mcp__db-ops__query_readonly", resource) when { context.args.name == "prod" };`)
	pharm := `{"app":"pharmacy"}`
	t.Run("an action no policy names", func(t *testing.T) {
		wantDecision(t, h.decide(s1, "k8s-ops", "rollout_restart", pharm, ""), "deny", "not_permitted")
	})
	t.Run("an entity the condition excludes", func(t *testing.T) {
		wantDecision(t, h.decide(s1, "k8s-ops", "logs", `{"app":"billing"}`, ""), "deny", "not_permitted")
	})
	t.Run("a forbid wins over a permit", func(t *testing.T) {
		wantDecision(t, h.decide(s1, "db-ops", "query_readonly", `{"name":"prod","sql":"select 1"}`, ""), "deny", "forbidden")
		wantDecision(t, h.decide(s1, "db-ops", "query_readonly", `{"name":"staging"}`, ""), "allow", "")
	})
	t.Run("a forbid that errors denies instead of being skipped", func(t *testing.T) {
		// no "name" argument: the forbid's condition errors; Cedar alone would skip it and allow
		wantDecision(t, h.decide(s1, "db-ops", "query_readonly", `{"sql":"select 1"}`, ""), "deny", "not_permitted")
	})
	t.Run("arguments Cedar can't hold deny", func(t *testing.T) {
		wantDecision(t, h.decide(s1, "k8s-ops", "logs", `{"app":"pharmacy","n":1.5}`, ""), "deny", "arguments_not_checkable")
		wantDecision(t, h.decide(s1, "k8s-ops", "logs", `{"app":null}`, ""), "deny", "arguments_not_checkable")
	})
	t.Run("an action that does not name its server and tool", func(t *testing.T) {
		got := h.decide(s1, "k8s-ops", "logs", pharm, "")
		_ = got
		body := `{"v":1,"principal":` + mustJSON(s1) + `,"action":"mcp__k8s-ops__logs","resource":{"server":"db-ops","tool":"logs"}}`
		req, _ := http.NewRequest("POST", "http://policy/v1/decide", strings.NewReader(body))
		resp, _ := h.client.Do(req)
		var out map[string]any
		json.NewDecoder(resp.Body).Decode(&out)
		resp.Body.Close()
		wantDecision(t, out, "deny", "bad_request")
	})
	t.Run("the caller can't fill the tally", func(t *testing.T) {
		// one allowed call was charged above (the forbid subtest allowed a db call, the first logs call too)
		h.decide(s1, "k8s-ops", "logs", pharm, `{"tally":{"calls":{"mcp__k8s-ops__logs":0}}}`)
		wantDecision(t, h.decide(s1, "k8s-ops", "logs", pharm, `{"tally":{"calls":{"mcp__k8s-ops__logs":0}}}`), "deny", "quota")
	})
	t.Run("a quota is charged only on allow and survives a restart", func(t *testing.T) {
		h.restart()
		wantDecision(t, h.decide(s1, "k8s-ops", "logs", pharm, ""), "deny", "quota")
		if n := h.st.Tally["sabcd1/g1"].ByAction["mcp__k8s-ops__logs"]; n != 2 {
			t.Fatalf("denied calls were charged: %d", n)
		}
	})
	t.Run("a revoked policy", func(t *testing.T) {
		s2 := sess("srev01", 1)
		id := h.approved(s2, logsPolicy)
		wantDecision(t, h.decide(s2, "k8s-ops", "logs", "", ""), "allow", "")
		if c, out := h.call("POST", "/v1/revoke", map[string]any{"id": id, "reason": "test"}); c != 200 {
			t.Fatal(c, out)
		}
		wantDecision(t, h.decide(s2, "k8s-ops", "logs", "", ""), "deny", "no_policy")
	})
	t.Run("an expired policy", func(t *testing.T) {
		s3 := sess("sexp01", 1)
		h.approved(s3, logsPolicy)
		h.now = h.now.Add(25 * time.Hour)
		wantDecision(t, h.decide(s3, "k8s-ops", "logs", "", ""), "deny", "expired")
	})
	t.Run("a policy that names its principal is refused at propose", func(t *testing.T) {
		for _, p := range []string{
			`permit (principal == Session::"sother/g1", action, resource);`,
			`permit (principal in Group::"all", action, resource);`,
			`permit (principal is Session, action, resource);`,
		} {
			if c, out := h.propose(sess("sabcd9", 1), p); c != 400 || out["error"] != "principal_scope" {
				t.Fatalf("%s: %d %v", p, c, out)
			}
		}
	})
	t.Run("a deny decision is audited without argument values", func(t *testing.T) {
		h.decide(s1, "k8s-ops", "logs", `{"app":"SECRET-VALUE-42"}`, "")
		b, _ := os.ReadFile(h.st.AuditPath())
		if bytes.Contains(b, []byte("SECRET-VALUE-42")) {
			t.Fatal("an argument value reached the audit log")
		}
		if !bytes.Contains(b, []byte(`"event":"decide"`)) || !bytes.Contains(b, []byte(`"event":"approve"`)) || !bytes.Contains(b, []byte(`"event":"propose"`)) {
			t.Fatal("audit is missing propose/approve/decide lines")
		}
	})
}

// ---- rule policy-template-resource ----------------------------------------------------------------------------

const tmpl = `permit (principal, action == Action::"mcp__db-ops__update", resource == ?resource);`

func (h *harness) addTemplate(name, profile, policy string) {
	h.t.Helper()
	if c, out := h.call("POST", "/v1/templates", map[string]any{"name": name, "profile": profile, "policy": policy, "code": h.code()}); c != 200 {
		h.t.Fatalf("template add: %d %v", c, out)
	}
}

// The resource comes from the human who started the task (bind, with a code); then the agent's exact
// proposal approves itself, before or after the bind.
func TestTemplateResourceAllow(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.Entities = map[string]EntityArg{"db-ops": {"Pharmacy", "pharmacy"}} })
	h.addTemplate("onboard", "dev-default", tmpl)
	want := `permit (principal, action == Action::"mcp__db-ops__update", resource == Pharmacy::"123");`
	_, early := h.propose(sess("sabcd1", 1), want)
	if early["state"] != Pending {
		t.Fatalf("before bind: %v", early)
	}
	c, b := h.call("POST", "/v1/bind", map[string]any{"sid": "sabcd1", "gen": 1, "template": "onboard", "resource": `Pharmacy::"123"`, "code": h.code()})
	if c != 200 || len(b["auto_approved"].([]any)) != 1 {
		t.Fatalf("bind: %d %v", c, b)
	}
	_, late := h.propose(sess("sabcd1", 1), want)
	if late["state"] != Approved {
		t.Fatalf("after bind: %v", late)
	}
	wantDecision(t, h.decide(sess("sabcd1", 1), "db-ops", "update", `{"pharmacy":"123","field":"phone"}`, ""), "allow", "")
	// the entity is the mapped argument: another pharmacy, or none, is not covered
	wantDecision(t, h.decide(sess("sabcd1", 1), "db-ops", "update", `{"pharmacy":"999"}`, ""), "deny", "not_permitted")
	wantDecision(t, h.decide(sess("sabcd1", 1), "db-ops", "update", `{}`, ""), "deny", "not_permitted")
}

// The agent never picks the resource: a proposal for another pharmacy, one extra action, or a template
// with a resource slot and no bind stays pending (escalation human) with a diff, or is rejected
// (escalation reject). A bind needs a code, and its resource must be exactly one entity.
func TestTemplateResourceBlock(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.Escalate = map[string]string{"strict": "reject"} })
	h.addTemplate("onboard", "dev-default", tmpl)
	h.call("POST", "/v1/bind", map[string]any{"sid": "sabcd1", "gen": 1, "template": "onboard", "resource": `Pharmacy::"123"`, "code": h.code()})
	_, other := h.propose(sess("sabcd1", 1), `permit (principal, action == Action::"mcp__db-ops__update", resource == Pharmacy::"999");`)
	if other["state"] != Pending {
		t.Fatalf("another resource: %v", other)
	}
	c, v := h.call("GET", "/v1/proposals/"+other["id"].(string), nil)
	if c != 200 || !strings.Contains(v["diff"].(string), `- `) || !strings.Contains(v["diff"].(string), `Pharmacy::"999"`) {
		t.Fatalf("no diff against the template: %v", v)
	}
	_, unbound := h.propose(sess("snobnd", 1), `permit (principal, action == Action::"mcp__db-ops__update", resource == Pharmacy::"123");`)
	if unbound["state"] != Pending {
		t.Fatalf("no bind yet: %v", unbound)
	}
	strict := Principal{Kind: "session", Sid: "sstric", Gen: 1, Profile: "strict"}
	if _, r := h.propose(strict, logsPolicy); r["state"] != Rejected || r["reason"] != "no_template_match" {
		t.Fatalf("escalation reject: %v", r)
	}
	if c, _ := h.call("POST", "/v1/bind", map[string]any{"sid": "sabcd2", "gen": 1, "template": "onboard", "resource": `Pharmacy::"1"`}); c == 200 {
		t.Fatal("bind without a code")
	}
	for _, bad := range []string{`Pharmacy::"1", action, resource) when {true`, `Pharmacy::"1");permit(principal,action,resource`, `pharmacy 123`} {
		if c, _ := h.call("POST", "/v1/bind", map[string]any{"sid": "sabcd2", "gen": 1, "template": "onboard", "resource": bad, "code": h.code()}); c != 400 {
			t.Fatalf("bind accepted %q: %d", bad, c)
		}
	}
	wantDecision(t, h.decide(sess("sabcd1", 1), "db-ops", "update", "", ""), "deny", "no_policy")
}

// ---- smaller contracts --------------------------------------------------------------------------------------

// hostd asks the state of its session's proposal; another session's id is "not found", not its state.
func TestStatusOnlyForTheProposingSession(t *testing.T) {
	h := newHarness(t, nil)
	_, p := h.propose(sess("sabcd1", 1), logsPolicy)
	if c, out := h.call("POST", "/v1/status", map[string]any{"id": p["id"], "principal": sess("sabcd1", 1)}); c != 200 || out["state"] != Pending {
		t.Fatalf("own: %d %v", c, out)
	}
	if c, _ := h.call("POST", "/v1/status", map[string]any{"id": p["id"], "principal": sess("sother", 1)}); c != 404 {
		t.Fatalf("other session saw it: %d", c)
	}
}

// A session can't flood Tomas: pending proposals are capped per principal.
func TestPendingCap(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.MaxPendingPer = 2 })
	h.propose(sess("sabcd1", 1), logsPolicy)
	h.propose(sess("sabcd1", 1), logsPolicy)
	if c, _ := h.propose(sess("sabcd1", 1), logsPolicy); c != 429 {
		t.Fatalf("third pending: %d", c)
	}
}

// The hp-host principal (unfenced callers, D4) gets nothing until Tomas approves a host policy.
func TestHostPolicy(t *testing.T) {
	h := newHarness(t, nil)
	host := Principal{Kind: "hp-host", Uid: me}
	wantDecision(t, h.decide(host, "k8s-ops", "logs", "", ""), "deny", "no_policy")
	h.approved(Principal{Kind: "hp-host"}, `permit (principal, action, resource) when { principal.uid == `+fmt.Sprint(me)+` };`)
	wantDecision(t, h.decide(host, "k8s-ops", "logs", "", ""), "allow", "")
}

// The store and the seed are refused when others can read them.
func TestStoreModes(t *testing.T) {
	d := t.TempDir()
	os.Chmod(d, 0o755)
	if _, err := Open(d); err == nil {
		t.Fatal("0755 store accepted")
	}
	os.Chmod(d, 0o700)
	p := filepath.Join(d, "seed")
	os.WriteFile(p, []byte("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP\n"), 0o644)
	if _, err := LoadSeed(p); err == nil {
		t.Fatal("0644 seed accepted")
	}
}

// RFC 6238 appendix B vector (SHA1, 8 digits there: the low 6 digits match).
func TestTOTPVector(t *testing.T) {
	seed := []byte("12345678901234567890")
	if got := Code(seed, 59/30); got != "287082" {
		t.Fatalf("got %s", got)
	}
}

// Lock rounds double: a session that keeps guessing gets 5 tries per round, and the rounds grow, so six
// digits can't be worn down over months (review of #2g3s: a fixed window allowed ~480 guesses a day).
func TestWrongCodeLockRoundsDouble(t *testing.T) {
	h := newHarness(t, nil)
	_, p := h.propose(sess("sabcd1", 1), logsPolicy)
	wrong := func() {
		h.call("POST", "/v1/approve", map[string]any{"id": p["id"], "digest": p["digest"], "code": "000000"})
	}
	for i := 0; i < 5; i++ {
		wrong()
	}
	h.now = h.now.Add(16 * time.Minute) // round 1 (15m) is over
	for i := 0; i < 5; i++ {
		wrong()
	}
	h.now = h.now.Add(16 * time.Minute) // round 2 lasts 30m
	if c, _ := h.call("POST", "/v1/approve", map[string]any{"id": p["id"], "digest": p["digest"], "code": h.code()}); c != 429 {
		t.Fatalf("second round shorter than 30m: %d", c)
	}
	h.now = h.now.Add(15 * time.Minute)
	if c, out := h.call("POST", "/v1/approve", map[string]any{"id": p["id"], "digest": p["digest"], "code": h.code()}); c != 200 {
		t.Fatalf("after round 2: %d %v", c, out)
	}
}

// An agent's `why` must not carry terminal control: ESC sequences or bidi overrides could redraw `show`
// and make Tomas approve a policy other than the one on screen (review of #2g3s).
func TestAgentTextCannotDriveTheTerminal(t *testing.T) {
	h := newHarness(t, nil)
	_, p := h.call("POST", "/v1/propose", map[string]any{"v": 1, "principal": sess("sabcd1", 1), "policy": logsPolicy,
		"why": "fine\x1b[8m hidden ‮ evil​ \x07"})
	_, v := h.call("GET", "/v1/proposals/"+p["id"].(string), nil)
	why := v["why"].(string)
	for _, bad := range []string{"\x1b", "‮", "​", "\x07"} {
		if strings.Contains(why, bad) {
			t.Fatalf("stored why carries %q: %q", bad, why)
		}
	}
	if !strings.Contains(why, `\u{1b}`) {
		t.Fatalf("control characters are not shown visibly: %q", why)
	}
}

// With an entity mapping, the entity named as anything but a string denies: falling back to the tool
// would skip a forbid written against the entity.
func TestMappedEntityMustBeAString(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.Entities = map[string]EntityArg{"db-ops": {"Pharmacy", "pharmacy"}} })
	s1 := sess("sabcd1", 1)
	h.approved(s1, `permit (principal, action == Action::"mcp__db-ops__update", resource);
forbid (principal, action, resource == Pharmacy::"999");`)
	wantDecision(t, h.decide(s1, "db-ops", "update", `{"pharmacy":"999"}`, ""), "deny", "forbidden")
	wantDecision(t, h.decide(s1, "db-ops", "update", `{"pharmacy":999}`, ""), "deny", "arguments_not_checkable")
	wantDecision(t, h.decide(s1, "db-ops", "update", `{"pharmacy":"1"}`, ""), "allow", "")
}

// "a__b"+"c" and "a"+"b__c" would be one action with two resources: a server name may not hold "__".
func TestServerNameCannotHoldTheSeparator(t *testing.T) {
	h := newHarness(t, nil)
	h.approved(sess("sabcd1", 1), `permit (principal, action, resource);`)
	wantDecision(t, h.decide(sess("sabcd1", 1), "a__b", "c", "", ""), "deny", "bad_request")
}

// The diff base is only ever a template of the proposal's own profile: an agent naming a trusted
// template of another profile must not get "no diff" against it.
func TestDiffBaseIsOwnProfileOnly(t *testing.T) {
	h := newHarness(t, nil)
	h.addTemplate("admin-all", "admin", `permit (principal, action, resource);`)
	_, p := h.call("POST", "/v1/propose", map[string]any{"v": 1, "principal": sess("sabcd1", 1), "policy": `permit (principal, action, resource);`, "template": "admin-all"})
	_, v := h.call("GET", "/v1/proposals/"+p["id"].(string), nil)
	if p["state"] != Pending || v["template"] != nil && v["template"] != "" || v["diff"] != nil {
		t.Fatalf("another profile's template used: %v / %v", p, v)
	}
}
