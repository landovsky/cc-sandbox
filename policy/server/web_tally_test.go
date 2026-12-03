// web_tally_test.go: the egress door's web use in the per-session tally (#5qvc). It exists because
// Tomas's note puts MCP bytes and web bytes "all in the same per-session tally", so a Cedar policy can
// cap web bytes too; and because the door's uid must be able to report web use without being able to
// decide or to charge MCP bytes.

package server

import (
	"testing"
)

func webReport(h *harness, p Principal, id string, req, out, in int64) int {
	h.t.Helper()
	c, _ := h.call("POST", "/v1/report", map[string]any{"v": 1, "request_id": id, "principal": p,
		"bytes_in": 0, "web_requests": req, "web_bytes_out": out, "web_bytes_in": in})
	return c
}

func TestWebUseReachesTheSessionTally(t *testing.T) {
	t.Run("web bytes the door reports become context.tally.web_* for the session's next decide", func(t *testing.T) {
		h := newHarness(t, nil)
		s1 := sess("sweb01", 1)
		h.approved(s1, `permit (principal, action == Action::"mcp__k8s-ops__logs", resource) when { context.tally.web_bytes_in < 1000 && context.tally.web_requests < 3 };`)
		wantDecision(t, h.decide(s1, "k8s-ops", "logs", "", ""), "allow", "allowed")
		if c := webReport(h, s1, "eg-a-1", 1, 50, 999); c != 204 {
			t.Fatalf("report: %d", c)
		}
		wantDecision(t, h.decide(s1, "k8s-ops", "logs", "", ""), "allow", "allowed")
		if c := webReport(h, s1, "eg-a-2", 0, 0, 1); c != 204 {
			t.Fatalf("report: %d", c)
		}
		wantDecision(t, h.decide(s1, "k8s-ops", "logs", "", ""), "deny", "quota")
		tl := h.st.Tally["sweb01/g1"]
		if tl.WebRequests != 1 || tl.WebBytesOut != 50 || tl.WebBytesIn != 1000 || tl.BytesIn != 0 {
			t.Fatalf("tally %+v", *tl)
		}
	})
	t.Run("another session's web use is not charged to this one", func(t *testing.T) {
		h := newHarness(t, nil)
		h.approved(sess("sweb01", 1), `permit (principal, action == Action::"mcp__k8s-ops__logs", resource) when { context.tally.web_bytes_in < 10 };`)
		webReport(h, sess("sweb02", 1), "eg-b-1", 1, 0, 5000)
		wantDecision(t, h.decide(sess("sweb01", 1), "k8s-ops", "logs", "", ""), "allow", "allowed")
	})
	t.Run("the web counters survive a restart, as the MCP ones do", func(t *testing.T) {
		h := newHarness(t, nil)
		webReport(h, sess("sweb01", 1), "eg-c-1", 2, 7, 9)
		h.restart()
		if tl := h.st.Tally["sweb01/g1"]; tl == nil || tl.WebRequests != 2 || tl.WebBytesOut != 7 || tl.WebBytesIn != 9 {
			t.Fatalf("after restart: %+v", tl)
		}
	})
	t.Run("a negative web count is refused, so a report can't wind a quota back", func(t *testing.T) {
		h := newHarness(t, nil)
		if c := webReport(h, sess("sweb01", 1), "eg-d-1", 0, 0, -5); c != 400 {
			t.Fatalf("negative web_bytes_in: %d, want 400", c)
		}
	})
}

func TestReportOnlyCallerIsTheEgressDoorsLeastPrivilege(t *testing.T) {
	// this test's uid is the door's: in --report-uids, not in --decide-uids
	h := newHarness(t, func(c *Config) { c.DecideUIDs, c.ReportUIDs = set(me+1), set(me) })
	s1 := sess("sweb01", 1)
	t.Run("it may report web use", func(t *testing.T) {
		if c := webReport(h, s1, "eg-e-1", 1, 10, 20); c != 204 {
			t.Fatalf("web report: %d, want 204", c)
		}
	})
	t.Run("it may not charge MCP bytes_in", func(t *testing.T) {
		c, _ := h.call("POST", "/v1/report", map[string]any{"v": 1, "request_id": "x", "principal": s1, "bytes_in": 5})
		if c != 403 {
			t.Fatalf("bytes_in from a report-only uid: %d, want 403", c)
		}
		if h.st.Tally["sweb01/g1"].BytesIn != 0 {
			t.Fatal("bytes_in was charged")
		}
	})
	t.Run("it may not charge the shared hp-host principal", func(t *testing.T) {
		if c := webReport(h, Principal{Kind: "hp-host"}, "eg-e-2", 1, 0, 9); c != 403 {
			t.Fatalf("hp-host web report from a report-only uid: %d, want 403", c)
		}
		if h.st.Tally["hp-host"] != nil {
			t.Fatal("hp-host was charged")
		}
	})
	t.Run("it may not decide", func(t *testing.T) {
		if out := h.decide(s1, "k8s-ops", "logs", "", ""); out["_status"] != 403 {
			t.Fatalf("decide from a report-only uid: %v, want 403", out)
		}
	})
	t.Run("by default nobody is report-only, so the door's uid gets nothing", func(t *testing.T) {
		h := newHarness(t, func(c *Config) { c.DecideUIDs = set(me + 1) })
		if c := webReport(h, s1, "eg-f-1", 1, 0, 0); c != 403 {
			t.Fatalf("web report with no --report-uids: %d, want 403", c)
		}
	})
}
