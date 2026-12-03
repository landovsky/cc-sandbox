// k8sops_sample_test.go checks the k8s-ops policy template that docs/k8s-ops.md hands to Tomas
// (docs/k8s-ops/policy-template.cedar) against the real server. Why: a sample that doesn't parse,
// isn't accepted as a template, or decides other than the doc says would be found on install day, by
// Tomas, with a session waiting.
package server

import (
	"os"
	"strings"
	"testing"
)

func TestK8sOpsTemplateGrantsOnlyTheBoundApp(t *testing.T) {
	b, err := os.ReadFile("../../docs/k8s-ops/policy-template.cedar")
	if err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, func(c *Config) { c.Entities = map[string]EntityArg{"k8s-ops": {"App", "app"}} })
	h.addTemplate("k8s-app-ops", "dev-default", string(b))
	s := sess("sops01", 1)
	if c, out := h.call("POST", "/v1/bind", map[string]any{"sid": "sops01", "gen": 1, "template": "k8s-app-ops", "resource": `App::"pharmacy"`, "code": h.code()}); c != 200 {
		t.Fatalf("bind: %d %v", c, out)
	}
	// the agent proposes the template filled with the app it was given: an exact match approves itself
	if _, p := h.propose(s, strings.ReplaceAll(string(b), "?resource", `App::"pharmacy"`)); p["state"] != Approved {
		t.Fatalf("the filled template should auto-approve: %v", p)
	}

	t.Run("reads on the bound app pass", func(t *testing.T) {
		wantDecision(t, h.decide(s, "k8s-ops", "get_pods", `{"app":"pharmacy"}`, ""), "allow", "")
		wantDecision(t, h.decide(s, "k8s-ops", "logs", `{"app":"pharmacy","since":"30m"}`, ""), "allow", "")
	})
	t.Run("can answers for any entity, since it only reads", func(t *testing.T) {
		wantDecision(t, h.decide(s, "k8s-ops", "can", `{"action":"*","entity":"App::\"hriste-prod\""}`, ""), "allow", "")
	})
	t.Run("another app is not covered, for reads or a restart", func(t *testing.T) {
		wantDecision(t, h.decide(s, "k8s-ops", "logs", `{"app":"hriste-prod"}`, ""), "deny", "not_permitted")
		wantDecision(t, h.decide(s, "k8s-ops", "rollout_restart", `{"app":"hriste-prod"}`, ""), "deny", "not_permitted")
	})
	t.Run("a call that names no app is the tool, not the app, and is not covered", func(t *testing.T) {
		wantDecision(t, h.decide(s, "k8s-ops", "rollout_restart", `{}`, ""), "deny", "not_permitted")
		wantDecision(t, h.decide(s, "k8s-ops", "rollout_restart", `{"App":"pharmacy"}`, ""), "deny", "not_permitted")
	})
	t.Run("restarts stop after three per generation", func(t *testing.T) {
		for i := 0; i < 3; i++ {
			wantDecision(t, h.decide(s, "k8s-ops", "rollout_restart", `{"app":"pharmacy"}`, ""), "allow", "")
		}
		wantDecision(t, h.decide(s, "k8s-ops", "rollout_restart", `{"app":"pharmacy"}`, ""), "deny", "quota")
		// reads go on: the quota condition is on the restart permit only
		wantDecision(t, h.decide(s, "k8s-ops", "get_pods", `{"app":"pharmacy"}`, ""), "allow", "")
	})
	t.Run("the next generation starts with nothing", func(t *testing.T) {
		wantDecision(t, h.decide(sess("sops01", 2), "k8s-ops", "get_pods", `{"app":"pharmacy"}`, ""), "deny", "no_policy")
	})
}
