// grant.go wires the fence's grant.request to the policy server's propose (docs/policy-server.md §6).
// It exists so the principal of a proposal is hostd's own stamp (sid and gen from the outbox path,
// profile from hostd's session record) and never anything the agent wrote, and so a policy server that
// is down answers policy_unavailable instead of granting anything (fail closed, P7). Without
// --policy-socket, grant.* stays error/not_built.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/landovsky/cc-sandbox/internal/hostd"
	"github.com/landovsky/cc-sandbox/internal/start"
)

// grantData is the body's data for grant.request. Identity-like fields are not read: there are none here.
type grantData struct {
	Op       string `json:"op"` // "" or "propose" | "status"
	Policy   string `json:"policy"`
	Why      string `json:"why"`
	Template string `json:"template"`
	ID       string `json:"id"`
}

type policyPrincipal struct {
	Kind    string `json:"kind"`
	Sid     string `json:"sid"`
	Gen     int    `json:"gen"`
	Profile string `json:"profile"`
}

func policyClient(sock string, timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		}}}
}

// grantHandler answers grant.request through the policy server on sock. It runs inside the scan, so the
// call is bounded by timeout (default 2s); the server is a local unix socket.
func grantHandler(sock string, timeout time.Duration, d *start.Daemon) hostd.Handler {
	hc := policyClient(sock, timeout)
	return func(r hostd.Request) hostd.Reply {
		refuse := func(code string) hostd.Reply {
			return hostd.Reply{Status: "refused", Result: map[string]string{"code": code}}
		}
		if r.Type != "grant.request" {
			return hostd.Reply{Status: "error", Result: map[string]string{"code": "not_built"}}
		}
		var env struct {
			Data grantData `json:"data"`
		}
		if err := json.Unmarshal(r.Body, &env); err != nil {
			return refuse("bad_request")
		}
		rec, err := d.Load(r.Sid)
		if err != nil {
			return hostd.Reply{Status: "error", Result: map[string]string{"code": "unknown_session"}}
		}
		pr := policyPrincipal{Kind: "session", Sid: r.Sid, Gen: r.Gen, Profile: rec.Spec.Profile}
		var path string
		var body any
		switch env.Data.Op {
		case "", "propose":
			if env.Data.Policy == "" {
				return refuse("no_policy_text") // the old {route, why} form included: grants are Cedar policies now
			}
			path, body = "/v1/propose", map[string]any{"v": 1, "principal": pr, "policy": env.Data.Policy, "why": env.Data.Why, "template": env.Data.Template}
		case "status":
			path, body = "/v1/status", map[string]any{"id": env.Data.ID, "principal": pr}
		default:
			return refuse("bad_op")
		}
		b, _ := json.Marshal(body)
		resp, err := hc.Post("http://policy"+path, "application/json", bytes.NewReader(b))
		if err != nil {
			return hostd.Reply{Status: "error", Result: map[string]string{"code": "policy_unavailable"}}
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		var out map[string]any
		if json.Unmarshal(raw, &out) != nil {
			return hostd.Reply{Status: "error", Result: map[string]string{"code": "policy_unavailable"}}
		}
		switch {
		case resp.StatusCode == 200:
			res := map[string]any{"code": out["state"], "id": out["id"], "state": out["state"], "reason": out["reason"]}
			return hostd.Reply{Status: "ok", Result: res}
		case resp.StatusCode >= 400 && resp.StatusCode < 500:
			code, _ := out["error"].(string)
			if code == "" {
				code = "refused"
			}
			return refuse(code)
		}
		return hostd.Reply{Status: "error", Result: map[string]string{"code": "policy_unavailable"}}
	}
}
