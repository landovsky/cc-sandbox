// decide.go is the checker's question to the policy server: may this principal make this tools/call?
// It exists so the endpoint never decides on its own (irreversible (d): the policy server decides
// and stores policy, the endpoint only asks) and so every failure to get an answer is a deny.
//
// The wire contract was agreed with the policy server (cc-sandbox:#2g3s, frozen in its
// docs/policy-server.md): POST /v1/decide and POST /v1/report as JSON over a unix socket, the caller
// identified by SO_PEERCRED. Tallies and quotas live in the policy server, which charges a call only
// when it allows it; the endpoint sends per-call facts only.

package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"time"
)

// Principal is who is calling, taken from the verified session pass, never from the request body.
type Principal struct {
	Kind    string `json:"kind"` // "session" (a verified pass) | "hp-host" (unfenced, loopback, D4)
	SID     string `json:"sid"`
	Gen     int    `json:"gen"`
	Profile string `json:"profile"`
	UID     int    `json:"uid"` // the caller's uid when known (hp-host), else -1

	live func() bool // sessions: is the generation still live (the stream watcher asks)
}

// Key is the principal as one log/tally string.
func (p Principal) Key() string {
	if p.Kind == "session" {
		return fmt.Sprintf("%s/g%d", p.SID, p.Gen)
	}
	return p.Kind
}

// DecideRequest is the body of POST /v1/decide.
type DecideRequest struct {
	V         int             `json:"v"`
	Principal Principal       `json:"principal"`
	Action    string          `json:"action"` // mcp__<server>__<tool>
	Resource  Resource        `json:"resource"`
	Arguments json.RawMessage `json:"arguments"` // verbatim; never logged
	Context   DecideContext   `json:"context"`
	RequestID string          `json:"request_id"`
}

// Resource is the tool a call targets.
type Resource struct {
	Server string `json:"server"`
	Tool   string `json:"tool"`
}

// DecideContext carries facts the endpoint measures. Tallies are the policy server's own.
type DecideContext struct {
	BytesOut int `json:"bytes_out"` // the request body's size
}

// Decision is the answer. Reason is a short stable code, safe to log and to show the agent.
type Decision struct {
	Decision string `json:"decision"` // "allow" | "deny"
	Reason   string `json:"reason"`
	PolicyID string `json:"policy_id,omitempty"`
}

// Allowed reports an explicit allow; anything else is a deny.
func (d Decision) Allowed() bool { return d.Decision == "allow" }

// Report is the body of POST /v1/report, sent after an allowed call's reply has gone out.
type Report struct {
	V         int       `json:"v"`
	RequestID string    `json:"request_id"`
	Principal Principal `json:"principal"`
	BytesIn   int64     `json:"bytes_in"`
}

// Decider answers decide requests. An error is a deny (fail closed); the endpoint never forwards a
// call without an explicit allow.
type Decider interface {
	Decide(ctx context.Context, r *DecideRequest) (Decision, error)
	Report(ctx context.Context, r *Report) error
	Name() string // for the log
}

// Reasons the endpoint gives when the policy server did not answer.
const (
	ReasonUnavailable = "policy_unavailable"
	ReasonNoDecider   = "no_policy_server"
	ReasonNotPermit   = "not_permitted"
)

// DenyAll is the default: no policy server configured, so every tools/call is refused.
type DenyAll struct{}

func (DenyAll) Decide(context.Context, *DecideRequest) (Decision, error) {
	return Decision{Decision: "deny", Reason: ReasonNoDecider}, nil
}
func (DenyAll) Report(context.Context, *Report) error { return nil }
func (DenyAll) Name() string                          { return "deny-all" }

// AllowAll allows every call. Only `--dev-allow-all` selects it, never an env var or a default,
// and every log line then names it.
type AllowAll struct{}

func (AllowAll) Decide(context.Context, *DecideRequest) (Decision, error) {
	return Decision{Decision: "allow", Reason: "dev_allow_all"}, nil
}
func (AllowAll) Report(context.Context, *Report) error { return nil }
func (AllowAll) Name() string                          { return "dev-allow-all" }

// HTTPDecider asks the policy server over its unix socket.
type HTTPDecider struct {
	Socket  string
	Timeout time.Duration // per decide; a slower answer is a deny
	c       *http.Client
}

// NewHTTPDecider builds the client. It does not dial: a policy server that is down at start is the
// same as one that goes down later (every call denied), so the endpoint still serves tools/list.
func NewHTTPDecider(socket string, timeout time.Duration) *HTTPDecider {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		},
		MaxIdleConns: 8, IdleConnTimeout: 30 * time.Second, DisableCompression: true,
	}
	return &HTTPDecider{Socket: socket, Timeout: timeout, c: &http.Client{Transport: tr}}
}

func (h *HTTPDecider) Name() string { return "policy:" + h.Socket }

var reasonRe = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)

// maxAnswer bounds the policy server's reply.
const maxAnswer = 64 << 10

func (h *HTTPDecider) post(ctx context.Context, path string, body any) (*http.Response, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://policy"+path, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	return h.c.Do(req)
}

// Decide returns the policy server's answer, or an error (the caller denies with
// ReasonUnavailable). Only HTTP 200 with decision exactly "allow" or "deny" is an answer.
func (h *HTTPDecider) Decide(ctx context.Context, r *DecideRequest) (Decision, error) {
	ctx, cancel := context.WithTimeout(ctx, h.Timeout)
	defer cancel()
	resp, err := h.post(ctx, "/v1/decide", r)
	if err != nil {
		return Decision{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Decision{}, fmt.Errorf("policy server answered HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil {
		return Decision{}, err
	}
	if len(b) > maxAnswer {
		return Decision{}, errors.New("policy server answer too large")
	}
	// exact keys, as everywhere else: {"Decision":"allow"} is not an answer
	top, err := objectKeys(b, "decision", "reason", "policy_id")
	if err != nil {
		return Decision{}, fmt.Errorf("policy server answer: %w", err)
	}
	var d Decision
	for k, dst := range map[string]*string{"decision": &d.Decision, "reason": &d.Reason, "policy_id": &d.PolicyID} {
		if raw, ok := top[k]; ok {
			if err := json.Unmarshal(raw, dst); err != nil {
				return Decision{}, fmt.Errorf("policy server answer: %s is not a string", k)
			}
		}
	}
	if d.Decision != "allow" && d.Decision != "deny" {
		return Decision{}, fmt.Errorf("policy server answered decision %q", d.Decision)
	}
	if !reasonRe.MatchString(d.Reason) {
		if d.Allowed() {
			d.Reason = "allowed"
		} else {
			d.Reason = ReasonNotPermit
		}
	}
	if len(d.PolicyID) > 128 {
		d.PolicyID = d.PolicyID[:128]
	}
	return d, nil
}

// Report sends the call's reply size. Fire and forget: detection, not prevention.
func (h *HTTPDecider) Report(ctx context.Context, r *Report) error {
	resp, err := h.post(ctx, "/v1/report", r)
	if err != nil {
		return err
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, maxAnswer))
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("policy server answered HTTP %d to report", resp.StatusCode)
	}
	return nil
}
