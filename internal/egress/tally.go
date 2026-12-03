// tally.go sends the egress door's per-session web use to ccsbx-policy's tally (POST /v1/report,
// docs/policy-server.md §3). It exists because Tomas's note wants byte counts "from the checker for
// MCP traffic and from the egress proxy for everything else, all in the same per-session tally", so
// a Cedar policy can see (and an MCP call be refused on) a session's web bytes.
//
// The door only REPORTS; it never asks decide (docs/policy-server.md §3 "Web use from the egress
// door" has the reasons). A report is sent off the tunnel's path with a timeout: a slow or missing
// policy server never holds a tunnel, and a report that fails is logged with the numbers it carried,
// so the door's own log (open/progress/closed lines) stays the complete record.

package egress

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

// WebUse is one report's increment for one session: tunnels opened and bytes since the last report.
type WebUse struct {
	Requests  int64 // CONNECT tunnels opened (the door can't see the requests inside the TLS)
	BytesUp   int64 // fence → host
	BytesDown int64 // host → fence
}

// TallyPrincipal is the session a report charges, from the verified token only.
type TallyPrincipal struct {
	Kind    string `json:"kind"` // always "session"
	SID     string `json:"sid"`
	Gen     int    `json:"gen"`
	Profile string `json:"profile"`
	UID     int    `json:"uid"` // -1: the door has no caller uid
}

// Reporter takes the door's per-session web use. nil on the Door = no reports (today's behaviour).
type Reporter interface {
	Report(ctx context.Context, p TallyPrincipal, u WebUse, requestID string) error
	Name() string
}

// reportBody is POST /v1/report with the web fields (#5qvc). bytes_in is the MCP reply size and is
// always 0 from the door.
type reportBody struct {
	V           int            `json:"v"`
	RequestID   string         `json:"request_id"`
	Principal   TallyPrincipal `json:"principal"`
	BytesIn     int64          `json:"bytes_in"`
	WebRequests int64          `json:"web_requests"`
	WebBytesOut int64          `json:"web_bytes_out"`
	WebBytesIn  int64          `json:"web_bytes_in"`
}

// PolicyReporter posts to ccsbx-policy's unix socket. The server lets the door's uid report only
// when it is in --report-uids (or --decide-uids).
type PolicyReporter struct {
	Socket string
	c      *http.Client
}

// NewPolicyReporter builds the client; it does not dial (a server that is down at start is the same
// as one that goes down later: reports fail and are logged, tunnels are unaffected).
func NewPolicyReporter(socket string) *PolicyReporter {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		},
		MaxIdleConns: 4, IdleConnTimeout: 30 * time.Second, DisableCompression: true,
	}
	return &PolicyReporter{Socket: socket, c: &http.Client{Transport: tr}}
}

func (p *PolicyReporter) Name() string { return "policy:" + p.Socket }

func (p *PolicyReporter) Report(ctx context.Context, pr TallyPrincipal, u WebUse, id string) error {
	b, _ := json.Marshal(reportBody{V: 1, RequestID: id, Principal: pr, WebRequests: u.Requests, WebBytesOut: u.BytesUp, WebBytesIn: u.BytesDown})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://policy/v1/report", bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.c.Do(req)
	if err != nil {
		return err
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("policy server answered HTTP %d to report", resp.StatusCode)
	}
	return nil
}

// ReportRecord is the door's log line for a report the policy server did not take. It carries the
// numbers, so the tally can be rebuilt from the log.
type ReportRecord struct {
	Egress    string `json:"egress"` // always "report"
	Result    string `json:"result"` // "report-fail"
	SID       string `json:"sid"`
	Gen       int    `json:"gen"`
	Profile   string `json:"profile"`
	Host      string `json:"host"`
	RequestID string `json:"request_id"`
	Requests  int64  `json:"web_requests"`
	Up        int64  `json:"bytes_up"`
	Down      int64  `json:"bytes_down"`
	Why       string `json:"why"`
	TS        string `json:"ts"`
}

// report sends u for the tunnel's session in the background; Shutdown waits for it. Nothing is sent
// for an empty increment or when no Reporter is set.
func (d *Door) report(pr TallyPrincipal, host string, u WebUse, id string) {
	if d.Tally == nil || u == (WebUse{}) {
		return
	}
	d.repWG.Add(1)
	go func() {
		defer d.repWG.Done()
		ctx, cancel := context.WithTimeout(context.Background(), d.reportTimeout())
		defer cancel()
		if err := d.Tally.Report(ctx, pr, u, id); err != nil {
			d.Log.Write(ReportRecord{Egress: "report", Result: "report-fail", SID: pr.SID, Gen: pr.Gen, Profile: pr.Profile,
				Host: host, RequestID: id, Requests: u.Requests, Up: u.BytesUp, Down: u.BytesDown, Why: trunc(err.Error()),
				TS: d.now().UTC().Format(time.RFC3339Nano)})
		}
	}()
}

func (d *Door) reportTimeout() time.Duration {
	if d.ReportTimeout > 0 {
		return d.ReportTimeout
	}
	return 2 * time.Second
}
