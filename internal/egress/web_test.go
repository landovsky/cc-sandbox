// web_test.go: the per-profile web mode and the web-use reports to the policy tally (#5qvc). It exists
// because Tomas's note asks that "every outbound path goes through ... a network egress proxy with a
// domain allowlist and logging", and that the proxy's byte counts land "in the same per-session tally"
// as the MCP checker's. Open stays the default (455v), so the open-mode tests guard that nothing
// changed for today's profiles.

package egress

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/landovsky/cc-sandbox/internal/profile"
	"github.com/landovsky/cc-sandbox/internal/token"
)

// webProfiles stands in for the embedded profiles: "dev-web" is an allowlist profile, "dev-open"
// says open explicitly; anything else is unknown to "this build".
func webProfiles(name string) (*profile.Profile, error) {
	base := `"machines":["hp-ubuntu"],"billing":["stub"],"memory_mb":4096,"pids":512,"deny":[],"mode":"bypassPermissions","e2e":false`
	switch name {
	case "dev-web":
		return profile.Parse([]byte(`{"name":"dev-web",` + base + `,"web":{"mode":"allowlist","allow":["rubygems.org","github.com","*.githubusercontent.com"]}}`))
	case "dev-open":
		return profile.Parse([]byte(`{"name":"dev-open",` + base + `,"web":{"mode":"open"}}`))
	}
	return nil, fmt.Errorf("profile %q is not approved in this build", name)
}

func (r *rig) mintFor(prof string) string {
	tok, err := token.Mint(r.key, token.Claims{Sub: "tomas/hp-ubuntu/sWEB/g1", Billing: "stub", Profile: prof, Aud: []string{DefaultAud},
		Cnf: token.CnfOf(r.gen.Public)}, time.Now())
	if err != nil {
		r.t.Fatal(err)
	}
	return tok
}

func webRig(t *testing.T) *rig {
	r := newRig(t)
	r.door.Profiles = webProfiles
	for _, h := range []string{"rubygems.org", "github.com", "raw.githubusercontent.com", "githubusercontent.com",
		"gist.githubusercontent.com", "evil.example", "github.com.evil.example", "notgithub.com"} {
		r.names[h] = r.names["example.com"]
	}
	return r
}

// T:webfetch-allowlist (block twin). An allowlist profile's session can't reach a host off its list:
// 403, nothing resolved or dialled, and the refusal is logged with sid, gen and host.
func TestWebAllowlistRefusesOffListHostAndLogsIt(t *testing.T) {
	cases := []struct{ name, target, why string }{
		{"a host not on the list", "evil.example:443", "refused-allowlist"},
		{"a listed name as a prefix of another domain", "github.com.evil.example:443", "refused-allowlist"},
		{"a listed name as a suffix without the dot", "notgithub.com:443", "refused-allowlist"},
		{"the bare name of a *. entry (the wildcard means names under it)", "githubusercontent.com:443", "refused-allowlist"},
		{"an IP literal, which no name list can vouch for", "93.184.215.14:443", "refused-allowlist"},
		{"a wildcard match that is on the deny list: deny still wins", "gist.githubusercontent.com:443", "refused-deny-list"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := webRig(t)
			if code, _, _ := r.connect(tc.target, tc.target, r.mintFor("dev-web")); code != http.StatusForbidden {
				t.Fatalf("got %d, want 403", code)
			}
			if r.dialCount() != 0 {
				t.Fatal("a refused host was dialled")
			}
			rec := r.waitRecord(tc.why)
			host, _, _ := net.SplitHostPort(tc.target)
			if rec.SID != "sWEB" || rec.Gen == nil || *rec.Gen != 1 || rec.Profile != "dev-web" || rec.Host != host {
				t.Fatalf("the refusal must say sid, gen, profile and host: %+v", rec)
			}
		})
	}
}

// T:webfetch-allowlist (allow twin). A host on the list passes, exact names and names under a
// wildcard, and the tunnel carries bytes as in open mode.
func TestWebAllowlistPassesListedHosts(t *testing.T) {
	for _, target := range []string{"rubygems.org:443", "github.com:443", "raw.githubusercontent.com:443", "GitHub.com.:443"} {
		t.Run(target, func(t *testing.T) {
			r := webRig(t)
			code, c, br := r.connect(target, target, r.mintFor("dev-web"))
			if code != 200 {
				t.Fatalf("a listed host was refused: %d\n%s", code, r.logs.String())
			}
			c.Write([]byte("hi"))
			buf := make([]byte, 7)
			if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "pong:hi" {
				t.Fatalf("tunnel did not carry bytes: %q %v", buf, err)
			}
			c.Close()
			r.waitRecord("closed")
		})
	}
}

// Open mode is today's door: any public host, for a profile with no "web" block (every shipped
// profile, through the real embedded loader) and for one that says open.
func TestOpenModeIsUnchanged(t *testing.T) {
	t.Run("a shipped profile (dev-default, real embedded profiles) reaches any public host", func(t *testing.T) {
		r := newRig(t) // Profiles unset: the embedded copy
		r.names["evil.example"] = r.names["example.com"]
		if code, c, _ := r.connect("evil.example:443", "evil.example:443", r.tok); code != 200 {
			t.Fatalf("open mode refused a public host: %d\n%s", code, r.logs.String())
		} else {
			c.Close()
		}
	})
	t.Run("an explicit open profile reaches any public host and IP literals", func(t *testing.T) {
		r := webRig(t)
		for _, tg := range []string{"evil.example:443", "93.184.215.14:443"} {
			if code, c, _ := r.connect(tg, tg, r.mintFor("dev-open")); code != 200 {
				t.Fatalf("%s: open mode refused: %d\n%s", tg, code, r.logs.String())
			} else {
				c.Close()
			}
		}
	})
	t.Run("open mode still keeps the deny list and private addresses out", func(t *testing.T) {
		r := webRig(t)
		if code, _, _ := r.connect("pastebin.com:443", "pastebin.com:443", r.mintFor("dev-open")); code != http.StatusForbidden {
			t.Fatalf("deny list in open mode: %d", code)
		}
		if code, _, _ := r.connect("10.0.0.1:443", "10.0.0.1:443", r.mintFor("dev-open")); code != http.StatusForbidden {
			t.Fatalf("private address in open mode: %d", code)
		}
	})
}

// A profile this build doesn't know must not become open: the door can't tell what it would allow.
func TestUnknownProfileIsRefusedNotOpen(t *testing.T) {
	r := webRig(t)
	if code, _, _ := r.connect("example.com:443", "example.com:443", r.mintFor("dev-gone")); code != http.StatusForbidden {
		t.Fatalf("unknown profile: %d, want 403", code)
	}
	if r.dialCount() != 0 {
		t.Fatal("dialled for an unknown profile")
	}
	if rec := r.waitRecord("refused-profile"); rec.SID != "sWEB" || rec.Profile != "dev-gone" {
		t.Fatalf("refusal line: %+v", rec)
	}
}

// fakeTally records what the door reports; fail makes every report fail, block holds it.
type fakeTally struct {
	mu    sync.Mutex
	got   []fakeReport
	fail  bool
	block chan struct{}
}

type fakeReport struct {
	p  TallyPrincipal
	u  WebUse
	id string
}

func (f *fakeTally) Name() string { return "fake" }
func (f *fakeTally) Report(ctx context.Context, p TallyPrincipal, u WebUse, id string) error {
	if f.block != nil {
		select {
		case <-f.block:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if f.fail {
		return errors.New("policy server down")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.got = append(f.got, fakeReport{p, u, id})
	return nil
}

func (f *fakeTally) sum() (WebUse, []fakeReport) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var s WebUse
	for _, r := range f.got {
		s.Requests += r.u.Requests
		s.BytesUp += r.u.BytesUp
		s.BytesDown += r.u.BytesDown
	}
	return s, append([]fakeReport(nil), f.got...)
}

// T:webfetch-bytes-tally. With a policy server configured, a tunnel's opening and every byte it
// carried reach the session's tally exactly once, including the bytes already sent at progress ticks.
func TestWebBytesReachTheTally(t *testing.T) {
	r := newRig(t)
	ft := &fakeTally{}
	r.door.Tally, r.door.Progress = ft, 15*time.Millisecond
	code, c, br := r.connect("example.com:443", "example.com:443", r.tok)
	if code != 200 {
		t.Fatalf("connect: %d", code)
	}
	buf := make([]byte, 64)
	for _, m := range []string{"one", "two-two", "three"} {
		c.Write([]byte(m))
		if _, err := io.ReadFull(br, buf[:5+len(m)]); err != nil {
			t.Fatal(err)
		}
		time.Sleep(40 * time.Millisecond) // let progress ticks report part of it
	}
	c.Close()
	closed := r.waitRecord("closed")
	if err := r.door.Shutdown(context.Background()); err != nil { // waits for the last report
		t.Fatal(err)
	}
	sum, all := ft.sum()
	want := WebUse{Requests: 1, BytesUp: *closed.Up, BytesDown: *closed.Down}
	if sum != want || *closed.Up != 15 || *closed.Down != 30 {
		t.Fatalf("tally got %+v from %d reports, the door logged up %d down %d", sum, len(all), *closed.Up, *closed.Down)
	}
	if len(all) < 3 {
		t.Fatalf("want the opening, at least one progress report and the end, got %d reports", len(all))
	}
	ids := map[string]bool{}
	for _, rp := range all {
		if rp.p != (TallyPrincipal{Kind: "session", SID: "sWEB", Gen: 1, Profile: "dev-default", UID: -1}) {
			t.Fatalf("report principal %+v", rp.p)
		}
		if ids[rp.id] || !strings.HasPrefix(rp.id, "eg-"+closed.Tunnel+"-") || closed.Tunnel == "" {
			t.Fatalf("report id %q must be unique and name the tunnel %q", rp.id, closed.Tunnel)
		}
		ids[rp.id] = true
	}
}

// A policy server that is down or slow never touches a tunnel; what it didn't take is logged with
// the numbers, so the door's own log still holds the whole count.
func TestTallyOutageNeverHoldsATunnel(t *testing.T) {
	t.Run("a failing report is logged with its numbers", func(t *testing.T) {
		r := newRig(t)
		r.door.Tally = &fakeTally{fail: true}
		code, c, br := r.connect("example.com:443", "example.com:443", r.tok)
		if code != 200 {
			t.Fatalf("tally down refused the tunnel: %d", code)
		}
		c.Write([]byte("abc"))
		io.ReadFull(br, make([]byte, 8))
		c.Close()
		r.waitRecord("closed")
		r.door.Shutdown(context.Background())
		var reqs, up, down int64
		for _, l := range strings.Split(strings.TrimSpace(r.logs.String()), "\n") {
			var rr ReportRecord
			json.Unmarshal([]byte(l), &rr)
			if rr.Egress == "report" && rr.Result == "report-fail" && rr.SID == "sWEB" && rr.Host == "example.com" {
				reqs, up, down = reqs+rr.Requests, up+rr.Up, down+rr.Down
			}
		}
		if reqs != 1 || up != 3 || down != 8 {
			t.Fatalf("report-fail lines carry %d/%d/%d, want 1/3/8:\n%s", reqs, up, down, r.logs.String())
		}
	})
	t.Run("a hung policy server does not slow the tunnel", func(t *testing.T) {
		r := newRig(t)
		r.door.Tally, r.door.ReportTimeout = &fakeTally{block: make(chan struct{})}, 300*time.Millisecond
		start := time.Now()
		code, c, br := r.connect("example.com:443", "example.com:443", r.tok)
		if code != 200 {
			t.Fatalf("connect: %d", code)
		}
		c.Write([]byte("x"))
		io.ReadFull(br, make([]byte, 6))
		if el := time.Since(start); el > 200*time.Millisecond {
			t.Fatalf("the tunnel waited on the tally: %v", el)
		}
		c.Close()
	})
	t.Run("no policy server configured: no reports and no report lines, as before", func(t *testing.T) {
		r := newRig(t)
		code, c, _ := r.connect("example.com:443", "example.com:443", r.tok)
		if code != 200 {
			t.Fatalf("connect: %d", code)
		}
		c.Close()
		r.waitRecord("closed")
		if strings.Contains(r.logs.String(), `"egress":"report"`) {
			t.Fatal("a report line without a policy server")
		}
	})
}

// The wire shape agreed with ccsbx-policy (POST /v1/report, docs/policy-server.md §3): the door sends
// web fields only, never bytes_in, for the session principal from the token.
func TestPolicyReporterSpeaksTheReportContract(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "p.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan map[string]any, 1)
	var status atomic.Int32
	status.Store(http.StatusNoContent)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m map[string]any
		json.NewDecoder(r.Body).Decode(&m)
		m["_path"] = r.URL.Path
		select {
		case got <- m:
		default:
		}
		w.WriteHeader(int(status.Load()))
	})}
	go srv.Serve(l)
	defer srv.Close()
	p := NewPolicyReporter(sock)
	err = p.Report(context.Background(), TallyPrincipal{Kind: "session", SID: "s1", Gen: 2, Profile: "dev-web", UID: -1},
		WebUse{Requests: 1, BytesUp: 10, BytesDown: 20}, "eg-x-1")
	if err != nil {
		t.Fatal(err)
	}
	m := <-got
	b, _ := json.Marshal(m)
	want := `{"_path":"/v1/report","bytes_in":0,"principal":{"gen":2,"kind":"session","profile":"dev-web","sid":"s1","uid":-1},"request_id":"eg-x-1","v":1,"web_bytes_in":20,"web_bytes_out":10,"web_requests":1}`
	if string(b) != want {
		t.Fatalf("wire body\n got %s\nwant %s", b, want)
	}
	status.Store(http.StatusForbidden)
	if err := p.Report(context.Background(), TallyPrincipal{Kind: "session", SID: "s1", Gen: 2}, WebUse{Requests: 1}, "eg-x-2"); err == nil {
		t.Fatal("a 403 from the policy server must be an error (logged as report-fail)")
	}
}
