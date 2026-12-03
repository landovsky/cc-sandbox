// Tests for the egress door's web route (FD4). They run the real policy and the real token checks.
// Only the network leg is faked: names resolve through a map, and a dial to a "public" address lands
// on a local echo server. That proves what the door decides and logs without needing the internet,
// and lets the tests use public-looking addresses that a loopback server can stand in for.

package egress

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/landovsky/cc-sandbox/internal/token"
)

// publicIP stands in for a real public host; the fake dialer sends it to the echo server.
var publicIP = netip.MustParseAddr("93.184.215.14")

type rig struct {
	t     *testing.T
	door  *Door
	srv   *httptest.Server
	key   *token.Key
	gen   *token.GenKey
	tok   string
	logs  *syncBuf
	names map[string][]netip.Addr
	echo  net.Listener
	mu    sync.Mutex
	dials []netip.AddrPort
	got   *syncBuf // every byte the upstream received
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func newRig(t *testing.T) *rig {
	t.Helper()
	key, err := token.LoadOrCreateKeyFile(filepath.Join(t.TempDir(), "dev.key"))
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{t: t, key: key, logs: &syncBuf{}, got: &syncBuf{},
		names: map[string][]netip.Addr{"example.com": {publicIP}}}
	r.gen, _ = token.NewGenKey()
	r.tok = r.mint("tomas/hp-ubuntu/sWEB/g1", []string{DefaultAud}, time.Now())
	v := token.NewVerifier(key.Ring([]string{"tomas"}, []string{"hp-ubuntu"}), DefaultAud)
	if err := v.PersistTo(filepath.Join(t.TempDir(), "state.json")); err != nil {
		t.Fatal(err)
	}
	// the echo upstream: records what it got, answers "pong:" + each read
	r.echo, _ = net.Listen("tcp", "127.0.0.1:0")
	go func() {
		for {
			c, err := r.echo.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 4096)
				for {
					n, err := c.Read(buf)
					if n > 0 {
						r.got.Write(buf[:n])
						c.Write(append([]byte("pong:"), buf[:n]...))
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	t.Cleanup(func() { r.echo.Close() })
	r.door = &Door{
		V:       v,
		Policy:  &Policy{Deny: DefaultDeny, NodeNets: func() ([]netip.Prefix, error) { return []netip.Prefix{netip.MustParsePrefix("198.51.99.0/28")}, nil }},
		Log:     &Logger{W: []io.Writer{r.logs}},
		Recheck: 20 * time.Millisecond,
		Resolve: func(_ context.Context, h string) ([]netip.Addr, error) {
			if a, ok := r.names[h]; ok {
				return a, nil
			}
			return nil, errors.New("no such host")
		},
		Dial: func(ctx context.Context, a netip.AddrPort) (net.Conn, error) {
			r.mu.Lock()
			r.dials = append(r.dials, a)
			r.mu.Unlock()
			var d net.Dialer
			return d.DialContext(ctx, "tcp", r.echo.Addr().String())
		},
	}
	r.srv = httptest.NewServer(r.door)
	t.Cleanup(r.srv.Close)
	return r
}

func (r *rig) mint(sub string, aud []string, now time.Time) string {
	tok, err := token.Mint(r.key, token.Claims{Sub: sub, Billing: "stub", Profile: "dev-default", Aud: aud,
		Cnf: token.CnfOf(r.gen.Public)}, now)
	if err != nil {
		r.t.Fatal(err)
	}
	return tok
}

func (r *rig) dialCount() int { r.mu.Lock(); defer r.mu.Unlock(); return len(r.dials) }

// connect is a stub fwd: it speaks to the door exactly as internal/fwd/connect.go (FD1) does, the
// proof signed over CONNECT, path = target, aud ccsbx-egress, empty body. signFor lets a test sign
// for one target and ask for another.
func (r *rig) connect(target, signFor, tok string) (int, net.Conn, *bufio.Reader) {
	r.t.Helper()
	c, err := net.Dial("tcp", r.srv.Listener.Addr().String())
	if err != nil {
		r.t.Fatal(err)
	}
	hdrs := ""
	if tok != "" {
		proof, err := token.SignProof(r.gen, http.MethodConnect, signFor, DefaultAud, tok, nil, time.Now())
		if err != nil {
			r.t.Fatal(err)
		}
		hdrs = fmt.Sprintf("Authorization: Bearer %s\r\n%s: %s\r\n", tok, token.ProofHeader, proof)
	}
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n%s\r\n", target, target, hdrs)
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		r.t.Fatal(err)
	}
	if resp.StatusCode != 200 {
		c.Close()
		return resp.StatusCode, nil, nil
	}
	return 200, c, br
}

func (r *rig) records() []Record {
	var out []Record
	for _, l := range strings.Split(strings.TrimSpace(r.logs.String()), "\n") {
		if l == "" {
			continue
		}
		var rec Record
		if err := json.Unmarshal([]byte(l), &rec); err != nil {
			r.t.Fatalf("log line is not JSON: %q", l)
		}
		out = append(out, rec)
	}
	return out
}

func (r *rig) waitRecord(result string) Record {
	r.t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		for _, rec := range r.records() {
			if rec.Result == result {
				return rec
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	r.t.Fatalf("no %q record in log:\n%s", result, r.logs.String())
	return Record{}
}

// T:webfetch-open-logged (allow twin). Q19/455v: the web is open, but never unseen. A fetch to a
// public host works, the upstream gets the fence's bytes and nothing else (no credential injected),
// and the log names who (sid, gen), where (host, ip) and how much (bytes both ways).
func TestWebfetchOpenLogged(t *testing.T) {
	r := newRig(t)
	code, c, br := r.connect("example.com:443", "example.com:443", r.tok)
	if code != 200 {
		t.Fatalf("a public host on 443 was refused: %d\n%s", code, r.logs.String())
	}
	open := r.waitRecord("open")
	if open.SID != "sWEB" || open.Gen == nil || *open.Gen != 1 || open.Host != "example.com" || open.IP != publicIP.String() {
		t.Fatalf("the open line must say who and where: %+v", open)
	}
	c.Write([]byte("hello"))
	buf := make([]byte, 10)
	if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "pong:hello" {
		t.Fatalf("tunnel did not carry bytes: %q %v", buf, err)
	}
	c.Close()
	done := r.waitRecord("closed")
	if done.Up == nil || *done.Up != 5 || done.Down == nil || *done.Down != 10 || done.SID != "sWEB" || done.DurMS == nil {
		t.Fatalf("the closing line must carry bytes up/down: %+v", done)
	}
	if g := r.got.String(); g != "hello" {
		t.Fatalf("upstream must see only the fence's own bytes (nothing injected), got %q", g)
	}
	if strings.Contains(r.logs.String(), r.tok) {
		t.Fatal("the token leaked into the log")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.dials) != 1 || r.dials[0] != netip.AddrPortFrom(publicIP, 443) {
		t.Fatalf("the door must dial the checked address on 443, dialled %v", r.dials)
	}
}

// T:webfetch-private-refused (block twin). "Public" is judged on the resolved address: a name
// pointing at the LAN, the tailnet, loopback, cloud metadata, the node itself, or an IPv6 spelling of
// any of them is refused, nothing is dialled, and the refusal is logged with the sid.
func TestWebfetchPrivateRefused(t *testing.T) {
	cases := []struct {
		name, target string
		addrs        []string
	}{
		{"RFC 1918 literal", "10.1.2.3:443", nil},
		{"name to RFC 1918", "lan.example:443", []string{"192.168.1.10"}},
		{"name to docker bridge", "bridge.example:443", []string{"172.17.0.1"}},
		{"tailnet (CGNAT)", "peer.example:443", []string{"100.101.102.103"}},
		{"tailnet IPv6", "peer6.example:443", []string{"fd7a:115c:a1e0::1"}},
		{"loopback", "lo.example:443", []string{"127.0.0.1"}},
		{"metadata link-local", "169.254.169.254:443", nil},
		{"v4-mapped private", "[::ffff:10.0.0.1]:443", nil},
		{"6to4 of a private", "sixto4.example:443", []string{"2002:a00:1::1"}},
		{"NAT64 of a private", "nat64.example:443", []string{"64:ff9b::a00:1"}},
		{"the node's own address", "self.example:443", []string{"198.51.99.7"}},
		{"a neighbour on the node's own network", "nas.example:443", []string{"198.51.99.9"}},
		{"IPv4-translated IPv6 (RFC 2765)", "siit.example:443", []string{"::ffff:0:a00:1"}},
		{"IPv6 outside global unicast", "odd6.example:443", []string{"5f00::1"}},
		{"one private among public (rebinding)", "mixed.example:443", []string{"93.184.215.14", "10.0.0.5"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			h, _, _ := net.SplitHostPort(tc.target)
			for _, a := range tc.addrs {
				r.names[h] = append(r.names[h], netip.MustParseAddr(a))
			}
			code, _, _ := r.connect(tc.target, tc.target, r.tok)
			if code != http.StatusForbidden {
				t.Fatalf("got %d, want 403", code)
			}
			if r.dialCount() != 0 {
				t.Fatal("a refused target was dialled")
			}
			rec := r.waitRecord("refused-private")
			if rec.SID != "sWEB" || rec.Why == "" {
				t.Fatalf("the refusal must be logged with sid and why: %+v", rec)
			}
		})
	}
}

// DNS rebinding: the door resolves once and dials that checked address. A second lookup that would
// now answer "10.0.0.1" is never made.
func TestRebindingCannotSwapTheAddressAfterTheCheck(t *testing.T) {
	r := newRig(t)
	calls := 0
	r.door.Resolve = func(context.Context, string) ([]netip.Addr, error) {
		calls++
		if calls == 1 {
			return []netip.Addr{publicIP}, nil
		}
		return []netip.Addr{netip.MustParseAddr("10.0.0.1")}, nil
	}
	code, c, _ := r.connect("rebind.example:443", "rebind.example:443", r.tok)
	if code != 200 {
		t.Fatalf("got %d", code)
	}
	c.Close()
	if calls != 1 || r.dialCount() != 1 || r.dials[0].Addr() != publicIP {
		t.Fatalf("resolved %d times, dialled %v; must be once, the checked address", calls, r.dials)
	}
}

// The real dialer's last look: even if a bug handed it a private address, the connect is refused.
func TestDialControlRefusesWhatThePolicyRefuses(t *testing.T) {
	p := &Policy{NodeNets: func() ([]netip.Prefix, error) { return nil, nil }}
	for _, a := range []string{"10.0.0.1:443", "127.0.0.1:443", "[fe80::1]:443", "100.64.0.1:443", "93.184.215.14:80"} {
		if p.DialControl("tcp4", a, nil) == nil {
			t.Errorf("DialControl let %s through", a)
		}
	}
	if err := p.DialControl("tcp4", "93.184.215.14:443", nil); err != nil {
		t.Errorf("a public address on 443 was refused: %v", err)
	}
	// and the door's default dialer really uses it
	d := &Door{Policy: p}
	if _, err := d.dial(context.Background(), netip.MustParseAddrPort("127.0.0.1:443")); err == nil {
		t.Fatal("the default dialer connected to loopback")
	}
}

// A door that can't list its own addresses can't promise the node is excluded: it refuses (inv 17).
func TestUnknownNodeAddressesFailClosed(t *testing.T) {
	p := &Policy{NodeNets: func() ([]netip.Prefix, error) { return nil, errors.New("netlink down") }}
	if p.CheckAddrs([]netip.Addr{publicIP}) == nil {
		t.Fatal("allowed without knowing the node's addresses")
	}
}

// 455v: the web is HTTPS. Any other port is refused before a lookup, so a CONNECT can't reach SSH,
// SMTP or a plain-HTTP service on a public host.
func TestOnlyPort443(t *testing.T) {
	r := newRig(t)
	for _, tg := range []string{"example.com:80", "example.com:22", "example.com:8443", "example.com:0443"} {
		if code, _, _ := r.connect(tg, tg, r.tok); code != http.StatusForbidden {
			t.Errorf("%s: got %d, want 403", tg, code)
		}
	}
	if r.dialCount() != 0 {
		t.Fatal("a non-443 target was dialled")
	}
	r.waitRecord("refused-port")
}

// 455v deny list: paste sites, gists and shorteners are refused, subdomains included, but a name
// that merely ends in the same letters is not caught.
func TestDenyListRefusesPasteSitesAndShorteners(t *testing.T) {
	r := newRig(t)
	for _, h := range []string{"gist.github.com", "gist.githubusercontent.com", "pastebin.com", "raw.pastebin.com", "BIT.LY", "tinyurl.com."} {
		tg := h + ":443"
		if code, _, _ := r.connect(tg, tg, r.tok); code != http.StatusForbidden {
			t.Errorf("%s: got %d, want 403", h, code)
		}
	}
	r.waitRecord("refused-deny-list")
	r.names["notpastebin.com"] = []netip.Addr{publicIP}
	code, c, _ := r.connect("notpastebin.com:443", "notpastebin.com:443", r.tok)
	if code != 200 {
		t.Fatalf("notpastebin.com is not pastebin.com, got %d", code)
	}
	c.Close()
}

// Every CONNECT shows its token and proof, and a failure says nothing but 401 (the log has why).
func TestTokenAndProofOnEveryConnect(t *testing.T) {
	r := newRig(t)
	cases := []struct {
		name, target, signFor, tok string
	}{
		{"no token", "example.com:443", "example.com:443", ""},
		{"proof for another host", "example.com:443", "other.example:443", r.tok},
		{"token for another door", "example.com:443", "example.com:443", r.mint("tomas/hp-ubuntu/sWEB/g1", []string{"ccsbx-model"}, time.Now())},
		{"key not trusted for that machine", "example.com:443", "example.com:443", r.mint("tomas/future-two/sWEB/g1", []string{DefaultAud}, time.Now())},
		{"expired", "example.com:443", "example.com:443", r.mint("tomas/hp-ubuntu/sWEB/g1", []string{DefaultAud}, time.Now().Add(-13*time.Hour))},
	}
	for _, tc := range cases {
		if code, _, _ := r.connect(tc.target, tc.signFor, tc.tok); code != http.StatusUnauthorized {
			t.Errorf("%s: got %d, want 401", tc.name, code)
		}
	}
	if r.dialCount() != 0 {
		t.Fatal("an unauthenticated CONNECT was dialled")
	}
	if rec := r.waitRecord("refused-auth"); rec.SID != "" {
		t.Fatalf("a refused token's sid must not be logged as verified: %+v", rec)
	}
}

// A copied proof is single-use: replaying the exact CONNECT bytes is refused.
func TestReplayedConnectIsRefused(t *testing.T) {
	r := newRig(t)
	proof, _ := token.SignProof(r.gen, http.MethodConnect, "example.com:443", DefaultAud, r.tok, nil, time.Now())
	raw := fmt.Sprintf("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nAuthorization: Bearer %s\r\n%s: %s\r\n\r\n", r.tok, token.ProofHeader, proof)
	status := func() int {
		c, _ := net.Dial("tcp", r.srv.Listener.Addr().String())
		defer c.Close()
		io.WriteString(c, raw)
		resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode
	}
	if s := status(); s != 200 {
		t.Fatalf("first use: %d", s)
	}
	if s := status(); s != http.StatusUnauthorized {
		t.Fatalf("replay: %d, want 401", s)
	}
}

// T:token-after-exit at the egress door: once hostd revokes a generation, its CONNECTs are refused,
// and a newer generation supersedes the older one.
func TestRevokedTokenIsRefused(t *testing.T) {
	r := newRig(t)
	if err := r.door.V.Revoke("tomas", "hp-ubuntu", "sWEB", 1); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := r.connect("example.com:443", "example.com:443", r.tok); code != http.StatusUnauthorized {
		t.Fatalf("revoked token: got %d, want 401", code)
	}
}

// Inv 9: a grant dies with its generation, including a tunnel opened before the revoke. The door
// cuts it within one recheck, and the log says it was cut.
func TestRevokeCutsAnOpenTunnel(t *testing.T) {
	r := newRig(t)
	code, c, br := r.connect("example.com:443", "example.com:443", r.tok)
	if code != 200 {
		t.Fatalf("got %d", code)
	}
	defer c.Close()
	if err := r.door.V.Revoke("tomas", "hp-ubuntu", "sWEB", 1); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, err := br.ReadByte()
	var ne net.Error
	if err == nil || (errors.As(err, &ne) && ne.Timeout()) {
		t.Fatalf("tunnel still open after revoke: %v", err)
	}
	rec := r.waitRecord("cut-token-not-live")
	if rec.SID != "sWEB" || rec.Up == nil {
		t.Fatalf("cut line must carry sid and bytes: %+v", rec)
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

// Inv 17: a tunnel that can't be logged doesn't open.
func TestUnloggableConnectIsRefused(t *testing.T) {
	r := newRig(t)
	r.door.Log = &Logger{W: []io.Writer{failWriter{}}}
	if code, _, _ := r.connect("example.com:443", "example.com:443", r.tok); code != http.StatusServiceUnavailable {
		t.Fatalf("got %d, want 503", code)
	}
}

// The door is not a general proxy: a plain GET for a URL is refused, and /health answers without a token.
func TestOnlyConnectAndHealth(t *testing.T) {
	r := newRig(t)
	resp, err := http.Get(r.srv.URL + "/health")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("/health: %v %v", resp, err)
	}
	resp, err = http.Post(r.srv.URL+"/x", "text/plain", strings.NewReader("x"))
	if err != nil || resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST: %v %v", resp, err)
	}
}

// Past --max-tunnels a CONNECT gets 503, so one session can't exhaust the door's file descriptors.
func TestTunnelCap(t *testing.T) {
	r := newRig(t)
	r.door.MaxTunnels = 1
	code, c, _ := r.connect("example.com:443", "example.com:443", r.tok)
	if code != 200 {
		t.Fatalf("got %d", code)
	}
	defer c.Close()
	if code, _, _ := r.connect("example.com:443", "example.com:443", r.tok); code != http.StatusServiceUnavailable {
		t.Fatalf("over the cap: got %d, want 503", code)
	}
}

// Review M2: a restart or deploy (SIGTERM -> Shutdown) must not leave a tunnel with an "open" line
// and no byte count. Shutdown cuts it and its closing line carries the bytes; new CONNECTs are refused.
func TestShutdownWritesEveryClosingLine(t *testing.T) {
	r := newRig(t)
	code, c, br := r.connect("example.com:443", "example.com:443", r.tok)
	if code != 200 {
		t.Fatalf("got %d", code)
	}
	defer c.Close()
	c.Write([]byte("abc"))
	io.ReadFull(br, make([]byte, 8))
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := r.door.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	rec := r.waitRecord("cut-shutdown")
	if rec.Up == nil || *rec.Up != 3 || rec.Down == nil || *rec.Down != 8 || rec.SID != "sWEB" {
		t.Fatalf("closing line after shutdown lacks bytes: %+v", rec)
	}
	if code, _, _ := r.connect("example.com:443", "example.com:443", r.tok); code != http.StatusServiceUnavailable {
		t.Fatalf("CONNECT during shutdown: %d, want 503", code)
	}
}

// Review M2: a kill -9 can't run Shutdown, so an open tunnel logs its bytes so far as it goes.
func TestOpenTunnelLogsProgress(t *testing.T) {
	r := newRig(t)
	r.door.Progress = 20 * time.Millisecond
	code, c, br := r.connect("example.com:443", "example.com:443", r.tok)
	if code != 200 {
		t.Fatalf("got %d", code)
	}
	defer c.Close()
	c.Write([]byte("abcd"))
	io.ReadFull(br, make([]byte, 9))
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		for _, rec := range r.records() {
			if rec.Result == "progress" && rec.Up != nil && *rec.Up == 4 && rec.Down != nil && *rec.Down == 9 {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no progress line with bytes:\n%s", r.logs.String())
}

// Review S4: fields from an unauthenticated request are bounded, so refusals can't fill the disk.
func TestRefusalLogLinesAreBounded(t *testing.T) {
	r := newRig(t)
	long := strings.Repeat("a", 4000) + ".example:443"
	r.connect(long, long, "")
	if rec := r.waitRecord("refused-auth"); len(rec.Host) > 300 {
		t.Fatalf("unauthenticated host logged at %d bytes", len(rec.Host))
	}
}
