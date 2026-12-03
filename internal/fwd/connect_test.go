// Tests for the forwarder's web route (the docker fence's HTTPS_PROXY, FD1) and its fence-net-only bind.
// They guard the door contract (token + proof bound to CONNECT host:port, verified by the stock door
// middleware), that the token never reaches the fence, that nothing plainly non-public is tunnelled,
// and that a forwarder never listens where other sessions' forwarders could reach it.

package fwd

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/landovsky/cc-sandbox/internal/token"
)

type connectRig struct {
	f       *Forwarder
	web     *httptest.Server
	tok     string
	targets chan string
}

// newConnectRig: an egress door that verifies with the real middleware and, on success, opens an echo
// tunnel; refuse=true makes it answer 403 with the token echoed in the body (a buggy door).
func newConnectRig(t *testing.T, refuse bool) *connectRig {
	t.Helper()
	key, err := token.LoadOrCreateKeyFile(filepath.Join(t.TempDir(), "dev.key"))
	if err != nil {
		t.Fatal(err)
	}
	gen, _ := token.NewGenKey()
	tok, err := token.Mint(key, token.Claims{Sub: "tomas/hp-ubuntu/sWEB/g1", Billing: "stub", Profile: "dev-default",
		Aud: []string{"ccsbx-model", "ccsbx-egress"}, Cnf: token.CnfOf(gen.Public)}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	r := &connectRig{tok: tok, targets: make(chan string, 8)}
	ring := key.Ring([]string{"tomas"}, []string{"hp-ubuntu"})
	door := httptest.NewServer(token.NewVerifier(ring, "ccsbx-egress").Middleware(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		r.targets <- q.Method + " " + q.Host
		if refuse {
			http.Error(w, "nope "+tok, http.StatusForbidden)
			return
		}
		c, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		c.Write([]byte("HTTP/1.1 200 OK\r\n\r\n"))
		io.Copy(c, buf) // echo
	}), nil))
	t.Cleanup(door.Close)
	eu, _ := url.Parse(door.URL)
	f, err := New(Config{Token: tok, Key: gen, Doors: map[string]*url.URL{"egress": eu}})
	if err != nil {
		t.Fatal(err)
	}
	r.f = f
	r.web = httptest.NewServer(f.ConnectHandler())
	t.Cleanup(r.web.Close)
	return r
}

// fenceConnect is what node's HTTPS_PROXY client sends; it returns the status line and the open conn.
func (r *connectRig) fenceConnect(t *testing.T, auth string) (string, []byte, net.Conn) {
	t.Helper()
	c, err := net.Dial("tcp", strings.TrimPrefix(r.web.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Bearer forged\r\n\r\n", auth, auth)
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	var body []byte
	if resp.StatusCode != 200 {
		body, _ = io.ReadAll(resp.Body)
	}
	var hdr bytes.Buffer
	resp.Header.Write(&hdr)
	return resp.Status, append(hdr.Bytes(), body...), c
}

// context "the fence's web fetch has to reach the public web only through the egress door, with the
// session's identity added outside the fence": the stock door middleware accepts what fwd sends.
func TestWebRouteTunnelsThroughTheEgressDoorWithAProofTheDoorAccepts(t *testing.T) {
	r := newConnectRig(t, false)
	status, rest, c := r.fenceConnect(t, "example.com:443")
	if !strings.HasPrefix(status, "200") {
		t.Fatalf("tunnel refused: %s %s", status, rest)
	}
	if got := <-r.targets; got != "CONNECT example.com:443" {
		t.Fatalf("the door saw %q", got)
	}
	c.Write([]byte("ping"))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("bytes did not flow through the tunnel: %q %v", buf, err)
	}
}

// context "a door that echoes the credential must not hand the token to the fence": a refusal comes
// back as its status and a fixed text, never the door's body.
func TestADoorRefusalReachesTheFenceWithoutTheDoorsWords(t *testing.T) {
	r := newConnectRig(t, true)
	status, rest, _ := r.fenceConnect(t, "example.com:443")
	if !strings.HasPrefix(status, "403") {
		t.Fatalf("status %s", status)
	}
	if bytes.Contains(rest, []byte(r.tok)) || bytes.Contains(rest, []byte("nope")) {
		t.Fatalf("the door's body reached the fence: %s", rest)
	}
}

// context "the web route is a way to the public web, never to a door's other listeners, the host, or
// a private address" (inv 17 is the door's; this is defence in depth before the token is even used).
func TestWebRouteRefusesWhatIsPlainlyNotPublic(t *testing.T) {
	r := newConnectRig(t, false)
	doorHost := r.f.cfg.Doors["egress"].Host
	for _, auth := range []string{
		"127.0.0.1:443", "10.0.0.5:443", "172.31.250.1:8443", "192.168.1.1:443", "169.254.169.254:80", "[::1]:443",
		"localhost:443", "printer.local:631", doorHost, "example.com:0", "example.com:99999", "example.com:https",
		"user@example.com:443", "exa_mple.com:443",
		// numeric spellings a resolver reads as an address, and ranges IsPrivate misses
		"2130706433:443", "127.1:443", "0x7f.1:443", "example.0x7f:443", "100.100.100.100:443", "0.0.0.1:443", "198.18.0.1:443",
	} {
		status, _, _ := r.fenceConnect(t, auth)
		if strings.HasPrefix(status, "200") {
			t.Errorf("%s was tunnelled", auth)
		}
	}
	select {
	case got := <-r.targets:
		t.Fatalf("a refused target reached the door: %s", got)
	default:
	}
}

// context "the web route is a tunnel, not a second model route": plain proxied requests are refused.
func TestWebRouteTakesConnectOnly(t *testing.T) {
	r := newConnectRig(t, false)
	resp, err := http.Get(r.web.URL + "/model/v1/models")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET on the web route: %d", resp.StatusCode)
	}
}

// context "the docker fence's fwd also sits on the shared doors network, next to every other session's
// fwd": it binds only its fence-net address, and refuses to guess when that is not exactly one address.
func TestForwarderBindsOnlyItsFenceNetAddress(t *testing.T) {
	ifs := func(cidrs ...string) func() ([]net.Addr, error) {
		return func() ([]net.Addr, error) {
			var out []net.Addr
			for _, c := range cidrs {
				ip, n, _ := net.ParseCIDR(c)
				n.IP = ip
				out = append(out, n)
			}
			return out, nil
		}
	}
	got, err := addrInSubnet(":8080", "172.18.0.0/16", ifs("127.0.0.1/8", "172.31.250.7/24", "172.18.0.3/16"))
	if err != nil || got != "172.18.0.3:8080" {
		t.Fatalf("got %q %v, want the fence-net address only", got, err)
	}
	for why, c := range map[string]struct {
		addr, subnet string
		ifs          func() ([]net.Addr, error)
	}{
		"not on the fence net":     {":8080", "172.18.0.0/16", ifs("172.31.250.7/24")},
		"two addresses in it":      {":8080", "172.18.0.0/16", ifs("172.18.0.3/16", "172.18.0.4/16")},
		"an explicit wildcard":     {"0.0.0.0:8080", "172.18.0.0/16", ifs("172.18.0.3/16")},
		"an explicit other host":   {"172.31.250.7:8080", "172.18.0.0/16", ifs("172.18.0.3/16")},
		"a subnet that is no CIDR": {":8080", "fence", ifs("172.18.0.3/16")},
	} {
		if got, err := addrInSubnet(c.addr, c.subnet, c.ifs); err == nil {
			t.Errorf("%s: bound %s", why, got)
		}
	}
	// and for real: the listener's address is the one asked for, not the wildcard
	ln, err := listenOn(":0", "127.0.0.0/8", ifs("127.0.0.1/8", "10.9.9.9/8"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if h, _, _ := net.SplitHostPort(ln.Addr().String()); h != "127.0.0.1" {
		t.Fatalf("listened on %s", ln.Addr())
	}
}
