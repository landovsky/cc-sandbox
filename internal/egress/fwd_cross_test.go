// Cross test FD1 x FD4: the real forwarder's CONNECT route (internal/fwd, the fence's HTTPS_PROXY) against the
// egress door. It exists so the wire contract between the two (CONNECT host:port, Bearer + proof for
// aud ccsbx-egress, 200 = tunnel) is checked in one place: a fence client fetches over HTTPS end to end,
// and a private or deny-listed target is refused by the door and logged.
package egress

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"testing"
	"time"

	"github.com/landovsky/cc-sandbox/internal/fwd"
)

func TestFenceFetchThroughTheRealForwarder(t *testing.T) {
	r := newRig(t)
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get("Authorization") != "" {
			t.Error("credential reached upstream")
		}
		io.WriteString(w, "hello from upstream "+q.Host)
	}))
	defer up.Close()
	r.door.Dial = func(ctx context.Context, a netip.AddrPort) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", up.Listener.Addr().String())
	}
	du, _ := url.Parse(r.srv.URL)
	f, err := fwd.New(fwd.Config{Token: r.tok, Key: r.gen, Doors: map[string]*url.URL{"egress": du}, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewServer(f.ConnectHandler())
	defer proxy.Close()
	pu, _ := url.Parse(proxy.URL)
	pool := up.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(pu), TLSClientConfig: &tls.Config{RootCAs: pool}}}
	resp, err := c.Get("https://example.com/")
	if err != nil {
		t.Fatalf("fence fetch through fwd+door: %v\nlogs:\n%s", err, r.logs.String())
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	t.Logf("fence got %d %q", resp.StatusCode, b)
	if resp.StatusCode != 200 {
		t.Fatal("not 200")
	}
	c.CloseIdleConnections()
	r.waitRecord("closed")
	// private target: fwd lets a name through, the door refuses it on the resolved address
	r.names["lan.example"] = []netip.Addr{netip.MustParseAddr("192.168.1.1")}
	if _, err := c.Get("https://lan.example/"); err == nil {
		t.Fatal("private fetched")
	} else {
		t.Logf("private refused: %v", err)
	}
	r.waitRecord("refused-private")
	if _, err := c.Get("https://gist.github.com/"); err == nil {
		t.Fatal("gist fetched")
	}
	r.waitRecord("refused-deny-list")
	t.Logf("door log:\n%s", r.logs.String())
}
