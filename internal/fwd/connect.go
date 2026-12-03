// connect.go is the forwarder's web route: the fence's HTTPS_PROXY. It exists so a fenced process can
// open a TLS connection to a public host through the egress door only, with the session token and a
// proof added outside the fence (FD1). fwd decides nothing about the destination beyond refusing what
// is plainly not public; the egress door (FD4) owns the policy and the log (inv 17).
//
// Door contract (the door half is FD4). For a fence's `CONNECT host:port`, fwd opens a connection to the
// pinned address of the door named "egress" (TLS when its URL is https) and sends exactly:
//
//	CONNECT host:port HTTP/1.1
//	Host: host:port
//	Authorization: Bearer <session token>
//	X-Ccsbx-Proof: <token.SignProof over method "CONNECT", path "host:port", aud "ccsbx-egress", empty body>
//
// A 200 from the door means the tunnel is open: fwd answers the fence 200 and copies bytes both ways,
// untouched (the TLS inside is the fence's own; nothing is injected). Any other status is passed back
// as that status with a fixed text, never the door's headers or body, which could echo the token.

package fwd

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/landovsky/cc-sandbox/internal/token"
)

// EgressDoor is the door the web route tunnels through; its proof audience is "ccsbx-egress".
const EgressDoor = "egress"

// hostRe is a DNS name: letters, digits, hyphens and dots, no empty label. IP literals are checked apart.
var hostRe = regexp.MustCompile(`^(?i:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?i:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*$`)

// connectTarget checks the authority of a CONNECT: host:port with a DNS name or a public IP literal,
// and a port in 1..65535. A private, loopback or link-local literal is refused here as defence in
// depth (the door refuses them too, and MUST check the address a name resolves to: this check sees names
// only, and refuses numeric spellings so it is not trivially bypassed); so is any door's own
// host, so the web route can never become a way to a door's other listeners.
func (f *Forwarder) connectTarget(auth string) (string, error) {
	if len(auth) > 261 || strings.ContainsAny(auth, "@/\\ ") {
		return "", fmt.Errorf("not host:port")
	}
	host, port, err := net.SplitHostPort(auth)
	if err != nil || host == "" {
		return "", fmt.Errorf("not host:port")
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return "", fmt.Errorf("bad port")
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() || ip.IsPrivate() || inExtraRanges(ip) || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
			ip.IsUnspecified() || ip.IsMulticast() || ip.IsInterfaceLocalMulticast() {
			return "", fmt.Errorf("not a public address")
		}
		host = ip.String()
	} else if !hostRe.MatchString(host) || numericName(host) || strings.HasSuffix(strings.ToLower(host), ".local") || strings.EqualFold(host, "localhost") {
		return "", fmt.Errorf("not a public host name")
	}
	for _, u := range f.cfg.Doors {
		if strings.EqualFold(u.Hostname(), host) {
			return "", fmt.Errorf("a door's own host")
		}
	}
	for _, pins := range f.cfg.pinned {
		for _, p := range pins {
			if h, _, _ := net.SplitHostPort(p); h == host {
				return "", fmt.Errorf("a door's own address")
			}
		}
	}
	return net.JoinHostPort(host, port), nil
}

// extraRanges are non-public ranges net.IP.IsPrivate does not cover: "this network", CGNAT (Tailscale's
// addresses live there), benchmarking, and the IPv4 reserved block.
var extraRanges = func() []*net.IPNet {
	var out []*net.IPNet
	for _, c := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "198.18.0.0/15", "240.0.0.0/4"} {
		_, n, _ := net.ParseCIDR(c)
		out = append(out, n)
	}
	return out
}()

func inExtraRanges(ip net.IP) bool {
	for _, n := range extraRanges {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// numericName reports a host name a resolver may read as an address (2130706433, 127.1, 0x7f.1): its
// last label is all digits, or any label is hex-prefixed. No public DNS name ends in a numeric label.
func numericName(h string) bool {
	labels := strings.Split(strings.ToLower(h), ".")
	last := labels[len(labels)-1]
	if strings.Trim(last, "0123456789") == "" {
		return true
	}
	for _, l := range labels {
		if strings.HasPrefix(l, "0x") {
			return true
		}
	}
	return false
}

// ConnectHandler is the http.Handler of the web route (--connect-listen). It is nil-safe to build only
// when an egress door is configured; New's caller checks that.
func (f *Forwarder) ConnectHandler() http.Handler {
	return http.HandlerFunc(f.serveConnect)
}

// HasEgress reports whether the egress door is configured (the web route needs it).
func (f *Forwarder) HasEgress() bool { _, ok := f.cfg.Doors[EgressDoor]; return ok }

func (f *Forwarder) serveConnect(w http.ResponseWriter, r *http.Request) {
	deny := func(code int, why string) {
		f.countDeny("connect: " + why)
		f.cfg.Logf(`{"fwd":"deny","method":%q,"host":%q,"why":%q}`, clip(r.Method), clip(r.Host), why)
		http.Error(w, why, code)
	}
	if r.Method != http.MethodConnect {
		deny(http.StatusMethodNotAllowed, "the web route takes CONNECT only")
		return
	}
	door, ok := f.cfg.Doors[EgressDoor]
	if !ok {
		deny(http.StatusForbidden, "no egress door")
		return
	}
	target, err := f.connectTarget(r.Host)
	if err != nil {
		deny(http.StatusForbidden, "refused: "+err.Error())
		return
	}
	if f.cfg.Now().Unix() >= f.expiry() {
		deny(http.StatusServiceUnavailable, "generation ended")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	up, err := f.dial(ctx, "tcp", hostPort(door))
	if err != nil {
		f.cfg.Logf("fwd: connect: door unreachable: %s", scrub(err.Error(), f.cfg.Token))
		deny(http.StatusBadGateway, "egress door unreachable")
		return
	}
	if door.Scheme == "https" {
		tc := f.tlsConf.Clone()
		tc.ServerName = door.Hostname()
		t := tls.Client(up, tc)
		if err := t.HandshakeContext(ctx); err != nil {
			up.Close()
			deny(http.StatusBadGateway, "egress door unreachable")
			return
		}
		up = t
	}
	proof, err := token.SignProof(f.cfg.Key, http.MethodConnect, target, "ccsbx-"+EgressDoor, f.cfg.Token, nil, f.cfg.Now())
	if err != nil {
		up.Close()
		deny(http.StatusInternalServerError, "proof failed")
		return
	}
	up.SetDeadline(time.Now().Add(30 * time.Second))
	_, err = fmt.Fprintf(up, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\n%s: %s\r\n\r\n", target, target, f.cfg.Token, token.ProofHeader, proof)
	br := bufio.NewReader(up)
	var resp *http.Response
	if err == nil {
		resp, err = http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	}
	if err != nil {
		up.Close()
		f.cfg.Logf("fwd: connect: door: %s", scrub(err.Error(), f.cfg.Token))
		deny(http.StatusBadGateway, "egress door failed")
		return
	}
	if resp.StatusCode != http.StatusOK {
		up.Close()
		code := resp.StatusCode
		if code < 400 || code > 599 {
			code = http.StatusBadGateway
		}
		deny(code, "egress door refused")
		return
	}
	up.SetDeadline(time.Time{})
	hj, ok := w.(http.Hijacker)
	if !ok {
		up.Close()
		deny(http.StatusInternalServerError, "cannot tunnel")
		return
	}
	down, dbuf, err := hj.Hijack()
	if err != nil {
		up.Close()
		return
	}
	f.counts.ok.Add(1)
	f.cfg.Logf(`{"fwd":"connect","host":%q}`, target)
	down.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
	splice(down, dbuf.Reader, up, br)
}

// splice copies both ways until either side ends, then closes both. The buffered readers carry any
// bytes already read past the CONNECT exchange on either side.
func splice(down net.Conn, dr io.Reader, up net.Conn, ur io.Reader) {
	var once sync.Once
	done := make(chan struct{})
	closeBoth := func() { once.Do(func() { down.Close(); up.Close(); close(done) }) }
	go func() { io.Copy(up, dr); closeBoth() }()
	go func() { io.Copy(down, ur); closeBoth() }()
	<-done
}
