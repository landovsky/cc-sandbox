// Package egress is the egress door's web route (FD4, plan U15 "web-fetch route", decisions Q19 and
// 455v). It exists so a fenced process can reach a public HTTPS host, logged, without any other way
// out of the fence (inv 4): fwd's CONNECT listener (FD1, internal/fwd/connect.go) opens a CONNECT to
// this door with the session token and a proof, and the door opens the tunnel or refuses it.
//
// The door's checks on one CONNECT run in this order:
//  1. Token and proof of possession (internal/token, aud ccsbx-egress). The proof is bound to method
//     CONNECT and path = the raw request-target host:port, which is the exact string the door then
//     dials, so a proof for one host can't open another. Revoked or superseded generations are
//     refused, and an open tunnel is cut once its token is revoked, superseded or expired.
//  2. Port 443 only, then the deny list (gists, paste sites, URL shorteners).
//  3. The name is resolved once and EVERY answer must be public (see policy.go). The door dials the
//     checked address, never the name again, and the dialer re-checks the address it connects to.
//  4. A log line {"egress":"connect","result":"open",...} must be written before the tunnel opens,
//     or the CONNECT is refused (fail closed, inv 17). A second line at the end carries bytes
//     up/down. Refusals are logged too.
//
// The door injects nothing: after "200 Connection established" it copies bytes both ways, raw. The
// TLS inside is the fence's own, so the door sees only host, address, byte counts and time.
package egress

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/landovsky/cc-sandbox/internal/token"
)

// DefaultAud is the egress door's audience; fwd signs its CONNECT proofs for it.
const DefaultAud = "ccsbx-egress"

// Door is the web route. Build it with fields set, then serve it with an http.Server.
type Door struct {
	V      *token.Verifier
	Policy *Policy
	Log    *Logger
	// Resolve looks a name up (default: the system resolver).
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	// Dial connects to one checked address (default: a net.Dialer whose Control re-checks it).
	Dial func(ctx context.Context, addr netip.AddrPort) (net.Conn, error)
	// Recheck is how often an open tunnel asks whether its token is still live (default 5s).
	Recheck time.Duration
	// DialTimeout bounds resolve + connect (default 10s).
	DialTimeout time.Duration
	// MaxTunnels caps open tunnels; past it a CONNECT gets 503 (default 256).
	MaxTunnels int
	// Progress is how often an open tunnel logs a "progress" line with its bytes so far, so a crash
	// or kill -9 loses at most this much of the byte count (default 60s).
	Progress time.Duration
	Now      func() time.Time

	open    atomic.Int64
	tunMu   sync.Mutex
	tunnels map[chan struct{}]struct{} // open tunnels; Shutdown closes each
	tunWG   sync.WaitGroup
	closing bool
}

// Shutdown cuts every open tunnel ("cut-shutdown") and waits until each has written its closing
// line with bytes, or until ctx ends. New tunnels are refused from the first call on. It exists so a
// restart or a deploy (SIGTERM) doesn't leave tunnels with an "open" line and no byte count.
func (d *Door) Shutdown(ctx context.Context) error {
	d.tunMu.Lock()
	d.closing = true
	for ch := range d.tunnels {
		close(ch)
	}
	d.tunnels = nil
	d.tunMu.Unlock()
	done := make(chan struct{})
	go func() { d.tunWG.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// register adds a tunnel; false means the door is shutting down.
func (d *Door) register() (chan struct{}, bool) {
	d.tunMu.Lock()
	defer d.tunMu.Unlock()
	if d.closing {
		return nil, false
	}
	if d.tunnels == nil {
		d.tunnels = map[chan struct{}]struct{}{}
	}
	ch := make(chan struct{})
	d.tunnels[ch] = struct{}{}
	d.tunWG.Add(1)
	return ch, true
}

func (d *Door) unregister(ch chan struct{}) {
	d.tunMu.Lock()
	if _, ok := d.tunnels[ch]; ok {
		delete(d.tunnels, ch)
	}
	d.tunMu.Unlock()
	d.tunWG.Done()
}

func (d *Door) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

// Record is one log line. Fields that don't apply are left out.
type Record struct {
	Egress  string `json:"egress"` // always "connect"
	Result  string `json:"result"` // open | closed | cut-<why> | refused-<why> | upstream-fail | busy
	Sub     string `json:"sub,omitempty"`
	SID     string `json:"sid,omitempty"`
	Gen     *int   `json:"gen,omitempty"`
	Profile string `json:"profile,omitempty"`
	// UnverifiedSub is the sub a refused token CLAIMED. It is never trusted, only logged to help
	// find a misconfigured forwarder.
	UnverifiedSub string `json:"unverified_sub,omitempty"`
	Host          string `json:"host,omitempty"`
	IP            string `json:"ip,omitempty"`
	Up            *int64 `json:"bytes_up,omitempty"`
	Down          *int64 `json:"bytes_down,omitempty"`
	DurMS         *int64 `json:"dur_ms,omitempty"`
	Why           string `json:"why,omitempty"`
	TS            string `json:"ts"`
}

// Logger writes records as JSON lines to every writer. A failed write is an error: the caller
// refuses the CONNECT rather than open a tunnel that left no trace (inv 17).
type Logger struct {
	mu sync.Mutex
	W  []io.Writer
}

// Write logs one record.
func (l *Logger) Write(r Record) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	var errs []error
	for _, w := range l.W {
		if _, err := w.Write(b); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// OpenLogFile opens (creating 0600) an append-only log file. An existing file that group or others
// can read or write is refused: the log names every host every session reached.
func OpenLogFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if st.Mode().Perm()&0o077 != 0 {
		f.Close()
		return nil, fmt.Errorf("%s is mode %o; the egress log must be 0600", path, st.Mode().Perm())
	}
	return f, nil
}

func (d *Door) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet && r.URL.Path == "/health" {
		io.WriteString(w, "ok\n")
		return
	}
	if r.Method != http.MethodConnect {
		http.Error(w, "the egress door's web route takes CONNECT only", http.StatusMethodNotAllowed)
		return
	}
	start := d.now()
	rec := Record{Egress: "connect", Host: trunc(r.RequestURI)} // unauthenticated so far: bounded
	fail := func(code int, result, why string) {
		rec.Result, rec.Why, rec.TS = result, why, d.now().UTC().Format(time.RFC3339Nano)
		if err := d.Log.Write(rec); err != nil && code < 500 {
			code = http.StatusServiceUnavailable
		}
		http.Error(w, http.StatusText(code), code)
	}

	// 1. Who is asking. A bare 401 whatever failed; the reason goes to the log only.
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	c, err := d.V.Verify(tok, r.Header.Get(token.ProofHeader), http.MethodConnect, r.RequestURI, nil, start)
	if err != nil {
		if uc, e := token.UnverifiedClaims(tok); e == nil {
			rec.UnverifiedSub = trunc(uc.Sub)
		}
		fail(http.StatusUnauthorized, "refused-auth", err.Error())
		return
	}
	gen := c.Gen()
	rec.Sub, rec.SID, rec.Gen, rec.Profile = c.Sub, c.SID(), &gen, c.Profile

	// 2. Where to. Port and deny list need no network.
	host, lit, err := Target(r.RequestURI)
	if err != nil {
		var rf *Refusal
		errors.As(err, &rf)
		fail(http.StatusForbidden, rf.Why, rf.Detail)
		return
	}
	rec.Host = host
	if err := d.Policy.CheckHost(host); err != nil {
		fail(http.StatusForbidden, err.(*Refusal).Why, err.(*Refusal).Detail)
		return
	}

	n := d.open.Add(1)
	defer d.open.Add(-1)
	if d.MaxTunnels > 0 && n > int64(d.MaxTunnels) {
		fail(http.StatusServiceUnavailable, "busy", "too many open tunnels")
		return
	}

	// 3. Resolve once, check every answer, dial only checked addresses.
	ctx, cancel := context.WithTimeout(r.Context(), d.dialTimeout())
	defer cancel()
	addrs := []netip.Addr{lit}
	if !lit.IsValid() {
		addrs, err = d.resolve(ctx, host)
		if err != nil {
			fail(http.StatusBadGateway, "refused-resolve", err.Error())
			return
		}
	}
	if err := d.Policy.CheckAddrs(addrs); err != nil {
		fail(http.StatusForbidden, err.(*Refusal).Why, err.(*Refusal).Detail)
		return
	}
	var up net.Conn
	var dialErr error
	for _, a := range addrs {
		if up, dialErr = d.dial(ctx, netip.AddrPortFrom(a, 443)); dialErr == nil {
			rec.IP = a.String()
			break
		}
	}
	if up == nil {
		var rf *Refusal
		if errors.As(dialErr, &rf) {
			fail(http.StatusForbidden, rf.Why, rf.Detail)
		} else {
			fail(http.StatusBadGateway, "upstream-fail", dialErr.Error())
		}
		return
	}

	// 4. No log line, no tunnel. From the "open" line on, every path writes a closing line.
	stop, ok := d.register()
	if !ok {
		up.Close()
		fail(http.StatusServiceUnavailable, "refused-shutdown", "the door is shutting down")
		return
	}
	defer d.unregister(stop)
	rec.Result, rec.TS = "open", d.now().UTC().Format(time.RFC3339Nano)
	if err := d.Log.Write(rec); err != nil {
		up.Close()
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	var upN, downN atomic.Int64
	end := func(result, why string) {
		u, dn, dur := upN.Load(), downN.Load(), d.now().Sub(start).Milliseconds()
		rec.Result, rec.Why, rec.Up, rec.Down, rec.DurMS = result, why, &u, &dn, &dur
		rec.TS = d.now().UTC().Format(time.RFC3339Nano)
		d.Log.Write(rec) // Logger writes to every sink even if one fails (stderr/journald stays)
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		up.Close()
		end("cut-internal", "cannot hijack")
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	down, dbuf, err := hj.Hijack()
	if err != nil {
		up.Close()
		end("cut-internal", "hijack: "+err.Error())
		return
	}
	if _, err := down.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n")); err != nil {
		up.Close()
		down.Close()
		end("cut-client-gone", "writing 200: "+err.Error())
		return
	}
	progress := func() {
		u, dn, dur := upN.Load(), downN.Load(), d.now().Sub(start).Milliseconds()
		p := rec
		p.Result, p.Up, p.Down, p.DurMS, p.TS = "progress", &u, &dn, &dur, d.now().UTC().Format(time.RFC3339Nano)
		d.Log.Write(p)
	}
	cut := d.splice(c, down, dbuf.Reader, up, &upN, &downN, stop, progress)
	if cut != "" {
		end("cut-"+cut, "")
	} else {
		end("closed", "")
	}
}

// trunc bounds a field taken from an unauthenticated request, so refused CONNECTs can't fill the log.
func trunc(s string) string {
	if len(s) > 255 {
		return s[:255] + "…"
	}
	return s
}

func (d *Door) dialTimeout() time.Duration {
	if d.DialTimeout > 0 {
		return d.DialTimeout
	}
	return 10 * time.Second
}

func (d *Door) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if d.Resolve != nil {
		return d.Resolve(ctx, host)
	}
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

func (d *Door) dial(ctx context.Context, a netip.AddrPort) (net.Conn, error) {
	if d.Dial != nil {
		return d.Dial(ctx, a)
	}
	nd := net.Dialer{Control: d.Policy.DialControl}
	return nd.DialContext(ctx, "tcp", a.String())
}

// DialControl is the dialer's last look at the address it is about to connect to. The door only
// ever dials addresses it has checked, so this refusing means a bug upstream of it, not an attack
// it didn't see: it is here so that bug fails closed.
func (p *Policy) DialControl(network, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return refuse("refused-private", "dial to unparsable %q", address)
	}
	if ap.Port() != 443 {
		return refuse("refused-port", "dial to port %d", ap.Port())
	}
	return p.CheckAddrs([]netip.Addr{ap.Addr()})
}

func (d *Door) recheck() time.Duration {
	if d.Recheck > 0 {
		return d.Recheck
	}
	return 5 * time.Second
}

func (d *Door) progress() time.Duration {
	if d.Progress > 0 {
		return d.Progress
	}
	return 60 * time.Second
}

// counter counts bytes as they pass, so the count is known while the tunnel is still open.
type counter struct {
	w io.Writer
	n *atomic.Int64
}

func (c counter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n.Add(int64(n))
	return n, err
}

// splice copies both ways until either side ends, the token stops being live, or stop is closed
// (Shutdown), then closes both. Bytes fence→host go to upN, host→fence to downN, live. It calls
// progress every Progress interval and returns why it cut the tunnel ("" = it ended by itself).
func (d *Door) splice(c *token.Claims, down net.Conn, dr *bufio.Reader, up net.Conn, upN, downN *atomic.Int64, stop <-chan struct{}, progress func()) string {
	var once sync.Once
	done := make(chan struct{})
	why := ""
	closeBoth := func(reason string) {
		once.Do(func() { why = reason; down.Close(); up.Close(); close(done) })
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); io.Copy(counter{up, upN}, dr); closeBoth("") }()
	go func() { defer wg.Done(); io.Copy(counter{down, downN}, up); closeBoth("") }()
	t := time.NewTicker(d.recheck())
	defer t.Stop()
	pt := time.NewTicker(d.progress())
	defer pt.Stop()
	for {
		select {
		case <-done:
			wg.Wait()
			return why
		case <-stop:
			closeBoth("shutdown")
		case <-pt.C:
			progress()
		case <-t.C:
			if !d.V.Live(c, d.now()) {
				closeBoth("token-not-live")
			}
		}
	}
}
