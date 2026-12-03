// Direct-mode test of `ccsbx fwd` as ccsbx-root runs it in the docker fence's forwarder (FD1): the
// secrets on stdin, the "serving" line root waits for, the bind on one subnet only, a model call and a
// web tunnel accepted by the stock door verifier, an approval path refused. No docker, no root: it
// proves fwd's half, not the container wiring (that is backend/fwd_test.go with a fake docker).

package fwd

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/landovsky/cc-sandbox/internal/token"
)

func freePort(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	_, p, _ := net.SplitHostPort(l.Addr().String())
	return p
}

// context "ccsbx-root starts fwd with only a sid's worth of config and the secrets on a pipe": the binary
// half of the docker forwarder, end to end against a door that verifies like a real one.
func TestFwdMainServesTheFenceRoutesAsRootStartsIt(t *testing.T) {
	key, err := token.LoadOrCreateKeyFile(filepath.Join(t.TempDir(), "dev.key"))
	if err != nil {
		t.Fatal(err)
	}
	gen, _ := token.NewGenKey()
	tok, err := token.Mint(key, token.Claims{Sub: "tomas/hp-ubuntu/sMAIN/g1", Billing: "stub", Profile: "dev-default",
		Aud: []string{"ccsbx-model", "ccsbx-egress"}, Cnf: token.CnfOf(gen.Public), Exp: time.Now().Add(4 * time.Second).Unix()}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ring := key.Ring([]string{"tomas"}, []string{"hp-ubuntu"})
	// one door server for both: the model door verifies for ccsbx-model, the egress door for ccsbx-egress
	model := http.Server{Handler: token.NewVerifier(ring, "ccsbx-model").Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "model door saw %s %s", r.Method, r.URL.Path)
	}), nil)}
	ml, _ := net.Listen("tcp", "127.0.0.1:0")
	go model.Serve(ml)
	defer model.Close()
	egress := http.Server{Handler: token.NewVerifier(ring, "ccsbx-egress").Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, buf, _ := w.(http.Hijacker).Hijack()
		defer c.Close()
		c.Write([]byte("HTTP/1.1 200 OK\r\n\r\n"))
		io.Copy(c, buf)
	}), nil)}
	el, _ := net.Listen("tcp", "127.0.0.1:0")
	go egress.Serve(el)
	defer egress.Close()

	port, wport := freePort(t), freePort(t)
	secrets, _ := json.Marshal(map[string]string{"token": tok, "key": base64.StdEncoding.EncodeToString(gen.Private.Seed())})
	inR, inW := io.Pipe()
	errR, errW := io.Pipe()
	done := make(chan int, 1)
	go func() {
		done <- Main([]string{"--listen", ":" + port, "--connect-listen", ":" + wport, "--listen-subnet", "127.0.0.0/8",
			"--door", "model=http://" + ml.Addr().String(), "--door", "egress=http://" + el.Addr().String()}, inR, io.Discard, errW)
		errW.Close()
	}()
	go func() { inW.Write(secrets); inW.Close() }() // root writes and closes; fwd keeps serving
	sc := bufio.NewScanner(errR)
	if !sc.Scan() || !strings.HasPrefix(sc.Text(), "fwd: serving 127.0.0.1:"+port) || !strings.Contains(sc.Text(), "web route on 127.0.0.1:"+wport) {
		t.Fatalf("first line %q: root waits for the serving line, bound to the subnet's address", sc.Text())
	}
	var logs strings.Builder
	go func() {
		for sc.Scan() {
			logs.WriteString(sc.Text() + "\n")
		}
	}()

	resp, err := http.Post("http://127.0.0.1:"+port+"/model/v1/messages", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(b) != "model door saw POST /v1/messages" {
		t.Fatalf("model call: %d %s", resp.StatusCode, b)
	}
	if resp, _ := http.Post("http://127.0.0.1:"+port+"/model/v1/approve", "application/json", strings.NewReader("{}")); resp == nil || resp.StatusCode != 403 {
		t.Error("an approval path was routed")
	}

	c, err := net.Dial("tcp", "127.0.0.1:"+wport)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprint(c, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
	c.SetDeadline(time.Now().Add(3 * time.Second))
	br := bufio.NewReader(c)
	st, _ := br.ReadString('\n')
	if !strings.HasPrefix(st, "HTTP/1.1 200") {
		t.Fatalf("web route: %q", st)
	}
	br.ReadString('\n') // blank line
	c.Write([]byte("ping"))
	got := make([]byte, 4)
	if _, err := io.ReadFull(br, got); err != nil || string(got) != "ping" {
		t.Fatalf("tunnel: %q %v", got, err)
	}

	select { // the token's exp ends fwd: it dies with the generation
	case code := <-done:
		if code != 0 {
			t.Errorf("exit %d", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("fwd outlived its token")
	}
	if strings.Contains(logs.String(), tok) {
		t.Error("the token is in fwd's log")
	}
}
