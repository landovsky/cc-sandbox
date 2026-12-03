// grant_test.go: hostd's side of the policy server contract. The *Allow/*Block pairs are the rule twins
// grant-principal-from-hostd and grant-fails-closed in tests/rules.toml. A fake policy server on a unix
// socket stands in for ccsbx-policy (its own module; it is tested in policy/server).
package main

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/landovsky/cc-sandbox/internal/hostd"
	"github.com/landovsky/cc-sandbox/internal/start"
)

func grantDaemon(t *testing.T, sid, profile string) *start.Daemon {
	t.Helper()
	state := t.TempDir()
	rec := start.Record{Sid: sid, Gen: 3, Spec: start.LaunchSpec{Label: "x", Profile: profile}}
	os.MkdirAll(filepath.Join(state, "sessions"), 0o700)
	b, _ := json.Marshal(rec)
	os.WriteFile(filepath.Join(state, "sessions", sid+".json"), b, 0o600)
	return &start.Daemon{StateDir: state}
}

// fakePolicy serves h on a fresh unix socket and returns its path.
func fakePolicy(t *testing.T, h http.HandlerFunc) string {
	t.Helper()
	dir, _ := os.MkdirTemp("", "fp")
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "p.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	return sock
}

// The agent writes the whole body, including anything that looks like an identity; the proposal's
// principal must still be the outbox's sid/gen and the record's profile.
const evilBody = `{"v":1,"type":"grant.request","rid":"g1","sid":"sother","principal":{"sid":"sother","gen":9,"profile":"admin"},
 "data":{"policy":"permit (principal, action, resource);","why":"x","principal":{"kind":"session","sid":"sother","gen":9},"sid":"sother","profile":"admin"}}`

func TestGrantPrincipalFromHostdAllow(t *testing.T) {
	var got map[string]any
	sock := fakePolicy(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &got)
		w.Write([]byte(`{"id":"p-1","state":"pending","reason":"waits for Tomas","digest":"d"}`))
	})
	h := grantHandler(sock, 2*time.Second, grantDaemon(t, "sgrant01", "dev-default"))
	rep := h(hostd.Request{ID: "u1", Rid: "g1", Sid: "sgrant01", Gen: 3, Type: "grant.request", Body: json.RawMessage(evilBody)})
	if rep.Status != "ok" || rep.Result.(map[string]any)["state"] != "pending" {
		t.Fatalf("reply %+v", rep)
	}
	p := got["principal"].(map[string]any)
	if p["sid"] != "sgrant01" || p["gen"] != float64(3) || p["profile"] != "dev-default" || p["kind"] != "session" {
		t.Fatalf("principal sent to the policy server: %v", p)
	}
}

func TestGrantPrincipalFromHostdBlock(t *testing.T) {
	sock := fakePolicy(t, func(w http.ResponseWriter, r *http.Request) { t.Error("the policy server was called") })
	d := grantDaemon(t, "sgrant01", "dev-default")
	h := grantHandler(sock, 2*time.Second, d)
	// a session hostd has no record of proposes nothing
	if rep := h(hostd.Request{Sid: "snorec01", Gen: 1, Type: "grant.request", Body: json.RawMessage(evilBody)}); rep.Status != "error" {
		t.Fatalf("no record: %+v", rep)
	}
	// the old route form carries no policy: refused, not sent
	old := `{"v":1,"type":"grant.request","rid":"g","data":{"route":"api.github.com","why":"e2e"}}`
	if rep := h(hostd.Request{Sid: "sgrant01", Gen: 3, Type: "grant.request", Body: json.RawMessage(old)}); rep.Status != "refused" {
		t.Fatalf("route form: %+v", rep)
	}
}

func TestGrantFailsClosedAllow(t *testing.T) {
	sock := fakePolicy(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"id":"p-1","state":"approved","reason":"exact template match"}`))
	})
	rep := grantHandler(sock, 2*time.Second, grantDaemon(t, "sgrant01", "p"))(hostd.Request{Sid: "sgrant01", Gen: 3, Type: "grant.request", Body: json.RawMessage(evilBody)})
	if rep.Status != "ok" || rep.Result.(map[string]any)["code"] != "approved" {
		t.Fatalf("%+v", rep)
	}
}

// A policy server that is down, broken or hung grants nothing: the session gets policy_unavailable.
func TestGrantFailsClosedBlock(t *testing.T) {
	d := grantDaemon(t, "sgrant01", "p")
	req := hostd.Request{Sid: "sgrant01", Gen: 3, Type: "grant.request", Body: json.RawMessage(evilBody)}
	for name, sock := range map[string]string{
		"down": filepath.Join(t.TempDir(), "nothing.sock"),
		"500": fakePolicy(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(500)
			w.Write([]byte(`{"state":"approved"}`))
		}),
		"garbage": fakePolicy(t, func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("approved")) }),
		"hung":    fakePolicy(t, func(w http.ResponseWriter, r *http.Request) { time.Sleep(time.Second) }),
	} {
		rep := grantHandler(sock, 200*time.Millisecond, d)(req)
		if rep.Status != "error" || rep.Result.(map[string]string)["code"] != "policy_unavailable" {
			t.Fatalf("%s: %+v", name, rep)
		}
	}
}

// Without --policy-socket nothing changes: grant.* is error/not_built, as the installed C25 run expects.
func TestGrantWithoutPolicySocketStaysNotBuilt(t *testing.T) {
	m := &mux{}
	rep := m.handle(hostd.Request{Type: "grant.request"})
	if rep.Status != "error" || rep.Result.(map[string]string)["code"] != "not_built" {
		t.Fatalf("%+v", rep)
	}
}
