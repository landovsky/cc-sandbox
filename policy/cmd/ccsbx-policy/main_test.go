// main_test.go drives the real binary's entry point end to end: serve on a temp socket, enroll a seed,
// then the admin path Tomas walks (propose-host, list, show, approve with the code on stdin). It
// exists so the CLI's flags and the server's API can't drift apart unnoticed.
package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/landovsky/cc-sandbox/policy/server"
)

func TestHelpOnEveryCommandRunsNothing(t *testing.T) {
	for _, c := range []string{"serve", "list", "show", "approve", "deny", "revoke", "template", "bind", "propose-host", "totp"} {
		var out, errw bytes.Buffer
		// a socket path that would fail if anything ran
		if rc := run([]string{c, "--help", "--socket", "/nonexistent/x.sock"}, strings.NewReader(""), &out, &errw); rc != 0 || out.Len() == 0 {
			t.Fatalf("%s --help: rc %d, out %q, err %q", c, rc, out.String(), errw.String())
		}
	}
}

func TestAdminPathEndToEnd(t *testing.T) {
	base, _ := os.MkdirTemp("", "polcli")
	defer os.RemoveAll(base)
	store, sock := filepath.Join(base, "store"), filepath.Join(base, "p.sock")
	me := strconv.Itoa(os.Getuid())
	var out, errw bytes.Buffer
	if rc := run([]string{"totp", "enroll", "--store", store}, nil, &out, &errw); rc != 0 || !strings.HasPrefix(out.String(), "otpauth://totp/") {
		t.Fatalf("enroll: %d %s %s", rc, out.String(), errw.String())
	}
	go run([]string{"serve", "--socket", sock, "--store", store, "--admin-uids", me, "--propose-uids", me, "--decide-uids", me}, nil, &bytes.Buffer{}, &bytes.Buffer{})
	for i := 0; i < 100; i++ {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	pf := filepath.Join(base, "p.cedar")
	os.WriteFile(pf, []byte(`permit (principal, action == Action::"mcp__k8s-ops__logs", resource);`), 0o600)
	cl := func(in string, args ...string) (int, string) {
		var o, e bytes.Buffer
		rc := run(append(args, "--socket", sock), strings.NewReader(in), &o, &e)
		return rc, o.String() + e.String()
	}
	rc, s := cl("", "propose-host", "--file", pf, "--why", "day one")
	var p map[string]any
	json.Unmarshal([]byte(s), &p)
	if rc != 0 || p["state"] != "pending" {
		t.Fatalf("propose-host: %d %s", rc, s)
	}
	id := p["id"].(string)
	if rc, s = cl("", "list", "--state", "pending"); rc != 0 || !strings.Contains(s, id) {
		t.Fatalf("list: %d %s", rc, s)
	}
	rc, s = cl("", "show", id)
	dg := regexp.MustCompile(`digest ([0-9a-f]{64})`).FindStringSubmatch(s)
	if rc != 0 || dg == nil || !strings.Contains(s, `Action::"mcp__k8s-ops__logs"`) {
		t.Fatalf("show: %d %s", rc, s)
	}
	if rc, s = cl("", "approve", id); rc != 2 {
		t.Fatalf("approve without --digest: %d %s", rc, s)
	}
	seed, err := server.LoadSeed(filepath.Join(store, "totp.seed"))
	if err != nil {
		t.Fatal(err)
	}
	code := server.Code(seed, server.Step(time.Now()))
	if rc, s = cl(code+"\n", "approve", id, "--digest", dg[1]); rc != 0 || !strings.Contains(s, "APPROVED "+id) {
		t.Fatalf("approve: %d %s", rc, s)
	}
	if rc, s = cl("", "revoke", id, "--reason", "test"); rc != 0 || !strings.Contains(s, "revoked") {
		t.Fatalf("revoke: %d %s", rc, s)
	}
}
