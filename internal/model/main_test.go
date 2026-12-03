// Tests for `ccsbx model` flags and the two Gate M checks. They guard the start-up refusals (a door
// that listens everywhere, serves no billing, or would read a credential others can read must not
// start) and prove --check-credential and --probe never print the credential.

package model

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func run(args ...string) (int, string, string) {
	var o, e bytes.Buffer
	c := Main(args, &o, &e)
	return c, o.String(), e.String()
}

// --help runs nothing and lists every tunable, so the next operator finds them without the code.
func TestHelpListsEveryFlagAndStartsNothing(t *testing.T) {
	code, out, _ := run("--listen", "0.0.0.0:1", "--help")
	if code != 0 {
		t.Fatalf("--help exit %d", code)
	}
	for _, f := range []string{"--listen", "--keyring", "--machines-dir", "--machines-poll", "--machines-max-stale", "--aud", "--state",
		"--owner-listen", "--setup-token-file", "--api-key-file", "--upstream", "--log", "--recheck", "--max-inflight",
		"--check-credential", "--probe", "--probe-model", "Recipes:", "Known limitation"} {
		if !strings.Contains(out, f) {
			t.Errorf("--help does not mention %s", f)
		}
	}
}

func credFile(t *testing.T, mode os.FileMode) (string, string) {
	p := filepath.Join(t.TempDir(), "setup-token")
	v := fakeSecret("sk-ant-oat01-", 95, 1)
	os.WriteFile(p, []byte(v+"\n"), mode)
	os.Chmod(p, mode)
	return p, v
}

func TestStartUpRefusals(t *testing.T) {
	good, _ := credFile(t, 0o600)
	cases := []struct {
		why  string
		args []string
		want string
	}{
		{"a door with no credential configured would serve nothing", []string{"--listen", "127.0.0.1:0", "--keyring", "k"}, "--setup-token-file"},
		{"a wildcard listen would expose the door past the ccsbx-doors bridge", []string{"--listen", "0.0.0.0:8082", "--keyring", "k", "--setup-token-file", good}, "--listen"},
		{"a name in --listen would depend on /etc/hosts", []string{"--listen", "localhost:8082", "--keyring", "k", "--setup-token-file", good}, "--listen"},
		{"plain http upstream would send the credential in clear", []string{"--listen", "127.0.0.1:0", "--keyring", "k", "--setup-token-file", good, "--upstream", "http://api.anthropic.com"}, "--upstream"},
		{"an owner listener off loopback would let the fence revoke", []string{"--listen", "127.0.0.1:0", "--keyring", "k", "--setup-token-file", good, "--owner-listen", "10.0.0.1:8092"}, "--owner-listen"},
		{"both key sources is ambiguous trust", []string{"--listen", "127.0.0.1:0", "--keyring", "k", "--machines-dir", "d", "--setup-token-file", good}, "exactly one"},
	}
	for _, c := range cases {
		t.Run(c.why, func(t *testing.T) {
			code, _, e := run(c.args...)
			if code != 2 || !strings.Contains(e, c.want) {
				t.Fatalf("exit %d %q", code, e)
			}
		})
	}
	t.Run("a group-readable credential stops the door at start, the mistake is fixed now and not on the first call", func(t *testing.T) {
		bad, v := credFile(t, 0o644)
		code, o, e := run("--listen", "127.0.0.1:0", "--keyring", "k", "--setup-token-file", bad)
		if code != 2 || !strings.Contains(e, "0600") {
			t.Fatalf("exit %d %q", code, e)
		}
		if strings.Contains(o+e, v[13:50]) {
			t.Fatal("credential printed")
		}
	})
	t.Run("an unparsable CCSBX_MODEL_RECHECK is an error, not the default", func(t *testing.T) {
		t.Setenv("CCSBX_MODEL_RECHECK", "30")
		if code, _, e := run("--listen", "127.0.0.1:0", "--keyring", "k", "--setup-token-file", good); code != 2 || !strings.Contains(e, "CCSBX_MODEL_RECHECK") {
			t.Fatalf("exit %d %q", code, e)
		}
	})
}

func TestCheckCredentialPrintsTheShapeNeverTheValue(t *testing.T) {
	p, v := credFile(t, 0o600)
	code, out, _ := run("--check-credential", "--setup-token-file", p)
	if code != 0 || !strings.Contains(out, "subscription: ok: sk-ant-… len 108") || strings.Contains(out, v[13:]) {
		t.Fatalf("exit %d %q", code, out)
	}
	bad, _ := credFile(t, 0o640)
	if code, out, _ := run("--check-credential", "--setup-token-file", bad); code != 1 || !strings.Contains(out, "NOT OK") {
		t.Fatalf("a 0640 file passed: %d %q", code, out)
	}
}

// --probe is the Gate M check that the installed setup-token works. It must carry the Claude Code
// system prompt (U4s: without it upstream answers 429) and say clearly when the token is revoked.
func TestProbeSendsOneTinyClaudeCodeCallAndReportsARevoke(t *testing.T) {
	p, v := credFile(t, 0o600)
	var got []byte
	var auth string
	status := 200
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		got, _ = io.ReadAll(q.Body)
		auth = q.Header.Get("Authorization")
		w.WriteHeader(status)
		if status == 401 {
			io.WriteString(w, `{"type":"error","error":{"type":"authentication_error","message":"OAuth access token has been revoked."}}`)
			return
		}
		io.WriteString(w, okJSON)
	}))
	defer up.Close()
	code, out, _ := run("--probe", "subscription", "--setup-token-file", p, "--upstream", up.URL)
	if code != 0 || !strings.Contains(out, "probe subscription: ok") {
		t.Fatalf("exit %d %q", code, out)
	}
	if auth != "Bearer "+v || !bytes.Contains(got, []byte(ProbeSystem)) || !bytes.Contains(got, []byte(`"max_tokens":1`)) {
		t.Fatalf("probe call: %s", got)
	}
	status = 401
	code, out, _ = run("--probe", "subscription", "--setup-token-file", p, "--upstream", up.URL)
	if code != 1 || !strings.Contains(out, "401 authentication_error") || strings.Contains(out, v[13:]) {
		t.Fatalf("exit %d %q", code, out)
	}
}
