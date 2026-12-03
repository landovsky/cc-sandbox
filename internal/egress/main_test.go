// Tests for `ccsbx egress` flags. They guard the door's start-up refusals: a door that listens
// everywhere, writes a world-readable log, or runs on a deny list it misread must not start.

package egress

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/landovsky/cc-sandbox/internal/token"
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
	for _, f := range []string{"--listen", "--keyring", "--machines-dir", "--aud", "--state", "--owner-listen", "--log",
		"--deny-file", "--deny-cidr", "--recheck", "--dial-timeout", "--max-tunnels", "--print-deny", "--check", "--profile", "--policy-socket", "--report-timeout", "allowlist", "Recipes:"} {
		if !strings.Contains(out, f) {
			t.Errorf("--help does not mention %s", f)
		}
	}
}

// The door listens on the ccsbx-doors gateway only; a wildcard or a name would expose it wider.
func TestListenMustBeOneIPLiteral(t *testing.T) {
	for _, l := range []string{"0.0.0.0:8081", "[::]:8081", "localhost:8081", ":8081", "8081"} {
		if code, _, e := run("--listen", l, "--keyring", "x"); code != 2 || !strings.Contains(e, "--listen") {
			t.Errorf("%s: exit %d %q", l, code, e)
		}
	}
}

// The log names every host every session reached; a group-readable file is refused, a new one is 0600.
func TestLogFileMustBePrivate(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "egress.log")
	os.WriteFile(p, nil, 0o644)
	os.Chmod(p, 0o644)
	if _, err := OpenLogFile(p); err == nil {
		t.Fatal("a 0644 log was accepted")
	}
	q := filepath.Join(d, "new.log")
	f, err := OpenLogFile(q)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if st, _ := os.Stat(q); st.Mode().Perm() != 0o600 {
		t.Fatalf("new log is %o", st.Mode().Perm())
	}
}

// The deny list is config: --print-deny shows the default, a --deny-file replaces it, and a line
// that isn't a host name stops the door rather than silently matching nothing.
func TestDenyListIsConfig(t *testing.T) {
	_, out, _ := run("--print-deny")
	for _, h := range []string{"gist.github.com", "pastebin.com", "bit.ly"} {
		if !strings.Contains(out, h+"\n") {
			t.Errorf("default deny list lacks %s", h)
		}
	}
	p := filepath.Join(t.TempDir(), "deny.txt")
	os.WriteFile(p, []byte("# ours\nExample.ORG.\n\nfoo.example  # trailing comment\n"), 0o600)
	if code, out, e := run("--print-deny", "--deny-file", p); code != 0 || out != "example.org\nfoo.example\n" {
		t.Fatalf("deny file: %d %q %q", code, out, e)
	}
	os.WriteFile(p, []byte("http://bad/\n"), 0o600)
	if code, _, _ := run("--print-deny", "--deny-file", p); code != 2 {
		t.Fatal("a malformed deny line was accepted")
	}
	if code, _, _ := run("--print-deny", "--deny-cidr", "nonsense"); code != 2 {
		t.Fatal("a malformed --deny-cidr was accepted")
	}
}

// --check gives the verdict without a connection, for "would this fetch pass?" questions.
func TestCheckSaysWhyWithoutConnecting(t *testing.T) {
	if code, out, _ := run("--check", "10.0.0.1"); code != 1 || !strings.Contains(out, "refused-private") {
		t.Fatalf("%d %q", code, out)
	}
	if code, out, _ := run("--check", "gist.github.com"); code != 1 || !strings.Contains(out, "deny list") {
		t.Fatalf("%d %q", code, out)
	}
	if code, out, _ := run("--check", "93.184.215.14:22"); code != 1 || !strings.Contains(out, "443") {
		t.Fatalf("%d %q", code, out)
	}
}

// --check --profile judges as a session of that embedded profile would be judged (#5qvc); a shipped
// profile is open, and --profile alone or an unknown one is a usage error, not a silent open.
func TestCheckWithProfile(t *testing.T) {
	if code, out, _ := run("--check", "93.184.215.14", "--profile", "dev-default"); code != 0 || !strings.Contains(out, "allowed") {
		t.Fatalf("open profile: %d %q", code, out)
	}
	if code, _, e := run("--check", "93.184.215.14", "--profile", "dev-gone"); code != 2 || !strings.Contains(e, "not approved") {
		t.Fatalf("unknown profile: %d %q", code, e)
	}
	if code, _, e := run("--profile", "dev-default", "--listen", "127.0.0.1:1"); code != 2 || !strings.Contains(e, "--check") {
		t.Fatalf("--profile without --check: %d %q", code, e)
	}
}

// Review M1: a door that can't hear revocations would honour a dead generation until expiry, so a
// taken or non-loopback owner port stops it at start instead of being logged and ignored.
func TestOwnerListenerMustBind(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	d := t.TempDir()
	kr := filepath.Join(d, "keyring")
	k, _ := token.LoadOrCreateKeyFile(filepath.Join(d, "dev.key"))
	os.WriteFile(kr, []byte(k.KeyringLine([]string{"tomas"}, []string{"hp-ubuntu"})+"\n"), 0o600)
	for i, ol := range []string{ln.Addr().String(), "10.0.0.1:8091"} {
		code, _, e := run("--listen", "127.0.0.1:0", "--keyring", kr, "--state", filepath.Join(d, fmt.Sprint(i, ".json")), "--owner-listen", ol)
		if code != 2 || !strings.Contains(e, "owner") {
			t.Errorf("owner-listen %s: exit %d %q", ol, code, e)
		}
	}
}

// Review S7: a typo in an environment tunable stops the door instead of silently becoming the default.
func TestUnparsableEnvironmentStopsTheDoor(t *testing.T) {
	t.Setenv("CCSBX_EGRESS_RECHECK", "30")
	if code, _, e := run("--print-deny"); code != 2 || !strings.Contains(e, "CCSBX_EGRESS_RECHECK") {
		t.Fatalf("exit %d %q", code, e)
	}
}
