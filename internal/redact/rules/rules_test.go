package rules

import (
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func engine(t testing.TB) *Engine {
	e, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func fake(r *rand.Rand, n int) string {
	const a = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	for i := range b {
		b[i] = a[r.Intn(len(a))]
	}
	return string(b)
}

func secrets(e *Engine, text string) []string {
	var out []string
	for _, m := range e.Find(text) {
		out = append(out, text[m.Start:m.End])
	}
	return out
}

func TestEmbeddedPacksLoad(t *testing.T) {
	e := engine(t)
	t.Run("every Gitleaks rule compiles under Go's RE2, as the rules were written for it", func(t *testing.T) {
		if e.Len() < 221+10 {
			t.Fatalf("only %d rules loaded", e.Len())
		}
	})
	t.Run("the Gitleaks pack records its tag and sha256, so the source is auditable", func(t *testing.T) {
		if !strings.HasPrefix(e.Packs[0], "gitleaks v8.30.1 sha256:e163e53b9e7e") {
			t.Fatalf("packs %v", e.Packs)
		}
	})
}

func TestProviderShapes(t *testing.T) {
	e := engine(t)
	r := rand.New(rand.NewSource(3))
	cases := map[string]string{
		"GitHub PAT printed by gh auth token":      "ghp_" + fake(r, 36),
		"Anthropic API key pasted into the prompt": "sk-ant-api03-" + fake(r, 93) + "AA",
		"Slack bot token in a config file":         "xoxb-" + "123456789012-1234567890123-" + fake(r, 24),
		"private key read from ~/.ssh":             "-----BEGIN OPENSSH PRIVATE KEY-----\n" + fake(r, 70) + "\n-----END OPENSSH PRIVATE KEY-----",
	}
	for why, s := range cases {
		t.Run(why, func(t *testing.T) {
			got := secrets(e, "output: "+s+"\n")
			if len(got) == 0 || !strings.Contains(s, got[0]) || len(got[0]) < len(s)/2 {
				t.Fatalf("got %q", got)
			}
		})
	}
}

func TestTomasPack(t *testing.T) {
	e := engine(t)
	r := rand.New(rand.NewSource(4))
	pw := "Zq8" + fake(r, 13)

	t.Run("a DB URL loses only its password, so the agent still sees user, host and database", func(t *testing.T) {
		got := secrets(e, "DATABASE_URL=postgres://app:"+pw+"@db.internal:5432/app")
		if len(got) != 1 || got[0] != pw {
			t.Fatalf("got %q", got)
		}
	})
	t.Run("env assignments like FOO_TOKEN=… are caught even for providers Gitleaks doesn't know", func(t *testing.T) {
		v := fake(r, 32)
		got := secrets(e, "HETZNER_TOKEN="+v)
		if len(got) != 1 || got[0] != v {
			t.Fatalf("got %q", got)
		}
	})
	t.Run("camelCase and UPPER_CASE password keys still count", func(t *testing.T) {
		for _, s := range []string{"userPassword: " + pw, "DBPASSWORD=" + pw, "db_pass = " + pw} {
			if got := secrets(e, s); len(got) != 1 || got[0] != pw {
				t.Errorf("%q: got %q", s, got)
			}
		}
	})
	t.Run("a password assignment is caught and marked as a password (no characters in the marker)", func(t *testing.T) {
		ms := e.Find("password: " + pw)
		if len(ms) != 1 || !ms[0].Rule.IsPassword() {
			t.Fatalf("got %v", ms)
		}
	})
}

func TestGoTestLinesAllowlistIsNarrow(t *testing.T) {
	e := engine(t)
	t.Run("verify day 1: only a whole go test result line is exempt; an env password that happens to start with Test is still redacted", func(t *testing.T) {
		if got := secrets(e, "ADMIN_PA"+"SS: TestPassw0rdXyz"); len(got) != 1 {
			t.Fatalf("want the password redacted, got %q", got)
		}
		if got := secrets(e, "--- PA"+"SS: TestX (0.01s) password: Hunter2Hunter2"); len(got) != 1 {
			t.Fatalf("a password later on a go test line must still be found, got %q", got)
		}
	})
}

func TestLabelAllowlistIsNarrow(t *testing.T) {
	e := engine(t)
	t.Run("verify day 3: only an all-lowercase word ending in a colon is exempt; a password with a digit, a capital or no trailing colon is still redacted", func(t *testing.T) {
		for _, s := range []string{"PA" + "SS: textual2:", "PA" + "SS: Textualx:", "PA" + "SS: textualx", "db_pass" + "word: hunter2-x:"} {
			if got := secrets(e, s); len(got) != 1 {
				t.Errorf("%q: want the value redacted, got %q", s, got)
			}
		}
	})
}

// ageRecipient is a made-up age public key: "age1" and 58 bech32 characters.
const ageRecipient = "age1" + "qpzry9x8gf2tvdw0s3jn54khce6mua7l" + "qpzry9x8gf2tvdw0s3jn54khce"

func TestAgePublicKeyAllowlistIsNarrow(t *testing.T) {
	e := engine(t)
	t.Run("only an exact age1 recipient is exempt; a longer token after 'key:' is still redacted", func(t *testing.T) {
		if got := secrets(e, "api_key: "+ageRecipient+"x9"); len(got) != 1 {
			t.Errorf("want the value redacted, got %q", got)
		}
	})
}

func TestNotSecrets(t *testing.T) {
	e := engine(t)
	cases := map[string]string{
		"variable references are code, not secrets":                                                                "password: ${DB_PASSWORD}\nAPI_TOKEN=$API_TOKEN",
		"attribute access is code":                                                                                 "password = settings.database.password\napi_key = os.environ.get(\"X\")",
		"Stripe publishable keys are public by design":                                                             "pk_live_" + strings.Repeat("a1B2", 6),
		"documented AWS example keys":                                                                              "AKIAIOSFODNN7EXAMPLE",
		"Google OAuth client ids are public":                                                                       "client_id: 1234567890-abcdefghijklmnopqrstuvwxyz123456.apps.googleusercontent.com",
		"markers already in the text are never re-redacted":                                                        "API_TOKEN=[REDACTED: secret from x, len 40, id 3f2a91c0]",
		"placeholder values in docs and templates":                                                                 "SECRET_KEY=your-secret-key-here\npassword: changeme",
		"a URL with a $VAR password in a compose file or a doc":                                                    "redis://default:${REDIS_PASSWORD}@redis:6379/0",
		"'pass' inside another word is not a password key":                                                         "// extractPgpass: host:port:db:user:password.",
		"verify day 3: shell test output 'PASS: <area>: <what>' names a test, not a password":                      "PA" + "SS: textual: the Pilot run prints the row\n  grep -c '^PA" + "SS: textual: ' <<<\"$out\"",
		"verify day 1: go test -v result lines name a test, not a password":                                        "--- PA" + "SS: TestScanThroughTheRunningProxy (0.10s)\n    --- PA" + "SS: TestScan/sub_test (0.01s)",
		"Mac go-live: an age public key ('# public key:' in keys.txt, a .sops.yaml recipient) is public by design": "# public key: " + ageRecipient,
	}
	for why, s := range cases {
		t.Run(why, func(t *testing.T) {
			if got := secrets(e, s); len(got) != 0 {
				t.Fatalf("false positive %q", got)
			}
		})
	}

	t.Run("ccsp's own Go source raises no findings, so ordinary code stays editable", func(t *testing.T) {
		files, _ := filepath.Glob("../*/*.go")
		n := 0
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			b, _ := os.ReadFile(f)
			for _, m := range e.Find(string(b)) {
				t.Errorf("%s: %s matched %q", f, m.Rule.ID, string(b)[m.Start:m.End])
			}
			n++
		}
		if n < 5 {
			t.Fatalf("only scanned %d files", n)
		}
	})
}

func BenchmarkFind1MBWorstCase(b *testing.B) { benchFind(b, "rules.go") }

// Ordinary code: Go's own net/http source.
func BenchmarkFind1MBCode(b *testing.B) {
	files, _ := filepath.Glob(filepath.Join(runtime.GOROOT(), "src/net/http/*.go"))
	benchFind(b, files...)
}

func benchFind(b *testing.B, files ...string) {
	e := engine(b)
	var src []byte
	for _, f := range files {
		x, _ := os.ReadFile(f)
		src = append(src, x...)
	}
	var sb strings.Builder
	for sb.Len() < 1<<20 {
		sb.Write(src)
	}
	text := sb.String()
	b.SetBytes(int64(len(text)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		e.Find(text)
	}
}
