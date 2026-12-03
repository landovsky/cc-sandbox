package marker

import (
	"math/rand"
	"strings"
	"testing"
)

func TestMarkerRevealsAtMostPrefixAndLast4(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	const a = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	rnd := func(n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = a[r.Intn(len(a))]
		}
		return string(b)
	}
	for n := 8; n <= 80; n++ {
		for _, pre := range []string{"", "gho_", "sk-ant-api03-"} {
			v := pre + rnd(n)
			m := Format(Info{Kind: Rule, Name: "GitHub OAuth token", ID: "3f2a91c0"}, v)
			// Whatever is not the public prefix or the last 4 must not appear, in any 5-char window.
			hidden := v[len(pre):]
			if len(v) >= 24 {
				hidden = hidden[:len(hidden)-4]
			}
			for i := 0; i+5 <= len(hidden); i++ {
				if strings.Contains(m, hidden[i:i+5]) {
					t.Fatalf("len %d: marker %q reveals %q", len(v), m, hidden[i:i+5])
				}
			}
		}
	}

	t.Run("the last 4 are shown only from 24 chars, so short tokens stay unguessable", func(t *testing.T) {
		m := Format(Info{Kind: Rule, Name: "x", ID: "00000000"}, "ghp_"+strings.Repeat("A", 14)+"WXYZ")
		if strings.Contains(m, "WXYZ") {
			t.Fatalf("%q", m)
		}
	})

	t.Run("passwords show neither prefix nor last 4", func(t *testing.T) {
		v := "sk-ant-api03-" + rnd(40)
		m := Format(Info{Kind: Rule, Name: "password", Password: true, ID: "00000000"}, v)
		if strings.Contains(m, "sk-ant") || strings.Contains(m, v[len(v)-4:]) {
			t.Fatalf("%q", m)
		}
	})

	t.Run("known values and fragments name their source but show no characters", func(t *testing.T) {
		v := rnd(64)
		for _, in := range []Info{{Kind: Known, Name: "credentials.env:HETZNER_TOKEN", ID: "77b01e2d"}, {Kind: Fragment, Name: "fragment of ~/.ssh/k", ID: "0c9e41aa"}} {
			m := Format(in, v)
			if strings.Contains(m, v[len(v)-4:]) || !strings.HasSuffix(m, "len 64, id "+in.ID+"]") {
				t.Fatalf("%q", m)
			}
		}
	})
}

func TestMarkerSyntaxSurvivesHostileLabels(t *testing.T) {
	t.Run("a label with brackets or newlines can't end the marker early or forge another", func(t *testing.T) {
		m := Format(Info{Kind: Known, Name: "evil]\n[REDACTED: x", ID: "12345678"}, "abcdefgh")
		if got := Re.FindAllString(m, -1); len(got) != 1 || got[0] != m {
			t.Fatalf("marker %q parsed as %q", m, got)
		}
		if IDRe.FindStringSubmatch(m)[1] != "12345678" {
			t.Fatal("id not recoverable")
		}
	})
}
