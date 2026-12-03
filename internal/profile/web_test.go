// web_test.go: a profile's web mode (#5qvc). These guard the allow-list's meaning, so a typo in a
// profile can't widen the web route (a "*" entry, a bare TLD, an IP, a host with a path), and so
// open stays what no "web" block means (decision 455v).

package profile

import (
	"strings"
	"testing"
)

func withWeb(web string) string {
	return `{"name":"dev-web","machines":["hp-ubuntu"],"billing":["stub"],"memory_mb":4096,"pids":512,"deny":[],"mode":"bypassPermissions","e2e":false` +
		web + `}`
}

func TestWebModeDefaultsToOpen(t *testing.T) {
	for _, web := range []string{"", `,"web":{"mode":"open"}`} {
		p, err := Parse([]byte(withWeb(web)))
		if err != nil {
			t.Fatal(err)
		}
		if p.WebMode() != WebOpen || !p.WebAllows("anything.example") {
			t.Fatalf("%q: want open, every host", web)
		}
	}
}

func TestWebAllowlistMatching(t *testing.T) {
	p, err := Parse([]byte(withWeb(`,"web":{"mode":"allowlist","allow":["github.com","*.githubusercontent.com"]}`)))
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]bool{
		"github.com":                   true,
		"raw.githubusercontent.com":    true,
		"a.b.githubusercontent.com":    true,
		"api.github.com":               false, // an exact entry names only itself
		"githubusercontent.com":        false, // "*." means names under it
		"github.com.evil.example":      false,
		"notgithub.com":                false,
		"evilgithubusercontent.com":    false,
		"raw.githubusercontent.com.ru": false,
	} {
		if got := p.WebAllows(host); got != want {
			t.Errorf("%s: allowed=%v, want %v", host, got, want)
		}
	}
}

func TestWebBlockThatWouldWidenTheRouteIsRefused(t *testing.T) {
	for _, web := range []string{
		`,"web":{"mode":"allowlist"}`,                        // allowlist of nothing: not a mode yet
		`,"web":{"mode":"open","allow":["github.com"]}`,      // ambiguous: which one did they mean?
		`,"web":{"mode":"closed"}`,                           // unknown mode
		`,"web":{"mode":""}`,                                 // empty mode
		`,"web":{"mode":"allowlist","allow":["*"]}`,          // everything
		`,"web":{"mode":"allowlist","allow":["*.com"]}`,      // a whole TLD
		`,"web":{"mode":"allowlist","allow":["com"]}`,        // a TLD
		`,"web":{"mode":"allowlist","allow":["GitHub.com"]}`, // case: the door compares lower case
		`,"web":{"mode":"allowlist","allow":["github.com:443"]}`,
		`,"web":{"mode":"allowlist","allow":["github.com/org"]}`,
		`,"web":{"mode":"allowlist","allow":["93.184.215.14"]}`,
		`,"web":{"mode":"allowlist","allow":["github.com."]}`,
		`,"web":{"mode":"allowlist","allow":["a.*.github.com"]}`,
		`,"web":{"mode":"allowlist","allow":["github.com","github.com"]}`,
		`,"web":{"mode":"allowlist","allow":["github.com"],"deny":["x"]}`, // unknown field
	} {
		if _, err := Parse([]byte(withWeb(web))); err == nil {
			t.Errorf("accepted %s", strings.TrimPrefix(web, ","))
		}
	}
}
