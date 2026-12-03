// Package marker formats the text that replaces a redacted secret (PROPOSAL §5):
//
//	[REDACTED: GitHub OAuth token, gho_…k3Qz, len 40, id 3f2a91c0]
//	[REDACTED: secret from credentials.env:HETZNER_TOKEN, len 64, id 77b01e2d]
//	[REDACTED: fragment of ~/.ssh/deploy_messaging-hub, len 64, id 0c9e41aa]
//
// A marker shows at most a rule's public type prefix and, for values of 24+ chars, the
// last 4. Passwords, known values and fragments show neither.
package marker

import (
	"regexp"
	"strconv"
	"strings"
)

// Prefix opens every marker; text inside a marker is never re-matched.
const Prefix = "[REDACTED: "

// Re finds markers in text (to skip them when scanning, and in the write guard).
var Re = regexp.MustCompile(`\[REDACTED: [^\]\n]{1,300}\]`)

// IDRe extracts the id from a marker.
var IDRe = regexp.MustCompile(`id ([0-9a-f]{8})\]`)

// publicPrefixes are documented type prefixes that say what a token is, not what it is.
// Longest first so "sk-ant-api03-" wins over "sk-ant-".
var publicPrefixes = []string{
	"sk-ant-api03-", "sk-ant-admin01-", "sk-ant-oat01-", "sk-ant-ort01-", "github_pat_", "sk-proj-", "sk_live_", "rk_live_",
	"sk_test_", "rk_test_", "xoxb-", "xoxp-", "xoxa-", "xoxs-", "xapp-", "glpat-", "dop_v1_", "hvs.", "npm_", "pypi-",
	"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "AKIA", "ASIA", "SG.", "hf_", "sk-",
}

// Kind of match.
type Kind int

const (
	Rule Kind = iota
	Known
	Fragment
)

// Info is everything a marker may say.
type Info struct {
	Kind     Kind
	Name     string // rule description, or source label
	Password bool
	ID       string
}

// Format returns the marker for value (used only for length, prefix and last 4).
func Format(in Info, value string) string {
	var b strings.Builder
	b.WriteString(Prefix)
	switch in.Kind {
	case Known:
		b.WriteString("secret from ")
		b.WriteString(clean(in.Name))
	case Fragment:
		b.WriteString(clean(in.Name)) // already "fragment of <label>"
	default:
		b.WriteString(clean(in.Name))
		if !in.Password {
			if hint := Hint(value); hint != "" {
				b.WriteString(", ")
				b.WriteString(hint)
			}
		}
	}
	b.WriteString(", len ")
	b.WriteString(strconv.Itoa(len(value)))
	b.WriteString(", id ")
	b.WriteString(in.ID)
	b.WriteString("]")
	return b.String()
}

// Hint is the visible part of a rule match: public prefix and/or last 4 (len ≥ 24).
func Hint(v string) string {
	p := ""
	for _, pp := range publicPrefixes {
		if strings.HasPrefix(v, pp) && len(v) > len(pp)+8 {
			p = pp
			break
		}
	}
	last := ""
	if len(v) >= 24 {
		last = v[len(v)-4:]
		if !isPrintableASCII(last) {
			last = ""
		}
	}
	switch {
	case p == "" && last == "":
		return ""
	case last == "":
		return p + "…"
	default:
		return p + "…" + last
	}
}

func isPrintableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e || s[i] == ']' {
			return false
		}
	}
	return true
}

// clean keeps labels from breaking the marker syntax.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		switch r {
		case '[', ']', '\n', '\r', '\t':
			return ' '
		}
		return r
	}, s)
	if len(s) > 120 {
		s = s[:117] + "..."
	}
	return s
}
