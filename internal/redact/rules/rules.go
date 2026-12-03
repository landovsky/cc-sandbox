// Package rules runs declarative secret-shape rules (PROPOSAL §4 layer 2): Gitleaks'
// rule set, converted from TOML to JSON at build time by tools/rules2json.py and
// embedded, plus the `tomas` pack ported from dotfiles' secret_patterns.py.
//
// Semantics follow Gitleaks: a case-insensitive keyword prefilter, a Go (RE2) regex,
// the secret taken from secretGroup (or the first non-empty group, or the whole match),
// an optional Shannon-entropy floor, and per-rule plus global allowlists (regexes on
// the secret, the match or the line; stopwords contained in the secret).
package rules

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/landovsky/cc-sandbox/internal/redact/entropy"
)

//go:embed gitleaks.json
var gitleaksJSON []byte

//go:embed tomas.json
var tomasJSON []byte

// Pack is the JSON layout of a rule pack.
type Pack struct {
	Source    string     `json:"source"`
	Tag       string     `json:"tag,omitempty"`
	SHA256    string     `json:"sha256,omitempty"`
	Allowlist *Allowlist `json:"allowlist,omitempty"`
	Rules     []Rule     `json:"rules"`
}

// Rule is one detector.
type Rule struct {
	ID          string      `json:"id"`
	Description string      `json:"description"`
	Regex       string      `json:"regex"`
	SecretGroup int         `json:"secretGroup,omitempty"`
	Entropy     float64     `json:"entropy,omitempty"`
	Keywords    []string    `json:"keywords,omitempty"`
	Type        string      `json:"type,omitempty"` // "password": the marker shows no characters
	Allowlists  []Allowlist `json:"allowlists,omitempty"`

	re    *regexp.Regexp
	pack  string
	whole bool // multi-line, unbounded span: always run on the whole text
}

// A keyword hit opens a window of text around it; the rule's regex runs only there.
// Every bounded rule's match spans well under these limits (the longest, generic-api-key,
// is about 250 bytes), so windows lose nothing; rules with unbounded multi-line spans
// (private keys) run on the whole text.
const (
	windowBefore = 512
	windowAfter  = 2048
)

// Allowlist suppresses findings. Condition "AND" requires every configured check.
type Allowlist struct {
	Description string   `json:"description,omitempty"`
	Condition   string   `json:"condition,omitempty"`
	RegexTarget string   `json:"regexTarget,omitempty"` // "secret" (default), "match", "line"
	Regexes     []string `json:"regexes,omitempty"`
	Stopwords   []string `json:"stopwords,omitempty"`

	res []*regexp.Regexp
}

// Match is one finding: text[Start:End] is the secret.
type Match struct {
	Start, End int
	Rule       *Rule
}

// Engine is a compiled set of packs. Safe for concurrent use.
type Engine struct {
	rules  []*Rule
	global []*Allowlist
	Packs  []string // "gitleaks v8.30.1 sha256:…", "tomas"

	ac       *ac
	kwRules  [][]int32 // keyword index -> rules that list it
	noKwRule []int32   // rules without keywords: always run on the whole text
}

// Default compiles the embedded Gitleaks and tomas packs.
func Default() (*Engine, error) { return New(gitleaksJSON, tomasJSON) }

// New compiles the given packs.
func New(packs ...[]byte) (*Engine, error) {
	e := &Engine{}
	for _, raw := range packs {
		var p Pack
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, fmt.Errorf("rules: %w", err)
		}
		desc := p.Source
		if p.Tag != "" {
			desc += " " + p.Tag
		}
		if p.SHA256 != "" {
			desc += " sha256:" + p.SHA256[:12]
		}
		e.Packs = append(e.Packs, desc)
		if p.Allowlist != nil {
			if err := p.Allowlist.compile(); err != nil {
				return nil, fmt.Errorf("rules: %s global allowlist: %w", p.Source, err)
			}
			e.global = append(e.global, p.Allowlist)
		}
		for i := range p.Rules {
			r := p.Rules[i]
			var err error
			if r.re, err = regexp.Compile(r.Regex); err != nil {
				return nil, fmt.Errorf("rules: %s/%s: %w", p.Source, r.ID, err)
			}
			for j := range r.Allowlists {
				if err := r.Allowlists[j].compile(); err != nil {
					return nil, fmt.Errorf("rules: %s/%s allowlist: %w", p.Source, r.ID, err)
				}
			}
			for k, kw := range r.Keywords {
				r.Keywords[k] = strings.ToLower(kw)
			}
			r.pack = p.Source
			r.whole = strings.Contains(r.Regex, `[\s\S`) || strings.Contains(r.Regex, `(?s)`)
			e.rules = append(e.rules, &r)
		}
	}
	kwIndex := map[string]int32{}
	var kws []string
	for ri, r := range e.rules {
		if len(r.Keywords) == 0 {
			e.noKwRule = append(e.noKwRule, int32(ri))
			continue
		}
		for _, k := range r.Keywords {
			ki, ok := kwIndex[k]
			if !ok {
				ki = int32(len(kws))
				kwIndex[k] = ki
				kws = append(kws, k)
				e.kwRules = append(e.kwRules, nil)
			}
			e.kwRules[ki] = append(e.kwRules[ki], int32(ri))
		}
	}
	e.ac = newAC(kws)
	return e, nil
}

type region struct{ s, e int }

func (a *Allowlist) compile() error {
	for _, s := range a.Regexes {
		re, err := regexp.Compile(s)
		if err != nil {
			return err
		}
		a.res = append(a.res, re)
	}
	for i, s := range a.Stopwords {
		a.Stopwords[i] = strings.ToLower(s)
	}
	return nil
}

// Len is the number of rules.
func (e *Engine) Len() int { return len(e.rules) }

// Find returns rule findings in text, sorted by position, overlapping findings merged.
func (e *Engine) Find(text string) []Match {
	if len(text) < 8 {
		return nil
	}
	// One pass finds every keyword; each rule gets the merged windows around its hits.
	regions := make([][]region, len(e.rules))
	e.ac.scan(text, func(kw int32, at int) {
		for _, ri := range e.kwRules[kw] {
			rs := regions[ri]
			if e.rules[ri].whole {
				if len(rs) == 0 {
					regions[ri] = []region{{0, len(text)}}
				}
				continue
			}
			s, en := max(0, at-windowBefore), min(len(text), at+windowAfter)
			if n := len(rs); n > 0 && s <= rs[n-1].e {
				rs[n-1].e = max(rs[n-1].e, en)
				continue
			}
			regions[ri] = append(rs, region{s, en})
		}
	})
	for _, ri := range e.noKwRule {
		regions[ri] = []region{{0, len(text)}}
	}
	var out []Match
	for ri, rs := range regions {
		r := e.rules[ri]
		for _, rg := range rs {
			sub := text[rg.s:rg.e]
			for _, loc := range r.re.FindAllStringSubmatchIndex(sub, -1) {
				s, en := secretSpan(r, loc)
				if s < 0 || en-s < 4 {
					continue
				}
				secret := sub[s:en]
				if r.Entropy > 0 && entropy.Shannon(secret) < r.Entropy {
					continue
				}
				ctx := allowCtx{text: text, secret: secret, match: sub[loc[0]:loc[1]], at: rg.s + loc[0]}
				if allowed(r.Allowlists, &ctx) || allowedPtr(e.global, &ctx) {
					continue
				}
				out = append(out, Match{rg.s + s, rg.s + en, r})
			}
		}
	}
	return merge(out)
}

func containsAny(s string, kws []string) bool {
	for _, k := range kws {
		if strings.Contains(s, k) {
			return true
		}
	}
	return false
}

// secretSpan follows Gitleaks: secretGroup if set, else the first non-empty group,
// else the whole match.
func secretSpan(r *Rule, loc []int) (int, int) {
	if r.SecretGroup > 0 {
		i := 2 * r.SecretGroup
		if i+1 < len(loc) {
			return loc[i], loc[i+1]
		}
		return -1, -1
	}
	for i := 2; i+1 < len(loc); i += 2 {
		if loc[i] >= 0 && loc[i+1] > loc[i] {
			return loc[i], loc[i+1]
		}
	}
	return loc[0], loc[1]
}

type allowCtx struct {
	text, secret, match string
	at                  int
	line                *string
}

func (c *allowCtx) lineText() string {
	if c.line == nil {
		s := strings.LastIndexByte(c.text[:c.at], '\n') + 1
		e := strings.IndexByte(c.text[c.at:], '\n')
		if e < 0 {
			e = len(c.text)
		} else {
			e += c.at
		}
		l := c.text[s:e]
		c.line = &l
	}
	return *c.line
}

func allowed(as []Allowlist, c *allowCtx) bool {
	for i := range as {
		if as[i].matches(c) {
			return true
		}
	}
	return false
}

func allowedPtr(as []*Allowlist, c *allowCtx) bool {
	for _, a := range as {
		if a.matches(c) {
			return true
		}
	}
	return false
}

func (a *Allowlist) matches(c *allowCtx) bool {
	var target string
	switch a.RegexTarget {
	case "match":
		target = c.match
	case "line":
		target = c.lineText()
	default:
		target = c.secret
	}
	reHit, stopHit := false, false
	for _, re := range a.res {
		if re.MatchString(target) {
			reHit = true
			break
		}
	}
	if len(a.Stopwords) > 0 {
		ls := strings.ToLower(c.secret)
		for _, w := range a.Stopwords {
			if strings.Contains(ls, w) {
				stopHit = true
				break
			}
		}
	}
	if strings.EqualFold(a.Condition, "AND") {
		return (len(a.res) == 0 || reHit) && (len(a.Stopwords) == 0 || stopHit)
	}
	return reHit || stopHit
}

func merge(in []Match) []Match {
	if len(in) <= 1 {
		return in
	}
	sort.Slice(in, func(i, j int) bool {
		if in[i].Start != in[j].Start {
			return in[i].Start < in[j].Start
		}
		return in[i].End > in[j].End
	})
	out := in[:1]
	for _, m := range in[1:] {
		last := &out[len(out)-1]
		if m.Start >= last.End {
			out = append(out, m)
			continue
		}
		// The stricter description wins: a password shows no characters at all.
		if m.Rule.IsPassword() != last.Rule.IsPassword() {
			if m.Rule.IsPassword() {
				last.Rule = m.Rule
			}
		} else if m.End-m.Start > last.End-last.Start {
			last.Rule = m.Rule
		}
		if m.End > last.End {
			last.End = m.End
		}
	}
	return out
}

// IsPassword reports whether markers for this rule must show no characters.
func (r *Rule) IsPassword() bool { return r.Type == "password" }

// Pack names the pack the rule came from.
func (r *Rule) PackName() string { return r.pack }
