// cedar.go is the Cedar side of the policy server: parse and check an agent's proposed policy text,
// print it canonically (the exact-match key and the approval digest), render it for Tomas, fill a
// template, turn tool arguments into a Cedar record, and evaluate. It exists so every Cedar rule of
// docs/policy-server.md §2-§4 lives in one file, next to the only code that imports cedar-go.
package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/cedar-policy/cedar-go"
	expast "github.com/cedar-policy/cedar-go/x/exp/ast"
)

// Limits on what an agent may propose (docs/policy-server.md §3).
const (
	MaxPolicyBytes = 16 << 10
	MaxStatements  = 32
	MaxArgsBytes   = 64 << 10
	MaxArgsDepth   = 8
)

// Checked is a proposal's policy text after parsing and checking.
type Checked struct {
	List      cedar.PolicyList
	Canonical string // Cedar's own re-print; equal texts mean the same policies
	Digest    string // sha256 of Canonical, hex: what Tomas approves
}

// ErrPolicy is a proposal the server refuses; its message is safe to show the agent (no echo of input).
type ErrPolicy struct{ Code, Msg string }

func (e *ErrPolicy) Error() string { return e.Code + ": " + e.Msg }

// Check parses an agent's (or an admin's) policy text and enforces the shape rules: static permit/forbid
// statements only, at most MaxStatements, and a bare `principal` scope in each. Binding to a session is
// the server's job (storage), so a policy that names its own principal is refused: it would render as if
// it said whose it is.
func Check(text string) (*Checked, error) {
	if len(text) > MaxPolicyBytes {
		return nil, &ErrPolicy{"too_big", fmt.Sprintf("policy text over %d bytes", MaxPolicyBytes)}
	}
	if strings.TrimSpace(text) == "" {
		return nil, &ErrPolicy{"empty", "no policy text"}
	}
	list, err := cedar.NewPolicyListFromBytes("proposal.cedar", []byte(text))
	if err != nil {
		return nil, &ErrPolicy{"parse", "not valid Cedar (cedar-go " + firstLine(err.Error()) + ")"}
	}
	if len(list) == 0 {
		return nil, &ErrPolicy{"empty", "no policy statements"}
	}
	if len(list) > MaxStatements {
		return nil, &ErrPolicy{"too_many", fmt.Sprintf("more than %d statements", MaxStatements)}
	}
	for i, p := range list {
		a := (*expast.Policy)(p.AST())
		if _, ok := a.Principal.(expast.ScopeTypeAll); !ok {
			return nil, &ErrPolicy{"principal_scope", fmt.Sprintf("statement %d names a principal; write `principal` bare, the server binds it to the session", i+1)}
		}
	}
	can := string(list.MarshalCedar())
	sum := sha256.Sum256([]byte(can))
	return &Checked{List: list, Canonical: can, Digest: hex.EncodeToString(sum[:])}, nil
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// ParseEntity reads one entity UID written in Cedar (`Pharmacy::"123"`). It parses a one-statement
// wrapper policy and accepts it only if that is exactly one statement whose resource scope is `==` one
// entity, so a value that smuggles in a second statement or a condition is refused.
func ParseEntity(s string) (cedar.EntityUID, error) {
	var zero cedar.EntityUID
	if len(s) > 512 || strings.ContainsAny(s, "\n\r;") {
		return zero, errors.New("not one entity UID")
	}
	list, err := cedar.NewPolicyListFromBytes("entity", []byte("permit (principal, action, resource == "+s+");"))
	if err != nil || len(list) != 1 {
		return zero, errors.New("not one entity UID")
	}
	a := (*expast.Policy)(list[0].AST())
	eq, ok := a.Resource.(expast.ScopeTypeEq)
	if !ok || len(a.Conditions) != 0 {
		return zero, errors.New("not one entity UID")
	}
	return eq.Entity, nil
}

// Fill puts the bound resource into a template: every `?resource` token is replaced by the entity
// as Cedar prints it. The result is then Checked like any proposal.
func Fill(tmpl string, resource *cedar.EntityUID) (string, error) {
	has := strings.Contains(tmpl, "?resource")
	switch {
	case has && resource == nil:
		return "", errors.New("template needs a bound resource (ccsbx-policy bind)")
	case !has:
		return tmpl, nil
	}
	return strings.ReplaceAll(tmpl, "?resource", string(resource.MarshalCedar())), nil
}

// Render is the human-readable view Tomas approves from: one block per statement with its effect, its
// actions and resources in words (broad scopes flagged), then the canonical text.
func Render(c *Checked) string {
	var b strings.Builder
	for i, p := range c.List {
		a := (*expast.Policy)(p.AST())
		eff := "PERMIT"
		if a.Effect == expast.EffectForbid {
			eff = "FORBID"
		}
		fmt.Fprintf(&b, "#%d %s\n", i+1, eff)
		fmt.Fprintf(&b, "   actions:   %s\n", scopeWords(a.Action, "ANY ACTION (!)"))
		fmt.Fprintf(&b, "   resources: %s\n", scopeWords(a.Resource, "ANY RESOURCE (!)"))
		if n := len(a.Conditions); n > 0 {
			fmt.Fprintf(&b, "   conditions: %d (see the text)\n", n)
		}
	}
	b.WriteString("\n")
	b.WriteString(c.Canonical)
	if !strings.HasSuffix(c.Canonical, "\n") {
		b.WriteString("\n")
	}
	return b.String()
}

func scopeWords(n any, all string) string {
	switch s := n.(type) {
	case expast.ScopeTypeAll:
		return all
	case expast.ScopeTypeEq:
		return string(s.Entity.MarshalCedar())
	case expast.ScopeTypeIn:
		return "anything in " + string(s.Entity.MarshalCedar())
	case expast.ScopeTypeInSet:
		var xs []string
		for _, e := range s.Entities {
			xs = append(xs, string(e.MarshalCedar()))
		}
		return strings.Join(xs, ", ")
	case expast.ScopeTypeIs:
		return "any " + string(s.Type)
	case expast.ScopeTypeIsIn:
		return "any " + string(s.Type) + " in " + string(s.Entity.MarshalCedar())
	}
	return "?"
}

// Diff is a line diff from a (the filled template) to b (the proposal): "  " same, "- " only in the
// template, "+ " only in the proposal. It is what Tomas reads when a proposal is not an exact match.
func Diff(a, b string) string {
	x, y := strings.Split(strings.TrimRight(a, "\n"), "\n"), strings.Split(strings.TrimRight(b, "\n"), "\n")
	// LCS table; texts are capped at MaxPolicyBytes, so this stays small.
	l := make([][]int, len(x)+1)
	for i := range l {
		l[i] = make([]int, len(y)+1)
	}
	for i := len(x) - 1; i >= 0; i-- {
		for j := len(y) - 1; j >= 0; j-- {
			if x[i] == y[j] {
				l[i][j] = l[i+1][j+1] + 1
			} else {
				l[i][j] = max(l[i+1][j], l[i][j+1])
			}
		}
	}
	var out strings.Builder
	i, j := 0, 0
	for i < len(x) || j < len(y) {
		switch {
		case i < len(x) && j < len(y) && x[i] == y[j]:
			out.WriteString("  " + x[i] + "\n")
			i, j = i+1, j+1
		case j < len(y) && (i == len(x) || l[i][j+1] >= l[i+1][j]):
			out.WriteString("+ " + y[j] + "\n")
			j++
		default:
			out.WriteString("- " + x[i] + "\n")
			i++
		}
	}
	return out.String()
}

// ErrArgs: the tool's arguments can't be given to Cedar faithfully. The call is denied
// (arguments_not_checkable) rather than evaluated without them, so a condition on them can't be skipped.
var ErrArgs = errors.New("arguments_not_checkable")

// Args turns a tools/call arguments object into a Cedar record: strings, integers, booleans, arrays
// (sets) and objects (records). A float, a null, depth over MaxArgsDepth or size over MaxArgsBytes is
// ErrArgs. Empty or absent arguments are an empty record.
func Args(raw json.RawMessage) (cedar.Record, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return cedar.NewRecord(cedar.RecordMap{}), nil
	}
	if len(raw) > MaxArgsBytes {
		return cedar.Record{}, ErrArgs
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return cedar.Record{}, ErrArgs
	}
	if _, ok := v.(map[string]any); !ok {
		return cedar.Record{}, ErrArgs
	}
	cv, err := toCedar(v, 0)
	if err != nil {
		return cedar.Record{}, err
	}
	return cv.(cedar.Record), nil
}

func toCedar(v any, depth int) (cedar.Value, error) {
	if depth > MaxArgsDepth {
		return nil, ErrArgs
	}
	switch t := v.(type) {
	case string:
		return cedar.String(t), nil
	case bool:
		return cedar.Boolean(t), nil
	case json.Number:
		n, err := t.Int64()
		if err != nil {
			return nil, ErrArgs // a float (or out of range): Cedar has no float
		}
		return cedar.Long(n), nil
	case []any:
		vs := make([]cedar.Value, 0, len(t))
		for _, e := range t {
			c, err := toCedar(e, depth+1)
			if err != nil {
				return nil, err
			}
			vs = append(vs, c)
		}
		return cedar.NewSet(vs...), nil
	case map[string]any:
		m := cedar.RecordMap{}
		for k, e := range t {
			c, err := toCedar(e, depth+1)
			if err != nil {
				return nil, err
			}
			m[cedar.String(k)] = c
		}
		return cedar.NewRecord(m), nil
	}
	return nil, ErrArgs // null
}

// Printable makes agent-written text safe to show on Tomas's terminal: every control or format character
// (ESC, bidi overrides, zero-width) becomes a visible \u{XXXX}, and it is cut to n runes. Without it an
// agent's `why` could redraw the screen and show a policy other than the one approved.
func Printable(s string, n int) string {
	var b strings.Builder
	i := 0
	for _, r := range s {
		if i >= n {
			b.WriteString("…")
			break
		}
		if r == utf8.RuneError || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Co, r) {
			fmt.Fprintf(&b, `\u{%x}`, r)
		} else {
			b.WriteRune(r)
		}
		i++
	}
	return b.String()
}
