// Package redact replaces secret-shaped strings in a model request body before it leaves for
// Anthropic. It exists so the model door (FD2, `ccsbx model`) can keep the promise "redaction of
// outbound secrets on" without a second process: a fenced agent that read a token into its context
// would otherwise send it upstream on every turn.
//
// The engine is VENDORED from github.com/landovsky/cc-secret-proxy at commit 916e352 (its packages
// are internal/ to that module, and cc-sandbox has no third-party modules, so it can't be imported):
//
//	internal/redact/rules     <- cc-secret-proxy internal/rules    (Gitleaks + tomas packs, AC prefilter)
//	internal/redact/jsonspan  <- cc-secret-proxy internal/jsonspan (byte-exact JSON leaf walk + splice)
//	internal/redact/marker    <- cc-secret-proxy internal/marker   (the replacement text)
//	internal/redact/entropy   <- cc-secret-proxy internal/entropy
//
// Only the import paths were changed. To refresh: copy those four directories again, rerun the
// sed over the import path, `go test ./internal/redact/...`, and bump the commit above.
//
// What it does NOT take from cc-secret-proxy: the known-values index (layer 1). That index is built
// from the owner's secret sources, and the door runs under its own uid precisely so it holds no
// owner secrets. So this is rules only (layer 2): shapes, not values. A secret with no recognisable
// shape passes. Known limitation, recorded in the door's --help.
//
// Body rules (stricter than cc-secret-proxy's proxy: the door is the last stop before the provider):
//   - Every JSON string value of 8+ bytes is scanned, ids and the model name included (a client
//     chooses those too). Object KEYS are scanned as well; a secret-shaped key can't be replaced in
//     place, so Body returns ErrSecretInKey and the door refuses the call.
//   - Only "data" next to "type":"base64" (image/PDF bytes) is skipped. Known limitation: a secret
//     encoded inside base64 image/PDF data is not found. A "data" with any other type (a plain
//     text document source) is scanned like any text.
//   - thinking and signature leaves are scanned but NEVER altered: upstream verifies their
//     signature, so changing them turns the whole call into a 400. They are reported as hits with
//     Altered=false so the log says a secret went out there.
//   - Every other leaf with a finding is replaced in place; all other bytes stay identical, so
//     prompt caching still matches on unchanged prefixes.
package redact

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"github.com/landovsky/cc-sandbox/internal/redact/jsonspan"
	"github.com/landovsky/cc-sandbox/internal/redact/marker"
	"github.com/landovsky/cc-sandbox/internal/redact/rules"
)

// Hit is one finding, described without its value.
type Hit struct {
	Rule    string `json:"rule"`
	Altered bool   `json:"altered"` // false: found in a signed leaf (thinking/signature) and sent as is
}

// Scanner is safe for concurrent use.
type Scanner struct {
	eng *rules.Engine
	key []byte // HMAC key for marker ids; per process, so an id can't be turned back into a guess
}

// New compiles the embedded packs and draws a fresh marker-id key.
func New() (*Scanner, error) {
	eng, err := rules.Default()
	if err != nil {
		return nil, err
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	return &Scanner{eng: eng, key: k}, nil
}

// Rules is how many rules are compiled (for the start-up line).
func (s *Scanner) Rules() int { return s.eng.Len() }

func (s *Scanner) id(v string) string {
	m := hmac.New(sha256.New, s.key)
	m.Write([]byte("id\x00"))
	m.Write([]byte(v))
	return hex.EncodeToString(m.Sum(nil)[:4])
}

// Text returns text with every rule finding replaced by its marker, and the rule ids found.
func (s *Scanner) Text(text string) (string, []string) {
	ms := s.eng.Find(text)
	if len(ms) == 0 {
		return text, nil
	}
	var marks [][]int
	if strings.Contains(text, marker.Prefix) {
		marks = marker.Re.FindAllStringIndex(text, -1)
	}
	var b strings.Builder
	var ids []string
	pos := 0
	for _, m := range ms {
		inside := false
		for _, mk := range marks { // markers are facts, never re-matched
			if m.Start < mk[1] && m.End > mk[0] {
				inside = true
				break
			}
		}
		if inside {
			continue
		}
		val := text[m.Start:m.End]
		b.WriteString(text[pos:m.Start])
		b.WriteString(marker.Format(marker.Info{Kind: marker.Rule, Name: m.Rule.Description, Password: m.Rule.IsPassword(), ID: s.id(val)}, val))
		pos = m.End
		ids = append(ids, m.Rule.ID)
	}
	if ids == nil {
		return text, nil
	}
	b.WriteString(text[pos:])
	return b.String(), ids
}

// ErrSecretInKey: a JSON object key looks like a secret. Keys can't be redacted in place, so the
// caller refuses the call.
var ErrSecretInKey = errors.New("a secret-shaped JSON object key")

// pathKey names a leaf's parent object, for matching a "data" leaf to its sibling "type".
func pathKey(p []jsonspan.PathElem) string {
	var b strings.Builder
	for _, e := range p {
		if e.IsIndex {
			b.WriteString("[" + strconv.Itoa(e.Index) + "]")
		} else {
			b.WriteString("." + strconv.Quote(e.Key))
		}
	}
	return b.String()
}

// Body redacts a JSON request body. An error means the body must not be forwarded: it is not valid
// JSON (what can't be scanned doesn't leave), or ErrSecretInKey.
func (s *Scanner) Body(body []byte) ([]byte, []Hit, error) {
	// Pass 1: which objects are base64 sources (their "data" is binary, not text).
	b64 := map[string]bool{}
	if _, err := jsonspan.WalkTop(body, func(l *jsonspan.Leaf) error {
		if l.Key() == "type" && l.Value == "base64" {
			b64[pathKey(l.Path[:len(l.Path)-1])] = true
		}
		return nil
	}); err != nil {
		return nil, nil, err
	}
	if err := s.keys(body); err != nil {
		return nil, nil, err
	}
	var edits []jsonspan.Edit
	var hits []Hit
	_, err := jsonspan.WalkTop(body, func(l *jsonspan.Leaf) error {
		if len(l.Value) < 8 {
			return nil
		}
		signed := false
		switch key := l.Key(); {
		case key == "signature":
			signed = true
		case key == "thinking" && len(l.Path) >= 2:
			signed = true
		case key == "data" && b64[pathKey(l.Path[:len(l.Path)-1])]:
			return nil
		}
		nv, ids := s.Text(l.Value)
		for _, id := range ids {
			hits = append(hits, Hit{Rule: id, Altered: !signed})
		}
		if len(ids) > 0 && !signed {
			edits = append(edits, jsonspan.Edit{Start: l.Start, End: l.End, Repl: jsonspan.EncodeString(nv)})
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	if len(edits) == 0 {
		return body, hits, nil
	}
	out, err := jsonspan.Splice(body, edits)
	return out, hits, err
}

// keys scans every object key (the leaf walk sees values only).
func (s *Scanner) keys(body []byte) error {
	var v any
	if err := json.Unmarshal(body, &v); err != nil {
		return err
	}
	var walk func(any) error
	walk = func(v any) error {
		switch t := v.(type) {
		case map[string]any:
			for k, c := range t {
				if len(k) >= 8 {
					if _, ids := s.Text(k); len(ids) > 0 {
						return ErrSecretInKey
					}
				}
				if err := walk(c); err != nil {
					return err
				}
			}
		case []any:
			for _, c := range t {
				if err := walk(c); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return walk(v)
}
