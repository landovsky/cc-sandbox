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
// Body rules (the same choices cc-secret-proxy's proxy makes, for the same reasons):
//   - Only JSON string leaves are scanned, and only leaves of 8+ bytes.
//   - Structural fields (type, id, role, model, ...) outside tool input are not scanned.
//   - Image/document base64 ("data" under source/content) is not scanned.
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

// Body redacts a JSON request body. An error means the body is not valid JSON: the caller must not
// forward it (fail closed: what can't be scanned doesn't leave).
func (s *Scanner) Body(body []byte) ([]byte, []Hit, error) {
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
		case key == "data" && (l.ParentKey() == "source" || l.ParentKey() == "content"):
			return nil
		case structural(l.Path):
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

// structural reports fields that are never user content: block types, ids, roles and the model
// name, outside any tool input (copied from cc-secret-proxy's proxy).
func structural(p []jsonspan.PathElem) bool {
	if len(p) == 0 || p[len(p)-1].IsIndex {
		return false
	}
	for _, e := range p {
		if !e.IsIndex && (e.Key == "input" || e.Key == "metadata") {
			return false
		}
	}
	switch p[len(p)-1].Key {
	case "type", "id", "tool_use_id", "media_type", "role", "model", "stop_reason":
		return true
	}
	return false
}
