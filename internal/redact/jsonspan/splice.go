package jsonspan

import (
	"fmt"
	"sort"
	"unicode/utf8"
)

// Edit replaces raw[Start:End] with Repl. Start == End inserts.
type Edit struct {
	Start, End int
	Repl       []byte
}

// Splice applies non-overlapping edits and copies every other byte verbatim.
// Edits may be given in any order; overlapping edits are an error.
func Splice(raw []byte, edits []Edit) ([]byte, error) {
	if len(edits) == 0 {
		out := make([]byte, len(raw))
		copy(out, raw)
		return out, nil
	}
	es := append([]Edit(nil), edits...)
	// By start, then end: an insertion at a token's start goes before the token's rewrite.
	sort.SliceStable(es, func(i, j int) bool {
		if es[i].Start != es[j].Start {
			return es[i].Start < es[j].Start
		}
		return es[i].End < es[j].End
	})
	size := len(raw)
	prev := 0
	for _, e := range es {
		if e.Start < prev || e.End < e.Start || e.End > len(raw) {
			return nil, fmt.Errorf("jsonspan: bad or overlapping edit [%d,%d)", e.Start, e.End)
		}
		prev = e.End
		size += len(e.Repl) - (e.End - e.Start)
	}
	out := make([]byte, 0, size)
	pos := 0
	for _, e := range es {
		out = append(out, raw[pos:e.Start]...)
		out = append(out, e.Repl...)
		pos = e.End
	}
	return append(out, raw[pos:]...), nil
}

const hexDigits = "0123456789abcdef"

// EncodeString returns s as a JSON string token, quotes included. It escapes what
// JSON requires plus U+2028/U+2029, and leaves '<', '>' and '&' alone (no HTML
// escaping), so that a re-encoded token looks like what Claude Code sends.
func EncodeString(s string) []byte {
	out := make([]byte, 0, len(s)+2)
	out = append(out, '"')
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			switch {
			case c == '"' || c == '\\':
				out = append(out, '\\', c)
			case c == '\n':
				out = append(out, '\\', 'n')
			case c == '\r':
				out = append(out, '\\', 'r')
			case c == '\t':
				out = append(out, '\\', 't')
			case c < 0x20:
				out = append(out, '\\', 'u', '0', '0', hexDigits[c>>4], hexDigits[c&0xF])
			default:
				out = append(out, c)
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			out = append(out, `�`...)
		case r == ' ' || r == ' ':
			out = append(out, '\\', 'u', '2', '0', '2', hexDigits[r&0xF])
		default:
			out = append(out, s[i:i+size]...)
		}
		i += size
	}
	return append(out, '"')
}
