// Package jsonspan walks a JSON document and reports every string value with its
// byte offsets in the raw input, so that the proxy can rewrite only the strings that
// hold a secret and copy every other byte verbatim (PROPOSAL §3.2).
//
// It never re-serialises the document. Walk validates strictly (the same grammar as
// encoding/json.Valid) and returns an error on anything else, which the proxy turns
// into a fail-closed rejection.
package jsonspan

import (
	"errors"
	"fmt"
	"strconv"
	"unicode/utf16"
	"unicode/utf8"
)

// MaxDepth bounds nesting so a hostile body cannot exhaust the stack.
const MaxDepth = 512

// PathElem is one step from the root to a value: an object key or an array index.
type PathElem struct {
	Key     string
	Index   int
	IsIndex bool
}

// Leaf is one string value (never an object key).
type Leaf struct {
	Start, End int // raw[Start:End] is the string token, quotes included
	Value      string
	Path       []PathElem // shared with the walker: copy it if you keep it
}

// Key returns the object key the leaf is stored under, or "" for an array element.
func (l *Leaf) Key() string { return keyAt(l.Path, len(l.Path)-1) }

// ParentKey returns the key one level up (skipping array indices), or "".
func (l *Leaf) ParentKey() string {
	n := 0
	for i := len(l.Path) - 1; i >= 0; i-- {
		if l.Path[i].IsIndex {
			continue
		}
		if n == 1 {
			return l.Path[i].Key
		}
		n++
	}
	return ""
}

func keyAt(p []PathElem, i int) string {
	if i < 0 || i >= len(p) || p[i].IsIndex {
		return ""
	}
	return p[i].Key
}

// SyntaxError reports where the document stopped being valid JSON.
type SyntaxError struct {
	Offset int
	Msg    string
}

func (e *SyntaxError) Error() string { return fmt.Sprintf("json: %s at offset %d", e.Msg, e.Offset) }

// ErrStop can be returned from the callback to end the walk early without an error.
var ErrStop = errors.New("stop")

// Walk validates raw and calls fn for each string value in document order.
// An error from fn (other than ErrStop) aborts the walk and is returned.
func Walk(raw []byte, fn func(*Leaf) error) error {
	w := walker{raw: raw, fn: fn}
	w.skipWS()
	err := w.value(0)
	if err == ErrStop {
		return nil
	}
	if err != nil {
		return err
	}
	w.skipWS()
	if w.pos != len(raw) {
		return w.errf("trailing data")
	}
	return nil
}

type walker struct {
	raw  []byte
	pos  int
	path []PathElem
	fn   func(*Leaf) error
	leaf Leaf
	top  *Top
}

// Span is a value's byte range in the raw document.
type Span struct{ Start, End int }

// Top describes the document root when it is an object: where it starts, and where
// each top-level key's value is (the proxy needs `system` and `messages`).
type Top struct {
	IsObject bool
	Open     int // offset of the root '{'
	Keys     map[string]Span
}

// WalkTop is Walk that also reports the root object's layout.
func WalkTop(raw []byte, fn func(*Leaf) error) (*Top, error) {
	t := &Top{Keys: map[string]Span{}}
	w := walker{raw: raw, fn: fn, top: t}
	w.skipWS()
	if w.pos < len(raw) && raw[w.pos] == '{' {
		t.IsObject, t.Open = true, w.pos
	}
	err := w.value(0)
	if err == ErrStop {
		return t, nil
	}
	if err != nil {
		return nil, err
	}
	w.skipWS()
	if w.pos != len(raw) {
		return nil, w.errf("trailing data")
	}
	return t, nil
}

func (w *walker) errf(msg string) error { return &SyntaxError{Offset: w.pos, Msg: msg} }

func (w *walker) skipWS() {
	for w.pos < len(w.raw) {
		switch w.raw[w.pos] {
		case ' ', '\t', '\n', '\r':
			w.pos++
		default:
			return
		}
	}
}

func (w *walker) value(depth int) error {
	if depth > MaxDepth {
		return w.errf("nesting too deep")
	}
	if w.pos >= len(w.raw) {
		return w.errf("unexpected end")
	}
	switch c := w.raw[w.pos]; {
	case c == '{':
		return w.object(depth)
	case c == '[':
		return w.array(depth)
	case c == '"':
		start := w.pos
		s, err := w.str()
		if err != nil {
			return err
		}
		w.leaf = Leaf{Start: start, End: w.pos, Value: s, Path: w.path}
		return w.fn(&w.leaf)
	case c == '-' || (c >= '0' && c <= '9'):
		return w.number()
	default:
		for _, lit := range [...]string{"true", "false", "null"} {
			if len(w.raw)-w.pos >= len(lit) && string(w.raw[w.pos:w.pos+len(lit)]) == lit {
				w.pos += len(lit)
				return nil
			}
		}
		return w.errf("invalid value")
	}
}

func (w *walker) object(depth int) error {
	w.pos++ // {
	w.skipWS()
	if w.pos < len(w.raw) && w.raw[w.pos] == '}' {
		w.pos++
		return nil
	}
	for {
		if w.pos >= len(w.raw) || w.raw[w.pos] != '"' {
			return w.errf("expected object key")
		}
		k, err := w.str()
		if err != nil {
			return err
		}
		w.skipWS()
		if w.pos >= len(w.raw) || w.raw[w.pos] != ':' {
			return w.errf("expected ':'")
		}
		w.pos++
		w.skipWS()
		w.path = append(w.path, PathElem{Key: k})
		vstart := w.pos
		if err := w.value(depth + 1); err != nil {
			return err
		}
		if depth == 0 && w.top != nil {
			w.top.Keys[k] = Span{vstart, w.pos}
		}
		w.path = w.path[:len(w.path)-1]
		w.skipWS()
		if w.pos >= len(w.raw) {
			return w.errf("unexpected end in object")
		}
		switch w.raw[w.pos] {
		case ',':
			w.pos++
			w.skipWS()
		case '}':
			w.pos++
			return nil
		default:
			return w.errf("expected ',' or '}'")
		}
	}
}

func (w *walker) array(depth int) error {
	w.pos++ // [
	w.skipWS()
	if w.pos < len(w.raw) && w.raw[w.pos] == ']' {
		w.pos++
		return nil
	}
	for i := 0; ; i++ {
		w.path = append(w.path, PathElem{Index: i, IsIndex: true})
		if err := w.value(depth + 1); err != nil {
			return err
		}
		w.path = w.path[:len(w.path)-1]
		w.skipWS()
		if w.pos >= len(w.raw) {
			return w.errf("unexpected end in array")
		}
		switch w.raw[w.pos] {
		case ',':
			w.pos++
			w.skipWS()
		case ']':
			w.pos++
			return nil
		default:
			return w.errf("expected ',' or ']'")
		}
	}
}

func (w *walker) number() error {
	r, p := w.raw, w.pos
	if p < len(r) && r[p] == '-' {
		p++
	}
	switch {
	case p < len(r) && r[p] == '0':
		p++
	case p < len(r) && r[p] >= '1' && r[p] <= '9':
		for p < len(r) && r[p] >= '0' && r[p] <= '9' {
			p++
		}
	default:
		w.pos = p
		return w.errf("invalid number")
	}
	if p < len(r) && r[p] == '.' {
		p++
		if p >= len(r) || r[p] < '0' || r[p] > '9' {
			w.pos = p
			return w.errf("invalid number")
		}
		for p < len(r) && r[p] >= '0' && r[p] <= '9' {
			p++
		}
	}
	if p < len(r) && (r[p] == 'e' || r[p] == 'E') {
		p++
		if p < len(r) && (r[p] == '+' || r[p] == '-') {
			p++
		}
		if p >= len(r) || r[p] < '0' || r[p] > '9' {
			w.pos = p
			return w.errf("invalid number")
		}
		for p < len(r) && r[p] >= '0' && r[p] <= '9' {
			p++
		}
	}
	w.pos = p
	return nil
}

// str parses the string token at w.pos and returns its decoded value. Invalid UTF-8
// and lone surrogates decode to U+FFFD, as in encoding/json.
func (w *walker) str() (string, error) {
	r := w.raw
	p := w.pos + 1
	// Fast path: no escapes and plain ASCII/valid UTF-8.
	start := p
	for p < len(r) {
		c := r[p]
		if c == '"' {
			if utf8.Valid(r[start:p]) {
				w.pos = p + 1
				return string(r[start:p]), nil
			}
			break
		}
		if c == '\\' || c < 0x20 {
			break
		}
		p++
	}
	buf := make([]byte, 0, p-start+16)
	p = start
	for {
		if p >= len(r) {
			w.pos = p
			return "", w.errf("unterminated string")
		}
		c := r[p]
		switch {
		case c == '"':
			w.pos = p + 1
			return string(buf), nil
		case c < 0x20:
			w.pos = p
			return "", w.errf("control character in string")
		case c == '\\':
			if p+1 >= len(r) {
				w.pos = p
				return "", w.errf("unterminated escape")
			}
			e := r[p+1]
			p += 2
			switch e {
			case '"', '\\', '/':
				buf = append(buf, e)
			case 'b':
				buf = append(buf, '\b')
			case 'f':
				buf = append(buf, '\f')
			case 'n':
				buf = append(buf, '\n')
			case 'r':
				buf = append(buf, '\r')
			case 't':
				buf = append(buf, '\t')
			case 'u':
				cp, ok := hex4(r, p)
				if !ok {
					w.pos = p
					return "", w.errf("invalid \\u escape")
				}
				p += 4
				ru := rune(cp)
				if utf16.IsSurrogate(ru) {
					ru = utf8.RuneError
					if cp < 0xDC00 && p+6 <= len(r) && r[p] == '\\' && r[p+1] == 'u' {
						if lo, ok := hex4(r, p+2); ok && lo >= 0xDC00 && lo <= 0xDFFF {
							ru = utf16.DecodeRune(rune(cp), rune(lo))
							p += 6
						}
					}
				}
				buf = utf8.AppendRune(buf, ru)
			default:
				w.pos = p - 1
				return "", w.errf("invalid escape")
			}
		case c < utf8.RuneSelf:
			buf = append(buf, c)
			p++
		default:
			ru, size := utf8.DecodeRune(r[p:])
			buf = utf8.AppendRune(buf, ru)
			p += size
		}
	}
}

func hex4(r []byte, p int) (int, bool) {
	if p+4 > len(r) {
		return 0, false
	}
	v, err := strconv.ParseUint(string(r[p:p+4]), 16, 16)
	return int(v), err == nil
}
