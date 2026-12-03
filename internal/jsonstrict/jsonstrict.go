// Package jsonstrict reads a JSON object the way no other parser can read differently: exact keys,
// no duplicate key at any depth (compared by Unicode case-fold, as Go's encoding/json matches struct
// fields), and optionally no member outside a known list. It exists because a checker and a server
// that read one message two ways is how a policy gets bypassed: {"app":"a","app":"b"} judged on one
// value and run on the other, or {"Name":...} that a case-insensitive decoder takes for "name".
// internal/mcpserve uses it for every request; internal/mcp (the endpoint) has the same rules (E2).
package jsonstrict

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"
)

// Fold maps a key to one representative of its Unicode simple-fold class ("Name", "NAME", "name";
// "s"/"ſ"; "k"/the Kelvin sign compare equal).
func Fold(k string) string {
	var b strings.Builder
	for _, r := range k {
		m := r
		for x := unicode.SimpleFold(r); x != r; x = unicode.SimpleFold(x) {
			if x < m {
				m = x
			}
		}
		b.WriteRune(m)
	}
	return b.String()
}

// NoDupKeys refuses a duplicate (case-folded) key in any object at any depth, and trailing data.
// Errors never quote a key: keys can be data.
func NoDupKeys(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	type frame struct {
		obj, expKey bool
		keys        map[string]bool
	}
	var st []*frame
	seen := false // a complete top-level value has been read
	for {
		if seen && len(st) == 0 {
			if _, err := dec.Token(); errors.Is(err, io.EOF) {
				return nil
			}
			return errors.New("trailing data")
		}
		t, err := dec.Token()
		if err != nil {
			return errors.New("not one JSON value")
		}
		var top *frame
		if len(st) > 0 {
			top = st[len(st)-1]
		}
		if top != nil && top.obj && top.expKey {
			if d, ok := t.(json.Delim); ok && d == '}' {
				st = st[:len(st)-1]
				seen = seen || len(st) == 0
				continue
			}
			k := Fold(t.(string))
			if top.keys[k] {
				return errors.New("duplicate key")
			}
			top.keys[k], top.expKey = true, false
			continue
		}
		switch d, _ := t.(json.Delim); d {
		case '{':
			if top != nil && top.obj {
				top.expKey = true
			}
			st = append(st, &frame{obj: true, expKey: true, keys: map[string]bool{}})
		case '[':
			if top != nil && top.obj {
				top.expKey = true
			}
			st = append(st, &frame{})
		case ']':
			st = st[:len(st)-1]
		default:
			if top != nil && top.obj {
				top.expKey = true
			}
		}
		seen = seen || len(st) == 0
	}
}

// Object decodes one JSON object into exact-key raw members. Duplicates are refused at any depth. A
// key that folds to one of known but is spelled differently is refused. With closed, a key not in
// known is refused too.
func Object(b []byte, closed bool, known ...string) (map[string]json.RawMessage, error) {
	if err := NoDupKeys(b); err != nil {
		return nil, err
	}
	kf := map[string]string{}
	for _, k := range known {
		kf[Fold(k)] = k
	}
	var out map[string]json.RawMessage
	if err := json.Unmarshal(b, &out); err != nil || out == nil {
		return nil, errors.New("not a JSON object")
	}
	for k := range out {
		want, ok := kf[Fold(k)]
		if ok && want != k {
			return nil, fmt.Errorf("a member is not spelled %q", want)
		}
		if !ok && closed {
			return nil, errors.New("unknown member")
		}
	}
	return out, nil
}
