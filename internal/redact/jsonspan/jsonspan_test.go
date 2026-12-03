package jsonspan

import (
	"bytes"
	"encoding/json"
	"math/rand"
	"reflect"
	"strings"
	"testing"
	"testing/quick"
)

// randValue builds a random JSON-able value with awkward strings: escapes, unicode,
// control characters, U+2028, things that look like markers.
func randValue(r *rand.Rand, depth int) any {
	k := r.Intn(7)
	if depth > 4 {
		k = 3 + r.Intn(4)
	}
	switch k {
	case 0, 1:
		m := map[string]any{}
		for i := 0; i < r.Intn(5); i++ {
			m[randString(r)] = randValue(r, depth+1)
		}
		return m
	case 2:
		a := []any{}
		for i := 0; i < r.Intn(5); i++ {
			a = append(a, randValue(r, depth+1))
		}
		return a
	case 3, 4:
		return randString(r)
	case 5:
		return r.NormFloat64() * 1e6
	default:
		return []any{true, false, nil}[r.Intn(3)]
	}
}

var pieces = []string{"a", "Z", "0", " ", "\"", "\\", "/", "\n", "\t", "\x01", "é", "日本", " ", "😀", "<&>", "[REDACTED: x]", "sk-ant-"}

func randString(r *rand.Rand) string {
	var b strings.Builder
	for i := 0; i < r.Intn(12); i++ {
		b.WriteString(pieces[r.Intn(len(pieces))])
	}
	return b.String()
}

// marshalMessy re-indents randomly so offsets are tested against whitespace too.
func marshalMessy(r *rand.Rand, v any) []byte {
	b, _ := json.Marshal(v)
	if r.Intn(2) == 0 {
		var out bytes.Buffer
		_ = json.Indent(&out, b, " ", strings.Repeat(" ", r.Intn(3)))
		return out.Bytes()
	}
	return b
}

func TestLeavesMatchWhatEncodingJSONDecodes(t *testing.T) {
	t.Run("every leaf's decoded value and path agree with encoding/json, so the scanner sees what the API sees", func(t *testing.T) {
		r := rand.New(rand.NewSource(1))
		for i := 0; i < 3000; i++ {
			v := randValue(r, 0)
			raw := marshalMessy(r, v)
			var want any
			if err := json.Unmarshal(raw, &want); err != nil {
				t.Fatal(err)
			}
			err := Walk(raw, func(l *Leaf) error {
				got := lookup(want, l.Path)
				if got != l.Value {
					t.Fatalf("path %v: walker %q, encoding/json %q", l.Path, l.Value, got)
				}
				var tok string
				if err := json.Unmarshal(raw[l.Start:l.End], &tok); err != nil || tok != l.Value {
					t.Fatalf("raw span %q does not decode to the leaf value", raw[l.Start:l.End])
				}
				return nil
			})
			if err != nil {
				t.Fatalf("walk %s: %v", raw, err)
			}
		}
	})
}

func lookup(v any, p []PathElem) any {
	for _, e := range p {
		if e.IsIndex {
			v = v.([]any)[e.Index]
		} else {
			v = v.(map[string]any)[e.Key]
		}
	}
	return v
}

func TestSpliceKeepsUntouchedBytesIdentical(t *testing.T) {
	t.Run("no findings means output equals input byte for byte, so thinking signatures and prompt caches survive", func(t *testing.T) {
		f := func(seed int64) bool {
			r := rand.New(rand.NewSource(seed))
			raw := marshalMessy(r, randValue(r, 0))
			out, err := Splice(raw, nil)
			return err == nil && bytes.Equal(out, raw)
		}
		if err := quick.Check(f, &quick.Config{MaxCount: 2000}); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("rewriting a subset of strings changes exactly those values and nothing else", func(t *testing.T) {
		r := rand.New(rand.NewSource(2))
		for i := 0; i < 2000; i++ {
			raw := marshalMessy(r, randValue(r, 0))
			var want any
			_ = json.Unmarshal(raw, &want)
			var edits []Edit
			_ = Walk(raw, func(l *Leaf) error {
				if r.Intn(2) == 0 {
					nv := "[REDACTED: " + l.Value + "] \"\\"
					edits = append(edits, Edit{l.Start, l.End, EncodeString(nv)})
					want = set(want, append([]PathElem(nil), l.Path...), nv)
				}
				return nil
			})
			out, err := Splice(raw, edits)
			if err != nil {
				t.Fatal(err)
			}
			var got any
			if err := json.Unmarshal(out, &got); err != nil {
				t.Fatalf("spliced output is not JSON: %v\n%s", err, out)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("spliced document differs from the expected edit\n got %#v\nwant %#v", got, want)
			}
		}
	})

	t.Run("overlapping edits are refused rather than producing corrupt JSON", func(t *testing.T) {
		if _, err := Splice([]byte(`"abcdef"`), []Edit{{0, 4, nil}, {3, 6, nil}}); err == nil {
			t.Fatal("expected an error")
		}
	})
}

func set(v any, p []PathElem, nv string) any {
	if len(p) == 0 {
		return nv
	}
	e := p[0]
	if e.IsIndex {
		a := v.([]any)
		a[e.Index] = set(a[e.Index], p[1:], nv)
		return a
	}
	m := v.(map[string]any)
	m[e.Key] = set(m[e.Key], p[1:], nv)
	return m
}

func TestEncodeStringRoundTrips(t *testing.T) {
	t.Run("a re-encoded string decodes back to itself, including lone surrogates and invalid UTF-8 as U+FFFD", func(t *testing.T) {
		f := func(s string) bool {
			var back string
			if err := json.Unmarshal(EncodeString(s), &back); err != nil {
				return false
			}
			want := strings.ToValidUTF8(s, "�")
			return back == want || back == strings.Map(func(r rune) rune { return r }, s)
		}
		if err := quick.Check(f, &quick.Config{MaxCount: 5000}); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("no HTML escaping, so redacted tokens look like Claude Code's own encoding", func(t *testing.T) {
		if got := string(EncodeString("<a&b>")); got != `"<a&b>"` {
			t.Fatalf("got %s", got)
		}
	})
}

func TestStrictValidation(t *testing.T) {
	bad := []string{``, `{`, `{"a":}`, `[1,]`, `{"a":1,}`, `01`, `1.`, `"\x"`, "\"a\x01\"", `"abc`, `nul`, `{} {}`, `{"a" 1}`, `[1 2]`, `-`, `1e`, `"\u12"`}
	t.Run("anything encoding/json rejects is rejected, so the proxy fails closed instead of guessing", func(t *testing.T) {
		for _, b := range bad {
			if err := Walk([]byte(b), func(*Leaf) error { return nil }); err == nil {
				t.Errorf("accepted invalid JSON %q", b)
			}
		}
	})
	t.Run("nesting is bounded so a hostile body cannot exhaust the stack", func(t *testing.T) {
		deep := strings.Repeat("[", MaxDepth+2) + strings.Repeat("]", MaxDepth+2)
		if err := Walk([]byte(deep), func(*Leaf) error { return nil }); err == nil {
			t.Fatal("accepted over-deep nesting")
		}
	})
}

func TestKeyHelpers(t *testing.T) {
	raw := []byte(`{"messages":[{"content":[{"type":"image","source":{"data":"QUJD"}}]}]}`)
	var key, parent string
	_ = Walk(raw, func(l *Leaf) error {
		if l.Value == "QUJD" {
			key, parent = l.Key(), l.ParentKey()
		}
		return nil
	})
	t.Run("the scanner can tell image base64 (source.data) from text by its keys", func(t *testing.T) {
		if key != "data" || parent != "source" {
			t.Fatalf("key=%q parent=%q", key, parent)
		}
	})
}

func FuzzWalkAgreesWithValid(f *testing.F) {
	for _, s := range []string{`{"a":"b"}`, `[1,"é",{"x":null}]`, `"😀"`, `{"a":"\ud800"}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		err := Walk(b, func(l *Leaf) error {
			var s string
			if e := json.Unmarshal(b[l.Start:l.End], &s); e != nil || s != l.Value {
				t.Fatalf("leaf %q decodes to %q, walker says %q", b[l.Start:l.End], s, l.Value)
			}
			return nil
		})
		if (err == nil) != json.Valid(b) {
			t.Fatalf("Walk err=%v but json.Valid=%v for %q", err, json.Valid(b), b)
		}
	})
}
