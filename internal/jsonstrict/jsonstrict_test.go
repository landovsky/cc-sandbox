// jsonstrict_test.go: each body here is one a lax decoder reads differently from a strict one.

package jsonstrict

import "testing"

func TestAmbiguousObjectsAreRefused(t *testing.T) {
	for why, b := range map[string]string{
		"duplicate at the top":           `{"a":1,"a":2}`,
		"duplicate deep inside an array": `{"a":[{"x":1,"x":2}]}`,
		"case-folded duplicate":          `{"name":"a","NAME":"b"}`,
		"long s folds to s":              `{"sort":1,"ſort":2}`,
		"Kelvin sign folds to k":         `{"kind":1,"Kind":2}`,
		"trailing data":                  `{"a":1}{"a":2}`,
		"not an object":                  `[1]`,
	} {
		if _, err := Object([]byte(b), false); err == nil {
			t.Errorf("accepted: %s", why)
		}
	}
	if _, err := Object([]byte(`{"Method":"x"}`), false, "method"); err == nil {
		t.Error("a wrong-case known member was accepted")
	}
	if _, err := Object([]byte(`{"method":"x","extra":1}`), true, "method"); err == nil {
		t.Error("an unknown member of a closed object was accepted")
	}
	if m, err := Object([]byte(`{"method":"x","p":{"a":[1,{"b":2}]}}`), true, "method", "p"); err != nil || len(m) != 2 {
		t.Fatalf("a clean object: %v %v", m, err)
	}
}

// Review of the strict-parse commit: NoDupKeys is exported and promises "one value".
func TestNoDupKeysWantsExactlyOneValue(t *testing.T) {
	for _, b := range []string{`{"a":1}{"a":1}`, `{} {}`, `[] []`, `"x" "y"`, ``, `   `, `}`} {
		if NoDupKeys([]byte(b)) == nil {
			t.Errorf("%q accepted", b)
		}
	}
	for _, b := range []string{`{}`, `[]`, `1`, `{"a":[{"b":{}},[]]} `} {
		if err := NoDupKeys([]byte(b)); err != nil {
			t.Errorf("%q refused: %v", b, err)
		}
	}
}
