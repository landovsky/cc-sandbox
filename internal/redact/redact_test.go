// Tests for the redaction façade the model door uses. They guard the choices that keep a redacted
// call valid upstream (signed blocks untouched, JSON still JSON, markers never re-matched) and that
// whole-history scans stay cheap, because Claude Code resends the conversation on every turn.

package redact

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func fake(prefix string, n int, seed uint32) string {
	const al = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	b, x := []byte(prefix), seed+7
	for i := 0; i < n; i++ {
		x = x*1103515245 + 12345
		b = append(b, al[(x>>16)%uint32(len(al))])
	}
	return string(b)
}

func TestBody(t *testing.T) {
	s, err := New()
	if err != nil {
		t.Fatal(err)
	}
	pat := fake("ghp_", 36, 1)
	t.Run("a second pass over an already redacted body changes nothing, so turn N+1 resends turn N's bytes and the cache matches", func(t *testing.T) {
		body := []byte(`{"messages":[{"role":"user","content":"tok ` + pat + `"}]}`)
		once, hits, err := s.Body(body)
		if err != nil || len(hits) != 1 || strings.Contains(string(once), pat) || !json.Valid(once) {
			t.Fatalf("%v %v %s", err, hits, once)
		}
		twice, hits2, _ := s.Body(once)
		if string(twice) != string(once) || len(hits2) != 0 {
			t.Fatalf("marker re-matched: %s", twice)
		}
	})
	t.Run("the same secret gets the same marker id in one process, so two turns redact it identically", func(t *testing.T) {
		a, _ := s.Text("x " + pat)
		b, _ := s.Text("y " + pat)
		if a[2:] != b[2:] {
			t.Fatalf("%q vs %q", a, b)
		}
	})
	t.Run("image base64 is not scanned: it is large, and a match in it is noise that would corrupt the image", func(t *testing.T) {
		body := []byte(`{"messages":[{"role":"user","content":[{"type":"image","source":{"type":"base64","media_type":"image/png","data":"` + pat + `"}}]}]}`)
		out, hits, _ := s.Body(body)
		if string(out) != string(body) || len(hits) != 0 {
			t.Fatal("image data touched")
		}
	})
	t.Run("not JSON is an error, so the door refuses rather than forward what it couldn't read", func(t *testing.T) {
		if _, _, err := s.Body([]byte(`{"a":`)); err == nil {
			t.Fatal("no error")
		}
	})
}

func TestAWholeConversationScanIsCheap(t *testing.T) {
	s, _ := New()
	var b strings.Builder
	b.WriteString(`{"model":"m","messages":[`)
	for i := 0; i < 400; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		txt := strings.Repeat("some ordinary source code line with words, numbers 12345 and paths /usr/lib/x. ", 60)
		b.WriteString(`{"role":"user","content":[{"type":"text","text":"` + txt + `"}]}`)
	}
	b.WriteString(`]}`)
	body := []byte(b.String())
	start := time.Now()
	if _, _, err := s.Body(body); err != nil {
		t.Fatal(err)
	}
	d := time.Since(start)
	t.Logf("%d KB scanned in %v", len(body)>>10, d)
	if d > 5*time.Second {
		t.Fatalf("a %d KB conversation took %v; every turn would pay this", len(body)>>10, d)
	}
}
