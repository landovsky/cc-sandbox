// Cross test FD1 x FD2: the real forwarder (internal/fwd, the fence's ANTHROPIC_BASE_URL
// http://fwd:8080/model) in front of the model door, in front of a fake Anthropic. It exists so the
// wire contract between the two (fwd strips the fence's credentials, signs a proof for aud
// ccsbx-model over the door's RequestURI and the body; the door verifies it, swaps in its own
// credential and redacts) is checked in one place, streaming included.
package model

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/landovsky/cc-sandbox/internal/fwd"
)

func TestFenceModelCallThroughTheRealForwarder(t *testing.T) {
	r := newRig(t)
	tok := r.mint("tomas/hp-ubuntu/sX/g1", "subscription")
	du, _ := url.Parse(r.srv.URL)
	f, err := fwd.New(fwd.Config{Token: tok, Key: r.gen, Doors: map[string]*url.URL{"model": du}, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	fence := httptest.NewServer(f)
	defer fence.Close()
	base := fence.URL + "/model" // what ANTHROPIC_BASE_URL is inside the fence

	post := func(path, body string, hdr map[string]string) (int, string) {
		req, _ := http.NewRequest("POST", base+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp.StatusCode, string(b)
	}

	t.Run("a Claude Code call with a dummy OAuth bearer comes out upstream with the door's setup-token", func(t *testing.T) {
		code, body := post("/v1/messages?beta=true", ccBody, map[string]string{
			"Authorization":  "Bearer fence-dummy", // what CLAUDE_CODE_OAUTH_TOKEN=dummy sends in the fence
			"Anthropic-Beta": "claude-code-20250219",
		})
		if code != 200 {
			t.Fatalf("%d %s\nlog:\n%s", code, body, r.logs.String())
		}
		c := r.last()
		if c.Header.Get("Authorization") != "Bearer "+r.setup || c.URI != "/v1/messages?beta=true" || string(c.Body) != ccBody ||
			c.Header.Get("Anthropic-Beta") != "claude-code-20250219" {
			t.Fatalf("upstream got %s %v", c.URI, c.Header)
		}
		r.noLeak("the fence's response", body)
		if d := r.waitRecord("done", "ok"); d.SID != "sX" {
			t.Fatalf("%+v", d)
		}
	})

	t.Run("a secret the agent pasted is redacted between fwd and Anthropic", func(t *testing.T) {
		pat := fakeSecret("ghp_", 36, 11)
		body := strings.Replace(ccBody, "say hi", "use "+pat, 1)
		if code, _ := post("/v1/messages", body, nil); code != 200 {
			t.Fatal(code)
		}
		if bytes.Contains(r.last().Body, []byte(pat)) {
			t.Fatal("secret reached upstream")
		}
	})

	t.Run("a stream reaches the fence intact through both hops", func(t *testing.T) {
		r.answer = func(w http.ResponseWriter, q *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			for _, ev := range strings.SplitAfter(sseOK, "\n\n") {
				io.WriteString(w, ev)
				w.(http.Flusher).Flush()
			}
		}
		code, got := post("/v1/messages", strings.Replace(ccBody, `"max_tokens":10`, `"max_tokens":10,"stream":true`, 1), nil)
		if code != 200 || got != sseOK {
			t.Fatalf("%d %q", code, got)
		}
	})

	t.Run("a traversal out of the model routes never reaches upstream (fwd refuses it first; the door's own route list is the second wall)", func(t *testing.T) {
		before := r.nCalls()
		req, _ := http.NewRequest("GET", base+"/v1/models/..%2f..%2fv1%2ffiles", nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode < 400 || r.nCalls() != before {
			t.Fatalf("got %d, upstream calls %d -> %d", resp.StatusCode, before, r.nCalls())
		}
	})
}
