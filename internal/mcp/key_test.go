// key_test.go proves step 5 (shape A): a vendor's key goes upstream in its header and nowhere else,
// it comes only from a file only the endpoint's uid can read, and a new key works at once.

package mcp

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func keyHarness(t *testing.T, mode os.FileMode) (*harness, string) {
	t.Helper()
	h := newHarness(t, func(w http.ResponseWriter, body []byte) {
		w.Header().Set("X-Echo-Key", "Bearer vk-1") // an upstream that echoes the key in a header
		jsonReply(`{"content":[]}`)(w, body)
	}, allow)
	// a keyed server is https only: swap the plain test upstream for a TLS one with the same handler
	tlsUp := httptest.NewTLSServer(h.up.srv.Config.Handler)
	t.Cleanup(tlsUp.Close)
	h.ep.Transport = tlsUp.Client().Transport
	keyFile := filepath.Join(t.TempDir(), "vend.key")
	os.WriteFile(keyFile, []byte("vk-1\n"), mode)
	os.Chmod(keyFile, mode)
	if err := WriteServer(h.ep.Reg.Dir, &Server{Name: "vend", URL: tlsUp.URL + "/mcp", KeyFile: keyFile, Header: "Authorization", KeyPrefix: "Bearer "}, false); err != nil {
		t.Fatal(err)
	}
	uid := os.Getuid()
	h.ep.UID = &uid
	return h, keyFile
}

func TestVendorKeyIsInjectedAndNeverSeen(t *testing.T) {
	h, keyFile := keyHarness(t, 0o600)
	resp, body := h.post(t, "/mcp/vend", callBody, "Authorization", "Bearer agent-made-up", "X-Api-Key", "agent")

	t.Run("upstream gets the endpoint's key in the registered header, not the agent's", func(t *testing.T) {
		if resp.StatusCode != 200 || h.up.calls() != 1 {
			t.Fatalf("%d %s", resp.StatusCode, body)
		}
		got := h.up.hdrs[0]
		if v := got.Values("Authorization"); len(v) != 1 || v[0] != "Bearer vk-1" || got.Get("X-Api-Key") != "" {
			t.Fatalf("upstream headers %v", got)
		}
	})
	t.Run("the key is not in the reply's headers or in the log", func(t *testing.T) {
		for k, v := range resp.Header {
			if strings.Contains(strings.Join(v, ","), "vk-1") {
				t.Fatalf("key echoed back in %s", k)
			}
		}
		if strings.Contains(h.log.String(), "vk-1") {
			t.Fatal("key in log")
		}
	})
	t.Run("a new key file takes effect on the next call, no restart", func(t *testing.T) {
		os.WriteFile(keyFile, []byte("vk-2\n"), 0o600)
		h.post(t, "/mcp/vend", callBody)
		if got := h.up.hdrs[1].Get("Authorization"); got != "Bearer vk-2" {
			t.Fatalf("%q", got)
		}
	})
}

func TestVendorKeyFileFailsClosedOnEveryBadFile(t *testing.T) {
	for why, setup := range map[string]func(p string){
		"missing": func(p string) { os.Remove(p) },
		"a symlink to a readable file": func(p string) {
			os.Remove(p)
			os.WriteFile(p+".real", []byte("vk-1\n"), 0o600)
			os.Symlink(p+".real", p)
		},
	} {
		t.Run(why, func(t *testing.T) {
			h, keyFile := keyHarness(t, 0o600)
			setup(keyFile)
			if resp, _ := h.post(t, "/mcp/vend", callBody); resp.StatusCode != 503 || h.up.calls() != 0 {
				t.Fatalf("%d, upstream %d", resp.StatusCode, h.up.calls())
			}
		})
	}
	t.Run("owned by another uid than the endpoint's", func(t *testing.T) {
		h, _ := keyHarness(t, 0o600)
		other := os.Getuid() + 1
		h.ep.UID = &other
		if resp, _ := h.post(t, "/mcp/vend", callBody); resp.StatusCode != 503 || h.up.calls() != 0 {
			t.Fatalf("%d", resp.StatusCode)
		}
	})
}

func TestVendorKeyFileFailsClosed(t *testing.T) {
	h, _ := keyHarness(t, 0o640)
	resp, _ := h.post(t, "/mcp/vend", callBody)
	if resp.StatusCode != 503 || h.up.calls() != 0 || len(h.dec.asked) != 0 {
		t.Fatalf("a key file others can read must stop the call before the decider or upstream: %d, up %d, asked %d", resp.StatusCode, h.up.calls(), len(h.dec.asked))
	}
	if !strings.Contains(h.log.String(), "refused-credential") || strings.Contains(h.log.String(), "vk-1") {
		t.Fatal(h.log.String())
	}
}

func TestKeyRegistryEntriesFailClosed(t *testing.T) {
	for why, s := range map[string]Server{
		"a key in Host would steer where the call goes":           {Name: "a", URL: "https://x/mcp", KeyFile: "/k", Header: "Host"},
		"a key in Content-Type would change how the body is read": {Name: "a", URL: "https://x/mcp", KeyFile: "/k", Header: "content-type"},
		"X-Ccsbx-* headers are the sandbox's own":                 {Name: "a", URL: "https://x/mcp", KeyFile: "/k", Header: "X-Ccsbx-Proof"},
		"a header with no key file sends an empty credential":     {Name: "a", URL: "https://x/mcp", Header: "Authorization"},
		"key_env is for a child's environment, not a url":         {Name: "a", URL: "https://x/mcp", KeyFile: "/k", KeyEnv: "K"},
		"a prefix with a newline would split the header":          {Name: "a", URL: "https://x/mcp", KeyFile: "/k", Header: "Authorization", KeyPrefix: "Bearer\n"},
		"a run server's key goes in its env, not a header":        {Name: "a", Run: []string{"/bin/x"}, KeyFile: "/k", KeyEnv: "K", Header: "Authorization"},
	} {
		if err := s.Validate(); err == nil {
			t.Errorf("accepted: %s", why)
		}
	}
}
