// wrap_test.go runs this server the way hp will: as the stdio child of the real `ccsbx mcp wrap`
// bridge (internal/mcp.Bridge), with the token only in $KUBE_TOKEN and the environment the wrapper
// builds (PATH, HOME, LANG, the key). Why: the bridge renumbers ids, replays the handshake and drops
// notifications; a server that works on its own stdin but not behind the bridge would fail on hp only.
package k8sops

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/landovsky/cc-sandbox/internal/mcp"
)

// TestMain turns the test binary into the server when the bridge starts it as a child.
func TestMain(m *testing.M) {
	if os.Getenv("K8SOPS_TEST_CHILD") == "1" {
		os.Exit(Main(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, "test"))
	}
	os.Exit(m.Run())
}

func TestServesBehindTheRealWrapBridge(t *testing.T) {
	f := newFakeAPI(t)
	apps := filepath.Join(t.TempDir(), "apps.json")
	os.WriteFile(apps, []byte(`{"apps":{"pharmacy":{"namespace":"pharmacy","deployments":["pharmacy-web"]}}}`), 0o644)
	exe, _ := os.Executable()
	b := &mcp.Bridge{
		Cmd:         []string{exe, "serve", "--api-server", f.srv.URL, "--ca-file", f.caFile, "--apps", apps},
		Env:         []string{"PATH=/usr/bin:/bin", "HOME=" + t.TempDir(), "LANG=C.UTF-8", "KUBE_TOKEN=" + token, "K8SOPS_TEST_CHILD=1"},
		CallTimeout: 10 * time.Second, Stderr: io.Discard,
	}
	ctx, cancel := context.WithCancel(context.Background())
	go b.Run(ctx)
	srv := httptest.NewServer(b)
	t.Cleanup(func() { srv.Close(); cancel() })
	post := func(body string) string {
		resp, err := http.Post(srv.URL+"/mcp", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		return string(out)
	}
	if got := post(`{"jsonrpc":"2.0","id":"a","method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`); !strings.Contains(got, "ccsbx-k8s-ops") {
		t.Fatalf("initialize: %s", got)
	}
	if got := post(`{"jsonrpc":"2.0","id":7,"method":"tools/list"}`); !strings.Contains(got, `"rollout_restart"`) || !strings.Contains(got, `"id":7`) {
		t.Fatalf("tools/list: %s", got)
	}
	got := post(`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"get_pods","arguments":{"app":"pharmacy"}}}`)
	if !strings.Contains(got, `pharmacy-web-0`) || !strings.Contains(got, `"isError":false`) || !strings.Contains(got, `"id":8`) {
		t.Fatalf("get_pods: %s", got)
	}
	for _, r := range f.requests() {
		if r.Auth != "Bearer "+token {
			t.Fatalf("the token from $KUBE_TOKEN did not reach the API: %+v", r)
		}
	}
}
