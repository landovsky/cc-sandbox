// grants_test.go proves step 9 (`ccsbx mcp grants`): the fragment points unfenced agents at the endpoint
// in the fence's own shapes, and the plan tells Tomas exactly what a move would replace, keep and delete,
// without writing anything or printing a secret.

package mcp

import (
	"bytes"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const canary = "SECRET-CANARY-7f3a"

// grantsReg registers the three OAuth servers, one keyed server and one wrapped server, as on hp after
// the step 6 logins.
func grantsReg(t *testing.T) Registry {
	t.Helper()
	dir := t.TempDir()
	for _, s := range []*Server{
		{Name: "magnific", URL: "https://mcp.magnific.com", OAuth: true},
		{Name: "gtm", URL: "https://gtm.example.com/mcp", OAuth: true},
		{Name: "whimsical", URL: "https://mcp.whimsical.com/mcp", OAuth: true},
		{Name: "vend", URL: "https://vend.example.com/mcp?workspace=A", KeyFile: "/etc/ccsbx/mcp/vend.key", Header: "Authorization"},
		{Name: "k8s-ops", Run: []string{"/usr/local/bin/ccsbx-k8s-ops"}},
	} {
		if err := WriteServer(dir, s, false); err != nil {
			t.Fatal(err)
		}
	}
	return Registry{Dir: dir}
}

func runGrants(t *testing.T, args ...string) (string, string, int) {
	t.Helper()
	var o, e bytes.Buffer
	rc := grants(args, &o, &e)
	return o.String(), e.String(), rc
}

func TestFragmentPointsUnfencedAgentsAtTheEndpoint(t *testing.T) {
	reg := grantsReg(t)
	out, _, rc := runGrants(t, "--registry", reg.Dir)
	if rc != 0 {
		t.Fatalf("rc %d", rc)
	}
	var f struct {
		MCPServers map[string]map[string]string `json:"mcpServers"`
		Allowed    []map[string]string          `json:"allowedMcpServers"`
	}
	if err := json.Unmarshal([]byte(out), &f); err != nil {
		t.Fatal(err)
	}

	t.Run("each registered server is an http server at the loopback endpoint, in the fence's shape", func(t *testing.T) {
		got := f.MCPServers["magnific"]
		if got["type"] != "http" || got["url"] != "http://127.0.0.1:8094/mcp/magnific" || len(got) != 2 {
			t.Fatalf("magnific = %v", got)
		}
		if len(f.MCPServers) != 5 {
			t.Fatalf("servers %v", f.MCPServers)
		}
	})
	t.Run("the url is the route the endpoint serves, so the agent's tool names do not change", func(t *testing.T) {
		h := newHarness(t, jsonReply(`{"tools":[]}`), allow)
		u, _ := url.Parse(f.MCPServers["k8s-ops"]["url"])
		resp, _ := h.post(t, u.Path, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
		if resp.StatusCode != 200 {
			t.Fatalf("path %s: status %d", u.Path, resp.StatusCode)
		}
	})
	t.Run("allowedMcpServers lists exactly the granted servers, sorted, so nothing else loads", func(t *testing.T) {
		var names []string
		for _, a := range f.Allowed {
			names = append(names, a["serverName"])
		}
		if strings.Join(names, ",") != "gtm,k8s-ops,magnific,vend,whimsical" {
			t.Fatalf("allowed %v", names)
		}
	})
	t.Run("a staying server is allowlisted by --also-allow, else the new allowlist would silently block it", func(t *testing.T) {
		out, _, _ := runGrants(t, "--registry", reg.Dir, "--only", "gtm", "--also-allow", "graphiti,gtm")
		if !strings.Contains(out, `"serverName": "graphiti"`) || strings.Count(out, `"serverName": "gtm"`) != 1 {
			t.Fatal(out)
		}
		if strings.Contains(out, "magnific") {
			t.Fatal("--only ignored")
		}
	})
}

func TestBrokenRegistryEntryIsNamedNotSilentlyDropped(t *testing.T) {
	reg := grantsReg(t)
	os.WriteFile(filepath.Join(reg.Dir, "broken.json"), []byte(`{"name":"broken","bogus":1}`), 0o644)
	out, errs, rc := runGrants(t, "--registry", reg.Dir)
	if rc != 1 || !strings.Contains(errs, "broken left out") || strings.Contains(out, "broken") {
		t.Fatalf("rc %d err %q", rc, errs)
	}
	if _, errs, rc := runGrants(t, "--registry", reg.Dir, "--only", "nope"); rc != 1 || !strings.Contains(errs, "nope left out: not registered") {
		t.Fatalf("rc %d err %q", rc, errs)
	}
}

func TestEndpointMustBeLoopback(t *testing.T) {
	if _, _, rc := runGrants(t, "--registry", grantsReg(t).Dir, "--endpoint", "10.0.0.5:8094"); rc != 2 {
		t.Fatalf("a non-loopback endpoint would hand agents an address with no hp-host guard: rc %d", rc)
	}
}

// claudeJSON is hp's ~/.claude.json as the plan doc §1 found it, with credentials in it.
const claudeJSON = `{
  "numStartups": 1,
  "projects": {
    "/home/tomas/git/pharmacy": {"mcpServers": {
      "magnific": {"type": "http", "url": "https://mcp.magnific.com/"},
      "gtm": {"type": "http", "url": "https://gtm.example.com/mcp"},
      "vend": {"type": "http", "url": "https://vend.example.com/mcp?workspace=A", "headers": {"Authorization": "Bearer ` + canary + `"}}
    }},
    "/home/tomas/git/hriste": {"mcpServers": {
      "whimsical": {"type": "http", "url": "https://mcp.whimsical.com/mcp?key=` + canary + `"},
      "dub-local": {"type": "stdio", "command": "/usr/bin/npx", "args": ["dub-mcp"], "env": {"DUB_API_KEY": "` + canary + `"}}
    }},
    "/home/tomas/.dotfiles": {"mcpServers": {"whimsical": {"type": "http", "url": "https://mcp.whimsical.com/mcp"}}},
    "/home/tomas/git/acctb": {"mcpServers": {
      "whimsical": {"type": "http", "url": "https://mcp.whimsical.com/mcp", "headers": {"Authorization": "Bearer ` + canary + `"}},
      "vend": {"type": "http", "url": "https://vend.example.com/mcp?workspace=B"},
      "gtm": {"type": "sse", "url": "https://gtm.example.com/secretpath-` + canary + `/sse"}}},
    "/home/tomas/git/agentic-memory-benchmarking": {"mcpServers": {"graphiti": {"type": "http", "url": "http://localhost:8000/mcp"}}},
    "/home/tomas/git/other": {"mcpServers": {"gtm": {"type": "http", "url": "https://elsewhere.example.org/mcp"}, "k8s-ops": {"type": "stdio", "command": "/home/tomas/bin/mine"}}},
    "/home/tomas/git/empty": {}
  }
}`

const credsJSON = `{"claudeAiOauth": {"accessToken": "` + canary + `"},
 "mcpOAuth": {"magnific|ab12": {"accessToken": "` + canary + `"}, "gtm|cd34": {"accessToken": "` + canary + `"},
   "whimsical|ef56": {"accessToken": "` + canary + `"}, "graphiti|99": {"accessToken": "` + canary + `"}}}`

func planFixture(t *testing.T) (reg Registry, cj, cr string) {
	t.Helper()
	d := t.TempDir()
	cj, cr = filepath.Join(d, "claude.json"), filepath.Join(d, "creds.json")
	os.WriteFile(cj, []byte(claudeJSON), 0o600)
	os.WriteFile(cr, []byte(credsJSON), 0o600)
	return grantsReg(t), cj, cr
}

func TestPlanSaysWhatMovesWhatStaysAndWhatGoes(t *testing.T) {
	reg, cj, cr := planFixture(t)
	before, _ := os.ReadFile(cj)
	out, errs, rc := runGrants(t, "--registry", reg.Dir, "--plan", "--claude-json", cj, "--credentials", cr)
	if rc != 0 {
		t.Fatalf("rc %d %s", rc, errs)
	}

	t.Run("the plan never prints a header, env, query or token value, so its output is safe to paste", func(t *testing.T) {
		if strings.Contains(out, canary) || strings.Contains(out, "dub-mcp") {
			t.Fatal("a secret leaked into the plan:\n" + out)
		}
	})
	t.Run("an entry with the same name and URL is replaced, and its header, query and OAuth login are listed for deletion", func(t *testing.T) {
		for _, w := range []string{"REPLACED magnific", "would delete: header Authorization", "would delete: a query string or userinfo", "REPLACED vend",
			"would delete: magnific|ab12", "kept: whimsical|ef56"} {
			if !strings.Contains(out, w) {
				t.Errorf("missing %q in\n%s", w, out)
			}
		}
	})
	t.Run("a trailing slash or default port does not make the same server look different", func(t *testing.T) {
		if !strings.Contains(out, "REPLACED magnific") {
			t.Fatal(out)
		}
	})
	t.Run("an entry the endpoint has no server for stays, so no working config is lost", func(t *testing.T) {
		if !strings.Contains(out, "STAYS    graphiti") || !strings.Contains(out, "STAYS    dub-local") || !strings.Contains(out, "no endpoint equivalent") {
			t.Fatal(out)
		}
	})
	t.Run("the same name at a different URL stays: it is another server, deleting it would lose a working config", func(t *testing.T) {
		if !strings.Contains(out, "STAYS    gtm") || !strings.Contains(out, "not the same server") {
			t.Fatal(out)
		}
	})
	t.Run("a hand-run stdio entry named like an endpoint server stays for the owner to compare", func(t *testing.T) {
		if !strings.Contains(out, "STAYS    k8s-ops") || !strings.Contains(out, "runs its own command") {
			t.Fatal(out)
		}
	})
	t.Run("a login whose name a staying entry shares is kept, not deleted from under it", func(t *testing.T) {
		if !strings.Contains(out, "kept: gtm|cd34") || strings.Contains(out, "would delete: gtm|cd34") {
			t.Fatal(out)
		}
	})
	t.Run("a query that differs, an sse transport, or an account of its own (headers) never counts as the same server", func(t *testing.T) {
		for _, w := range []string{"STAYS    vend", "(host, path or query differ)", "transport is sse", "different (OAuth) identity"} {
			if !strings.Contains(out, w) {
				t.Errorf("missing %q", w)
			}
		}
	})
	t.Run("a URL path is never printed: vendors put keys in it", func(t *testing.T) {
		if strings.Contains(out, "secretpath") || strings.Contains(out, "/mcp/") && strings.Contains(out, "workspace") {
			t.Fatal(out)
		}
	})
	t.Run("an OAuth login for a server nothing replaces is not touched", func(t *testing.T) {
		if strings.Contains(out, "graphiti|99") {
			t.Fatal(out)
		}
	})
	t.Run("the staying names are listed for --also-allow", func(t *testing.T) {
		if !strings.Contains(out, "--also-allow dub-local,graphiti,gtm,k8s-ops") {
			t.Fatal(out)
		}
	})
	t.Run("the plan writes nothing", func(t *testing.T) {
		after, _ := os.ReadFile(cj)
		if !bytes.Equal(before, after) {
			t.Fatal("claude.json changed")
		}
	})
}

func TestEmittedJQDeletesExactlyTheReplacedEntries(t *testing.T) {
	reg, cj, cr := planFixture(t)
	out, _, rc := runGrants(t, "--registry", reg.Dir, "--emit-jq", "claude", "--claude-json", cj, "--credentials", cr)
	if rc != 0 {
		t.Fatal(rc)
	}
	for _, w := range []string{`.projects["/home/tomas/git/pharmacy"].mcpServers["magnific"]`,
		`.projects["/home/tomas/git/pharmacy"].mcpServers["vend"]`, `.projects["/home/tomas/.dotfiles"].mcpServers["whimsical"]`} {
		if !strings.Contains(out, w) {
			t.Errorf("missing %s in\n%s", w, out)
		}
	}
	for _, no := range []string{"graphiti", "dub-local", `git/other`, "k8s-ops", `git/acctb`, `git/hriste`} {
		if strings.Contains(out, no) {
			t.Errorf("the program would delete a staying entry (%s):\n%s", no, out)
		}
	}
	c, _, _ := runGrants(t, "--registry", reg.Dir, "--emit-jq", "credentials", "--claude-json", cj, "--credentials", cr)
	if !strings.Contains(c, `.mcpOAuth["magnific|ab12"]`) || strings.Contains(c, "whimsical") || strings.Contains(c, "gtm") || strings.Contains(c, "claudeAiOauth") {
		t.Fatal(c)
	}
	t.Run("without a credentials file there is nothing to emit, rather than a program that deletes nothing", func(t *testing.T) {
		_, errs, rc := runGrants(t, "--registry", reg.Dir, "--emit-jq", "credentials", "--claude-json", cj, "--credentials", filepath.Join(t.TempDir(), "none"))
		if rc != 2 || !strings.Contains(errs, "no credentials file") {
			t.Fatalf("rc %d %s", rc, errs)
		}
	})
}

func TestMissingCredentialsFileIsSaidNotAssumedEmpty(t *testing.T) {
	reg, cj, _ := planFixture(t)
	out, _, rc := runGrants(t, "--registry", reg.Dir, "--plan", "--claude-json", cj, "--credentials", filepath.Join(t.TempDir(), "none"))
	if rc != 0 || !strings.Contains(out, "not checked") {
		t.Fatalf("rc %d\n%s", rc, out)
	}
}
