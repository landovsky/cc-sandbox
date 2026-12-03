// mcp_test.go: ccsbx-root's part of the MCP fenced path (mcp-layer-path step 7). A session's managed
// settings may name only servers the endpoint can serve, and the endpoint must be able to verify the
// session's pass.

package rootcmd

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/landovsky/cc-sandbox/internal/mcp"
	"github.com/landovsky/cc-sandbox/internal/profile"
)

// context "a granted server that isn't registered would be a managed MCP server that never answers"
func TestAProfileMayGrantOnlyRegisteredMCPServers(t *testing.T) {
	reg := t.TempDir()
	os.Chmod(reg, 0o755) // the installer's mode; t.TempDir follows the umask
	if err := mcp.WriteServer(reg, &mcp.Server{Name: "k8s-ops", URL: "https://k8s.example/mcp"}, false); err != nil {
		t.Fatal(err)
	}
	p := &profile.Profile{Name: "dev-mcp", MCP: []string{"ccf", "k8s-ops"}}
	if err := checkMCPGrants(p, reg, "http://fwd:8080/mcp"); err != nil {
		t.Fatalf("registered server refused: %v", err)
	}
	p.MCP = append(p.MCP, "gtm")
	if err := checkMCPGrants(p, reg, "http://fwd:8080/mcp"); err == nil || !strings.Contains(err.Error(), "gtm") {
		t.Fatalf("an unregistered server started: %v", err)
	}
	if err := checkMCPGrants(&profile.Profile{Name: "x", MCP: []string{"k8s-ops"}}, reg, ""); err == nil {
		t.Fatal("a grant with no mcp door started")
	}
	if err := checkMCPGrants(&profile.Profile{Name: "x", MCP: []string{"ccf"}}, filepath.Join(reg, "none"), ""); err != nil {
		t.Fatalf("ccf alone needs no endpoint: %v", err)
	}
}

// context "fwd signs mcp proofs for aud ccsbx-mcp: a pass without it is refused by the endpoint on every call"
func TestAnMCPDoorNeedsTheMCPAudience(t *testing.T) {
	f := newFx(t)
	p := filepath.Join(f.dir, "etc", "c.toml")
	base := "allowed_roots = [\"" + f.roots + "\"]\nmachine = \"m\"\ndocker_fwd_image = \"" + fwdImg + "\"\n"
	doors := "docker_doors = [\"model=http://172.31.250.1:8443\", \"mcp=http://172.31.250.1:8083\"]\n"
	put(t, p, base+doors, 0o644)
	if _, err := LoadConfig(p, os.Getuid()); err == nil {
		t.Fatal("an mcp door with the default audiences (no ccsbx-mcp) was accepted")
	}
	put(t, p, base+doors+"docker_audiences = [\"ccsbx-model\", \"ccsbx-mcp\"]\n", 0o644)
	c, err := LoadConfig(p, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	if got := c.mcpURL(); got != "http://fwd:8080/mcp" {
		t.Fatalf("mcp route %q: the managed servers must sit on the forwarder the model route names", got)
	}
	put(t, p, base+"docker_doors = [\"model=http://172.31.250.1:8443\"]\n", 0o644)
	if c, err := LoadConfig(p, os.Getuid()); err != nil || c.mcpURL() != "" {
		t.Fatalf("no mcp door must mean no mcp route: %q %v", c.mcpURL(), err)
	}
}

// Review of 8bf7dae: ccsbx-root reads the registry as root, so a directory a user can write is not a
// registry, and a planted FIFO must not hang a start.
func TestRootTrustsOnlyAnOwnerOnlyRegistry(t *testing.T) {
	reg := t.TempDir()
	os.Chmod(reg, 0o755)
	p := &profile.Profile{Name: "dev-mcp", MCP: []string{"k8s-ops"}}
	if err := syscall.Mkfifo(filepath.Join(reg, "k8s-ops.json"), 0o644); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- checkMCPGrants(p, reg, "http://fwd:8080/mcp") }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a FIFO was accepted as a registry entry")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("a FIFO in the registry hung the start")
	}
	os.Chmod(reg, 0o777)
	if err := checkMCPGrants(p, reg, "http://fwd:8080/mcp"); err == nil || !strings.Contains(err.Error(), "mode") {
		t.Fatalf("a world-writable registry was trusted: %v", err)
	}
}
