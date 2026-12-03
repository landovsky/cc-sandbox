// Tests for the embedded profile set: root reads caps and the e2e flag from here, so a profile
// that is missing, misnamed or a path must not load.
package profiles

import "testing"

func TestLoad(t *testing.T) {
	p, err := Load("dev-default")
	if err != nil || p.MemoryMB != 4096 || p.E2E {
		t.Fatalf("%+v %v", p, err)
	}
	if e, err := Load("e2e-default"); err != nil || !e.E2E {
		t.Fatalf("%+v %v", e, err)
	}
	for _, bad := range []string{"", "nope", "../profiles/dev-default", "dev-default.json", "DEV", "dev default", "/etc/passwd"} {
		if _, err := Load(bad); err == nil {
			t.Errorf("%q loaded", bad)
		}
	}
}

// e2e-mcp is e2e/08-policy-call's profile: the one built-in profile that grants an MCP server to a scratch-realm session.
// It must grant only the fake server the test registers, never a real one: on hp a start of it is refused until
// "e2e-fake" is registered, so it can never reach k8s-ops or db-ops even if someone starts it there.
func TestE2EMCPGrantsOnlyTheFakeServer(t *testing.T) {
	p, err := Load("e2e-mcp")
	if err != nil || !p.E2E {
		t.Fatalf("%+v %v", p, err)
	}
	if got := p.MCPServers(); len(got) != 1 || got[0] != "e2e-fake" {
		t.Fatalf("e2e-mcp grants %v, want only e2e-fake", got)
	}
	if len(p.Billing) != 1 || p.Billing[0] != "stub" {
		t.Fatalf("e2e-mcp billing %v, want stub only (no real model)", p.Billing)
	}
}
