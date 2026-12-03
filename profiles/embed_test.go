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

// dev-mcp / dev-mcp-db are the first real MCP grants (#566a, the manager's call): dev-default's caps with k8s-ops (and db-ops),
// on hp only (the endpoint is on hp) and with a real model's billings only. Widening dev-default instead would hand every
// existing session the servers; a grant to an unregistered server makes ccsbx-root refuse the start, which is why db-ops
// is in its own profile until db-ops is registered (docs/db-ops.md §7).
func TestDevMCPProfilesGrantExactlyTheirServers(t *testing.T) {
	want := map[string][]string{"dev-mcp": {"k8s-ops"}, "dev-mcp-db": {"k8s-ops", "db-ops"}}
	base, err := Load("dev-default")
	if err != nil {
		t.Fatal(err)
	}
	if len(base.MCPServers()) != 0 {
		t.Fatalf("dev-default grants MCP servers %v: the grant belongs in dev-mcp", base.MCPServers())
	}
	for name, servers := range want {
		p, err := Load(name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got := p.MCPServers()
		if len(got) != len(servers) {
			t.Fatalf("%s grants %v, want %v", name, got, servers)
		}
		for i := range servers {
			if got[i] != servers[i] {
				t.Fatalf("%s grants %v, want %v", name, got, servers)
			}
		}
		if p.E2E || len(p.Machines) != 1 || p.Machines[0] != "hp-ubuntu" {
			t.Errorf("%s: e2e=%v machines=%v, want a non-e2e profile for hp-ubuntu only", name, p.E2E, p.Machines)
		}
		for _, b := range p.Billing {
			if b == "stub" {
				t.Errorf("%s allows stub billing: a stub cannot follow a brief, the profile is for a real agent", name)
			}
		}
		if p.MemoryMB != base.MemoryMB || p.Pids != base.Pids || p.Mode != base.Mode || len(p.Deny) != len(base.Deny) {
			t.Errorf("%s caps/mode/deny drifted from dev-default", name)
		}
	}
}

// Every shipped profile's web route is open (decision 455v, #5qvc): an allow list arrives in a
// profile of its own, so a rebuild can't quietly narrow tomorrow's sitting or C25.
func TestShippedProfilesKeepTheOpenWebRoute(t *testing.T) {
	ents, err := files.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		name := e.Name()[:len(e.Name())-len(".json")]
		p, err := Load(name)
		if err != nil {
			t.Fatal(err)
		}
		if p.WebMode() != "open" {
			t.Errorf("%s: web mode %s; a non-open shipped profile is a decision for Tomas", name, p.WebMode())
		}
	}
}
