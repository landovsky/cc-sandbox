// Package settings compiles a profile into the fence's managed-settings.json and
// managed-mcp.json (U17). Managed settings are the top of Claude Code's precedence: neither the
// worktree nor the agent's home can override them. They are still a speed bump (invariant 3):
// enforcement is outside the fence. Their job is to make the fence start cleanly (no login
// prompt, no update check, no Remote Control) and to keep steering files out of reach.
package settings

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/landovsky/cc-sandbox/internal/profile"
)

// BaseDeny is the fixed deny list. A profile adds to it; nothing removes from it.
// Rules use Claude Code's permission syntax. Deny rules hold even in bypassPermissions.
var BaseDeny = []string{
	// Privilege and host reach: nothing in the fence should try them, and a try is noise.
	"Bash(sudo:*)", "Bash(su:*)", "Bash(doas:*)", "Bash(ssh:*)", "Bash(scp:*)", "Bash(docker:*)", "Bash(nsenter:*)",
	// Git: commit and push go through the git shim to the outbox, never to a remote directly.
	"Bash(git push:*)", "Bash(git remote add:*)", "Bash(git config:*)",
	// Steering files (invariant 25): an agent-written hook, MCP server or setting is untrusted,
	// so the agent can't write them in the worktree or its home.
	"Edit(**/.claude/settings.json)", "Edit(**/.claude/settings.local.json)",
	"Edit(**/.claude/hooks/**)", "Edit(**/.mcp.json)", "Edit(~/.claude/**)",
	// The outbox's host-stamped inbox is read-only to the agent.
	"Edit(/run/ccsbx/in/**)",
}

// Params are the values that vary per session but not per profile.
type Params struct {
	BaseURL  string // the forwarder's model route, e.g. http://fwd:8080
	FetchURL string // the forwarder's fetch route (HTTPS_PROXY and http_proxy, both cases); empty = no web fetch route
	CCFDir   string // where the client layer is installed in the fence image (default /opt/ccf; read-only, root-owned)
	// NoCCF: the image carries no client layer (no org.ccsbx.ccf.digest label). Then there are no hooks, no statusLine and no ccf MCP
	// server: a hook whose script is missing makes python exit 2, which Claude Code treats as BLOCKING, so wiring a layer the image
	// does not have would block every prompt of the session.
	NoCCF  bool
	CCFCmd string // command of the one managed MCP server, "ccf" (default <CCFDir>/ccf-mcp)
	// MCPURL is the forwarder's MCP route (e.g. http://fwd:8080/mcp): each server the profile grants is
	// managed as <MCPURL>/<name>. Empty = no mcp door, and a profile that grants a server is refused.
	MCPURL string
}

// ccfPython is the interpreter the client layer's scripts run under, always with -I (isolated: no PYTHON* environment, no user
// site-packages, no script directory on sys.path first). The fence's home is a writable mount and a worktree's settings can add env
// keys, so a script started as `env python3 script` would run whatever a planted .pth or PYTHONPATH says; started this way it cannot.
const ccfPython = "/usr/bin/python3"

var ccfDirRe = regexp.MustCompile(`^/[A-Za-z0-9/_.-]+$`)

// CCFHookEvents is the one list of hook events the fence reports (plan C3 / U17): the compile OWNS it, and the dotfiles
// fragment (ccf/managed-settings.json) is checked against it by a contract test, so the two cannot drift. These are the
// events cc-tree reads; each runs <CCFDir>/ccf-hook <Event>, which appends one line to the outbox's events.jsonl.
var CCFHookEvents = []string{"SessionStart", "UserPromptSubmit", "PreToolUse", "PostToolUse", "Notification", "Stop",
	"SubagentStart", "SubagentStop", "SessionEnd"}

// Result is the compiled pair of files.
type Result struct {
	Settings []byte // managed-settings.json
	MCP      []byte // managed-mcp.json
}

// Compile turns a profile into managed settings. It refuses a malformed base URL: a typo there
// would send model traffic somewhere the forwarder doesn't control.
func Compile(p *profile.Profile, par Params) (*Result, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	if err := checkURL("BaseURL", par.BaseURL, true); err != nil {
		return nil, err
	}
	if err := checkURL("FetchURL", par.FetchURL, false); err != nil {
		return nil, err
	}
	if err := checkURL("MCPURL", par.MCPURL, false); err != nil {
		return nil, err
	}
	granted := p.MCPServers()
	if len(granted) > 0 && par.MCPURL == "" {
		return nil, fmt.Errorf("profile %s grants MCP servers %v but the forwarder has no mcp door", p.Name, granted)
	}
	if par.CCFDir == "" {
		par.CCFDir = "/opt/ccf"
	}
	if !ccfDirRe.MatchString(par.CCFDir) || strings.Contains(par.CCFDir, "..") { // it goes into a command string
		return nil, fmt.Errorf("CCFDir %q must be a plain absolute path", par.CCFDir)
	}
	if par.CCFCmd == "" {
		par.CCFCmd = par.CCFDir + "/ccf-mcp" // the layer is flat: its tar has no bin/
	}
	hooks := map[string]any{}
	for _, ev := range CCFHookEvents {
		hooks[ev] = []any{map[string]any{"matcher": "", "hooks": []any{map[string]any{"type": "command", "command": ccfPython + " -I " + par.CCFDir + "/ccf-hook " + ev}}}}
	}
	env := map[string]string{
		"ANTHROPIC_BASE_URL":                       par.BaseURL,
		"ANTHROPIC_AUTH_TOKEN":                     "dummy", // the forwarder holds the real token; this only avoids the login prompt
		"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
		"DISABLE_TELEMETRY":                        "1",
		"DISABLE_AUTOUPDATER":                      "1",
		// The ccf tools are ten small ones the agent must always have in its first request. Claude Code otherwise defers
		// MCP tools behind ToolSearch, so a scripted session (the stub) never sees them and a real one spends a round trip.
		"ENABLE_TOOL_SEARCH": "false",
		// What the layer's processes inherit from a worktree's settings is pinned: a project .claude/settings.json can add env keys,
		// and these would silence or redirect reporting (CCF_OUT, CCF_IN), swap the interpreter (PATH) or run code (BASH_ENV, ENV).
		// Managed env wins for the keys it sets; PYTHON* is neutralised by -I and PYTHONNOUSERSITE.
		"CCF_OUT": "/run/ccsbx/out", "CCF_IN": "/run/ccsbx/in", "CCF_WAIT": "3",
		"PATH": "/usr/local/bin:/usr/bin:/bin", "BASH_ENV": "", "ENV": "", "PYTHONNOUSERSITE": "1",
	}
	// The proxy variables only steer traffic; the fence network is the guard (a process that ignores them still reaches only
	// what the fence network routes). NO_PROXY always names the model route's host: Claude Code sends its model call through
	// HTTPS_PROXY otherwise, and the fetch route answers that POST with 405 (CONNECT only), so a fence with a web route had
	// no model (F1, #2a3e). Both spellings of each name are set because tools disagree on which one they read.
	noProxy := hostOf(par.BaseURL) + ",localhost,127.0.0.1"
	if par.MCPURL != "" && hostOf(par.MCPURL) != hostOf(par.BaseURL) {
		noProxy = hostOf(par.MCPURL) + "," + noProxy
	}
	env["NO_PROXY"], env["no_proxy"] = noProxy, noProxy
	if par.FetchURL != "" {
		// HTTPS_PROXY / https_proxy: curl, Go, Python (pip, requests), npm, Claude Code. http_proxy / HTTP_PROXY too: Ruby's
		// Net::HTTP (bundler, gem) reads only those even for https, and "open web covers every process in the fence" (455v).
		// A plain-http request then goes to the fetch route as a proxy GET, which it refuses (CONNECT only); without the
		// variable it would go direct and be refused by the fence network instead, so nothing that worked before breaks.
		for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"} {
			env[k] = par.FetchURL
		}
	}
	s := map[string]any{
		"permissions": map[string]any{
			"deny":        denyList(p),
			"defaultMode": p.Mode,
		},
		// Only managed hooks and managed permission rules count; the worktree's can't add or widen.
		"allowManagedHooksOnly":           true,
		"disableAllHooks":                 false, // explicit: a lower settings file cannot turn the managed hooks (and the statusLine) off
		"allowManagedPermissionRulesOnly": true,
		// Managed MCP is `ccf` only (see managed-mcp.json); worktree .mcp.json servers never load.
		"allowedMcpServers":                 []map[string]string{{"serverName": "ccf"}},
		"enableAllProjectMcpServers":        false,
		"enabledMcpjsonServers":             []string{},
		"disableRemoteControl":              true,
		"skipWebFetchPreflight":             true, // the fence can't reach api.anthropic.com; the door's list replaces the check
		"skipDangerousModePermissionPrompt": p.Mode == "bypassPermissions",
		"env":                               env,
	}
	mcp := map[string]any{"mcpServers": map[string]any{"ccf": ccfServer(par)}}
	if par.NoCCF {
		mcp = map[string]any{"mcpServers": map[string]any{}}
		s["allowedMcpServers"] = []map[string]string{}
		for _, k := range []string{"CCF_OUT", "CCF_IN", "CCF_WAIT"} {
			delete(env, k)
		}
	} else {
		s["hooks"] = hooks
		s["statusLine"] = map[string]any{"type": "command", "command": ccfPython + " -I " + par.CCFDir + "/ccf-statusline", "padding": 0}
	}
	// The granted servers, each at the forwarder's mcp route (the endpoint behind it checks the session
	// pass and the profile again: this list is what Claude Code loads, not what it may reach).
	servers := mcp["mcpServers"].(map[string]any)
	allowed := s["allowedMcpServers"].([]map[string]string)
	for _, n := range granted {
		servers[n] = HTTPServer(strings.TrimSuffix(par.MCPURL, "/") + "/" + n)
		allowed = append(allowed, AllowedServer(n))
	}
	s["allowedMcpServers"] = allowed
	sb, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return nil, err
	}
	mb, err := json.MarshalIndent(mcp, "", "  ")
	if err != nil {
		return nil, err
	}
	return &Result{Settings: append(sb, '\n'), MCP: append(mb, '\n')}, nil
}

// HTTPServer is one managed streamable-HTTP MCP server entry. `ccsbx mcp grants` (unfenced hp agents,
// plan step 9) uses it too, so the fence and hp declare an endpoint server in the same shape.
func HTTPServer(url string) map[string]any { return map[string]any{"type": "http", "url": url} }

// AllowedServer is one allowedMcpServers entry: Claude Code loads a server only if it is listed.
func AllowedServer(name string) map[string]string { return map[string]string{"serverName": name} }

// ccfServer is the one managed MCP server. With the default command it runs under the isolated interpreter with its own
// CCF_* (the MCP process's env comes from this config, not only from settings); a caller-supplied command is used as given.
func ccfServer(par Params) map[string]any {
	env := map[string]string{"CCF_OUT": "/run/ccsbx/out", "CCF_IN": "/run/ccsbx/in", "CCF_WAIT": "3", "PYTHONNOUSERSITE": "1"}
	if par.CCFCmd == par.CCFDir+"/ccf-mcp" {
		return map[string]any{"type": "stdio", "command": ccfPython, "args": []string{"-I", par.CCFCmd}, "env": env}
	}
	return map[string]any{"type": "stdio", "command": par.CCFCmd, "args": []string{}, "env": env}
}

// denyList is base + profile, deduplicated, base entries first.
func denyList(p *profile.Profile) []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range BaseDeny {
		seen[r] = true
		out = append(out, r)
	}
	extra := append([]string(nil), p.Deny...)
	sort.Strings(extra)
	for _, r := range extra {
		if !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	return out
}

// hostOf is the host part of an already-checked URL, without the port: the form every NO_PROXY reader matches.
func hostOf(v string) string {
	u, _ := url.Parse(v)
	return u.Hostname()
}

func checkURL(what, v string, required bool) error {
	if v == "" {
		if required {
			return fmt.Errorf("%s is required", what)
		}
		return nil
	}
	u, err := url.Parse(v)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%s %q must be an http(s) URL with a host", what, v)
	}
	return nil
}
