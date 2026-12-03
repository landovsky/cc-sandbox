// grants.go is `ccsbx mcp grants`: step 9 of docs/mcp-layer-path.md, the unfenced agents' MCP servers
// from ONE place. It renders the managed-settings fragment (mcpServers + allowedMcpServers) that points
// hp's Claude Code at the endpoint, and with --plan reads ~/.claude.json (read-only) to say which
// per-project entries the endpoint replaces, which stay, and which credentials would go with them.
// It exists so Tomas moves the grants by reading a plan first: it writes nothing, neither the system
// managed settings nor ~/.claude.json (those are his steps, docs/mcp-endpoint.md "Unfenced grants").
// It never prints a header value, env value, token or URL query: names only.

package mcp

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/landovsky/cc-sandbox/internal/settings"
)

// DefaultLocalEndpoint is where `mcp-install.sh` puts the loopback listener for unfenced callers.
const DefaultLocalEndpoint = "127.0.0.1:8094"

// Fragment is the managed-settings MCP fragment for the unfenced agents on hp.
type Fragment struct {
	MCPServers        map[string]any      `json:"mcpServers"`
	AllowedMCPServers []map[string]string `json:"allowedMcpServers"`
}

// Grants reads the registry and returns, per valid server (restricted to only, if given), the endpoint
// URL the unfenced agents get. Servers that fail to load are returned in bad (name: reason), never
// silently dropped: the caller reports them.
func Grants(reg Registry, endpoint string, only []string) (urls map[string]string, bad map[string]string, err error) {
	if err := loopbackLiteral(endpoint); err != nil {
		return nil, nil, fmt.Errorf("--endpoint %w", err)
	}
	names, err := reg.Names()
	if err != nil {
		return nil, nil, err
	}
	want, missing := map[string]bool{}, map[string]bool{}
	for _, n := range only {
		want[n], missing[n] = true, true
	}
	urls, bad = map[string]string{}, map[string]string{}
	for _, n := range names {
		if len(want) > 0 && !want[n] {
			continue
		}
		delete(missing, n)
		if _, err := reg.Get(n); err != nil {
			bad[n] = err.Error()
			continue
		}
		urls[n] = "http://" + endpoint + "/mcp/" + n
	}
	for n := range missing {
		bad[n] = "not registered"
	}
	return urls, bad, nil
}

// Render builds the fragment: every granted server as a managed http server at the endpoint, and an
// allowlist of those plus alsoAllow (servers that stay configured elsewhere: once allowedMcpServers
// exists, Claude Code loads nothing that is not on it).
func Render(urls map[string]string, alsoAllow []string) ([]byte, error) {
	f := Fragment{MCPServers: map[string]any{}, AllowedMCPServers: []map[string]string{}}
	seen := map[string]bool{}
	var names []string
	for n, u := range urls {
		f.MCPServers[n] = settings.HTTPServer(u)
		seen[n] = true
		names = append(names, n)
	}
	for _, n := range alsoAllow {
		if n != "" && !seen[n] {
			seen[n] = true
			names = append(names, n)
		}
	}
	sort.Strings(names)
	for _, n := range names {
		f.AllowedMCPServers = append(f.AllowedMCPServers, settings.AllowedServer(n))
	}
	b, err := json.MarshalIndent(f, "", "  ")
	return append(b, '\n'), err
}

// claudeEntry is one mcpServers entry of ~/.claude.json. Values (headers, env) are read only to count
// and name them.
type claudeEntry struct {
	Type    string            `json:"type"`
	URL     string            `json:"url"`
	Command string            `json:"command"`
	Headers map[string]string `json:"headers"`
	Env     map[string]string `json:"env"`
}

// Entry is one ~/.claude.json server, and what the plan says about it.
type Entry struct {
	Scope     string // "user" or the project path
	Name      string
	Transport string // http, sse, stdio
	Target    string // origin+path, or the command's basename: never a query, userinfo, header or env value
	Replaced  bool
	Why       string   // why it stays (or what it is replaced by)
	Delete    []string // credentials that go with a replaced entry: names only
}

// PlanResult is the whole plan.
type PlanResult struct {
	Entries []Entry
	// OAuthKeys: Claude Code's stored OAuth logins (credentials mcpOAuth keys) a replaced entry no
	// longer needs, and no staying entry shares the name of. KeptOAuth: names whose login stays.
	OAuthKeys   []string
	KeptOAuth   []string
	OAuthSeen   bool // a credentials file was read
	AlsoAllow   []string
	Skipped     []string // entries that could not be read as an object
	ReplacedURL map[string]string
}

// normURL returns the comparison form of a server URL (lowercase scheme and host, no default port,
// escaped path without a trailing slash, the exact query), whether it carries a secret-looking part
// (a query or userinfo), whether it has userinfo, and a display form that never shows a path or
// query: vendors put keys there (/mcp/<key>/sse).
func normURL(raw string) (key, show string, secret, userinfo bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", "", false, false
	}
	userinfo = u.User != nil
	secret = u.RawQuery != "" || userinfo
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if (u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80") {
		port = ""
	}
	if port != "" {
		host += ":" + port
	}
	origin := strings.ToLower(u.Scheme) + "://" + host
	path := strings.TrimRight(u.EscapedPath(), "/")
	key = origin + path + "?" + u.RawQuery
	show = origin
	if path != "" || u.RawQuery != "" {
		show += "/\u2026"
	}
	return key, show, secret, userinfo
}

// BuildPlan classifies every server in claudeJSON against the registry reg (only the servers in
// granted count as endpoint equivalents). credJSON may be nil: then OAuth logins are not checked.
func BuildPlan(claudeJSON, credJSON []byte, reg Registry, granted map[string]string) (*PlanResult, error) {
	var doc struct {
		MCPServers map[string]json.RawMessage `json:"mcpServers"`
		Projects   map[string]struct {
			MCPServers map[string]json.RawMessage `json:"mcpServers"`
		} `json:"projects"`
	}
	if err := json.Unmarshal(claudeJSON, &doc); err != nil {
		return nil, fmt.Errorf("claude.json: not JSON: %w", err)
	}
	p := &PlanResult{ReplacedURL: granted}
	skippedNames := map[string]bool{} // unreadable entries count as staying: their name keeps its login and allowlist slot
	classify := func(scope string, m map[string]json.RawMessage) {
		names := make([]string, 0, len(m))
		for n := range m {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			var ce claudeEntry
			if err := json.Unmarshal(m[n], &ce); err != nil {
				p.Skipped = append(p.Skipped, scope+": "+n)
				skippedNames[n] = true
				continue
			}
			p.Entries = append(p.Entries, classifyEntry(scope, n, ce, reg, granted))
		}
	}
	classify("user", doc.MCPServers)
	projects := make([]string, 0, len(doc.Projects))
	for k := range doc.Projects {
		projects = append(projects, k)
	}
	sort.Strings(projects)
	for _, k := range projects {
		classify(k, doc.Projects[k].MCPServers)
	}

	stays := map[string]bool{}
	replaced := map[string]bool{}
	for _, e := range p.Entries {
		if e.Replaced {
			replaced[e.Name] = true
		} else {
			stays[e.Name] = true
		}
	}
	for n := range skippedNames {
		stays[n] = true
	}
	for n := range stays {
		p.AlsoAllow = append(p.AlsoAllow, n)
	}
	sort.Strings(p.AlsoAllow)
	if credJSON != nil {
		var c struct {
			OAuth map[string]json.RawMessage `json:"mcpOAuth"`
		}
		if err := json.Unmarshal(credJSON, &c); err != nil {
			return nil, fmt.Errorf("credentials: not JSON: %w", err)
		}
		p.OAuthSeen = true
		for k := range c.OAuth {
			n, _, ok := strings.Cut(k, "|")
			if !ok || !replaced[n] {
				continue
			}
			if stays[n] {
				p.KeptOAuth = append(p.KeptOAuth, k)
				continue
			}
			p.OAuthKeys = append(p.OAuthKeys, k)
		}
		sort.Strings(p.OAuthKeys)
		sort.Strings(p.KeptOAuth)
	}
	return p, nil
}

func classifyEntry(scope, name string, ce claudeEntry, reg Registry, granted map[string]string) Entry {
	e := Entry{Scope: scope, Name: name}
	var secretURL, userinfo bool
	var entryKey string
	switch {
	case ce.URL != "":
		e.Transport = ce.Type
		if e.Transport == "" {
			e.Transport = "http"
		}
		entryKey, e.Target, secretURL, userinfo = normURL(ce.URL)
		if e.Target == "" {
			e.Target = "(unparsable url)"
		}
	default:
		e.Transport = "stdio"
		e.Target = filepath.Base(ce.Command)
	}
	if _, ok := granted[name]; !ok {
		e.Why = "no endpoint equivalent"
		return e
	}
	srv, err := reg.Get(name)
	switch {
	case err != nil:
		e.Why = "registry entry unreadable: " + err.Error()
	case e.Transport == "stdio":
		e.Why = "the endpoint has a server of this name, but this entry runs its own command: compare them, then replace it by hand"
	case srv.URL == "":
		e.Why = "the endpoint's " + name + " is a wrapped local server, this entry is a remote URL: not the same server"
	case e.Transport != "http":
		e.Why = "this entry's transport is " + e.Transport + ", the endpoint speaks streamable http: not replaced automatically"
	case srv.OAuth && (len(ce.Headers) > 0 || len(ce.Env) > 0):
		e.Why = "this entry carries its own headers or env, the endpoint's " + name + " is a different (OAuth) identity: compare, then replace by hand"
	case userinfo:
		e.Why = "this entry's url carries userinfo: replace by hand"
	default:
		wantKey, wantShow, _, _ := normURL(srv.URL)
		if entryKey != wantKey {
			e.Why = "the endpoint's " + name + " goes to " + wantShow + ", this entry to " + e.Target + ": not the same server (host, path or query differ)"
		} else {
			e.Replaced = true
			e.Why = "replaced by " + granted[name]
		}
	}
	if !e.Replaced {
		return e
	}
	for h := range ce.Headers {
		e.Delete = append(e.Delete, "header "+h)
	}
	for k := range ce.Env {
		e.Delete = append(e.Delete, "env "+k)
	}
	sort.Strings(e.Delete)
	if secretURL {
		e.Delete = append(e.Delete, "a query string or userinfo in the url (may be a key)")
	}
	return e
}

// WriteText prints the plan: per project, what is replaced, what stays, what would be deleted.
func (p *PlanResult) WriteText(w io.Writer) {
	cur := "\x00"
	for _, e := range p.Entries {
		if e.Scope != cur {
			cur = e.Scope
			fmt.Fprintf(w, "\n%s\n", cur)
		}
		kind := "STAYS   "
		if e.Replaced {
			kind = "REPLACED"
		}
		fmt.Fprintf(w, "  %s %-24s %-5s %s\n", kind, e.Name, e.Transport, e.Target)
		fmt.Fprintf(w, "           %s\n", e.Why)
		for _, d := range e.Delete {
			fmt.Fprintf(w, "           would delete: %s\n", d)
		}
	}
	for _, s := range p.Skipped {
		fmt.Fprintf(w, "\nSKIPPED (not an object): %s\n", s)
	}
	fmt.Fprintln(w, "\nClaude Code's own OAuth logins (credentials file, mcpOAuth):")
	switch {
	case !p.OAuthSeen:
		fmt.Fprintln(w, "  not checked: no credentials file read (--credentials FILE)")
	case len(p.OAuthKeys)+len(p.KeptOAuth) == 0:
		fmt.Fprintln(w, "  none for a replaced server")
	}
	for _, k := range p.OAuthKeys {
		fmt.Fprintf(w, "  would delete: %s\n", k)
	}
	for _, k := range p.KeptOAuth {
		fmt.Fprintf(w, "  kept: %s (a staying entry has the same name)\n", k)
	}
	if len(p.AlsoAllow) > 0 {
		fmt.Fprintf(w, "\nStaying servers: %s\n  Once allowedMcpServers is set, Claude Code loads nothing that is not on it. Render with\n  --also-allow %s or these stop loading.\n",
			strings.Join(p.AlsoAllow, ", "), strings.Join(p.AlsoAllow, ","))
	}
}

// JQ returns a jq program that deletes exactly the plan's replaced entries ("claude") or OAuth logins
// ("credentials"). Strings are JSON-quoted, so no name can break out of them.
func (p *PlanResult) JQ(kind string) (string, error) {
	q := func(s string) string { b, _ := json.Marshal(s); return string(b) }
	var paths []string
	switch kind {
	case "claude":
		for _, e := range p.Entries {
			if !e.Replaced {
				continue
			}
			if e.Scope == "user" {
				paths = append(paths, ".mcpServers["+q(e.Name)+"]")
			} else {
				paths = append(paths, ".projects["+q(e.Scope)+"].mcpServers["+q(e.Name)+"]")
			}
		}
	case "credentials":
		if !p.OAuthSeen {
			return "", errors.New("no credentials file was read (--credentials FILE)")
		}
		for _, k := range p.OAuthKeys {
			paths = append(paths, ".mcpOAuth["+q(k)+"]")
		}
	default:
		return "", fmt.Errorf("--emit-jq: %q is not claude or credentials", kind)
	}
	if len(paths) == 0 {
		return ".\n", nil
	}
	return "del(\n  " + strings.Join(paths, ",\n  ") + "\n)\n", nil
}

// readIfExists reads a file read-only. A missing file is (nil, nil) when optional.
func readIfExists(path string, optional bool) ([]byte, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) && optional {
		return nil, nil
	}
	return b, err
}

func csv(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func grants(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mcp grants", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("registry", env("REGISTRY", DefaultDir), "")
	endpoint := fs.String("endpoint", env("ENDPOINT", DefaultLocalEndpoint), "")
	only := fs.String("only", "", "")
	also := fs.String("also-allow", "", "")
	plan := fs.Bool("plan", false, "")
	emit := fs.String("emit-jq", "", "")
	home, _ := os.UserHomeDir()
	cj := fs.String("claude-json", filepath.Join(home, ".claude.json"), "")
	cred := fs.String("credentials", filepath.Join(home, ".claude", ".credentials.json"), "")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		if err == nil {
			fmt.Fprintln(stderr, "mcp grants: unexpected argument (ccsbx mcp --help)")
		}
		return 2
	}
	reg := Registry{Dir: *dir}
	urls, bad, err := Grants(reg, *endpoint, csv(*only))
	if err != nil {
		fmt.Fprintln(stderr, "mcp grants:", err)
		return 2
	}
	rc := 0
	badNames := make([]string, 0, len(bad))
	for n := range bad {
		badNames = append(badNames, n)
	}
	sort.Strings(badNames)
	for _, n := range badNames {
		fmt.Fprintf(stderr, "mcp grants: %s left out: %s\n", n, bad[n])
		rc = 1
	}
	if !*plan && *emit == "" {
		b, err := Render(urls, csv(*also))
		if err != nil {
			fmt.Fprintln(stderr, "mcp grants:", err)
			return 1
		}
		stdout.Write(b)
		return rc
	}
	cjb, err := readIfExists(*cj, false)
	if err != nil {
		fmt.Fprintln(stderr, "mcp grants:", err)
		return 1
	}
	crb, err := readIfExists(*cred, true)
	if err != nil {
		fmt.Fprintln(stderr, "mcp grants:", err)
		return 1
	}
	p, err := BuildPlan(cjb, crb, reg, urls)
	if err != nil {
		fmt.Fprintln(stderr, "mcp grants:", err)
		return 1
	}
	if *plan && *emit != "" {
		fmt.Fprintln(stderr, "mcp grants: give --plan or --emit-jq, not both")
		return 2
	}
	if *emit != "" {
		prog, err := p.JQ(*emit)
		if err != nil {
			fmt.Fprintln(stderr, "mcp grants:", err)
			return 2
		}
		fmt.Fprint(stdout, prog)
		return rc
	}
	p.WriteText(stdout)
	return rc
}
