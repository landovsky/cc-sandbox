// Package mcp is the MCP endpoint (`ccsbx mcp`, plan docs/mcp-layer-path.md): one address on hp,
// /mcp/<name>, that proxies streamable-HTTP MCP to the registered servers, asks a Decider on every
// tools/call, and logs one line per call. It exists so agents reach tools without ever holding a
// tool credential, and so every call has an allow/deny decision and an audit line (irreversibles
// (a), (b), (d) in docs/mcp-layer-path.md §5).
//
// registry.go is the registry: one JSON file per server, <dir>/<name>.json, re-read on every
// request so `ccsbx mcp add` takes effect at once. Unknown fields are refused, so a file that uses a
// feature this build lacks fails closed instead of being served without it.
package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
)

// DefaultDir is where the registry lives on hp.
const DefaultDir = "/etc/ccsbx/mcp"

// Server is one registered MCP server.
type Server struct {
	Name string `json:"name"`
	// URL is the upstream streamable-HTTP endpoint (shape A, or a local server on loopback).
	URL string `json:"url,omitempty"`
	// Run is a stdio server's command (shape B, and our own servers): argv, argv[0] an absolute path.
	// `ccsbx mcp wrap NAME` runs it under its own uid; the endpoint reaches it on WrapSocket(NAME).
	Run []string `json:"run,omitempty"`
	// KeyFile and KeyEnv: the wrapper reads KeyFile (0600, owned by the wrapper's uid) and gives the
	// child its content in env var KeyEnv. Run servers only (step 2); the agent never sees it.
	KeyFile string `json:"key_file,omitempty"`
	KeyEnv  string `json:"key_env,omitempty"`
	// Header and KeyPrefix (url servers, shape A, step 5): the endpoint reads KeyFile (0600, owned by
	// the endpoint's uid) on every request and sends Header: KeyPrefix+key upstream.
	Header    string `json:"header,omitempty"`
	KeyPrefix string `json:"key_prefix,omitempty"`
	// OAuth (url servers, shape C, step 6): the endpoint sends the access token from its token store
	// (oauth.go), refreshes it, and never lets the vendor's challenge reach the agent. https only.
	OAuth bool `json:"oauth,omitempty"`
}

var headerRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,63}$`)

// keyHeaderBlocked: headers that carry the protocol, not a credential. A key there would break the
// transport or let the registry steer it.
var keyHeaderBlocked = map[string]bool{"Host": true, "Content-Length": true, "Content-Type": true,
	"Transfer-Encoding": true, "Connection": true, "Upgrade": true, "Te": true, "Trailer": true,
	"Accept": true, "Last-Event-Id": true, "Keep-Alive": true, "Expect": true, "Range": true, "Origin": true, "Cookie": true}

// keyHeaderAllowed refuses protocol headers by name and by family (Content-*, Mcp-*, Proxy-*,
// X-Ccsbx-*): a key there would break the request or let the registry steer the transport.
func keyHeaderAllowed(h string) bool {
	c := http.CanonicalHeaderKey(h)
	if !headerRe.MatchString(h) || keyHeaderBlocked[c] {
		return false
	}
	for _, p := range []string{"Content-", "Mcp-", "Proxy-", "X-Ccsbx-", "Sec-", "If-", "Accept-"} {
		if strings.HasPrefix(c, p) {
			return false
		}
	}
	return true
}

var envRe = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)

// childEnvBlocked and childEnvBlockedPrefix: names a registry may not use for the key, because a
// value there changes what runs or how (loader, interpreter, package manager, locale).
var childEnvBlocked = map[string]bool{"PATH": true, "HOME": true, "ENV": true, "BASH_ENV": true, "LANG": true,
	"SHELL": true, "IFS": true, "TMPDIR": true, "CDPATH": true, "PS4": true, "PROMPT_COMMAND": true}
var childEnvBlockedPrefix = []string{"LD_", "LC_", "DYLD_", "NODE_", "NPM_CONFIG_", "PYTHON", "PIP_", "UV_", "PERL",
	"RUBY", "GEM_", "BUNDLE_", "GCONV_", "JAVA_", "_JAVA_", "GIT_", "BUN_", "DENO_", "GLIBC_", "MALLOC_"}

func keyEnvAllowed(n string) bool {
	if !envRe.MatchString(n) || childEnvBlocked[n] {
		return false
	}
	for _, p := range childEnvBlockedPrefix {
		if strings.HasPrefix(n, p) {
			return false
		}
	}
	return true
}

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,40}$`)

// reserved names: "ccf" is the in-image stdio server every profile already has, and the rest are
// path segments the forwarder never routes (internal/fwd denySegments), so a server by that name
// could never be reached from the fence.
var reserved = map[string]bool{
	"ccf": true, "approve": true, "approvals": true, "approval": true, "decide": true,
	"decision": true, "decisions": true, "grants": true, "owner": true, "admin": true,
	"revoke": true, "keys": true, "sign": true, "health": true,
}

// ValidName reports whether n may name a server. Checked before any file is touched, so "../x"
// can't select a file outside the registry. No "_": Claude Code names tools mcp__<name>__<tool>.
func ValidName(n string) bool { return nameRe.MatchString(n) && !reserved[n] }

// Validate returns the first defect, or nil.
func (s *Server) Validate() error {
	if !ValidName(s.Name) {
		return fmt.Errorf("server name %q must match %s and not be reserved", s.Name, nameRe)
	}
	if (s.URL == "") == (len(s.Run) == 0) {
		return fmt.Errorf("server %s: give exactly one of url and run", s.Name)
	}
	if s.KeyFile != "" && (!filepath.IsAbs(s.KeyFile) || filepath.Clean(s.KeyFile) != s.KeyFile) {
		return fmt.Errorf("server %s: key_file must be a clean absolute path", s.Name)
	}
	if s.OAuth {
		if len(s.Run) > 0 || s.KeyFile != "" || s.Header != "" || s.KeyPrefix != "" || s.KeyEnv != "" {
			return fmt.Errorf("server %s: oauth is for url servers without a key (the endpoint holds the token)", s.Name)
		}
		// as for keys (E19): a token over plain http to loopback goes to whoever binds the port
		if u, err := url.Parse(s.URL); err != nil || u.Scheme != "https" {
			return fmt.Errorf("server %s: an oauth server is https only", s.Name)
		}
	}
	if len(s.Run) > 0 {
		if (s.KeyFile == "") != (s.KeyEnv == "") {
			return fmt.Errorf("server %s: key_file and key_env go together", s.Name)
		}
		if s.Header != "" || s.KeyPrefix != "" {
			return fmt.Errorf("server %s: header/key_prefix are for url servers; a run server gets its key in key_env", s.Name)
		}
		if !filepath.IsAbs(s.Run[0]) || filepath.Clean(s.Run[0]) != s.Run[0] {
			return fmt.Errorf("server %s: run[0] must be a clean absolute path, got %q", s.Name, s.Run[0])
		}
		for _, a := range s.Run {
			if strings.ContainsRune(a, 0) {
				return fmt.Errorf("server %s: run holds a NUL byte", s.Name)
			}
		}
		if s.KeyFile != "" {
			if !keyEnvAllowed(s.KeyEnv) {
				return fmt.Errorf("server %s: key_env %q is not an allowed variable name", s.Name, s.KeyEnv)
			}
		}
		return nil
	}
	if s.KeyEnv != "" {
		return fmt.Errorf("server %s: key_env is for run servers; a url server sends its key in header", s.Name)
	}
	if (s.KeyFile == "") != (s.Header == "") {
		return fmt.Errorf("server %s: key_file and header go together", s.Name)
	}
	if s.KeyPrefix != "" && s.Header == "" {
		return fmt.Errorf("server %s: key_prefix needs header", s.Name)
	}
	if s.Header != "" {
		if !keyHeaderAllowed(s.Header) {
			return fmt.Errorf("server %s: header %q can't carry a key", s.Name, s.Header)
		}
		// Review of 424e1d8: over plain http to a loopback port, whoever holds the port while the real
		// server is down (an unfenced agent can bind 127.0.0.1) gets the key. A keyed server is https only.
		if u, err := url.Parse(s.URL); err == nil && u.Scheme != "https" {
			return fmt.Errorf("server %s: a key goes only over https (plain http to loopback could be caught by whoever binds the port)", s.Name)
		}
		if len(s.KeyPrefix) > 32 {
			return fmt.Errorf("server %s: key_prefix longer than 32", s.Name)
		}
		for i := 0; i < len(s.KeyPrefix); i++ {
			if c := s.KeyPrefix[i]; c < 0x20 || c > 0x7e {
				return fmt.Errorf("server %s: key_prefix must be printable ASCII", s.Name)
			}
		}
	}
	u, err := url.Parse(s.URL)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return fmt.Errorf("server %s: url %q is not an absolute URL without userinfo", s.Name, s.URL)
	}
	switch u.Scheme {
	case "https":
	case "http":
		// plain HTTP only to a loopback IP literal (a wrapped server on this host)
		if ip := net.ParseIP(u.Hostname()); ip == nil || !ip.IsLoopback() {
			return fmt.Errorf("server %s: http:// only to a loopback IP literal; use https", s.Name)
		}
	default:
		return fmt.Errorf("server %s: url scheme must be https", s.Name)
	}
	return nil
}

// Parse decodes and validates one registry file. Unknown fields are errors.
func Parse(b []byte) (*Server, error) {
	var s Server
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, errors.New("trailing data after the JSON object")
	}
	return &s, s.Validate()
}

// ErrNotRegistered is returned for a name with no registry file.
var ErrNotRegistered = errors.New("not registered")

// Registry is a directory of <name>.json files.
type Registry struct{ Dir string }

// Get loads one server. The file must be a regular file nobody but its owner can write: it decides
// where calls go and (later steps) which key they carry.
func (r Registry) Get(name string) (*Server, error) {
	if !ValidName(name) {
		return nil, ErrNotRegistered
	}
	p := filepath.Join(r.Dir, name+".json")
	// O_NONBLOCK: a FIFO planted under the name must not hang the reader (ccsbx-root reads this as root)
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotRegistered
		}
		return nil, fmt.Errorf("registry %s: %w", p, err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("registry %s is not a regular file", p)
	}
	if st.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("registry %s is mode %o; group/other must not write it", p, st.Mode().Perm())
	}
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(f); err != nil {
		return nil, err
	}
	s, err := Parse(buf.Bytes())
	if err != nil {
		return nil, fmt.Errorf("registry %s: %w", p, err)
	}
	if s.Name != name {
		return nil, fmt.Errorf("registry %s declares name %q", p, s.Name)
	}
	return s, nil
}

// CheckDir refuses a registry directory that someone other than root (or owner uid) could write:
// a root reader (ccsbx-root) must not trust entries a user planted.
func (r Registry) CheckDir(owner int) error {
	st, err := os.Lstat(r.Dir)
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return fmt.Errorf("%s is not a directory", r.Dir)
	}
	if st.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s is mode %o; group/other must not write the registry", r.Dir, st.Mode().Perm())
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok && int(sys.Uid) != 0 && int(sys.Uid) != owner {
		return fmt.Errorf("%s is owned by uid %d, not root", r.Dir, sys.Uid)
	}
	return nil
}

// Names lists the registered names (files that look like <valid-name>.json), sorted.
func (r Registry) Names() ([]string, error) {
	ents, err := os.ReadDir(r.Dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		n, ok := strings.CutSuffix(e.Name(), ".json")
		if ok && ValidName(n) {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out, nil
}

// Shape names how the endpoint reaches the server (docs/mcp-layer-path.md §2): "url" or "run".
func (s *Server) Shape() string {
	if len(s.Run) > 0 {
		return "run"
	}
	if s.Header != "" {
		return "url+key"
	}
	if s.OAuth {
		return "url+oauth"
	}
	return "url"
}

// Target is where calls go, without path or query (never a key): the URL's origin, or the
// wrapped command.
func (s *Server) Target() string {
	if len(s.Run) > 0 {
		t := s.Run[0]
		if s.KeyEnv != "" {
			t += " (key in $" + s.KeyEnv + ")"
		}
		return t
	}
	u, err := url.Parse(s.URL)
	if err != nil {
		return "?"
	}
	if s.Header != "" {
		return u.Scheme + "://" + u.Host + " (key in " + http.CanonicalHeaderKey(s.Header) + ")"
	}
	if s.OAuth {
		return u.Scheme + "://" + u.Host + " (oauth, token held by the endpoint)"
	}
	return u.Scheme + "://" + u.Host
}

func (s *Server) marshal() ([]byte, error) {
	b, err := json.MarshalIndent(s, "", "  ")
	return append(b, '\n'), err
}
