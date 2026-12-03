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
	URL string `json:"url"`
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
	if s.URL == "" {
		return fmt.Errorf("server %s: url is required", s.Name)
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
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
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

// Shape names how the endpoint reaches the server (docs/mcp-layer-path.md §2): "url" for now.
func (s *Server) Shape() string { return "url" }

// Target is where calls go, without path or query (never a key).
func (s *Server) Target() string {
	u, err := url.Parse(s.URL)
	if err != nil {
		return "?"
	}
	return u.Scheme + "://" + u.Host
}

func (s *Server) marshal() ([]byte, error) {
	b, err := json.MarshalIndent(s, "", "  ")
	return append(b, '\n'), err
}
