// Package mcpserve is the small stdio MCP server our own tool servers are built on (k8s-ops, db-ops:
// plan docs/mcp-layer-path.md steps 3 and 4). It exists so every one of them follows the same
// convention (irreversible (c)): tools are named action + entity with typed arguments, and every
// server has a `can` tool that says whether this server's identity may do an action on an entity,
// without doing it. The agent's planning skill calls `can` to propose a policy that grants no more
// than the user may do (Tomas's policy note, "Feasibility"); the policy server never needs the
// downstream credentials.
//
// The convention (docs/mcp-endpoint.md, "Our own servers: action + entity, and can"):
//   - A tool is an action on an entity: rollout_restart(app), logs(app, since), get_pods(app).
//     Arguments are typed (string with an optional enum, integer, boolean); entity arguments name
//     what the action acts on and are marked Entity. No free-text argument where an id or enum fits.
//   - Every server lists `can` with {"action": <one of its tool names>, "entity": {<that tool's
//     entity arguments>}} and answers {"verdict": "yes" | "no" | "unverified", "reason", "as"}.
//     "unverified" when the server can't check (the plan then marks the step unverified); "as" names
//     the identity checked (the service account, the DB role). `can` never acts and is read-only.
//   - A call's arguments are checked against the declared types before the tool runs: an unknown
//     argument or a wrong type is a tool error, never a guess.
//
// Usage:
//
//	s := &mcpserve.Server{Name: "k8s-ops", Version: "1", Tools: []mcpserve.Tool{{
//		Name: "logs", Description: "recent logs of an app",
//		Args: []mcpserve.Arg{{Name: "app", Type: "string", Enum: apps, Entity: true, Required: true}, {Name: "since", Type: "string"}},
//		ReadOnly: true,
//		Call: func(ctx context.Context, a map[string]any) (string, error) { ... },
//		Can:  func(ctx context.Context, entity map[string]any) mcpserve.Verdict { ... },
//	}}}
//	s.ServeStdio(ctx, os.Stdin, os.Stdout)
package mcpserve

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/landovsky/cc-sandbox/internal/jsonstrict"
	"io"
	"regexp"
	"sort"
	"sync"
)

// ProtocolVersion is the MCP revision this server speaks.
const ProtocolVersion = "2025-06-18"

// Arg is one typed tool argument.
type Arg struct {
	Name        string
	Type        string // "string" | "integer" | "boolean"
	Enum        []string
	Description string
	Required    bool
	Entity      bool // names what the action acts on: part of `can`'s entity
}

// Verdict is `can`'s answer.
type Verdict struct {
	Verdict string `json:"verdict"` // yes | no | unverified
	Reason  string `json:"reason"`
	As      string `json:"as,omitempty"` // the identity checked (service account, DB role)
}

// Yes, No and Unverified build verdicts.
func Yes(as, why string) Verdict { return Verdict{"yes", why, as} }
func No(as, why string) Verdict  { return Verdict{"no", why, as} }
func Unverified(why string) Verdict {
	return Verdict{Verdict: "unverified", Reason: why}
}

// Tool is one action + entity tool.
type Tool struct {
	Name        string
	Description string
	Args        []Arg
	ReadOnly    bool
	Destructive bool
	Call        func(ctx context.Context, args map[string]any) (string, error)
	// Can answers whether this server's identity may run this tool on entity (only the Entity args).
	// nil = "unverified".
	Can func(ctx context.Context, entity map[string]any) Verdict
}

// Server is a stdio MCP server with the `can` tool added.
type Server struct {
	Name    string
	Version string
	Tools   []Tool
}

var toolNameRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// Validate checks the convention: action names, typed args, at least one Entity arg per tool, and
// no tool named "can".
func (s *Server) Validate() error {
	if len(s.Tools) == 0 {
		return errors.New("a server needs at least one tool")
	}
	seen := map[string]bool{}
	for _, t := range s.Tools {
		if !toolNameRe.MatchString(t.Name) || t.Name == "can" || seen[t.Name] {
			return fmt.Errorf("tool %q: name must be action_entity style ([a-z][a-z0-9_]*), unique, and not \"can\"", t.Name)
		}
		seen[t.Name] = true
		if t.Call == nil {
			return fmt.Errorf("tool %s: no Call", t.Name)
		}
		entity, names := false, map[string]bool{}
		for _, a := range t.Args {
			if !toolNameRe.MatchString(a.Name) || names[a.Name] || a.Name == "action" {
				return fmt.Errorf("tool %s: argument %q", t.Name, a.Name)
			}
			names[a.Name] = true
			switch a.Type {
			case "string", "integer", "boolean":
			default:
				return fmt.Errorf("tool %s: argument %s has type %q (string, integer or boolean)", t.Name, a.Name, a.Type)
			}
			if len(a.Enum) > 0 && a.Type != "string" {
				return fmt.Errorf("tool %s: argument %s: enum only on strings", t.Name, a.Name)
			}
			entity = entity || a.Entity
		}
		if !entity {
			return fmt.Errorf("tool %s: no Entity argument; an action must name what it acts on", t.Name)
		}
	}
	return nil
}

func (s *Server) tool(name string) *Tool {
	for i := range s.Tools {
		if s.Tools[i].Name == name {
			return &s.Tools[i]
		}
	}
	return nil
}

func schema(args []Arg) map[string]any {
	props := map[string]any{}
	var req []string
	for _, a := range args {
		p := map[string]any{"type": a.Type}
		if a.Description != "" {
			p["description"] = a.Description
		}
		if len(a.Enum) > 0 {
			p["enum"] = a.Enum
		}
		props[a.Name] = p
		if a.Required {
			req = append(req, a.Name)
		}
	}
	out := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	if len(req) > 0 {
		out["required"] = req
	}
	return out
}

// toolList is tools/list's result: the server's tools plus `can`.
func (s *Server) toolList() []any {
	var names []string
	var out []any
	for _, t := range s.Tools {
		names = append(names, t.Name)
		out = append(out, map[string]any{"name": t.Name, "description": t.Description, "inputSchema": schema(t.Args),
			"annotations": map[string]any{"readOnlyHint": t.ReadOnly, "destructiveHint": t.Destructive}})
	}
	sort.Strings(names)
	out = append(out, map[string]any{
		"name":        "can",
		"description": "Whether this server's identity may run ACTION on the entity given by that action's entity arguments, without doing it. verdict: yes | no | unverified (this server can't check). Use it to plan permissions that grant no more than you may do.",
		"inputSchema": map[string]any{"type": "object", "required": []string{"action"},
			"properties":  map[string]any{"action": map[string]any{"type": "string", "enum": names}},
			"description": "action, plus that action's entity arguments at the top level (e.g. {\"action\":\"logs\",\"app\":\"pharmacy\"})"},
		"outputSchema": map[string]any{"type": "object", "required": []string{"verdict", "reason"},
			"properties": map[string]any{"verdict": map[string]any{"type": "string", "enum": []string{"yes", "no", "unverified"}},
				"reason": map[string]any{"type": "string"}, "as": map[string]any{"type": "string"}}},
		"annotations": map[string]any{"readOnlyHint": true, "destructiveHint": false},
	})
	return out
}

// checkArgs refuses unknown arguments, wrong types, values outside an enum and missing required ones.
// entityOnly limits the accepted arguments to the Entity ones (for `can`).
func checkArgs(args []Arg, got map[string]any, entityOnly bool) error {
	decl := map[string]Arg{}
	for _, a := range args {
		if !entityOnly || a.Entity {
			decl[a.Name] = a
		}
	}
	for k, v := range got {
		a, ok := decl[k]
		if !ok {
			return fmt.Errorf("unknown argument %q", k)
		}
		switch a.Type {
		case "string":
			s, ok := v.(string)
			if !ok {
				return fmt.Errorf("argument %s must be a string", k)
			}
			if len(a.Enum) > 0 && !contains(a.Enum, s) {
				return fmt.Errorf("argument %s must be one of %v", k, a.Enum)
			}
		case "integer":
			n, ok := v.(json.Number)
			if _, err := n.Int64(); !ok || err != nil {
				return fmt.Errorf("argument %s must be an integer", k)
			}
		case "boolean":
			if _, ok := v.(bool); !ok {
				return fmt.Errorf("argument %s must be a boolean", k)
			}
		}
	}
	for _, a := range decl {
		if _, ok := got[a.Name]; a.Required && !ok {
			return fmt.Errorf("argument %s is required", a.Name)
		}
	}
	return nil
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

type rpcMsg struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
}

func textResult(text string, isErr bool) map[string]any {
	return map[string]any{"content": []any{map[string]any{"type": "text", "text": text}}, "isError": isErr}
}

// handle answers one request; it returns nil for a notification.
func (s *Server) handle(ctx context.Context, m *rpcMsg) any {
	if len(m.ID) == 0 {
		return nil
	}
	reply := func(result any) any { return map[string]any{"jsonrpc": "2.0", "id": m.ID, "result": result} }
	fail := func(code int, msg string) any {
		return map[string]any{"jsonrpc": "2.0", "id": m.ID, "error": map[string]any{"code": code, "message": msg}}
	}
	switch m.Method {
	case "initialize":
		return reply(map[string]any{"protocolVersion": ProtocolVersion, "capabilities": map[string]any{"tools": map[string]any{}},
			"serverInfo": map[string]any{"name": s.Name, "version": s.Version}})
	case "ping":
		return reply(map[string]any{})
	case "tools/list":
		return reply(map[string]any{"tools": s.toolList()})
	case "tools/call":
		// exact keys only: what a checker in front read is what runs here (jsonstrict)
		params, err := jsonstrict.Object(m.Params, true, "name", "arguments", "_meta")
		if err != nil {
			return fail(-32602, "params: "+err.Error())
		}
		var name string
		if json.Unmarshal(params["name"], &name) != nil || name == "" {
			return fail(-32602, "params.name must be a tool name")
		}
		known := []string{"action"} // can's
		t := s.tool(name)
		if t != nil {
			known = nil
			for _, a := range t.Args {
				known = append(known, a.Name)
			}
		} else if name == "can" {
			for _, x := range s.Tools {
				for _, a := range x.Args {
					known = append(known, a.Name)
				}
			}
		} else {
			return fail(-32602, "unknown tool "+name)
		}
		args := map[string]any{}
		if raw, ok := params["arguments"]; ok && string(bytes.TrimSpace(raw)) != "null" {
			obj, err := jsonstrict.Object(raw, false, known...)
			if err != nil {
				return reply(textResult("arguments: "+err.Error(), true))
			}
			for k, v := range obj {
				dec := json.NewDecoder(bytes.NewReader(v))
				dec.UseNumber()
				var x any
				if dec.Decode(&x) != nil {
					return reply(textResult("arguments: bad value", true))
				}
				args[k] = x
			}
		}
		if name == "can" {
			return reply(s.can(ctx, args))
		}
		if err := checkArgs(t.Args, args, false); err != nil {
			return reply(textResult(err.Error(), true))
		}
		out, err := t.Call(ctx, args)
		if err != nil {
			return reply(textResult(err.Error(), true))
		}
		return reply(textResult(out, false))
	}
	return fail(-32601, "method not found")
}

// can answers the standard `can` tool.
func (s *Server) can(ctx context.Context, args map[string]any) any {
	action, _ := args["action"].(string)
	if action == "" {
		return textResult("can takes {action, <the action's entity arguments>}", true)
	}
	entity := map[string]any{}
	for k, v := range args {
		if k != "action" {
			entity[k] = v
		}
	}
	t := s.tool(action)
	if t == nil {
		return textResult("unknown action "+action, true)
	}
	if err := checkArgs(t.Args, entity, true); err != nil {
		return textResult(err.Error(), true)
	}
	v := Unverified("this server can't check " + action)
	if t.Can != nil {
		func() {
			defer func() {
				if recover() != nil {
					v = Unverified("the check for " + action + " failed")
				}
			}()
			v = t.Can(ctx, entity)
		}()
	}
	if v.Verdict != "yes" && v.Verdict != "no" {
		v.Verdict = "unverified" // anything else is not a yes
	}
	b, _ := json.Marshal(v)
	return map[string]any{"content": []any{map[string]any{"type": "text", "text": string(b)}}, "structuredContent": v, "isError": false}
}

// MaxLine bounds one request; a longer line is discarded with a -32600 reply and serving goes on.
const MaxLine = 8 << 20

// MaxInFlight bounds the requests handled at once; past it, reading waits.
const MaxInFlight = 32

// ServeStdio reads newline-delimited JSON-RPC from in and writes replies to out until in ends, ctx is
// done or out fails. Requests are answered concurrently (so Call and Can must be safe for concurrent
// use), at most MaxInFlight at a time; writes are serialised. A panic in Call or Can is that call's
// error (Can: "unverified"), never the server's end.
func (s *Server) ServeStdio(ctx context.Context, in io.Reader, out io.Writer) error {
	if err := s.Validate(); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var mu sync.Mutex
	var wg sync.WaitGroup
	var werr error
	enc := json.NewEncoder(out)
	write := func(v any) {
		mu.Lock()
		defer mu.Unlock()
		if werr == nil {
			if werr = enc.Encode(v); werr != nil {
				cancel()
			}
		}
	}
	lines := make(chan []byte)
	rerr := make(chan error, 1)
	go func() { // the reader: stdin can't be interrupted, so ctx is watched below, not here
		r := bufio.NewReaderSize(in, 64<<10)
		for {
			line, over, err := readLine(r)
			if over {
				line = []byte("\x00over")
			}
			if len(bytes.TrimSpace(line)) > 0 {
				select {
				case lines <- line:
				case <-ctx.Done():
					rerr <- nil
					return
				}
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					err = nil
				}
				rerr <- err
				return
			}
		}
	}()
	sem := make(chan struct{}, MaxInFlight)
	var result error
loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case err := <-rerr:
			result = err
			break loop
		case line := <-lines:
			if string(line) == "\x00over" {
				write(map[string]any{"jsonrpc": "2.0", "id": nil, "error": map[string]any{"code": -32600, "message": "request too large"}})
				continue
			}
			env, err := jsonstrict.Object(line, true, "jsonrpc", "id", "method", "params", "result", "error")
			if err != nil {
				write(map[string]any{"jsonrpc": "2.0", "id": nil, "error": map[string]any{"code": -32700, "message": "parse error: " + err.Error()}})
				continue
			}
			m := rpcMsg{ID: env["id"], Params: env["params"]}
			if raw, ok := env["method"]; ok && json.Unmarshal(raw, &m.Method) != nil {
				write(map[string]any{"jsonrpc": "2.0", "id": nil, "error": map[string]any{"code": -32600, "message": "method must be a string"}})
				continue
			}
			if m.Method == "" {
				continue // a client's response or junk without a method: nothing to answer
			}
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				break loop
			}
			wg.Add(1)
			go func(m rpcMsg) {
				defer wg.Done()
				defer func() { <-sem }()
				if r := s.safeHandle(ctx, &m); r != nil {
					write(r)
				}
			}(m)
		}
	}
	wg.Wait()
	mu.Lock()
	defer mu.Unlock()
	if result == nil {
		result = werr
	}
	return result
}

// safeHandle turns a panic in a tool into that request's error.
func (s *Server) safeHandle(ctx context.Context, m *rpcMsg) (out any) {
	defer func() {
		if p := recover(); p != nil {
			out = map[string]any{"jsonrpc": "2.0", "id": m.ID, "error": map[string]any{"code": -32603, "message": "internal error in the tool"}}
		}
	}()
	return s.handle(ctx, m)
}

// readLine reads one line of at most MaxLine bytes; over reports a longer one (discarded).
func readLine(r *bufio.Reader) (line []byte, over bool, err error) {
	for {
		frag, e := r.ReadSlice('\n')
		if !over {
			if len(line)+len(frag) > MaxLine {
				over, line = true, nil
			} else {
				line = append(line, frag...)
			}
		}
		if e == bufio.ErrBufferFull {
			continue
		}
		return line, over, e
	}
}
