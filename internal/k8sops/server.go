// server.go is the stdio MCP side: newline-delimited JSON-RPC on stdin/stdout, the way
// `ccsbx mcp wrap` runs a child. The server is stateless per call (the wrapper shares one child among
// all callers, docs/mcp-endpoint.md), answers calls concurrently (a slow logs call must not hold up
// a get_pods), and writes one JSON line per tools/call to stderr (the wrapper's journal): tool, app
// (only a configured name, never what the caller typed), result, ms. Argument values otherwise never
// reach the log.
package k8sops

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

// Protocol versions this server speaks; it answers the client's if listed, else the newest.
var protocolVersions = []string{"2025-06-18", "2025-03-26", "2024-11-05"}

// Server runs the stdio loop.
type Server struct {
	Ops         *Ops
	Version     string
	CallTimeout time.Duration
	MaxInFlight int
	Log         io.Writer

	wmu  sync.Mutex
	lmu  sync.Mutex
	out  *bufio.Writer
	wg   sync.WaitGroup
	sema chan struct{}
}

const maxMsg = 4 << 20

type rpcErr struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// Serve reads requests until in ends, then waits for the calls in flight.
func (s *Server) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	s.out = bufio.NewWriter(out)
	s.sema = make(chan struct{}, max(1, s.MaxInFlight))
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64<<10), maxMsg)
	for sc.Scan() {
		line := append([]byte(nil), sc.Bytes()...)
		if len(trimSpace(line)) == 0 {
			continue
		}
		s.handle(ctx, line)
	}
	s.wg.Wait()
	if err := sc.Err(); err != nil {
		return fmt.Errorf("stdin: %v", err)
	}
	return nil
}

func trimSpace(b []byte) []byte {
	for len(b) > 0 && (b[0] == ' ' || b[0] == '\t' || b[0] == '\r') {
		b = b[1:]
	}
	for len(b) > 0 && (b[len(b)-1] == ' ' || b[len(b)-1] == '\t' || b[len(b)-1] == '\r') {
		b = b[:len(b)-1]
	}
	return b
}

func (s *Server) send(v any) {
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	s.out.Write(b)
	s.out.WriteByte('\n')
	s.out.Flush()
}

func (s *Server) reply(id json.RawMessage, result any) {
	s.send(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
}

func (s *Server) fail(id json.RawMessage, code int, msg string) {
	if id == nil {
		id = json.RawMessage("null")
	}
	s.send(map[string]any{"jsonrpc": "2.0", "id": id, "error": rpcErr{code, msg}})
}

func (s *Server) logf(fields map[string]any) {
	if s.Log == nil {
		return
	}
	fields["ts"] = time.Now().UTC().Format(time.RFC3339Nano)
	b, _ := json.Marshal(fields)
	s.lmu.Lock()
	defer s.lmu.Unlock()
	s.Log.Write(append(b, '\n'))
}

// handle reads one message. The envelope is read as strictly as the arguments: exact keys, no
// duplicates, nothing unknown, so {"Method":...} is not a method here when the endpoint's checker
// saw none.
func (s *Server) handle(ctx context.Context, line []byte) {
	env, err := strictObject(line)
	if err != nil {
		s.fail(nil, -32700, "parse error: one JSON-RPC object per line")
		return
	}
	id, hasID := env["id"]
	for k := range env {
		switch k {
		case "jsonrpc", "id", "method", "params", "result", "error":
		default:
			s.fail(id, -32600, "invalid request: unknown member")
			return
		}
	}
	var method string
	if m, ok := env["method"]; !ok || json.Unmarshal(m, &method) != nil {
		if hasID && (env["result"] != nil || env["error"] != nil) {
			return // a response to nothing we asked: drop it
		}
		s.fail(id, -32600, "invalid request: no method")
		return
	}
	if !hasID {
		return // notifications (initialized, cancelled, ...) need no answer, and this server keeps no state
	}
	switch method {
	case "initialize":
		s.reply(id, s.initialize(env["params"]))
	case "ping":
		s.reply(id, map[string]any{})
	case "tools/list":
		s.reply(id, map[string]any{"tools": s.tools()})
	case "tools/call":
		s.wg.Add(1)
		s.sema <- struct{}{}
		go func() {
			defer func() { <-s.sema; s.wg.Done() }()
			s.call(ctx, id, env["params"])
		}()
	default:
		s.fail(id, -32601, "method not found")
	}
}

func (s *Server) initialize(params json.RawMessage) map[string]any {
	v := protocolVersions[0]
	var p struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	json.Unmarshal(params, &p)
	for _, ok := range protocolVersions {
		if p.ProtocolVersion == ok {
			v = ok
		}
	}
	return map[string]any{
		"protocolVersion": v,
		"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
		"serverInfo":      map[string]any{"name": "ccsbx-k8s-ops", "version": s.Version},
		"instructions": "Narrow Kubernetes actions on named apps. Call can(action, entity) first to see what this " +
			"server may do on an app, then propose a Cedar policy for no more than the task needs.",
	}
}

func (s *Server) call(ctx context.Context, id json.RawMessage, params json.RawMessage) {
	p, err := strictObject(params)
	if err != nil {
		s.fail(id, -32602, "invalid params: want an object")
		return
	}
	var name string
	for k, v := range p {
		switch k {
		case "name":
			if json.Unmarshal(v, &name) != nil {
				s.fail(id, -32602, "invalid params: name must be a string")
				return
			}
		case "arguments", "_meta":
		default:
			s.fail(id, -32602, "invalid params: unknown member")
			return
		}
	}
	start := time.Now()
	cctx, cancel := context.WithTimeout(ctx, s.CallTimeout)
	defer cancel()
	text, err := s.Ops.Call(cctx, name, p["arguments"])
	entry := map[string]any{"event": "call", "tool": name, "ms": time.Since(start).Milliseconds()}
	if a, err := args(p["arguments"], nil, "app", "since", "action", "entity"); err == nil {
		if _, known := s.Ops.Apps[a["app"]]; known {
			entry["app"] = a["app"]
		}
	}
	switch {
	case errors.Is(err, errUnknownTool):
		entry["tool"], entry["result"] = "?", "unknown-tool"
		s.logf(entry)
		s.fail(id, -32602, "unknown tool")
		return
	case err != nil:
		var ae errArgs
		if errors.As(err, &ae) {
			entry["result"] = "bad-arguments"
		} else {
			entry["result"] = "error"
		}
		s.logf(entry)
		s.reply(id, map[string]any{"content": []any{map[string]any{"type": "text", "text": err.Error()}}, "isError": true})
		return
	}
	entry["result"] = "ok"
	entry["bytes"] = len(text)
	s.logf(entry)
	s.reply(id, map[string]any{"content": []any{map[string]any{"type": "text", "text": text}}, "isError": false})
}

// tools is the tools/list answer. The app argument is an enum of the configured apps, so the agent
// sees the names it may use without a call.
func (s *Server) tools() []any {
	apps := s.Ops.Apps.Names()
	app := map[string]any{"type": "string", "enum": apps, "description": "the app (Cedar entity App::\"<app>\")"}
	obj := func(props map[string]any, req ...string) map[string]any {
		return map[string]any{"type": "object", "properties": props, "required": req, "additionalProperties": false}
	}
	return []any{
		map[string]any{"name": ToolPods,
			"description": "List the pods of an app's deployments: phase, ready containers, restarts, start time, node, images.",
			"inputSchema": obj(map[string]any{"app": app}, "app"),
			"annotations": map[string]any{"readOnlyHint": true, "openWorldHint": false}},
		map[string]any{"name": ToolLogs,
			"description": fmt.Sprintf("Read the logs of every container of an app's pods for the last `since` (default 15m, at most %s), with timestamps, at most %d bytes in all.", s.Ops.MaxSince, s.Ops.MaxLogBytes),
			"inputSchema": obj(map[string]any{"app": app, "since": map[string]any{"type": "string", "pattern": sinceRe.String(),
				"description": "how far back: a whole number and s, m or h, e.g. 90s, 15m, 2h"}}, "app"),
			"annotations": map[string]any{"readOnlyHint": true, "openWorldHint": false}},
		map[string]any{"name": ToolRestart,
			"description": "Restart an app: `kubectl rollout restart` of each of its deployments (pods are replaced one by one per the deployment's strategy).",
			"inputSchema": obj(map[string]any{"app": app}, "app"),
			"annotations": map[string]any{"readOnlyHint": false, "destructiveHint": true, "idempotentHint": false, "openWorldHint": false}},
		map[string]any{"name": ToolCan,
			"description": "What this server may do on an app: for an action (get_pods, logs, rollout_restart, or * for all) and an entity (App::\"<app>\" or the bare name), whether the app is configured and the service account's RBAC allows each API call. Use it before proposing a policy.",
			"inputSchema": obj(map[string]any{
				"action": map[string]any{"type": "string", "enum": append(append([]string{}, Actions...), "*")},
				"entity": map[string]any{"type": "string", "description": "App::\"<app>\" or <app>"}}, "action", "entity"),
			"annotations": map[string]any{"readOnlyHint": true, "openWorldHint": false}},
	}
}
