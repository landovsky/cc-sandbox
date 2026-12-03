// server.go puts the tools on internal/mcpserve, the stdio MCP server our own servers share (the
// action + entity convention and the standard `can`, irreversible (c)). mcpserve reads the protocol
// and checks arguments; this file declares the tools, bounds each call in time, and writes one JSON
// line per call to stderr (the wrapper's journal): tool, result, ms, and the app only when it is a
// configured name. Argument values otherwise never reach the log. The server keeps no state between
// calls: the wrapper shares one child among all callers (docs/mcp-endpoint.md).
package k8sops

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/landovsky/cc-sandbox/internal/mcpserve"
)

// Server is the k8s-ops MCP server.
type Server struct {
	Ops         *Ops
	Version     string
	CallTimeout time.Duration
	Log         io.Writer

	lmu sync.Mutex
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

// wrap bounds a call in time and logs it.
func (s *Server) wrap(tool string, f func(ctx context.Context, app string, a map[string]any) (string, error)) func(context.Context, map[string]any) (string, error) {
	return func(ctx context.Context, a map[string]any) (string, error) {
		start := time.Now()
		app, _ := a["app"].(string)
		ctx, cancel := context.WithTimeout(ctx, s.CallTimeout)
		defer cancel()
		out, err := f(ctx, app, a)
		e := map[string]any{"event": "call", "tool": tool, "ms": time.Since(start).Milliseconds(), "result": "ok"}
		if _, known := s.Ops.Apps[app]; known {
			e["app"] = app
		}
		if err != nil {
			e["result"] = "error"
			if _, bad := err.(errArgs); bad {
				e["result"] = "bad-arguments"
			}
		} else {
			e["bytes"] = len(out)
		}
		s.logf(e)
		return out, err
	}
}

func (s *Server) canFor(tool string) func(context.Context, map[string]any) mcpserve.Verdict {
	return func(ctx context.Context, entity map[string]any) mcpserve.Verdict {
		app, _ := entity["app"].(string)
		ctx, cancel := context.WithTimeout(ctx, s.CallTimeout)
		defer cancel()
		v := s.Ops.can(ctx, tool, app)
		e := map[string]any{"event": "call", "tool": ToolCan, "action": tool, "result": v.Verdict}
		if _, known := s.Ops.Apps[app]; known {
			e["app"] = app
		}
		s.logf(e)
		return v
	}
}

// MCP is the mcpserve server with the three tools.
func (s *Server) MCP() *mcpserve.Server {
	o := s.Ops
	app := mcpserve.Arg{Name: "app", Type: "string", Enum: o.Apps.Names(), Entity: true, Required: true,
		Description: `the app (Cedar entity App::"<app>")`}
	return &mcpserve.Server{Name: "ccsbx-k8s-ops", Version: s.Version, Tools: []mcpserve.Tool{
		{
			Name:        ToolPods,
			Description: "List the pods of an app's deployments: phase, ready containers, restarts, start time, node, images.",
			Args:        []mcpserve.Arg{app},
			ReadOnly:    true,
			Call:        s.wrap(ToolPods, func(ctx context.Context, name string, _ map[string]any) (string, error) { return o.pods(ctx, name) }),
			Can:         s.canFor(ToolPods),
		},
		{
			Name: ToolLogs,
			Description: fmt.Sprintf("Read the logs of every container of an app's pods for the last `since` (default 15m, at most %s), "+
				"with timestamps, at most %d bytes in all.", o.MaxSince, o.MaxLogBytes),
			Args: []mcpserve.Arg{app, {Name: "since", Type: "string",
				Description: "how far back: a whole number and s, m or h, e.g. 90s, 15m, 2h (default 15m)"}},
			ReadOnly: true,
			Call: s.wrap(ToolLogs, func(ctx context.Context, name string, a map[string]any) (string, error) {
				since, _ := a["since"].(string)
				return o.logs(ctx, name, since)
			}),
			Can: s.canFor(ToolLogs),
		},
		{
			Name:        ToolRestart,
			Description: "Restart an app: `kubectl rollout restart` of each of its deployments (pods are replaced per the deployment's strategy).",
			Args:        []mcpserve.Arg{app},
			Destructive: true,
			Call:        s.wrap(ToolRestart, func(ctx context.Context, name string, _ map[string]any) (string, error) { return o.restart(ctx, name) }),
			Can:         s.canFor(ToolRestart),
		},
	}}
}

// Serve runs the stdio loop until in ends.
func (s *Server) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	return s.MCP().ServeStdio(ctx, in, out)
}
