// mcpserve_test.go proves the convention our own servers inherit: every server answers `can` without
// acting, says "unverified" rather than guess, and never runs a tool on arguments it didn't declare.

package mcpserve

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var calls atomic.Int32

func testServer() *Server {
	return &Server{Name: "k8s-ops", Version: "test", Tools: []Tool{
		{
			Name: "rollout_restart", Description: "restart an app's deployment", Destructive: true,
			Args: []Arg{{Name: "app", Type: "string", Enum: []string{"pharmacy", "hriste"}, Entity: true, Required: true}},
			Call: func(context.Context, map[string]any) (string, error) { calls.Add(1); return "restarted", nil },
			Can: func(_ context.Context, e map[string]any) Verdict {
				if e["app"] == "pharmacy" {
					return Yes("sa/k8s-ops", "rollout restart allowed in ns pharmacy")
				}
				return No("sa/k8s-ops", "no access to ns hriste")
			},
		},
		{
			Name: "logs", Description: "recent logs", ReadOnly: true,
			Args: []Arg{{Name: "app", Type: "string", Entity: true, Required: true}, {Name: "lines", Type: "integer"}},
			Call: func(context.Context, map[string]any) (string, error) { calls.Add(1); return "log lines", nil },
		},
		{
			Name: "odd", Description: "a Can that answers something else", ReadOnly: true,
			Args: []Arg{{Name: "app", Type: "string", Entity: true}},
			Call: func(context.Context, map[string]any) (string, error) { return "", nil },
			Can:  func(context.Context, map[string]any) Verdict { return Verdict{Verdict: "probably"} },
		},
	}}
}

// run feeds lines to the server and returns its replies by id.
func run(t *testing.T, s *Server, lines ...string) map[string]map[string]any {
	t.Helper()
	var out strings.Builder
	if err := s.ServeStdio(context.Background(), strings.NewReader(strings.Join(lines, "\n")+"\n"), &out); err != nil {
		t.Fatal(err)
	}
	got := map[string]map[string]any{}
	dec := json.NewDecoder(strings.NewReader(out.String()))
	for {
		var m map[string]any
		if err := dec.Decode(&m); err == io.EOF {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		id, _ := json.Marshal(m["id"])
		got[string(id)] = m
	}
	return got
}

func call(id, tool, args string) string {
	return `{"jsonrpc":"2.0","id":` + id + `,"method":"tools/call","params":{"name":"` + tool + `","arguments":` + args + `}}`
}

func verdictOf(t *testing.T, m map[string]any) Verdict {
	t.Helper()
	r := m["result"].(map[string]any)
	if r["isError"] == true {
		t.Fatalf("can errored: %v", r)
	}
	b, _ := json.Marshal(r["structuredContent"])
	var v Verdict
	json.Unmarshal(b, &v)
	return v
}

func isErr(m map[string]any) bool {
	r, _ := m["result"].(map[string]any)
	return r != nil && r["isError"] == true
}

func TestEveryServerListsCanOverItsOwnActions(t *testing.T) {
	got := run(t, testServer(), `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	tools := got["1"]["result"].(map[string]any)["tools"].([]any)
	var can map[string]any
	for _, x := range tools {
		if m := x.(map[string]any); m["name"] == "can" {
			can = m
		}
	}
	if can == nil {
		t.Fatal("no can tool: the planning skill can't check what this server may do")
	}
	enum := can["inputSchema"].(map[string]any)["properties"].(map[string]any)["action"].(map[string]any)["enum"].([]any)
	if len(can["inputSchema"].(map[string]any)["required"].([]any)) != 1 {
		t.Fatal("can's input is flat: action plus the entity arguments")
	}
	if len(enum) != 3 || can["annotations"].(map[string]any)["readOnlyHint"] != true {
		t.Fatalf("can lists actions %v and must be read-only", enum)
	}
}

func TestCanAnswersWithoutActing(t *testing.T) {
	calls.Store(0)
	got := run(t, testServer(),
		call("1", "can", `{"action":"rollout_restart","app":"pharmacy"}`),
		call("2", "can", `{"action":"rollout_restart","app":"hriste"}`),
		call("3", "can", `{"action":"logs","app":"pharmacy"}`),
		call("4", "can", `{"action":"odd","app":"x"}`),
	)
	if v := verdictOf(t, got["1"]); v.Verdict != "yes" || v.As != "sa/k8s-ops" {
		t.Errorf("yes case: %+v", v)
	}
	if v := verdictOf(t, got["2"]); v.Verdict != "no" {
		t.Errorf("no case: %+v", v)
	}
	if v := verdictOf(t, got["3"]); v.Verdict != "unverified" {
		t.Errorf("a server that can't check must say unverified, not yes: %+v", v)
	}
	if v := verdictOf(t, got["4"]); v.Verdict != "unverified" {
		t.Errorf("an answer other than yes/no is not a yes: %+v", v)
	}
	if calls.Load() != 0 {
		t.Fatal("can ran the action")
	}
}

func TestCanRefusesWhatIsNotTheActionsEntity(t *testing.T) {
	got := run(t, testServer(),
		call("1", "can", `{"action":"logs","app":"pharmacy","lines":5}`), // lines is not an entity arg
		call("2", "can", `{"action":"delete_everything"}`),
		call("3", "can", `{"action":"rollout_restart","app":"prod-db"}`), // outside the enum
		call("4", "can", `{"app":"pharmacy"}`),                           // no action
	)
	for id, m := range got {
		if !isErr(m) {
			t.Errorf("%s: %v", id, m)
		}
	}
}

func TestToolsRunOnlyOnDeclaredArguments(t *testing.T) {
	calls.Store(0)
	got := run(t, testServer(),
		call("1", "rollout_restart", `{"app":"pharmacy","namespace":"kube-system"}`), // undeclared
		call("2", "rollout_restart", `{"app":"other"}`),                              // outside the enum
		call("3", "logs", `{"app":"pharmacy","lines":"5"}`),                          // wrong type
		call("4", "logs", `{}`),                                                      // missing required
		call("5", "logs", `{"app":"pharmacy","lines":5}`),                            // fine
	)
	for _, id := range []string{"1", "2", "3", "4"} {
		if !isErr(got[id]) {
			t.Errorf("%s ran: %v", id, got[id])
		}
	}
	if isErr(got["5"]) || calls.Load() != 1 {
		t.Fatalf("the valid call: %v, calls %d", got["5"], calls.Load())
	}
}

func TestTheConventionIsEnforcedAtStart(t *testing.T) {
	noop := func(context.Context, map[string]any) (string, error) { return "", nil }
	for why, tl := range map[string]Tool{
		"a tool named can would shadow the standard one": {Name: "can", Args: []Arg{{Name: "a", Type: "string", Entity: true}}, Call: noop},
		"an action with no entity can't be checked":      {Name: "restart_all", Args: []Arg{{Name: "force", Type: "boolean"}}, Call: noop},
		"an untyped argument invites free text":          {Name: "x", Args: []Arg{{Name: "q", Type: "object", Entity: true}}, Call: noop},
		"an MCP-unsafe name":                             {Name: "Do-It", Args: []Arg{{Name: "a", Type: "string", Entity: true}}, Call: noop},
	} {
		if err := (&Server{Name: "s", Tools: []Tool{tl}}).ServeStdio(context.Background(), strings.NewReader(""), io.Discard); err == nil {
			t.Errorf("accepted: %s", why)
		}
	}
}

// Review of 7a39888 (MUST): one panicking check or tool, or one huge line, must not end the server
// every caller shares.
func TestOneBadRequestDoesNotEndTheServer(t *testing.T) {
	s := testServer()
	s.Tools = append(s.Tools, Tool{Name: "boom", Args: []Arg{{Name: "app", Type: "string", Entity: true}},
		Call: func(context.Context, map[string]any) (string, error) { panic("call") },
		Can:  func(context.Context, map[string]any) Verdict { panic("can") }})
	got := run(t, s,
		call("1", "can", `{"action":"boom","app":"a"}`),
		call("2", "boom", `{"app":"a"}`),
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"logs","arguments":{"app":"`+strings.Repeat("x", 9<<20)+`"}}}`,
		``,
		`{"jsonrpc":"2.0","id":4,"method":"ping"}`,
	)
	if v := verdictOf(t, got["1"]); v.Verdict != "unverified" {
		t.Errorf("a check that panics is unverified, not an answer: %+v", v)
	}
	if got["2"]["error"] == nil {
		t.Errorf("a tool that panics: %v", got["2"])
	}
	if got["null"]["error"] == nil {
		t.Errorf("an oversized line gets an error reply: %v", got["null"])
	}
	if got["4"]["result"] == nil {
		t.Fatal("the server stopped serving after a bad request")
	}
}

func TestCancellingTheContextStopsAServerWaitingOnStdin(t *testing.T) {
	pr, pw := io.Pipe()
	defer pw.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- testServer().ServeStdio(ctx, pr, io.Discard) }()
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("ServeStdio ignored the cancelled context while stdin was idle")
	}
}

// The manager's MUST-class ask (a5bffb, fb1012): a server behind any gateway must read a request
// exactly as a checker in front of it did. Each case is a body a lax decoder would read differently.
func TestRequestsAreReadExactlyOrRefused(t *testing.T) {
	calls.Store(0)
	got := run(t, testServer(),
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"logs","arguments":{"app":"hriste-prod","app":"pharmacy"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"logs","arguments":{"app":"pharmacy","App":"hriste"}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"logs","Name":"rollout_restart","arguments":{"app":"pharmacy"}}}`,
		`{"jsonrpc":"2.0","id":4,"Method":"tools/call","params":{"name":"logs","arguments":{"app":"pharmacy"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"logs","Arguments":{"app":"pharmacy"}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"logs","arguments":{"app":"pharmacy"},"extra":1}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","x":1,"params":{"name":"logs","arguments":{"app":"pharmacy"}}}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"logs","arguments":{"app":"pharmacy","\u017fince":"1h"}}}`,
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"can","arguments":{"action":"logs","APP":"pharmacy"}}}`,
		`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"logs","arguments":{"app":"pharmacy"}}}`,
	)
	for i := 1; i <= 9; i++ {
		id := fmt.Sprint(i)
		m := got[id]
		if m == nil {
			m = got["null"] // an envelope refused before its id was read
		}
		if m == nil || (m["error"] == nil && !isErr(m)) {
			t.Errorf("case %d was read laxly: %v", i, got[id])
		}
	}
	if isErr(got["10"]) || calls.Load() != 1 {
		t.Fatalf("only the exact request may run: calls %d, %v", calls.Load(), got["10"])
	}
}

func TestAnEnvelopeReadLaxlyIsNeverRun(t *testing.T) {
	for _, line := range []string{
		`{"jsonrpc":"2.0","id":4,"Method":"tools/call","params":{"name":"logs","arguments":{"app":"pharmacy"}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","x":1,"params":{"name":"logs","arguments":{"app":"pharmacy"}}}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","method":"ping","params":{"name":"logs","arguments":{"app":"pharmacy"}}}`,
	} {
		calls.Store(0)
		got := run(t, testServer(), line)
		if got["null"]["error"] == nil || calls.Load() != 0 {
			t.Errorf("%s: %v, calls %d", line, got, calls.Load())
		}
	}
}
