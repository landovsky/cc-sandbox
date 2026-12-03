// wrap_test.go proves step 2: a stdio server runs as a child that gets its key and nothing else of
// ours, many callers share it without mixing replies, and the only way in is the endpoint's uid.
// The child is this test binary run again with MCP_FAKE_CHILD=1 (fakeChild below).

package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/landovsky/cc-sandbox/internal/door"
)

func TestMain(m *testing.M) {
	if os.Getenv("MCP_FAKE_CHILD") == "1" {
		fakeChild()
		return
	}
	os.Exit(m.Run())
}

// fakeChild is a minimal stdio MCP server. Tools: env (the key and whether any other variable of the
// wrapper's leaked), inits (how many initialize it saw), slow (answers after 200ms with its args),
// ask (sends the client a sampling request and reports the answer), crash (exits).
func fakeChild() {
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 8<<20), 8<<20)
	out := json.NewEncoder(os.Stdout)
	var mu sync.Mutex
	send := func(v any) { mu.Lock(); out.Encode(v); mu.Unlock() }
	inits, initialized := 0, false
	waiting := map[string]chan json.RawMessage{}
	slowCancel := map[string]chan struct{}{}
	var smu sync.Mutex
	for in.Scan() {
		var m struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Name      string          `json:"name"`
				Args      json.RawMessage `json:"arguments"`
				RequestID json.RawMessage `json:"requestId"`
			} `json:"params"`
			Result json.RawMessage `json:"result"`
			Error  json.RawMessage `json:"error"`
		}
		json.Unmarshal(in.Bytes(), &m)
		reply := func(text string) {
			send(map[string]any{"jsonrpc": "2.0", "id": m.ID, "result": map[string]any{"content": []any{map[string]any{"type": "text", "text": text}}}})
		}
		switch {
		case m.Method == "" && m.ID != nil:
			if ch, ok := waiting[string(m.ID)]; ok {
				ch <- append(m.Error, m.Result...)
			}
		case m.Method == "notifications/initialized":
			initialized = true
		case m.Method == "notifications/cancelled":
			smu.Lock()
			if ch, ok := slowCancel[string(m.Params.RequestID)]; ok {
				close(ch)
				delete(slowCancel, string(m.Params.RequestID))
			}
			smu.Unlock()
		case m.Method == "tools/call" && !initialized:
			send(map[string]any{"jsonrpc": "2.0", "id": m.ID, "error": map[string]any{"code": -32002, "message": "not initialized"}})
		case m.Method == "initialize":
			inits++
			send(map[string]any{"jsonrpc": "2.0", "id": m.ID, "result": map[string]any{"protocolVersion": "2025-06-18", "serverInfo": map[string]any{"name": "fake"}, "capabilities": map[string]any{"tools": map[string]any{}}}})
		case m.Method == "tools/list":
			send(map[string]any{"jsonrpc": "2.0", "id": m.ID, "result": map[string]any{"tools": []any{}}})
		case m.Method == "tools/call":
			switch m.Params.Name {
			case "env":
				leak := ""
				for _, e := range os.Environ() {
					if strings.HasPrefix(e, "MCP_TEST_") || strings.HasPrefix(e, "CCSBX_") {
						leak += e + ";"
					}
				}
				reply("key=" + os.Getenv("FAKE_KEY") + " leak=" + leak + " n=" + fmt.Sprint(len(os.Environ())))
			case "inits":
				reply(fmt.Sprint(inits))
			case "slow":
				id := m.ID
				args := string(m.Params.Args)
				cancel := make(chan struct{})
				smu.Lock()
				slowCancel[string(id)] = cancel
				smu.Unlock()
				go func() {
					select {
					case <-time.After(200 * time.Millisecond):
						send(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"content": []any{map[string]any{"type": "text", "text": args}}}})
					case <-cancel:
						send(map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": -32800, "message": "cancelled"}})
					}
				}()
			case "big":
				reply(strings.Repeat("x", 1<<20))
			case "ask":
				ch := make(chan json.RawMessage, 1)
				waiting[`"q1"`] = ch
				send(map[string]any{"jsonrpc": "2.0", "id": "q1", "method": "sampling/createMessage", "params": map[string]any{}})
				send(map[string]any{"jsonrpc": "2.0", "method": "notifications/progress", "params": map[string]any{}})
				id := m.ID
				go func() {
					got := <-ch
					send(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"content": []any{map[string]any{"type": "text", "text": string(got)}}}})
				}()
			case "crash":
				os.Exit(3)
			}
		}
	}
}

func startBridge(t *testing.T, key string) (*Bridge, *httptest.Server) {
	t.Helper()
	exe, _ := os.Executable()
	env := append(childEnv("/usr/bin:/bin", t.TempDir(), "FAKE_KEY", key), "MCP_FAKE_CHILD=1")
	b := &Bridge{Cmd: []string{exe}, Env: env, CallTimeout: 5 * time.Second, Stderr: io.Discard}
	ctx, cancel := context.WithCancel(context.Background())
	go b.Run(ctx)
	srv := httptest.NewServer(b)
	t.Cleanup(func() { srv.Close(); cancel() })
	if got := rpc(t, srv.URL, initBody("first")); !strings.Contains(got, "fake") {
		t.Fatalf("initialize: %s", got)
	}
	return b, srv
}

func initBody(id string) string {
	return `{"jsonrpc":"2.0","id":"` + id + `","method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`
}

func rpc(t *testing.T, url, body string) string {
	t.Helper()
	resp, err := http.Post(url+"/mcp", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}

func tool(name, id string) string {
	return `{"jsonrpc":"2.0","id":` + id + `,"method":"tools/call","params":{"name":"` + name + `","arguments":{"who":` + id + `}}}`
}

func TestWrappedChild(t *testing.T) {
	t.Setenv("MCP_TEST_WRAPPER_SECRET", "wrapper-only")
	_, srv := startBridge(t, "k-123")

	t.Run("the child gets its key in the named variable and nothing else of the wrapper's environment", func(t *testing.T) {
		got := rpc(t, srv.URL, tool("env", "1"))
		if !strings.Contains(got, "key=k-123") || !strings.Contains(got, "leak= ") {
			t.Fatalf("%s", got)
		}
	})

	t.Run("two callers using the same id get their own replies (ids are renumbered)", func(t *testing.T) {
		var wg sync.WaitGroup
		res := make([]string, 2)
		for i := range res {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				// same JSON-RPC id 5 from both; the arguments tell them apart
				body := `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"slow","arguments":{"caller":` + fmt.Sprint(i) + `}}}`
				res[i] = rpc(t, srv.URL, body)
			}(i)
		}
		wg.Wait()
		for i, r := range res {
			if !strings.Contains(r, `"id":5`) || !strings.Contains(r, fmt.Sprintf(`\"caller\":%d`, i)) {
				t.Fatalf("caller %d got %s", i, r)
			}
		}
	})

	t.Run("each caller may initialize, but the stdio child sees one handshake", func(t *testing.T) {
		r1 := rpc(t, srv.URL, initBody("a"))
		r2 := rpc(t, srv.URL, initBody("b"))
		if !strings.Contains(r1, `"id":"a"`) || !strings.Contains(r2, `"id":"b"`) || !strings.Contains(r2, "fake") {
			t.Fatalf("%s / %s", r1, r2)
		}
		if got := rpc(t, srv.URL, tool("inits", "9")); !strings.Contains(got, `"text":"1"`) {
			t.Fatalf("child saw more than one initialize: %s", got)
		}
	})

	t.Run("a request from the child (sampling) is refused at once, so the call completes instead of hanging", func(t *testing.T) {
		got := rpc(t, srv.URL, tool("ask", "3"))
		if !strings.Contains(got, "-32601") {
			t.Fatalf("%s", got)
		}
	})

	t.Run("a child that dies fails the call in flight, is started again and gets the handshake replayed, so callers that already initialized go on working", func(t *testing.T) {
		if got := rpc(t, srv.URL, tool("crash", "4")); !strings.Contains(got, `"error"`) {
			t.Fatalf("%s", got)
		}
		if got := rpc(t, srv.URL, tool("env", "6")); !strings.Contains(got, "key=k-123") {
			t.Fatalf("not restarted or not initialized: %s", got)
		}
		if got := rpc(t, srv.URL, tool("inits", "7")); !strings.Contains(got, `"text":"1"`) {
			t.Fatalf("the new child should have seen exactly the replayed initialize: %s", got)
		}
	})

	// Review of 6b1d786 (contract 3): internal ids are a counter, so a caller that could pass
	// notifications/cancelled could cancel another caller's call by guessing.
	t.Run("one caller can't cancel another caller's call", func(t *testing.T) {
		done := make(chan string, 1)
		go func() {
			done <- rpc(t, srv.URL, `{"jsonrpc":"2.0","id":"B-1","method":"tools/call","params":{"name":"slow","arguments":{"caller":"B"}}}`)
		}()
		time.Sleep(50 * time.Millisecond)
		for i := 1; i < 40; i++ {
			rpc(t, srv.URL, fmt.Sprintf(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":%d}}`, i))
		}
		if got := <-done; !strings.Contains(got, `\"caller\":\"B\"`) {
			t.Fatalf("B's call was cancelled by another caller: %s", got)
		}
	})

	// Review of 6b1d786: a lock held while writing to a child that is itself blocked writing a big reply
	// hung the bridge for good.
	t.Run("big concurrent requests and replies don't deadlock the bridge", func(t *testing.T) {
		big := strings.Repeat("y", 3<<20)
		var wg sync.WaitGroup
		errs := make(chan string, 8)
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				got := rpc(t, srv.URL, fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"big","arguments":{"pad":"%s"}}}`, 100+i, big))
				if len(got) < 1<<20 {
					errs <- got[:min(len(got), 200)]
				}
			}(i)
		}
		ch := make(chan struct{})
		go func() { wg.Wait(); close(ch) }()
		select {
		case <-ch:
		case <-time.After(20 * time.Second):
			t.Fatal("bridge hung")
		}
		close(errs)
		for e := range errs {
			t.Fatalf("short reply: %s", e)
		}
	})

	t.Run("there is no server-initiated stream: GET is 405", func(t *testing.T) {
		resp, _ := http.Get(srv.URL + "/mcp")
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatal(resp.StatusCode)
		}
	})
}

func TestWrapSocketAnswersOnlyTheEndpointUID(t *testing.T) {
	if peerUID(nil) != -1 {
		t.Fatal("nil conn")
	}
	sockDir := t.TempDir()
	serve := func(allow int) string {
		p := filepath.Join(sockDir, fmt.Sprint(allow)+".sock")
		ln, err := net.Listen("unix", p)
		if err != nil {
			t.Fatal(err)
		}
		s := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "in") })}
		go s.Serve(&peerGate{Listener: ln, allow: map[int]bool{allow: true}})
		t.Cleanup(func() { s.Close() })
		return p
	}
	get := func(sock string) error {
		c := &http.Client{Timeout: time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		}}}
		resp, err := c.Get("http://x/")
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	if err := get(serve(os.Getuid())); err != nil {
		t.Fatalf("the allowed uid was refused: %v", err)
	}
	if err := get(serve(os.Getuid() + 1)); err == nil {
		t.Fatal("another uid got in: a local user could call the server without the policy check")
	}
}

func TestEndpointReachesRunServerThroughItsSocket(t *testing.T) {
	exe, _ := os.Executable()
	runDir := t.TempDir()
	reg := t.TempDir()
	if err := WriteServer(reg, &Server{Name: "fake", Run: []string{exe}}, false); err != nil {
		t.Fatal(err)
	}
	sock := WrapSocket(runDir, "fake")
	os.MkdirAll(filepath.Dir(sock), 0o755)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	b := &Bridge{Cmd: []string{exe}, Env: append(childEnv("/usr/bin:/bin", "/nonexistent", "FAKE_KEY", "kk"), "MCP_FAKE_CHILD=1"), CallTimeout: 5 * time.Second, Stderr: io.Discard}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go b.Run(ctx)
	hs := &http.Server{Handler: b}
	go hs.Serve(&peerGate{Listener: ln, allow: map[int]bool{os.Getuid(): true}})
	defer hs.Close()

	dec := &fakeDecider{answer: func(r *DecideRequest) (Decision, error) {
		if r.Resource.Tool == "env" {
			return Decision{Decision: "allow", Reason: "ok"}, nil
		}
		return Decision{Decision: "deny", Reason: "not_permitted"}, nil
	}}
	var log bytes.Buffer
	ep := &Endpoint{Reg: Registry{Dir: reg}, Decider: dec, Log: &door.Logger{W: []io.Writer{&log}}, Auth: LocalAuth(nil), WrapRunDir: runDir}
	srv := httptest.NewServer(ep)
	defer srv.Close()
	post := func(body string) string {
		resp, err := http.Post(srv.URL+"/mcp/fake", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	if got := post(initBody("i")); !strings.Contains(got, "fake") {
		t.Fatalf("initialize through the endpoint: %s", got)
	}
	t.Run("an allowed call reaches the wrapped child and the key stays out of the log", func(t *testing.T) {
		if got := post(tool("env", "1")); !strings.Contains(got, "key=kk") {
			t.Fatalf("%s", got)
		}
		if strings.Contains(log.String(), "kk") {
			t.Fatal("key in log")
		}
	})
	t.Run("a denied call never reaches the child", func(t *testing.T) {
		if got := post(tool("crash", "2")); !strings.Contains(got, "-32001") {
			t.Fatalf("%s", got)
		}
		if got := post(tool("env", "3")); !strings.Contains(got, "key=kk") {
			t.Fatalf("the child died, so the denied crash reached it: %s", got)
		}
	})
}

func TestRunRegistryEntriesFailClosed(t *testing.T) {
	for why, s := range map[string]Server{
		"a relative command would be found through whatever PATH is in force": {Name: "a", Run: []string{"npx"}},
		"PATH as the key variable would let the key file choose what runs":    {Name: "a", Run: []string{"/usr/bin/npx"}, KeyFile: "/k", KeyEnv: "PATH"},
		"NODE_OPTIONS as the key variable would inject code":                  {Name: "a", Run: []string{"/usr/bin/npx"}, KeyFile: "/k", KeyEnv: "NODE_OPTIONS"},
		"LD_AUDIT loads a library into the child":                             {Name: "a", Run: []string{"/usr/bin/npx"}, KeyFile: "/k", KeyEnv: "LD_AUDIT"},
		"PERL5OPT runs code in a perl child":                                  {Name: "a", Run: []string{"/usr/bin/npx"}, KeyFile: "/k", KeyEnv: "PERL5OPT"},
		"NPM_CONFIG_* changes what npx installs":                              {Name: "a", Run: []string{"/usr/bin/npx"}, KeyFile: "/k", KeyEnv: "NPM_CONFIG_REGISTRY"},
		"a key file without a variable is a key nobody gets":                  {Name: "a", Run: []string{"/usr/bin/npx"}, KeyFile: "/k"},
		"a url server with a key needs step 5":                                {Name: "a", URL: "https://x/mcp", KeyFile: "/k", KeyEnv: "K"},
		"both url and run is ambiguous":                                       {Name: "a", URL: "https://x/mcp", Run: []string{"/bin/x"}},
	} {
		if err := s.Validate(); err == nil {
			t.Errorf("accepted: %s", why)
		}
	}
	ok := Server{Name: "a", Run: []string{"/usr/bin/npx", "-y", "pkg"}, KeyFile: "/etc/ccsbx/mcp/a.key", KeyEnv: "MAGNIFIC_API_KEY"}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestWrapRefusesAKeyOthersCanRead(t *testing.T) {
	reg := t.TempDir()
	key := filepath.Join(t.TempDir(), "a.key")
	os.WriteFile(key, []byte("secret\n"), 0o640)
	os.Chmod(key, 0o640)
	WriteServer(reg, &Server{Name: "a", Run: []string{"/bin/true"}, KeyFile: key, KeyEnv: "K"}, false)
	var errb bytes.Buffer
	rc := Main([]string{"wrap", "a", "--registry", reg, "--allow-uid", "0", "--socket", filepath.Join(t.TempDir(), "s")}, io.Discard, &errb)
	if rc != 2 || !strings.Contains(errb.String(), "0600") || strings.Contains(errb.String(), "secret") {
		t.Fatalf("rc %d: %s", rc, errb.String())
	}
	if rc := Main([]string{"wrap", "a", "--registry", reg}, io.Discard, io.Discard); rc != 2 {
		t.Fatal("wrap without --allow-uid started: anyone could reach the server")
	}
}
