// wrap.go is `ccsbx mcp wrap NAME` (plan step 2): it runs a stdio MCP server as a child under the
// wrapper's own uid and serves it as streamable HTTP on a unix socket only the endpoint may use. It
// exists so a stdio server (shape B, and our own k8s-ops/db-ops) gets its key from a file only its
// uid can read, and so the only way to it is through the endpoint's policy check.
//
// Why a socket and not a loopback port: any local user can connect to 127.0.0.1, which would skip
// the checker. The socket answers only the uids in --allow-uid (SO_PEERCRED; the endpoint's uid on
// hp). Why the wrapper and not the endpoint starts the child: the endpoint holds no capability, so it
// can't start a process as another uid; systemd does (ccsbx-mcp-wrap@NAME.service, User=ccsbx-mcp-NAME).
//
// The bridge: one child serves every caller. Request ids are renumbered on the way in and restored
// on the way out, so two callers' "id":1 never collide. The first initialize goes to the child and
// its result is kept; later ones are answered from it, and only the first notifications/initialized
// is passed on (a stdio server expects one handshake per process). A request the child sends (sampling,
// roots, elicitation) is answered at once with "method not found": there is no client to ask. Child
// notifications are dropped (counted). If the child exits, every pending call gets an error and the
// child is started again with backoff.

package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/landovsky/cc-sandbox/internal/model"
)

// DefaultWrapRunDir is where wrapper sockets live: <dir>/ccsbx-mcp-wrap-<name>/mcp.sock (the
// template unit's RuntimeDirectory).
const DefaultWrapRunDir = "/run"

// WrapSocket is the socket of wrapped server name under runDir.
func WrapSocket(runDir, name string) string {
	return filepath.Join(runDir, "ccsbx-mcp-wrap-"+name, "mcp.sock")
}

// maxLine bounds one message from the child.
const maxLine = 16 << 20

// Bridge connects HTTP callers to one stdio child.
type Bridge struct {
	Cmd         []string
	Env         []string
	CallTimeout time.Duration
	Logf        func(string, ...any)
	Stderr      io.Writer

	mu      sync.Mutex
	gen     int
	cur     *child        // the running child; nil between children
	up      chan struct{} // closed when cur is ready (initialized, if a handshake is known)
	next    int64
	initReq json.RawMessage // params of the first initialize, replayed to every new child
	initRes json.RawMessage // the current child's initialize result
	initMu  sync.Mutex      // one initialize at a time
	dropped int64
}

// child is one generation of the stdio process. Only its writer goroutine touches stdin, so no lock
// is ever held across I/O (a child blocked writing a big reply can't stall the bridge).
type child struct {
	gen     int
	writes  chan []byte
	done    chan struct{}
	ready   bool                  // guarded by Bridge.mu
	pending map[int64]chan []byte // guarded by Bridge.mu
}

func (b *Bridge) logf(f string, a ...any) {
	if b.Logf != nil {
		b.Logf(f, a...)
	}
}

// Run keeps a child running until ctx ends.
func (b *Bridge) Run(ctx context.Context) {
	backoff := time.Second
	for ctx.Err() == nil {
		start := time.Now()
		err := b.runOnce(ctx)
		if ctx.Err() != nil {
			return
		}
		if time.Since(start) > time.Minute {
			backoff = time.Second
		}
		b.logf("mcp wrap: child exited (%v); restarting in %s", err, backoff)
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff *= 2; backoff > 30*time.Second {
			backoff = 30 * time.Second
		}
	}
}

func (b *Bridge) runOnce(ctx context.Context) error {
	cmd := exec.CommandContext(ctx, b.Cmd[0], b.Cmd[1:]...)
	cmd.Env = b.Env
	cmd.Stderr = b.Stderr
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM) }
	cmd.WaitDelay = 5 * time.Second
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	b.mu.Lock()
	b.gen++
	c := &child{gen: b.gen, writes: make(chan []byte, 64), done: make(chan struct{}), pending: map[int64]chan []byte{}}
	b.cur, b.initRes = c, nil
	if b.up == nil {
		b.up = make(chan struct{})
	}
	replay := b.initReq
	b.mu.Unlock()

	go func() { // the only writer of stdin
		for {
			select {
			case m := <-c.writes:
				if _, err := in.Write(m); err != nil {
					return
				}
			case <-c.done:
				return
			}
		}
	}()
	readDone := make(chan struct{})
	go func() { b.readLoop(out, c); close(readDone) }()

	// A restarted child gets the first caller's handshake again: callers that already initialized
	// won't send it, and a stdio server may refuse calls before it.
	ready := true
	if replay != nil {
		hctx, cancel := context.WithTimeout(ctx, b.CallTimeout)
		res, err := b.handshake(hctx, c, replay)
		cancel()
		if err != nil {
			b.logf("mcp wrap: replayed initialize failed (%v); stopping this child", err)
			syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
			ready = false
		} else {
			b.mu.Lock()
			b.initRes = res
			b.mu.Unlock()
		}
	}
	if ready {
		b.mu.Lock()
		c.ready = true
		close(b.up)
		b.mu.Unlock()
	}

	<-readDone
	werr := cmd.Wait()
	close(c.done)
	b.mu.Lock()
	for id, ch := range c.pending {
		close(ch)
		delete(c.pending, id)
	}
	if !c.ready {
		close(b.up) // release waiters; they find no child and wait on the next one
	}
	b.cur, b.up = nil, make(chan struct{})
	b.mu.Unlock()
	return werr
}

func (b *Bridge) readLoop(out io.Reader, c *child) {
	r := bufio.NewReaderSize(out, 64<<10)
	for {
		line, err := readLine(r)
		if len(bytes.TrimSpace(line)) > 0 {
			b.fromChild(line, c)
		}
		if err != nil {
			return
		}
	}
}

// readLine reads one newline-terminated line of at most maxLine bytes; a longer one is discarded.
func readLine(r *bufio.Reader) ([]byte, error) {
	var buf []byte
	over := false
	for {
		frag, err := r.ReadSlice('\n')
		if !over {
			if len(buf)+len(frag) > maxLine {
				over, buf = true, nil
			} else {
				buf = append(buf, frag...)
			}
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if over {
			return nil, err
		}
		return buf, err
	}
}

// fromChild routes one message from the child.
func (b *Bridge) fromChild(line []byte, c *child) {
	top, err := objectKeys(line, "jsonrpc", "method", "id", "params", "result", "error")
	if err != nil {
		b.logf("mcp wrap: child sent a non-object line (%d bytes); dropped", len(line))
		return
	}
	_, hasMethod := top["method"]
	rawID, hasID := top["id"]
	switch {
	case hasMethod && hasID: // a request from the child: nobody to ask, so refuse it (never blocks)
		select {
		case c.writes <- append(rpcError(rawID, -32601, "the ccsbx MCP endpoint has no client to ask"), '\n'):
		default:
		}
	case hasMethod: // a notification
		b.mu.Lock()
		b.dropped++
		b.mu.Unlock()
	case hasID:
		id, err := strconv.ParseInt(string(rawID), 10, 64)
		if err != nil {
			return
		}
		b.mu.Lock()
		ch, ok := c.pending[id]
		delete(c.pending, id)
		b.mu.Unlock()
		if ok {
			ch <- line // buffered (1), never blocks
		}
	}
}

// send queues one message for c's stdin.
func send(ctx context.Context, c *child, msg []byte) error {
	select {
	case c.writes <- append(append([]byte(nil), msg...), '\n'):
		return nil
	case <-c.done:
		return errors.New("the wrapped server exited")
	case <-ctx.Done():
		return errors.New("the wrapped server did not take the call in time")
	}
}

// waitUp waits for a ready child.
func (b *Bridge) waitUp(ctx context.Context) (*child, error) {
	for {
		b.mu.Lock()
		if b.up == nil {
			b.up = make(chan struct{})
		}
		up, c := b.up, b.cur
		b.mu.Unlock()
		if c != nil && func() bool { b.mu.Lock(); defer b.mu.Unlock(); return c.ready }() {
			return c, nil
		}
		select {
		case <-ctx.Done():
			return nil, errors.New("the wrapped server is not running")
		case <-up:
		}
	}
}

// callOn sends one request to c with a fresh internal id and returns the child's response with the
// caller's id put back.
func (b *Bridge) callOn(ctx context.Context, c *child, top map[string]json.RawMessage) ([]byte, error) {
	callerID := top["id"]
	ch := make(chan []byte, 1)
	b.mu.Lock()
	if b.cur != c {
		b.mu.Unlock()
		return nil, errors.New("the wrapped server restarted")
	}
	b.next++
	id := b.next
	c.pending[id] = ch
	b.mu.Unlock()
	forget := func() { b.mu.Lock(); delete(c.pending, id); b.mu.Unlock() }
	out := map[string]json.RawMessage{}
	for k, v := range top {
		out[k] = v
	}
	out["id"] = json.RawMessage(strconv.FormatInt(id, 10))
	msg, err := json.Marshal(out)
	if err != nil {
		forget()
		return nil, err
	}
	if err := send(ctx, c, msg); err != nil {
		forget()
		return nil, err
	}
	select {
	case line, ok := <-ch:
		if !ok {
			return nil, errors.New("the wrapped server exited during the call")
		}
		resp, err := objectKeys(line)
		if err != nil {
			return nil, err
		}
		if callerID == nil {
			callerID = json.RawMessage("null")
		}
		resp["id"] = callerID
		return json.Marshal(resp)
	case <-ctx.Done():
		forget()
		return nil, errors.New("the wrapped server did not answer in time")
	}
}

// call sends one request (id renumbered) to the ready child.
func (b *Bridge) call(ctx context.Context, top map[string]json.RawMessage) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, b.CallTimeout)
	defer cancel()
	c, err := b.waitUp(ctx)
	if err != nil {
		return nil, err
	}
	return b.callOn(ctx, c, top)
}

// handshake sends initialize with params, then notifications/initialized, and returns the result.
func (b *Bridge) handshake(ctx context.Context, c *child, params json.RawMessage) (json.RawMessage, error) {
	out, err := b.callOn(ctx, c, map[string]json.RawMessage{"jsonrpc": json.RawMessage(`"2.0"`), "id": json.RawMessage(`0`),
		"method": json.RawMessage(`"initialize"`), "params": params})
	if err != nil {
		return nil, err
	}
	resp, err := objectKeys(out)
	if err != nil || resp["result"] == nil {
		return nil, errors.New("initialize was refused")
	}
	if err := send(ctx, c, []byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)); err != nil {
		return nil, err
	}
	return resp["result"], nil
}

// ServeHTTP is the streamable-HTTP side: POST /mcp only (no server-initiated stream: GET is 405).
func (b *Bridge) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/mcp" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "POST only (no server-initiated stream)", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBody))
	if err != nil {
		http.Error(w, "too large", http.StatusRequestEntityTooLarge)
		return
	}
	msg, err := ParseMsg(body)
	if err != nil {
		writeRPC(w, http.StatusBadRequest, nil, -32600, "not one JSON-RPC message")
		return
	}
	top, _ := objectKeys(body)
	if _, hasMethod := top["method"]; !hasMethod || len(msg.ID) == 0 {
		// Responses (to requests we answered ourselves) and every caller notification stop here. One
		// child serves all callers: notifications/cancelled carries a request id of the child's
		// numbering and would let one caller cancel another's call, and notifications/initialized is
		// the bridge's own to send (handshake).
		w.WriteHeader(http.StatusAccepted)
		return
	}
	var out []byte
	if msg.Method == "initialize" {
		out, err = b.initialize(r.Context(), top)
	} else {
		out, err = b.call(r.Context(), top)
	}
	if err != nil {
		writeRPC(w, http.StatusOK, msg.ID, -32603, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(out)
}

// initialize hands the first initialize to the child (with notifications/initialized after it) and
// answers later ones from its result. The protocol version is the first caller's.
func (b *Bridge) initialize(ctx context.Context, top map[string]json.RawMessage) ([]byte, error) {
	b.initMu.Lock()
	defer b.initMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, b.CallTimeout)
	defer cancel()
	c, err := b.waitUp(ctx)
	if err != nil {
		return nil, err
	}
	b.mu.Lock()
	cached, same := b.initRes, b.cur == c
	b.mu.Unlock()
	if cached == nil || !same {
		params := top["params"]
		if params == nil {
			params = json.RawMessage("{}")
		}
		if cached, err = b.handshake(ctx, c, params); err != nil {
			return nil, err
		}
		b.mu.Lock()
		if b.initReq == nil {
			b.initReq = params
		}
		b.initRes = cached
		b.mu.Unlock()
	}
	return json.Marshal(map[string]json.RawMessage{"jsonrpc": json.RawMessage(`"2.0"`), "id": top["id"], "result": cached})
}

func compact(b []byte) []byte {
	var c bytes.Buffer
	if json.Compact(&c, b) != nil {
		return b
	}
	return c.Bytes()
}

// childEnv is the child's whole environment: a fixed PATH, HOME, LANG, and the key. Nothing of the
// wrapper's own environment is passed on.
func childEnv(path, home, keyEnv, key string) []string {
	env := []string{"PATH=" + path, "HOME=" + home, "LANG=C.UTF-8"}
	if keyEnv != "" {
		env = append(env, keyEnv+"="+key)
	}
	return env
}

// peerGate refuses any connection whose uid is not allowed, before HTTP is read.
type peerGate struct {
	net.Listener
	allow map[int]bool
	logf  func(string, ...any)
}

func (g *peerGate) Accept() (net.Conn, error) {
	for {
		c, err := g.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if uid := peerUID(c); g.allow[uid] {
			return c, nil
		} else if g.logf != nil {
			g.logf("mcp wrap: refused a connection from uid %d (not in --allow-uid)", uid)
		}
		c.Close()
	}
}

func wrap(args []string, stderr io.Writer) int {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		fmt.Fprintln(stderr, "mcp wrap: NAME first (see ccsbx mcp --help)")
		return 2
	}
	name := args[0]
	fs := flag.NewFlagSet("mcp wrap", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("registry", env("REGISTRY", DefaultDir), "")
	sock := fs.String("socket", env("WRAP_SOCKET", ""), "")
	allow := fs.String("allow-uid", env("WRAP_ALLOW_UID", ""), "")
	path := fs.String("path", env("WRAP_PATH", "/usr/local/bin:/usr/bin:/bin"), "")
	home := fs.String("home", env("WRAP_HOME", os.Getenv("STATE_DIRECTORY")), "")
	var bad []string
	timeout := fs.Duration("call-timeout", envDur("WRAP_CALL_TIMEOUT", 5*time.Minute, &bad), "")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if len(bad) > 0 || fs.NArg() > 0 || *timeout <= 0 {
		fmt.Fprintln(stderr, "mcp wrap: bad arguments or environment:", strings.Join(append(bad, fs.Args()...), " "))
		return 2
	}
	allowed := map[int]bool{}
	for _, u := range strings.Split(*allow, ",") {
		if n, err := strconv.Atoi(strings.TrimSpace(u)); err == nil && n >= 0 {
			allowed[n] = true
		} else if strings.TrimSpace(u) != "" {
			fmt.Fprintf(stderr, "mcp wrap: --allow-uid: %q is not a uid\n", u)
			return 2
		}
	}
	if len(allowed) == 0 {
		fmt.Fprintln(stderr, "mcp wrap: --allow-uid is required (the endpoint's uid; nobody else may reach the server)")
		return 2
	}
	srv, err := Registry{Dir: *dir}.Get(name)
	if err != nil {
		fmt.Fprintln(stderr, "mcp wrap:", err)
		return 2
	}
	if len(srv.Run) == 0 {
		fmt.Fprintf(stderr, "mcp wrap: %s is a url server; only run servers are wrapped\n", name)
		return 2
	}
	if *home == "" {
		*home = "/nonexistent"
	}
	if *sock == "" {
		*sock = WrapSocket(DefaultWrapRunDir, name)
	}
	key := ""
	if srv.KeyFile != "" {
		if key, err = model.ReadCredential(srv.KeyFile, os.Geteuid()); err != nil {
			fmt.Fprintln(stderr, "mcp wrap: key:", err)
			return 2
		}
	}
	logf := func(f string, a ...any) { fmt.Fprintf(stderr, f+"\n", a...) }
	os.Remove(*sock)
	ln, err := net.Listen("unix", *sock)
	if err != nil {
		fmt.Fprintln(stderr, "mcp wrap:", err)
		return 1
	}
	// 0666: the directory decides nothing; SO_PEERCRED does (peerGate).
	if err := os.Chmod(*sock, 0o666); err != nil {
		fmt.Fprintln(stderr, "mcp wrap:", err)
		return 1
	}
	b := &Bridge{Cmd: srv.Run, Env: childEnv(*path, *home, srv.KeyEnv, key), CallTimeout: *timeout, Logf: logf, Stderr: stderr}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	go b.Run(ctx)
	hs := &http.Server{Handler: b, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second}
	go hs.Serve(&peerGate{Listener: ln, allow: allowed, logf: logf})
	logf("mcp wrap: %s on %s (child %s, key %s)", name, *sock, srv.Run[0], map[bool]string{true: "in $" + srv.KeyEnv, false: "none"}[srv.KeyEnv != ""])
	<-ctx.Done()
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	hs.Shutdown(sctx)
	return 0
}
