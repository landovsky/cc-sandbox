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
	stdin   io.WriteCloser
	gen     int // child generation; pending calls belong to one
	next    int64
	pending map[int64]chan []byte
	initRes json.RawMessage // the first initialize's result
	inited  bool            // notifications/initialized was sent to this child
	initMu  sync.Mutex
	up      chan struct{} // closed when a child is running
	dropped int64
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
	gen := b.gen
	b.stdin, b.pending, b.initRes, b.inited = in, map[int64]chan []byte{}, nil, false
	if b.up == nil {
		b.up = make(chan struct{})
	}
	close(b.up)
	b.mu.Unlock()

	b.readLoop(out, gen)
	werr := cmd.Wait()

	b.mu.Lock()
	for id, ch := range b.pending {
		close(ch)
		delete(b.pending, id)
	}
	b.stdin = nil
	b.up = make(chan struct{})
	b.mu.Unlock()
	return werr
}

func (b *Bridge) readLoop(out io.Reader, gen int) {
	r := bufio.NewReaderSize(out, 64<<10)
	for {
		line, err := readLine(r)
		if len(bytes.TrimSpace(line)) > 0 {
			b.fromChild(line, gen)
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
func (b *Bridge) fromChild(line []byte, gen int) {
	top, err := objectKeys(line, "jsonrpc", "method", "id", "params", "result", "error")
	if err != nil {
		b.logf("mcp wrap: child sent a non-object line (%d bytes); dropped", len(line))
		return
	}
	_, hasMethod := top["method"]
	rawID, hasID := top["id"]
	switch {
	case hasMethod && hasID: // a request from the child: nobody to ask, so refuse it
		b.toChild(gen, rpcError(rawID, -32601, "the ccsbx MCP endpoint has no client to ask"))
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
		ch, ok := b.pending[id]
		ok = ok && b.gen == gen
		if ok {
			delete(b.pending, id)
		}
		b.mu.Unlock()
		if ok {
			ch <- line // buffered (1), never blocks
		}
	}
}

func (b *Bridge) toChild(gen int, msg []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.stdin == nil || b.gen != gen {
		return errors.New("child not running")
	}
	_, err := b.stdin.Write(append(append([]byte(nil), msg...), '\n'))
	return err
}

// waitUp waits for a running child and returns its generation.
func (b *Bridge) waitUp(ctx context.Context) (int, error) {
	for {
		b.mu.Lock()
		if b.up == nil {
			b.up = make(chan struct{})
		}
		up, gen, running := b.up, b.gen, b.stdin != nil
		b.mu.Unlock()
		if running {
			return gen, nil
		}
		select {
		case <-ctx.Done():
			return 0, errors.New("the wrapped server is not running")
		case <-up:
		}
	}
}

// call sends one request (id renumbered) and returns the child's response with the caller's id.
func (b *Bridge) call(ctx context.Context, top map[string]json.RawMessage) ([]byte, error) {
	callerID := top["id"]
	ctx, cancel := context.WithTimeout(ctx, b.CallTimeout)
	defer cancel()
	gen, err := b.waitUp(ctx)
	if err != nil {
		return nil, err
	}
	ch := make(chan []byte, 1)
	b.mu.Lock()
	b.next++
	id := b.next
	if b.gen != gen {
		b.mu.Unlock()
		return nil, errors.New("the wrapped server restarted")
	}
	b.pending[id] = ch
	b.mu.Unlock()
	top["id"] = json.RawMessage(strconv.FormatInt(id, 10))
	msg, err := json.Marshal(top)
	if err != nil {
		return nil, err
	}
	if err := b.toChild(gen, msg); err != nil {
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
		resp["id"] = callerID
		return json.Marshal(resp)
	case <-ctx.Done():
		b.mu.Lock()
		delete(b.pending, id)
		b.mu.Unlock()
		return nil, errors.New("the wrapped server did not answer in time")
	}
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
	_, hasMethod := top["method"]
	switch {
	case !hasMethod: // a response to a request we already answered ourselves
		w.WriteHeader(http.StatusAccepted)
		return
	case len(msg.ID) == 0: // a notification
		if msg.Method == "notifications/initialized" {
			b.mu.Lock()
			first := !b.inited
			b.inited = true
			gen := b.gen
			b.mu.Unlock()
			if !first {
				w.WriteHeader(http.StatusAccepted)
				return
			}
			b.toChild(gen, compact(body))
		} else {
			b.mu.Lock()
			gen := b.gen
			b.mu.Unlock()
			b.toChild(gen, compact(body))
		}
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

// initialize sends the first initialize to the child and answers later ones from its result.
func (b *Bridge) initialize(ctx context.Context, top map[string]json.RawMessage) ([]byte, error) {
	b.initMu.Lock()
	defer b.initMu.Unlock()
	b.mu.Lock()
	cached := b.initRes
	b.mu.Unlock()
	if cached != nil {
		return json.Marshal(map[string]json.RawMessage{"jsonrpc": json.RawMessage(`"2.0"`), "id": top["id"], "result": cached})
	}
	out, err := b.call(ctx, top)
	if err != nil {
		return nil, err
	}
	if resp, err := objectKeys(out); err == nil && resp["result"] != nil {
		b.mu.Lock()
		b.initRes = resp["result"]
		b.mu.Unlock()
	}
	return out, nil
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
	os.Chmod(*sock, 0o666)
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
