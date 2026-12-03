// server.go is the db-ops MCP server: newline-delimited JSON-RPC on stdin/stdout (the stdio transport,
// run by `ccsbx mcp wrap db-ops`) with two tools, query_readonly(name, sql) and can(action, name). It
// exists so agents on hp query the databases Tomas named through the MCP endpoint's policy check, on a
// read-only role whose password only this uid holds (docs/db-ops.md).
//
// Parsing is strict at every level this server reads, for the same reason as the endpoint's E2: the
// policy server reads arguments.name as the Cedar resource Db::"<name>", so this server must read the
// same key and nothing else. Go's encoding/json matches struct fields case-insensitively ("NAME" would
// fill Name) and keeps the last of duplicate keys, either of which would let a call that the policy
// saw as "no entity" or "Db::a" query db b. Here every object is read key by key: exact names only,
// unknown keys, duplicates and non-string argument values refused.
//
// Each tool call runs in its own goroutine (one wrapped child serves every session), bounded by
// MaxInflight. Log lines (stderr, JSON) carry the tool, db, outcome, row/byte counts and time, and a
// hash of the SQL, never the SQL text or any value.
package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"
)

// ServerName is this server's name in the registry and in tool names (mcp__db-ops__<tool>).
const ServerName = "db-ops"

// Actions are the tool-facing actions can() knows. can itself is not one: it only reads.
var Actions = []string{"query_readonly"}

var protocolVersions = []string{"2025-06-18", "2025-03-26", "2024-11-05"}

// maxLine bounds one request line.
const maxLine = 1 << 20

// Server is one db-ops process.
type Server struct {
	Cfg         *Config
	Passwords   map[string]string
	Backend     Backend
	Log         io.Writer
	Version     string
	MaxInflight int
	BusyWait    time.Duration
	Now         func() time.Time

	outMu sync.Mutex
	logMu sync.Mutex
	sem   chan struct{}
	wg    sync.WaitGroup
}

func (s *Server) init() {
	if s.MaxInflight <= 0 {
		s.MaxInflight = 4
	}
	if s.BusyWait <= 0 {
		s.BusyWait = 5 * time.Second
	}
	if s.Now == nil {
		s.Now = time.Now
	}
	if s.Log == nil {
		s.Log = io.Discard
	}
	s.sem = make(chan struct{}, s.MaxInflight)
}

// Serve reads requests from in until EOF and writes responses to out. Calls still running at EOF are
// waited for.
func (s *Server) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	s.init()
	r := bufio.NewReaderSize(in, 64<<10)
	for {
		line, tooLong, err := readLine(r)
		if tooLong {
			s.reply(out, json.RawMessage("null"), nil, &rpcErr{-32600, fmt.Sprintf("invalid request: over %d bytes", maxLine)})
		} else if len(bytes.TrimSpace(line)) > 0 {
			s.handle(ctx, line, out)
		}
		if err != nil {
			s.wg.Wait()
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

// readLine returns one line; a line over maxLine is read to its end and reported as too long.
func readLine(r *bufio.Reader) (line []byte, tooLong bool, err error) {
	for {
		chunk, err := r.ReadSlice('\n')
		if !tooLong {
			if len(line)+len(chunk) > maxLine {
				tooLong, line = true, nil
			} else {
				line = append(line, chunk...)
			}
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		return line, tooLong, err
	}
}

func (s *Server) write(out io.Writer, v any) {
	b, _ := json.Marshal(v)
	s.outMu.Lock()
	defer s.outMu.Unlock()
	out.Write(append(b, '\n'))
}

type rpcErr struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (s *Server) reply(out io.Writer, id json.RawMessage, result any, e *rpcErr) {
	m := map[string]any{"jsonrpc": "2.0", "id": id}
	if e != nil {
		m["error"] = e
	} else {
		m["result"] = result
	}
	s.write(out, m)
}

// handle parses one message. Notifications and responses are dropped; requests are answered.
func (s *Server) handle(ctx context.Context, line []byte, out io.Writer) {
	msg, err := strictObject(line, map[string]bool{"jsonrpc": true, "id": true, "method": true, "params": true, "result": true, "error": true})
	if err != nil {
		s.reply(out, json.RawMessage("null"), nil, &rpcErr{-32600, "invalid request: " + err.Error()})
		return
	}
	id, hasID := msg["id"]
	var method string
	if m, ok := msg["method"]; !ok || json.Unmarshal(m, &method) != nil {
		if hasID && (msg["result"] != nil || msg["error"] != nil) {
			return // a response to something we never sent
		}
		if hasID {
			s.reply(out, id, nil, &rpcErr{-32600, "invalid request: no method"})
		}
		return
	}
	if !hasID {
		return // notification (initialized, cancelled, …): nothing to do, every call is short and stateless
	}
	if !validID(id) {
		s.reply(out, json.RawMessage("null"), nil, &rpcErr{-32600, "invalid request: id must be a string or an integer"})
		return
	}
	params := msg["params"]
	switch method {
	case "initialize":
		s.reply(out, id, s.initialize(params), nil)
	case "ping":
		s.reply(out, id, map[string]any{}, nil)
	case "tools/list":
		s.reply(out, id, map[string]any{"tools": s.tools()}, nil)
	case "tools/call":
		name, args, perr := callParams(params)
		if perr != nil {
			s.reply(out, id, nil, &rpcErr{-32602, perr.Error()})
			return
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			res, rerr := s.call(ctx, name, args)
			s.reply(out, id, res, rerr)
		}()
	default:
		s.reply(out, id, nil, &rpcErr{-32601, "method not found"})
	}
}

func validID(id json.RawMessage) bool {
	var v any
	d := json.NewDecoder(bytes.NewReader(id))
	d.UseNumber()
	if d.Decode(&v) != nil {
		return false
	}
	switch x := v.(type) {
	case string:
		return true
	case json.Number:
		_, err := x.Int64()
		return err == nil
	}
	return false
}

func (s *Server) initialize(params json.RawMessage) map[string]any {
	ver := protocolVersions[0]
	var p struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if json.Unmarshal(params, &p) == nil && slices.Contains(protocolVersions, p.ProtocolVersion) {
		ver = p.ProtocolVersion
	}
	return map[string]any{
		"protocolVersion": ver,
		"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
		"serverInfo":      map[string]any{"name": ServerName, "version": s.Version},
		"instructions": "Read-only SQL on the databases named in query_readonly's description. Call can(action, name) first " +
			"to see whether a database is reachable, its caps and which tables the role may read.",
	}
}

func (s *Server) tools() []map[string]any {
	names := s.Cfg.Names()
	str := func(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }
	obj := func(req []string, props map[string]any) map[string]any {
		return map[string]any{"type": "object", "properties": props, "required": req, "additionalProperties": false}
	}
	return []map[string]any{
		{
			"name": "query_readonly",
			"description": fmt.Sprintf("Run ONE SQL statement on database `name` as a read-only role, in a read-only transaction that is "+
				"always rolled back. Writes fail at the database. Results are Postgres text values (null = NULL), capped in rows, bytes "+
				"and time (see can). Databases: %v.", names),
			"inputSchema": obj([]string{"name", "sql"}, map[string]any{
				"name": map[string]any{"type": "string", "enum": names, "description": "the database, as named here"},
				"sql":  str("one SQL statement, no trailing second statement"),
			}),
			"annotations": map[string]any{"readOnlyHint": true, "destructiveHint": false, "openWorldHint": false},
		},
		{
			"name": "can",
			"description": "What this server may do on database `name` for `action` (query_readonly): whether the database is " +
				"configured and reachable, the role's rights as the database reports them, the tables it may read, and the caps.",
			"inputSchema": obj([]string{"action", "name"}, map[string]any{
				"action": map[string]any{"type": "string", "enum": Actions},
				"name":   map[string]any{"type": "string", "enum": names},
			}),
			"annotations": map[string]any{"readOnlyHint": true, "destructiveHint": false, "openWorldHint": false},
		},
	}
}

// callParams reads tools/call params strictly: {name, arguments, _meta?}, arguments a flat object of
// strings with exact keys.
func callParams(params json.RawMessage) (string, map[string]string, error) {
	if params == nil {
		return "", nil, errors.New("tools/call needs params")
	}
	p, err := strictObject(params, map[string]bool{"name": true, "arguments": true, "_meta": true})
	if err != nil {
		return "", nil, fmt.Errorf("params: %v", err)
	}
	var name string
	if json.Unmarshal(p["name"], &name) != nil || name == "" {
		return "", nil, errors.New("params.name must be a tool name")
	}
	args := map[string]string{}
	if raw, ok := p["arguments"]; ok && string(bytes.TrimSpace(raw)) != "null" {
		a, err := strictObject(raw, nil)
		if err != nil {
			return "", nil, fmt.Errorf("arguments: %v", err)
		}
		for k, v := range a {
			var sv string
			if len(bytes.TrimSpace(v)) == 0 || bytes.TrimSpace(v)[0] != '"' || json.Unmarshal(v, &sv) != nil {
				return "", nil, fmt.Errorf("arguments.%s must be a string", printable(k))
			}
			args[k] = sv
		}
	}
	return name, args, nil
}

// strictObject reads one JSON object's top-level keys: duplicates refused, and when allowed is non-nil,
// any key not in it (exact match) refused. Values are returned raw.
func strictObject(b []byte, allowed map[string]bool) (map[string]json.RawMessage, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	t, err := d.Token()
	if err != nil || t != json.Delim('{') {
		return nil, errors.New("not a JSON object")
	}
	out := map[string]json.RawMessage{}
	for d.More() {
		kt, err := d.Token()
		if err != nil {
			return nil, errors.New("bad JSON")
		}
		k := kt.(string)
		if _, dup := out[k]; dup {
			return nil, fmt.Errorf("duplicate key %q", printable(k))
		}
		if allowed != nil && !allowed[k] {
			return nil, fmt.Errorf("unknown key %q", printable(k))
		}
		var v json.RawMessage
		if err := d.Decode(&v); err != nil {
			return nil, errors.New("bad JSON")
		}
		out[k] = v
	}
	if _, err := d.Token(); err != nil {
		return nil, errors.New("bad JSON")
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errors.New("trailing data after the object")
	}
	return out, nil
}

// printable shortens and strips a key for an error message.
func printable(s string) string {
	var b []rune
	for _, r := range s {
		if len(b) == 40 {
			b = append(b, '…')
			break
		}
		if r < 0x20 || r == 0x7f {
			r = '?'
		}
		b = append(b, r)
	}
	return string(b)
}

// toolArgs checks a call's arguments against exactly the keys a tool takes.
func toolArgs(args map[string]string, keys ...string) error {
	for _, k := range keys {
		if _, ok := args[k]; !ok {
			return fmt.Errorf("missing argument %q", k)
		}
	}
	for k := range args {
		if !slices.Contains(keys, k) {
			return fmt.Errorf("unknown argument %q (this tool takes %v)", printable(k), keys)
		}
	}
	return nil
}

func (s *Server) call(ctx context.Context, tool string, args map[string]string) (any, *rpcErr) {
	switch tool {
	case "query_readonly":
		if err := toolArgs(args, "name", "sql"); err != nil {
			return nil, &rpcErr{-32602, err.Error()}
		}
		return s.queryReadonly(ctx, args["name"], args["sql"]), nil
	case "can":
		if err := toolArgs(args, "action", "name"); err != nil {
			return nil, &rpcErr{-32602, err.Error()}
		}
		return s.can(ctx, args["action"], args["name"]), nil
	}
	return nil, &rpcErr{-32602, "unknown tool"}
}

func textResult(v any, isErr bool) map[string]any {
	b, _ := json.Marshal(v)
	return map[string]any{"content": []map[string]any{{"type": "text", "text": string(b)}}, "isError": isErr}
}

func (s *Server) conn(name string) (Conn, *DBError) {
	db, ok := s.Cfg.DBs[name]
	if !ok {
		return Conn{}, &DBError{Code: "unknown_db", Message: fmt.Sprintf("no database named %q here; known: %v", printable(name), s.Cfg.Names())}
	}
	pw, ok := s.Passwords[name]
	if !ok {
		return Conn{}, &DBError{Code: "no_credential", Message: "no password for " + name + " in this server's key file"}
	}
	return Conn{Name: name, DB: db, Password: pw, Caps: s.Cfg.Limits(name), ConnectTimeout: s.Cfg.ConnectTimeout()}, nil
}

// acquire takes an in-flight slot or gives up after BusyWait.
func (s *Server) acquire(ctx context.Context) bool {
	t := time.NewTimer(s.BusyWait)
	defer t.Stop()
	select {
	case s.sem <- struct{}{}:
		return true
	case <-t.C:
	case <-ctx.Done():
	}
	return false
}

func (s *Server) gateFor(name string) Gate {
	allow := s.Cfg.DBs[name].AllowMemberOf
	return func(f *RoleFacts) error {
		if p := f.Problems(allow); len(p) > 0 {
			return &DBError{Code: "role_not_read_only", Message: fmt.Sprintf("the role for %s is not a read-only role, so nothing runs: %v", name, p)}
		}
		return nil
	}
}

func (s *Server) queryReadonly(ctx context.Context, name, sql string) map[string]any {
	start := s.Now()
	sum := sha256.Sum256([]byte(sql))
	ev := map[string]any{"tool": "query_readonly", "db": printable(name), "sql_sha256": hex.EncodeToString(sum[:6]), "sql_bytes": len(sql)}
	fail := func(e *DBError) map[string]any {
		ev["outcome"], ev["sqlstate"] = e.Code, e.SQLState
		s.logEvent(ev, start)
		return textResult(e, true)
	}
	if len(sql) > MaxSQLBytes {
		return fail(&DBError{Code: "sql_too_long", Message: fmt.Sprintf("sql is over %d bytes", MaxSQLBytes)})
	}
	if bytes.ContainsRune([]byte(sql), 0) {
		return fail(&DBError{Code: "bad_sql", Message: "sql contains a NUL byte"})
	}
	c, derr := s.conn(name)
	if derr != nil {
		return fail(derr)
	}
	if !s.acquire(ctx) {
		return fail(&DBError{Code: "busy", Message: "too many queries in flight; try again"})
	}
	defer func() { <-s.sem }()
	qctx, cancel := context.WithTimeout(ctx, c.ConnectTimeout+time.Duration(c.Caps.StmtTimeoutMS)*time.Millisecond+5*time.Second)
	defer cancel()
	res, err := s.Backend.Query(qctx, c, s.gateFor(name), sql)
	if err != nil {
		var de *DBError
		if !errors.As(err, &de) {
			de = &DBError{Code: "query_failed", Message: "the query failed"}
		}
		return fail(de)
	}
	ev["outcome"], ev["rows"], ev["bytes"] = "ok", res.RowCount, res.Bytes
	if res.Truncated != "" {
		ev["truncated"] = res.Truncated
	}
	s.logEvent(ev, start)
	return textResult(res, false)
}

// CanAnswer is can()'s reply.
type CanAnswer struct {
	Action     string     `json:"action"`
	Name       string     `json:"name"`
	Allowed    bool       `json:"allowed"`
	Reason     string     `json:"reason"`
	Problems   []string   `json:"problems,omitempty"`
	Limits     *Caps      `json:"limits,omitempty"`
	Role       *RoleFacts `json:"role,omitempty"`
	PolicyNote string     `json:"policy_note"`
}

func (s *Server) can(ctx context.Context, action, name string) map[string]any {
	start := s.Now()
	a := CanAnswer{Action: printable(action), Name: printable(name),
		PolicyNote: "this is what the database lets this server do; whether your session may call it is the policy server's decision (Action::\"mcp__db-ops__" + "query_readonly\" on Db::\"<name>\")"}
	ev := map[string]any{"tool": "can", "db": a.Name, "action": a.Action}
	done := func() map[string]any {
		ev["outcome"] = a.Reason
		s.logEvent(ev, start)
		return textResult(a, false)
	}
	if !slices.Contains(Actions, action) {
		a.Reason = "unknown_action"
		return done()
	}
	c, derr := s.conn(name)
	if derr != nil {
		a.Reason = derr.Code
		return done()
	}
	lim := c.Caps
	a.Limits = &lim
	if !s.acquire(ctx) {
		a.Reason = "busy"
		return done()
	}
	defer func() { <-s.sem }()
	fctx, cancel := context.WithTimeout(ctx, c.ConnectTimeout+time.Duration(c.Caps.StmtTimeoutMS)*time.Millisecond+5*time.Second)
	defer cancel()
	f, err := s.Backend.Facts(fctx, c)
	if err != nil {
		var de *DBError
		a.Reason = "unreachable"
		if errors.As(err, &de) {
			a.Reason = de.Code
		}
		return done()
	}
	a.Role = f
	if a.Problems = f.Problems(s.Cfg.DBs[name].AllowMemberOf); len(a.Problems) > 0 {
		a.Reason = "role_not_read_only"
		return done()
	}
	a.Allowed, a.Reason = true, "ok"
	return done()
}

func (s *Server) logEvent(ev map[string]any, start time.Time) {
	ev["t"] = start.UTC().Format(time.RFC3339Nano)
	ev["ms"] = s.Now().Sub(start).Milliseconds()
	b, _ := json.Marshal(ev)
	s.logMu.Lock()
	defer s.logMu.Unlock()
	s.Log.Write(append(b, '\n'))
}
