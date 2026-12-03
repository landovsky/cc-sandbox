// server.go is the db-ops MCP server: one tool, query_readonly(name, sql), plus the standard
// can(action, entity) tool, served over stdio by internal/mcpserve (the shared action + entity
// convention, irreversible (c)) and run by `ccsbx mcp wrap db-ops`. It exists so agents on hp query
// the databases Tomas named through the MCP endpoint's policy check, on a read-only role whose password
// only this uid holds (docs/db-ops.md).
//
// The entity argument is `name` (Entity, enum = the configured databases): the policy server maps it
// with --entities db-ops=Db:name, so a policy names Db::"<name>". mcpserve refuses any argument but
// the declared ones (exact keys: "NAME" is unknown, not a spelling of name), so db-ops acts only on the
// key the policy read.
//
// Calls are bounded by MaxInflight (across all callers: one wrapped child serves every session). Log
// lines (stderr, JSON) carry the tool, db, outcome, row/byte counts and time, and a hash of the SQL,
// never the SQL text or any value.
package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/landovsky/cc-sandbox/internal/mcpserve"
)

// ServerName is this server's name in the registry and in tool names (mcp__db-ops__<tool>).
const ServerName = "db-ops"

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

	once  sync.Once
	logMu sync.Mutex
	sem   chan struct{}
}

func (s *Server) init() {
	s.once.Do(func() {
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
	})
}

// MCP is the mcpserve server with db-ops' tool.
func (s *Server) MCP() *mcpserve.Server {
	s.init()
	names := s.Cfg.Names()
	return &mcpserve.Server{Name: ServerName, Version: s.Version, Tools: []mcpserve.Tool{{
		Name: "query_readonly",
		Description: fmt.Sprintf("Run ONE SQL statement on database `name` as a read-only role, in a read-only transaction that is "+
			"always rolled back; writes fail at the database. The reply is JSON: columns, rows (Postgres text values, null = NULL), "+
			"row_count, bytes, and truncated (rows|bytes) when a cap cut it. can(query_readonly, {name}) says whether the role "+
			"may read there, and its caps and tables. Databases: %s.", strings.Join(names, ", ")),
		Args: []mcpserve.Arg{
			{Name: "name", Type: "string", Enum: names, Entity: true, Required: true, Description: "the database, as named here"},
			{Name: "sql", Type: "string", Required: true, Description: "one SQL statement"},
		},
		ReadOnly: true,
		Call: func(ctx context.Context, a map[string]any) (string, error) {
			name, _ := a["name"].(string)
			sql, _ := a["sql"].(string)
			return s.queryReadonly(ctx, name, sql)
		},
		Can: func(ctx context.Context, e map[string]any) mcpserve.Verdict {
			name, _ := e["name"].(string)
			return s.can(ctx, name)
		},
	}}}
}

// Serve speaks MCP on in/out until in ends.
func (s *Server) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	return s.MCP().ServeStdio(ctx, in, out)
}

func (s *Server) conn(name string) (Conn, *DBError) {
	db, ok := s.Cfg.DBs[name]
	if !ok {
		return Conn{}, &DBError{Code: "unknown_db", Message: fmt.Sprintf("no database named %q here; known: %v", name, s.Cfg.Names())}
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

// toolError is a DBError as the tool's error text (JSON, so the agent can read the code).
func toolError(e *DBError) error {
	b, _ := json.Marshal(e)
	return errors.New(string(b))
}

func (s *Server) queryReadonly(ctx context.Context, name, sql string) (string, error) {
	start := s.Now()
	sum := sha256.Sum256([]byte(sql))
	ev := map[string]any{"tool": "query_readonly", "db": name, "sql_sha256": hex.EncodeToString(sum[:6]), "sql_bytes": len(sql)}
	fail := func(e *DBError) (string, error) {
		ev["outcome"] = e.Code
		if e.SQLState != "" {
			ev["sqlstate"] = e.SQLState
		}
		s.logEvent(ev, start)
		return "", toolError(e)
	}
	if len(sql) > MaxSQLBytes {
		return fail(&DBError{Code: "sql_too_long", Message: fmt.Sprintf("sql is over %d bytes", MaxSQLBytes)})
	}
	if strings.TrimSpace(sql) == "" || bytes.IndexByte([]byte(sql), 0) >= 0 {
		return fail(&DBError{Code: "bad_sql", Message: "sql is empty or contains a NUL byte"})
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
	b, _ := json.Marshal(res)
	return string(b), nil
}

// can answers mcpserve's can(query_readonly, {name}) from the database's own view of the role: yes
// when the role check passes (the same check every query runs), no with the problems when it doesn't,
// unverified when the database can't be asked. The reason carries the caps and the readable tables.
func (s *Server) can(ctx context.Context, name string) mcpserve.Verdict {
	start := s.Now()
	ev := map[string]any{"tool": "can", "db": name}
	done := func(v mcpserve.Verdict, outcome string) mcpserve.Verdict {
		ev["outcome"] = outcome
		s.logEvent(ev, start)
		return v
	}
	c, derr := s.conn(name)
	if derr != nil {
		return done(mcpserve.Unverified(derr.Code+": "+derr.Message), derr.Code)
	}
	as := c.DB.User + "@" + c.DB.DBName
	if !s.acquire(ctx) {
		return done(mcpserve.Unverified("busy: too many queries in flight"), "busy")
	}
	defer func() { <-s.sem }()
	fctx, cancel := context.WithTimeout(ctx, c.ConnectTimeout+time.Duration(c.Caps.StmtTimeoutMS)*time.Millisecond+5*time.Second)
	defer cancel()
	f, err := s.Backend.Facts(fctx, c)
	if err != nil {
		code := "unreachable"
		var de *DBError
		if errors.As(err, &de) {
			code = de.Code
		}
		return done(mcpserve.Unverified(code+": the database could not be asked"), code)
	}
	if p := f.Problems(s.Cfg.DBs[name].AllowMemberOf); len(p) > 0 {
		return done(mcpserve.No(as, fmt.Sprintf("role_not_read_only: %v; db-ops refuses every query until the role is fixed", p)), "role_not_read_only")
	}
	tables := strings.Join(f.Readable, ", ")
	if f.ReadableMore {
		tables += ", …"
	}
	if tables == "" {
		tables = "none"
	}
	return done(mcpserve.Yes(as, fmt.Sprintf("read-only role on postgres %s; caps %d rows, %d bytes, %d ms; may read: %s",
		f.ServerVersion, c.Caps.MaxRows, c.Caps.MaxBytes, c.Caps.StmtTimeoutMS, tables)), "yes")
}

// CanVerdict is can(query_readonly, {name}) without MCP (`ccsbx-dbops check --connect`).
func (s *Server) CanVerdict(ctx context.Context, name string) mcpserve.Verdict {
	s.init()
	return s.can(ctx, name)
}

func (s *Server) logEvent(ev map[string]any, start time.Time) {
	ev["t"] = start.UTC().Format(time.RFC3339Nano)
	ev["ms"] = s.Now().Sub(start).Milliseconds()
	b, _ := json.Marshal(ev)
	s.logMu.Lock()
	defer s.logMu.Unlock()
	s.Log.Write(append(b, '\n'))
}
