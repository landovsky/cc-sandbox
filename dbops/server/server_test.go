// server_test.go: the MCP side of db-ops against a pure-Go fake database (make test, no postgres). The
// read-only contract itself is a database property and is tested in pg_test.go.
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
)

// fake is a Backend with fixed facts and rows. It records every call that got past the role gate.
type fake struct {
	mu    sync.Mutex
	facts RoleFacts
	cols  []string
	rows  [][][]byte
	calls []string // "ran <name>" / "facts <name>"
	err   error
}

func goodFacts() RoleFacts {
	return RoleFacts{Role: "ccsbx_ro_app", Database: "appdb", ServerVersion: "16.4", TxReadOnly: "on", Readable: []string{"public.users"}}
}

func (f *fake) note(s string) { f.mu.Lock(); f.calls = append(f.calls, s); f.mu.Unlock() }

func (f *fake) Query(ctx context.Context, c Conn, gate Gate, sql string) (*Result, error) {
	facts := f.facts
	if err := gate(&facts); err != nil {
		return nil, err
	}
	f.note("ran " + c.Name)
	if f.err != nil {
		return nil, f.err
	}
	col := newCollector(c.Caps)
	col.out.Columns = f.cols
	for _, r := range f.rows {
		if !col.add(r) {
			break
		}
	}
	return col.out, nil
}

func (f *fake) Facts(ctx context.Context, c Conn) (*RoleFacts, error) {
	f.note("facts " + c.Name)
	facts := f.facts
	return &facts, f.err
}

func (f *fake) ran() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

const testCfg = `{"defaults":{"max_rows":3,"max_bytes":100,"statement_timeout_ms":1000},
 "dbs":{"app":{"host":"db.internal","dbname":"appdb","user":"ccsbx_ro_app","sslmode":"require"},
        "prod":{"host":"10.0.0.9","port":5433,"dbname":"proddb","user":"ccsbx_ro_prod","sslmode":"verify-full","max_rows":50},
        "nopw":{"host":"db.internal","dbname":"x","user":"ccsbx_ro_x","sslmode":"require"}}}`

func newTestServer(t *testing.T, f *fake) (*Server, *bytes.Buffer) {
	t.Helper()
	c, err := ParseConfig([]byte(testCfg))
	if err != nil {
		t.Fatal(err)
	}
	log := &bytes.Buffer{}
	return &Server{Cfg: c, Passwords: map[string]string{"app": "pw-app", "prod": "pw-prod"}, Backend: f, Log: log, Version: "test"}, log
}

// rpc sends lines to a fresh Serve and returns the replies, by id.
func rpc(t *testing.T, s *Server, lines ...string) map[string]map[string]json.RawMessage {
	t.Helper()
	var out bytes.Buffer
	if err := s.Serve(context.Background(), strings.NewReader(strings.Join(lines, "\n")+"\n"), &out); err != nil {
		t.Fatal(err)
	}
	got := map[string]map[string]json.RawMessage{}
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if l == "" {
			continue
		}
		var m map[string]json.RawMessage
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("reply is not JSON: %q", l)
		}
		got[string(m["id"])] = m
	}
	return got
}

type toolRes struct {
	isErr  bool     // a tool error or a JSON-RPC error
	rpcErr bool     // a JSON-RPC error
	res    *Result  // a query's rows
	err    *DBError // a query's DB error (nil for argument errors, which are plain text)
	text   string
	sc     map[string]any // structuredContent (can)
}

func callRaw(t *testing.T, s *Server, params string) toolRes {
	t.Helper()
	got := rpc(t, s, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":`+params+`}`)
	r := got["1"]
	if r == nil {
		r = got["null"] // a message mcpserve refuses to read at all (ambiguous keys) is answered with id null
	}
	if r == nil {
		t.Fatalf("no reply to %s", params)
	}
	var out toolRes
	if _, ok := r["error"]; ok {
		out.isErr, out.rpcErr, out.text = true, true, string(r["error"])
		return out
	}
	var res struct {
		Content           []struct{ Text string } `json:"content"`
		IsError           bool                    `json:"isError"`
		StructuredContent map[string]any          `json:"structuredContent"`
	}
	if err := json.Unmarshal(r["result"], &res); err != nil || len(res.Content) != 1 {
		t.Fatalf("bad result: %s", r["result"])
	}
	out.text, out.isErr, out.sc = res.Content[0].Text, res.IsError, res.StructuredContent
	if res.IsError {
		var e DBError
		if json.Unmarshal([]byte(out.text), &e) == nil && e.Code != "" {
			out.err = &e
		}
	} else if out.sc == nil {
		out.res = &Result{}
		json.Unmarshal([]byte(out.text), out.res)
	}
	return out
}

func callTool(t *testing.T, s *Server, tool string, args map[string]string) toolRes {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"name": tool, "arguments": args})
	return callRaw(t, s, string(b))
}

// canArgs is the can tool's input for db-ops: the action and the entity argument. Its shape is
// mcpserve's (the flat form: the entity args at the top level, next to action).
func canArgs(name string) string {
	return fmt.Sprintf(`{"name":"can","arguments":{"action":"query_readonly","name":%q}}`, name)
}

func callCan(t *testing.T, s *Server, name string) (verdict, reason, as string) {
	t.Helper()
	r := callRaw(t, s, canArgs(name))
	if r.isErr || r.sc == nil {
		t.Fatalf("can: %+v", r)
	}
	v, _ := r.sc["verdict"].(string)
	why, _ := r.sc["reason"].(string)
	a, _ := r.sc["as"].(string)
	return v, why, a
}

// The policy server reads arguments.name as the Cedar resource Db::"<name>". A call with exactly that
// key reaches the database it names, and nothing else does.
func TestEntityArgExactAllow(t *testing.T) {
	f := &fake{facts: goodFacts(), cols: []string{"n"}, rows: [][][]byte{{[]byte("1")}}}
	s, _ := newTestServer(t, f)
	if r := callRaw(t, s, `{"name":"query_readonly","arguments":{"name":"app","sql":"SELECT 1"}}`); r.isErr || r.res.RowCount != 1 {
		t.Fatalf("an exact call must run: %+v", r)
	}
	if v, _, as := callCan(t, s, "prod"); v != "yes" || as != "ccsbx_ro_prod@proddb" {
		t.Fatalf("can on prod: %s as %s", v, as)
	}
	if got := f.ran(); len(got) != 2 || got[0] != "ran app" || got[1] != "facts prod" {
		t.Fatalf("the backend must see exactly the named databases: %v", got)
	}
}

// A spelling the policy server would read as another entity, or as none, never reaches a database:
// a case variant of the key, an extra key, a non-string or missing entity, a name not configured.
// Duplicate keys and case variants of params' own keys are refused too (mcpserve's strict parser,
// behind the endpoint's own E2), so db-ops never sees a body two parsers could read differently.
func TestEntityArgExactBlock(t *testing.T) {
	f := &fake{facts: goodFacts()}
	s, _ := newTestServer(t, f)
	bad := map[string]string{
		"upper-case key the policy sees as no entity": `{"name":"query_readonly","arguments":{"NAME":"prod","sql":"SELECT 1"}}`,
		"title-case key":                  `{"name":"query_readonly","arguments":{"Name":"prod","sql":"SELECT 1"}}`,
		"both spellings":                  `{"name":"query_readonly","arguments":{"name":"app","Name":"prod","sql":"SELECT 1"}}`,
		"unicode fold of sql (long s)":    `{"name":"query_readonly","arguments":{"name":"app","ſql":"SELECT 1"}}`,
		"extra argument":                  `{"name":"query_readonly","arguments":{"name":"app","sql":"SELECT 1","db":"prod"}}`,
		"entity as an array":              `{"name":"query_readonly","arguments":{"name":["prod"],"sql":"SELECT 1"}}`,
		"entity as an object":             `{"name":"query_readonly","arguments":{"name":{"x":"prod"},"sql":"SELECT 1"}}`,
		"entity as a number":              `{"name":"query_readonly","arguments":{"name":1,"sql":"SELECT 1"}}`,
		"entity missing":                  `{"name":"query_readonly","arguments":{"sql":"SELECT 1"}}`,
		"tool name in another case":       `{"name":"Query_Readonly","arguments":{"name":"prod","sql":"SELECT 1"}}`,
		"arguments not an object":         `{"name":"query_readonly","arguments":"name=prod"}`,
		"a name in another case":          `{"name":"query_readonly","arguments":{"name":"PROD","sql":"SELECT 1"}}`,
		"a name with a trailing space":    `{"name":"query_readonly","arguments":{"name":"prod ","sql":"SELECT 1"}}`,
		"a name the config doesn't have":  `{"name":"query_readonly","arguments":{"name":"../prod","sql":"SELECT 1"}}`,
		"can with the entity key in caps": `{"name":"can","arguments":{"action":"query_readonly","NAME":"prod"}}`,
		"duplicate key, the last differs": `{"name":"query_readonly","arguments":{"name":"app","name":"prod","sql":"SELECT 1"}}`,
		"params key in another case":      `{"name":"query_readonly","Arguments":{"name":"prod","sql":"SELECT 1"}}`,
		"duplicate arguments objects":     `{"name":"query_readonly","arguments":{"name":"app","sql":"SELECT 1"},"arguments":{"name":"prod","sql":"SELECT 1"}}`,
	}
	for what, p := range bad {
		if r := callRaw(t, s, p); !r.isErr {
			t.Errorf("%s: must be refused, got %+v", what, r)
		}
	}
	if r := f.ran(); len(r) != 0 {
		t.Fatalf("nothing may reach the database: %v", r)
	}
}

func TestRoleCheckGatesEveryQuery(t *testing.T) {
	cases := map[string]func(*RoleFacts){
		"superuser":                func(f *RoleFacts) { f.Superuser = true },
		"may insert into a table":  func(f *RoleFacts) { f.WritableTables = 1 },
		"member of the app role":   func(f *RoleFacts) { f.MemberOf = []string{"app"} },
		"create in public":         func(f *RoleFacts) { f.CreateSchemas = []string{"public"} },
		"owns tables (app's role)": func(f *RoleFacts) { f.OwnsObjects = 3 },
		"transaction not read-only (a proxy rewrote BEGIN)": func(f *RoleFacts) { f.TxReadOnly = "off" },
		"bypassrls":  func(f *RoleFacts) { f.BypassRLS = true },
		"prepared transactions enabled (one would outlive the call)": func(f *RoleFacts) { f.PreparedXacts = 10 },
		"createrole": func(f *RoleFacts) { f.CreateRole = true },
	}
	for what, mut := range cases {
		facts := goodFacts()
		mut(&facts)
		f := &fake{facts: facts}
		s, _ := newTestServer(t, f)
		r := callTool(t, s, "query_readonly", map[string]string{"name": "app", "sql": "SELECT 1"})
		if !r.isErr || r.err == nil || r.err.Code != "role_not_read_only" {
			t.Errorf("%s: want role_not_read_only, got %+v", what, r)
		}
		if len(f.ran()) != 0 {
			t.Errorf("%s: the statement must not run", what)
		}
		if v, why, _ := callCan(t, s, "app"); v != "no" || !strings.Contains(why, "role_not_read_only") {
			t.Errorf("%s: can() must say no and why: %s %s", what, v, why)
		}
	}
	// a membership the config allows (pg_read_all_data) passes
	facts := goodFacts()
	facts.MemberOf = []string{"pg_read_all_data"}
	c, _ := ParseConfig([]byte(`{"dbs":{"app":{"host":"h","dbname":"d","user":"u","sslmode":"require","allow_member_of":["pg_read_all_data"]}}}`))
	s := &Server{Cfg: c, Passwords: map[string]string{"app": "p"}, Backend: &fake{facts: facts}}
	if r := callTool(t, s, "query_readonly", map[string]string{"name": "app", "sql": "SELECT 1"}); r.isErr {
		t.Errorf("an allowed membership must pass: %+v", r)
	}
}

func TestCapsTruncateInsteadOfHoldingEverything(t *testing.T) {
	var rows [][][]byte
	for i := 0; i < 10; i++ {
		rows = append(rows, [][]byte{[]byte(fmt.Sprint(i)), nil})
	}
	f := &fake{facts: goodFacts(), cols: []string{"i", "n"}, rows: rows}
	s, _ := newTestServer(t, f)
	r := callTool(t, s, "query_readonly", map[string]string{"name": "app", "sql": "SELECT i, NULL FROM t"})
	if r.isErr || r.res.RowCount != 3 || r.res.Truncated != "rows" || r.res.Rows[0][1] != nil {
		t.Fatalf("max_rows 3 of 10: %+v", r.res)
	}
	f.rows = [][][]byte{{bytes.Repeat([]byte("x"), 60)}, {bytes.Repeat([]byte("y"), 60)}}
	r = callTool(t, s, "query_readonly", map[string]string{"name": "app", "sql": "SELECT wide"})
	if r.isErr || r.res.RowCount != 1 || r.res.Truncated != "bytes" || r.res.Bytes > 100 {
		t.Fatalf("max_bytes 100: %+v", r.res)
	}
	if l := s.Cfg.Limits("prod"); l.MaxRows != 50 || l.MaxBytes != 100 || l.StmtTimeoutMS != 1000 {
		t.Fatalf("per-db caps override the defaults: %+v", l)
	}
	if r := callTool(t, s, "query_readonly", map[string]string{"name": "app", "sql": strings.Repeat("x", MaxSQLBytes+1)}); r.err == nil || r.err.Code != "sql_too_long" {
		t.Fatalf("over-long sql: %+v", r)
	}
}

func TestNoPasswordNoReachNoGuess(t *testing.T) {
	f := &fake{facts: goodFacts()}
	s, _ := newTestServer(t, f)
	if r := callTool(t, s, "query_readonly", map[string]string{"name": "nopw", "sql": "SELECT 1"}); r.err == nil || r.err.Code != "no_credential" {
		t.Errorf("a db with no password: %+v", r)
	}
	if v, why, _ := callCan(t, s, "nopw"); v != "unverified" || !strings.Contains(why, "no_credential") {
		t.Errorf("can on a db with no password can't check: %s %s", v, why)
	}
	if v, why, _ := callCan(t, s, "app"); v != "yes" || !strings.Contains(why, "3 rows") || !strings.Contains(why, "public.users") {
		t.Errorf("can on a good db names caps and tables: %s %s", v, why)
	}
	f.err = &DBError{Code: "connect_failed", Message: "cannot reach"}
	if v, why, _ := callCan(t, s, "app"); v != "unverified" || !strings.Contains(why, "connect_failed") {
		t.Errorf("an unreachable db is unverified, never yes: %s %s", v, why)
	}
}

// Log lines carry counts and a hash, never the SQL or a value.
func TestLogHasNoSQLOrValues(t *testing.T) {
	f := &fake{facts: goodFacts(), cols: []string{"email"}, rows: [][][]byte{{[]byte("alice@secret.test")}}}
	s, log := newTestServer(t, f)
	callTool(t, s, "query_readonly", map[string]string{"name": "app", "sql": "SELECT email FROM users WHERE email = 'bob@secret.test'"})
	f.err = &DBError{Code: "sql_error", SQLState: "23505", Message: "Key (email)=(carol@secret.test) exists"}
	callTool(t, s, "query_readonly", map[string]string{"name": "app", "sql": "SELECT 'dave@secret.test'"})
	l := log.String()
	if strings.Count(l, "\n") != 2 || !strings.Contains(l, `"sql_sha256"`) || !strings.Contains(l, `"rows":1`) || !strings.Contains(l, `"sqlstate":"23505"`) {
		t.Fatalf("want two log lines with a hash, counts and the sqlstate: %s", l)
	}
	if strings.Contains(l, "secret.test") || strings.Contains(l, "SELECT") {
		t.Fatalf("a value or the SQL reached the log: %s", l)
	}
}

func TestToolsFollowTheConvention(t *testing.T) {
	s, _ := newTestServer(t, &fake{facts: goodFacts()})
	if err := s.MCP().Validate(); err != nil {
		t.Fatalf("mcpserve's convention: %v", err)
	}
	got := rpc(t, s, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	var tl struct {
		Tools []struct {
			Name        string
			InputSchema struct {
				Properties map[string]struct{ Enum []string }
			} `json:"inputSchema"`
		}
	}
	json.Unmarshal(got["1"]["result"], &tl)
	if len(tl.Tools) != 2 || tl.Tools[0].Name != "query_readonly" || tl.Tools[1].Name != "can" {
		t.Fatalf("tools/list: %s", got["1"]["result"])
	}
	if e := tl.Tools[0].InputSchema.Properties["name"].Enum; strings.Join(e, ",") != "app,nopw,prod" {
		t.Fatalf("the entity's enum is the configured databases: %v", e)
	}
}

// One child serves every session (wrap bridge): calls run concurrently and each reply carries its id.
func TestConcurrentCallsKeepTheirIDs(t *testing.T) {
	f := &fake{facts: goodFacts(), cols: []string{"n"}, rows: [][][]byte{{[]byte("1")}}}
	s, _ := newTestServer(t, f)
	var lines []string
	for i := 0; i < 40; i++ {
		db := []string{"app", "prod"}[i%2]
		lines = append(lines, fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"query_readonly","arguments":{"name":%q,"sql":"SELECT %d"}}}`, i, db, i))
	}
	if got := rpc(t, s, lines...); len(got) != 40 {
		t.Fatalf("want 40 replies, got %d", len(got))
	}
	if n := len(f.ran()); n != 40 {
		t.Fatalf("want 40 runs, got %d", n)
	}
}

func TestConfigRefusesWhatCouldWeakenAConnection(t *testing.T) {
	base := func(field, val string) string {
		return `{"dbs":{"app":{"host":"h","dbname":"d","user":"u","sslmode":"require",` + fmt.Sprintf("%q:%s", field, val) + `}}}`
	}
	bad := map[string]string{
		"sslmode prefer falls back to plaintext": `{"dbs":{"app":{"host":"h","dbname":"d","user":"u","sslmode":"prefer"}}}`,
		"no sslmode":                             `{"dbs":{"app":{"host":"h","dbname":"d","user":"u"}}}`,
		"a keyword smuggled in dbname":           `{"dbs":{"app":{"host":"h","dbname":"d options=-cdefault_transaction_read_only=off","user":"u","sslmode":"require"}}}`,
		"a keyword smuggled in host":             `{"dbs":{"app":{"host":"h sslmode=disable","dbname":"d","user":"u","sslmode":"require"}}}`,
		"quoted user":                            `{"dbs":{"app":{"host":"h","dbname":"d","user":"u'x","sslmode":"require"}}}`,
		"unknown field (options)":                base("options", `"-c x=y"`),
		"rows over the bound":                    base("max_rows", "100000"),
		"timeout over the bound":                 base("statement_timeout_ms", "600000"),
		"upper-case db name":                     `{"dbs":{"App":{"host":"h","dbname":"d","user":"u","sslmode":"require"}}}`,
		"relative sslrootcert":                   base("sslrootcert", `"ca.pem"`),
		"no dbs":                                 `{"dbs":{}}`,
		"trailing data":                          `{"dbs":{"app":{"host":"h","dbname":"d","user":"u","sslmode":"require"}}} {}`,
	}
	for what, c := range bad {
		if _, err := ParseConfig([]byte(c)); err == nil {
			t.Errorf("%s: must be refused", what)
		}
	}
	if _, err := ParseConfig([]byte(base("sslrootcert", `"/etc/ccsbx/db-ca.pem"`))); err != nil {
		t.Errorf("a good config: %v", err)
	}
}

func TestPasswordsRoundTrip(t *testing.T) {
	m := map[string]string{"app": "p&w=1 +%", "prod": "ünï\"code"}
	s := FormatPasswords(m)
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			t.Fatalf("the key file must be one printable token (the wrapper's credential rule): %q", s)
		}
	}
	got, err := ParsePasswords(s)
	if err != nil || got["app"] != m["app"] || got["prod"] != m["prod"] {
		t.Fatalf("round trip: %v %v", got, err)
	}
	for _, bad := range []string{"app", "app=a&app=b", "APP=a", "app=", "app=%zz"} {
		if _, err := ParsePasswords(bad); err == nil {
			t.Errorf("%q must be refused", bad)
		}
	}
}

func TestRoleSQLOnlyPlainIdentifiers(t *testing.T) {
	sql, err := RoleSQL(RoleSpec{Role: "ccsbx_ro_app", DBName: "appdb", Owner: "app"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"NOSUPERUSER", "NOINHERIT", "NOBYPASSRLS", "default_transaction_read_only = on", "statement_timeout = 5000",
		"GRANT SELECT ON ALL TABLES IN SCHEMA public TO ccsbx_ro_app", "ALTER DEFAULT PRIVILEGES FOR ROLE app"} {
		if !strings.Contains(sql, want) {
			t.Errorf("role SQL lacks %q", want)
		}
	}
	if strings.Contains(strings.ToUpper(sql), "PASSWORD '") {
		t.Errorf("the role SQL must not carry a password")
	}
	for _, bad := range []RoleSpec{{Role: "x; DROP TABLE users", DBName: "d"}, {Role: "r", DBName: `d"`}, {Role: "r", DBName: "d", Schemas: []string{"public, pg_catalog"}}, {Role: "r", DBName: "d", Owner: "o o"}} {
		if _, err := RoleSQL(bad); err == nil {
			t.Errorf("%+v must be refused", bad)
		}
	}
}
