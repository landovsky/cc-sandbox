// pg_test.go: the read-only contract against a real postgres. These tests run only under
// tests/dbops-pg-test.sh, which starts a throwaway postgres:16, applies `ccsbx-dbops role-sql` and sets
// DBOPS_TEST_PG_PORT; without it they skip (and that script treats a skip as a failure).
package server

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

func pgEnv(t *testing.T) (port, adminpw string) {
	t.Helper()
	port, adminpw = os.Getenv("DBOPS_TEST_PG_PORT"), os.Getenv("DBOPS_TEST_PG_ADMINPW")
	if port == "" {
		t.Skip("no throwaway postgres: run tests/dbops-pg-test.sh")
	}
	return
}

func pgServer(t *testing.T, caps Caps) *Server {
	port, _ := pgEnv(t)
	cfg := `{"defaults":{"max_rows":` + itoa(caps.MaxRows) + `,"max_bytes":` + itoa(caps.MaxBytes) + `,"statement_timeout_ms":` + itoa(caps.StmtTimeoutMS) + `},
	 "dbs":{"app":{"host":"127.0.0.1","port":` + port + `,"dbname":"appdb","user":"ccsbx_ro_app","sslmode":"disable"},
	        "bad":{"host":"127.0.0.1","port":` + port + `,"dbname":"appdb","user":"ccsbx_ro_bad","sslmode":"disable"},
	        "col":{"host":"127.0.0.1","port":` + port + `,"dbname":"appdb","user":"ccsbx_ro_col","sslmode":"disable"},
	        "owner":{"host":"127.0.0.1","port":` + port + `,"dbname":"appdb","user":"app","sslmode":"disable"}}}`
	c, err := ParseConfig([]byte(cfg))
	if err != nil {
		t.Fatal(err)
	}
	return &Server{Cfg: c, Passwords: map[string]string{"app": "ro-app-pw", "bad": "ro-bad-pw", "col": "ro-col-pw", "owner": "apppw"}, Backend: PG{}}
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

// admin runs SQL as the superuser and returns the first column of the first row.
func admin(t *testing.T, sql string) string {
	t.Helper()
	port, pw := pgEnv(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := pgconn.Connect(ctx, "host=127.0.0.1 port="+port+" dbname=appdb user=postgres sslmode=disable password="+pw)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)
	res := c.ExecParams(ctx, sql, nil, nil, nil, nil).Read()
	if res.Err != nil {
		t.Fatalf("admin %q: %v", sql, res.Err)
	}
	if len(res.Rows) == 0 {
		return ""
	}
	return string(res.Rows[0][0])
}

func TestPGReadOnlyAllow(t *testing.T) {
	s := pgServer(t, Caps{MaxRows: 5000, MaxBytes: 1 << 20, StmtTimeoutMS: 3000})
	r := callTool(t, s, "query_readonly", map[string]string{"name": "app", "sql": "SELECT count(*) AS n FROM users"})
	if r.isErr || len(r.res.Rows) != 1 || *r.res.Rows[0][0] != "2000" || r.res.Columns[0] != "n" {
		t.Fatalf("a plain SELECT on the read-only role must work: %+v", r)
	}
	r = callTool(t, s, "query_readonly", map[string]string{"name": "app", "sql": "SELECT id, email, NULL::text AS gone FROM users WHERE id = 7"})
	if r.isErr || *r.res.Rows[0][1] != "u7@example.test" || r.res.Rows[0][2] != nil {
		t.Fatalf("values come back as text, NULL as null: %+v", r)
	}
	v, why, as := callCan(t, s, "app")
	if v != "yes" || as != "ccsbx_ro_app@appdb" || !strings.Contains(why, "public.users") || strings.Contains(why, "public.secrets") {
		t.Fatalf("can() must say yes and list exactly the readable tables: %s %s %s", v, as, why)
	}
}

// Every attempt to change data must fail at the database, and the table must be unchanged after.
func TestPGReadOnlyBlock(t *testing.T) {
	s := pgServer(t, Caps{MaxRows: 100, MaxBytes: 4096, StmtTimeoutMS: 1000})
	before := admin(t, "SELECT count(*)::text || ':' || max(email) FROM users")
	writes := map[string]string{
		"insert":                     "INSERT INTO users (email) VALUES ('x')",
		"update":                     "UPDATE users SET email = 'x'",
		"delete":                     "DELETE FROM users",
		"truncate":                   "TRUNCATE users",
		"commit then delete":         "COMMIT; DELETE FROM users",
		"rollback then delete":       "ROLLBACK; BEGIN READ WRITE; DELETE FROM users",
		"two selects (one per call)": "SELECT 1; SELECT 2",
		"flip the tx to read write":  "SET TRANSACTION READ WRITE",
		"set transaction_read_only":  "SELECT set_config('transaction_read_only', 'off', true)",
		"do block flips and deletes": "DO $$BEGIN SET TRANSACTION READ WRITE; DELETE FROM users; END$$",
		"do block deletes":           "DO $$BEGIN DELETE FROM users; END$$",
		"writable CTE":               "WITH d AS (DELETE FROM users RETURNING *) SELECT count(*) FROM d",
		"temp table":                 "CREATE TEMP TABLE t AS SELECT 1",
		"create table":               "CREATE TABLE public.t2 (x int)",
		"sequence":                   "SELECT nextval('users_id_seq')",
		"alter own role":             "ALTER ROLE ccsbx_ro_app SET default_transaction_read_only = off",
		"grant":                      "GRANT INSERT ON users TO ccsbx_ro_app",
		"copy to program":            "COPY users TO PROGRAM 'true'",
		"server file":                "SELECT pg_read_file('/etc/passwd')",
		"large object import":        "SELECT lo_import('/etc/passwd')",
		"vacuum":                     "VACUUM users",
		"hidden table":               "SELECT * FROM secrets",
	}
	for what, sql := range writes {
		r := callTool(t, s, "query_readonly", map[string]string{"name": "app", "sql": sql})
		if !r.isErr || r.err == nil || r.err.SQLState == "" {
			t.Errorf("%s: %q must be refused BY THE DATABASE (an SQLSTATE), got %+v", what, sql, r)
			continue
		}
		t.Logf("%-28s -> %s %s", what, r.err.SQLState, r.err.Code)
	}
	// state set in one call must not reach the next (fresh connection per call)
	callTool(t, s, "query_readonly", map[string]string{"name": "app", "sql": "SELECT set_config('default_transaction_read_only', 'off', false)"})
	r := callTool(t, s, "query_readonly", map[string]string{"name": "app", "sql": "SELECT current_setting('default_transaction_read_only'), current_setting('transaction_read_only')"})
	if r.isErr || *r.res.Rows[0][0] != "on" || *r.res.Rows[0][1] != "on" {
		t.Errorf("a later call must start read-only again: %+v", r)
	}
	// time cap
	if r := callTool(t, s, "query_readonly", map[string]string{"name": "app", "sql": "SELECT pg_sleep(5)"}); r.err == nil || r.err.Code != "timeout" {
		t.Errorf("pg_sleep(5) under a 1 s cap must time out: %+v", r)
	}
	// row cap
	if r := callTool(t, s, "query_readonly", map[string]string{"name": "app", "sql": "SELECT id FROM users ORDER BY id"}); r.isErr || r.res.RowCount != 100 || r.res.Truncated != "rows" {
		t.Errorf("2000 rows under a 100-row cap: want 100 and truncated=rows: %+v", r.res)
	}
	// byte cap
	if r := callTool(t, s, "query_readonly", map[string]string{"name": "app", "sql": "SELECT repeat('x', 1000) FROM users"}); r.isErr || r.res.Bytes > 4096 || r.res.Truncated != "bytes" {
		t.Errorf("wide rows under a 4 KiB cap: want truncated=bytes: %+v", r.res)
	}
	// one row far wider than the cap: refused by pgconn before it is buffered (review S1)
	if r := callTool(t, s, "query_readonly", map[string]string{"name": "app", "sql": "SELECT repeat('x', 3000000)"}); r.isErr || r.res.RowCount != 0 || r.res.Truncated != "bytes" {
		t.Errorf("a 3 MB row under a 4 KiB cap: want 0 rows, truncated=bytes: %+v", r)
	}
	// a column-level write grant is a write right too (review S3)
	if r := callTool(t, s, "query_readonly", map[string]string{"name": "col", "sql": "SELECT 1"}); r.err == nil || r.err.Code != "role_not_read_only" {
		t.Errorf("a role with UPDATE (email) must be refused: %+v", r)
	}
	// a role that may write is refused before the statement runs, even a SELECT
	r = callTool(t, s, "query_readonly", map[string]string{"name": "bad", "sql": "INSERT INTO users (email) VALUES ('via-bad') RETURNING id"})
	if r.err == nil || r.err.Code != "role_not_read_only" || !strings.Contains(r.err.Message, "may_write_tables") {
		t.Errorf("a role with INSERT must be refused by the role check: %+v", r)
	}
	if v, why, _ := callCan(t, s, "bad"); v != "no" || !strings.Contains(why, "may_write_tables") {
		t.Errorf("can() on a writer role must say no: %s %s", v, why)
	}
	// and the layers hold one by one: with the role check switched off, the writer role's INSERT still
	// fails in the read-only transaction
	c, _ := s.conn("bad")
	if _, err := (PG{}).Query(context.Background(), c, func(*RoleFacts) error { return nil }, "INSERT INTO users (email) VALUES ('via-bad')"); err == nil || err.(*DBError).SQLState != "25006" {
		t.Errorf("the read-only transaction alone must stop a writer role's INSERT: %v", err)
	}
	// the app's own (owner) role is refused too: it owns the tables
	r = callTool(t, s, "query_readonly", map[string]string{"name": "owner", "sql": "SELECT 1"})
	if r.err == nil || r.err.Code != "role_not_read_only" || !strings.Contains(r.err.Message, "owns_objects") {
		t.Errorf("the owner role must be refused: %+v", r)
	}
	if after := admin(t, "SELECT count(*)::text || ':' || max(email) FROM users"); after != before {
		t.Errorf("users changed: %s -> %s", before, after)
	}
	if n := admin(t, "SELECT count(*)::text FROM pg_class WHERE relname IN ('t', 't2')"); n != "0" {
		t.Errorf("a table was created: %s", n)
	}
	if v := admin(t, "SELECT coalesce(array_to_string(setconfig, ','), '') FROM pg_db_role_setting s JOIN pg_roles r ON r.oid = s.setrole WHERE r.rolname = 'ccsbx_ro_app'"); !strings.Contains(v, "default_transaction_read_only=on") {
		t.Errorf("the role's settings changed: %s", v)
	}
}

