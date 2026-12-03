// pg.go is the Postgres backend: one connection per call, a read-only transaction around it, the role
// check, then the caller's SQL as one extended-protocol statement, read under the row and byte caps,
// and a rollback. It exists because read-only must hold at the database, not in a SQL parser: the
// layers here are (1) a role with SELECT only (Tomas's SQL, `ccsbx-dbops role-sql`), checked on every
// call; (2) default_transaction_read_only and statement_timeout in the startup packet; (3) BEGIN READ
// ONLY plus SET LOCAL statement_timeout/lock_timeout, and a snapshot taken by the role check, so the
// transaction can no longer be switched to read-write; (4) extended protocol, so "COMMIT; DELETE …" is
// refused by the server as two commands; (5) row/byte caps applied while reading.
package server

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"
)

// PG is the real backend.
type PG struct{}

// maxReadable caps the table list can() returns.
const maxReadable = 500

func connConfig(c Conn) (*pgconn.Config, error) {
	port := c.DB.Port
	if port == 0 {
		port = 5432
	}
	// Every field was checked against a narrow charset (config.go), so none needs quoting and none can
	// add a keyword. The password never enters this string.
	s := fmt.Sprintf("host=%s port=%d dbname=%s user=%s sslmode=%s", c.DB.Host, port, c.DB.DBName, c.DB.User, c.DB.SSLMode)
	if c.DB.SSLRootCert != "" {
		s += " sslrootcert=" + c.DB.SSLRootCert
	}
	cfg, err := pgconn.ParseConfig(s)
	if err != nil {
		return nil, &DBError{Code: "config", Message: "connection settings for " + c.Name + " do not parse"}
	}
	cfg.Password = c.Password
	cfg.ConnectTimeout = c.ConnectTimeout
	to := strconv.Itoa(c.Caps.StmtTimeoutMS)
	// Replace, never merge: PGOPTIONS or a service file could otherwise add "-c default_transaction_read_only=off".
	cfg.RuntimeParams = map[string]string{
		"application_name":                    "ccsbx-db-ops",
		"client_encoding":                     "UTF8",
		"default_transaction_read_only":       "on",
		"statement_timeout":                   to,
		"lock_timeout":                        "1000",
		"idle_in_transaction_session_timeout": strconv.Itoa(c.Caps.StmtTimeoutMS + 5000),
	}
	cfg.OnNotice = nil
	cfg.OnNotification = nil
	// One wire message (one row) may be at most the byte cap plus room: otherwise pgconn would buffer
	// a ~1 GiB row before the cap is checked, in the one child that serves every session (review S1).
	cfg.MaxProtocolMessageBodyLen = max(c.Caps.MaxBytes, 1<<20) + 64<<10
	return cfg, nil
}

// open connects and starts the read-only transaction.
func open(ctx context.Context, c Conn) (*pgconn.PgConn, error) {
	cfg, err := connConfig(c)
	if err != nil {
		return nil, err
	}
	conn, err := pgconn.ConnectConfig(ctx, cfg)
	if err != nil {
		var pe *pgconn.PgError
		if errors.As(err, &pe) {
			// auth failures and missing databases: the code, not the text (it can name the role)
			return nil, &DBError{Code: "connect_failed", SQLState: pe.Code, Message: "the database refused the login for " + c.Name}
		}
		return nil, &DBError{Code: "connect_failed", Message: "cannot reach the database " + c.Name}
	}
	// Our own fixed text; the statement_timeout value is an int from the checked config.
	begin := "BEGIN READ ONLY; SET TRANSACTION READ ONLY; SET LOCAL statement_timeout = " + strconv.Itoa(c.Caps.StmtTimeoutMS) + "; SET LOCAL lock_timeout = 1000"
	if _, err := conn.Exec(ctx, begin).ReadAll(); err != nil {
		closeConn(conn)
		return nil, &DBError{Code: "begin_failed", Message: "could not start a read-only transaction"}
	}
	return conn, nil
}

func closeConn(conn *pgconn.PgConn) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn.Close(ctx)
}

// factsSQL reads the role's rights. It is also the first query of the transaction, so it takes the
// snapshot after which SET TRANSACTION READ WRITE is refused by the server.
const factsSQL = `SELECT current_user::text, current_database()::text, current_setting('server_version'),
  r.rolsuper, r.rolcreaterole, r.rolcreatedb, r.rolreplication, r.rolbypassrls,
  coalesce((WITH RECURSIVE m(oid) AS (SELECT roleid FROM pg_auth_members WHERE member = r.oid
       UNION SELECT a.roleid FROM pg_auth_members a JOIN m ON a.member = m.oid)
     SELECT string_agg(g.rolname::text, E'\n' ORDER BY g.rolname) FROM m JOIN pg_roles g ON g.oid = m.oid), ''),
  (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE n.nspname NOT IN ('pg_catalog','information_schema')
       AND n.nspname NOT LIKE 'pg\_toast%' AND n.nspname NOT LIKE 'pg\_temp\_%'
       AND ((c.relkind IN ('r','p','v','m','f') AND (has_table_privilege(c.oid, 'INSERT, UPDATE, DELETE, TRUNCATE, TRIGGER, REFERENCES')
              OR has_any_column_privilege(c.oid, 'INSERT, UPDATE, REFERENCES')))
         OR (c.relkind = 'S' AND has_sequence_privilege(c.oid, 'UPDATE')))),
  coalesce((SELECT string_agg(n.nspname::text, E'\n' ORDER BY n.nspname) FROM pg_namespace n
     WHERE has_schema_privilege(n.oid, 'CREATE') AND n.nspname NOT LIKE 'pg\_temp\_%' AND n.nspname NOT LIKE 'pg\_toast\_temp\_%'), ''),
  has_database_privilege(current_database(), 'CREATE'),
  current_setting('transaction_read_only'),
  (SELECT count(*) FROM pg_class c WHERE c.relowner = r.oid) + (SELECT count(*) FROM pg_namespace n WHERE n.nspowner = r.oid),
  current_setting('max_prepared_transactions')
FROM pg_roles r WHERE r.rolname = current_user`

const readableSQL = `SELECT n.nspname || '.' || c.relname || CASE WHEN has_table_privilege(c.oid, 'SELECT') THEN '' ELSE ' (some columns)' END
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE c.relkind IN ('r','p','v','m','f') AND n.nspname NOT IN ('pg_catalog','information_schema')
  AND n.nspname NOT LIKE 'pg\_toast%' AND n.nspname NOT LIKE 'pg\_temp\_%'
  AND has_any_column_privilege(c.oid, 'SELECT')
ORDER BY 1 LIMIT ` + "501"

func readFacts(ctx context.Context, conn *pgconn.PgConn) (*RoleFacts, error) {
	res := conn.ExecParams(ctx, factsSQL, nil, nil, nil, nil).Read()
	if res.Err != nil || len(res.Rows) != 1 || len(res.Rows[0]) != 15 {
		return nil, &DBError{Code: "role_check_failed", Message: "could not read the role's rights"}
	}
	v := res.Rows[0]
	s := func(i int) string { return string(v[i]) }
	b := func(i int) bool { return s(i) == "t" }
	bad := false
	n := func(i int) int {
		x, err := strconv.Atoi(s(i))
		if err != nil {
			bad = true // a count that doesn't parse must not read as 0 (review NIT)
		}
		return x
	}
	f := &RoleFacts{
		Role: s(0), Database: s(1), ServerVersion: s(2),
		Superuser: b(3), CreateRole: b(4), CreateDB: b(5), Replication: b(6), BypassRLS: b(7),
		MemberOf: lines(v, 8), WritableTables: n(9), CreateSchemas: lines(v, 10), CreateOnDB: b(11),
		TxReadOnly: s(12), OwnsObjects: n(13), PreparedXacts: n(14),
	}
	if bad {
		return nil, &DBError{Code: "role_check_failed", Message: "could not read the role's rights"}
	}
	return f, nil
}

func lines(v [][]byte, i int) []string {
	if len(v[i]) == 0 {
		return nil
	}
	return strings.Split(string(v[i]), "\n")
}

// Facts implements Backend.
func (PG) Facts(ctx context.Context, c Conn) (*RoleFacts, error) {
	conn, err := open(ctx, c)
	if err != nil {
		return nil, err
	}
	defer closeConn(conn)
	f, err := readFacts(ctx, conn)
	if err != nil {
		return nil, err
	}
	res := conn.ExecParams(ctx, readableSQL, nil, nil, nil, nil).Read()
	if res.Err == nil {
		for i, r := range res.Rows {
			if i == maxReadable {
				f.ReadableMore = true
				break
			}
			f.Readable = append(f.Readable, strings.ToValidUTF8(string(r[0]), "�"))
		}
	}
	conn.Exec(ctx, "ROLLBACK").ReadAll()
	return f, nil
}

// Query implements Backend.
func (PG) Query(ctx context.Context, c Conn, gate Gate, sql string) (*Result, error) {
	conn, err := open(ctx, c)
	if err != nil {
		return nil, err
	}
	defer closeConn(conn)
	f, err := readFacts(ctx, conn)
	if err != nil {
		return nil, err
	}
	if err := gate(f); err != nil {
		return nil, err
	}
	qctx, stop := context.WithCancel(ctx)
	defer stop()
	// ExecParams = Parse/Bind/Execute of the unnamed statement: the server refuses more than one
	// command in it. Result formats nil = text for every column.
	rr := conn.ExecParams(qctx, sql, nil, nil, nil, nil)
	col := newCollector(c.Caps)
	out := col.out
	for _, fd := range rr.FieldDescriptions() {
		out.Columns = append(out.Columns, strings.ToValidUTF8(fd.Name, "�"))
	}
	for rr.NextRow() {
		if !col.add(rr.Values()) {
			break
		}
	}
	if out.Truncated != "" {
		// Stop the server sending the rest: cancelling the context makes pgconn drop the connection,
		// which ends the transaction (rolled back) and the statement.
		stop()
		rr.Close()
		return out, nil
	}
	tag, err := rr.Close()
	var big *pgproto3.ExceededMaxBodyLenErr
	if errors.As(err, &big) {
		// one row larger than the byte cap: refused by pgconn before it was buffered
		out.Truncated = "bytes"
		return out, nil
	}
	if err != nil {
		return nil, sqlError(err)
	}
	if out.Columns == nil {
		out.Columns = []string{}
	}
	out.Tag = tag.String()
	conn.Exec(ctx, "ROLLBACK").ReadAll()
	return out, nil
}

// sqlError maps a statement's failure to the agent-facing error. The message is the server's own
// text about the agent's own statement.
func sqlError(err error) error {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		code := "sql_error"
		switch pe.Code {
		case "25006":
			code = "read_only"
		case "42501":
			code = "permission_denied"
		case "57014":
			code = "timeout"
		case "55P03":
			code = "lock_timeout"
		}
		return &DBError{Code: code, SQLState: pe.Code, Message: strings.ToValidUTF8(pe.Message, "�")}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return &DBError{Code: "timeout", Message: "the query ran past its time limit"}
	}
	return &DBError{Code: "query_failed", Message: "the query failed and the connection was dropped"}
}
