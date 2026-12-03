// rolesql.go prints the SQL that creates one database's read-only role for db-ops. It exists so the
// Owner: tomas step (prod data, run by hand) and the throwaway-postgres test run the very same text:
// whatever the test proves about the role is true of what Tomas runs.
package server

import (
	"errors"
	"fmt"
	"strings"
)

// RoleSpec is one read-only role.
type RoleSpec struct {
	Role          string   // e.g. ccsbx_ro_pharmacy
	DBName        string   // the database to grant CONNECT on
	Schemas       []string // schemas whose tables it may SELECT (default public)
	Owner         string   // the role that owns (and creates) the tables, for default privileges; empty = skip
	StmtTimeoutMS int
	ConnLimit     int
}

// RoleSQL returns the SQL, or an error for a name that is not a plain identifier (nothing is quoted,
// so nothing can be injected through a flag).
func RoleSQL(r RoleSpec) (string, error) {
	if r.StmtTimeoutMS <= 0 {
		r.StmtTimeoutMS = DefaultStmtTimeoutMS
	}
	if r.ConnLimit <= 0 {
		r.ConnLimit = 4
	}
	if len(r.Schemas) == 0 {
		r.Schemas = []string{"public"}
	}
	ids := append([]string{r.Role, r.DBName}, r.Schemas...)
	if r.Owner != "" {
		ids = append(ids, r.Owner)
	}
	for _, id := range ids {
		if !ValidIdent(id) {
			return "", fmt.Errorf("%q is not a plain identifier [A-Za-z_][A-Za-z0-9_]*", id)
		}
	}
	if r.StmtTimeoutMS > MaxStmtTimeoutMS || r.ConnLimit > 64 {
		return "", errors.New("statement timeout over 60000 ms or connection limit over 64")
	}
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	w("-- db-ops read-only role %s on database %s (docs/db-ops.md §5). Run as a superuser or the database", r.Role, r.DBName)
	w("-- owner, connected to %s:  psql -v ON_ERROR_STOP=1 -d %s -f this.sql", r.DBName, r.DBName)
	w("-- No password here: set it afterwards with \\password %s (psql asks, nothing lands in history or logs).", r.Role)
	w("BEGIN;")
	w("CREATE ROLE %s LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS CONNECTION LIMIT %d;", r.Role, r.ConnLimit)
	w("-- the database-side defaults: every session of this role starts read-only and time-boxed")
	w("ALTER ROLE %s SET default_transaction_read_only = on;", r.Role)
	w("ALTER ROLE %s SET statement_timeout = %d;", r.Role, r.StmtTimeoutMS)
	w("ALTER ROLE %s SET lock_timeout = 1000;", r.Role)
	w("ALTER ROLE %s SET idle_in_transaction_session_timeout = %d;", r.Role, r.StmtTimeoutMS+5000)
	w("GRANT CONNECT ON DATABASE %s TO %s;", r.DBName, r.Role)
	for _, s := range r.Schemas {
		w("GRANT USAGE ON SCHEMA %s TO %s;", s, r.Role)
		w("GRANT SELECT ON ALL TABLES IN SCHEMA %s TO %s;", s, r.Role)
		if r.Owner != "" {
			w("-- tables %s creates later (migrations) are readable too", r.Owner)
			w("ALTER DEFAULT PRIVILEGES FOR ROLE %s IN SCHEMA %s GRANT SELECT ON TABLES TO %s;", r.Owner, s, r.Role)
		}
	}
	w("COMMIT;")
	w("-- To hide a table or columns: REVOKE SELECT ON <table> FROM %s; then GRANT SELECT (col, …) ON <table> TO %s;", r.Role, r.Role)
	w("-- Check (db-ops refuses every query unless all of these hold): ccsbx-dbops check --connect")
	return b.String(), nil
}

// DropRoleSQL undoes RoleSQL (rollback step).
func DropRoleSQL(r RoleSpec) (string, error) {
	if !ValidIdent(r.Role) {
		return "", fmt.Errorf("%q is not a plain identifier", r.Role)
	}
	return fmt.Sprintf("-- run in every database the role was granted on, then once:\nREASSIGN OWNED BY %s TO CURRENT_USER;\nDROP OWNED BY %s;\nDROP ROLE %s;\n", r.Role, r.Role, r.Role), nil
}
