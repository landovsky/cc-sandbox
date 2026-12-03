// backend.go is the seam between the MCP tools and the database: the Backend interface, the facts a
// role check reads, and the rule that turns those facts into "this role is not read-only". It exists so
// the tools (tools.go) are tested against a pure-Go fake (make test, no database), while the real
// Postgres backend (pg.go) is tested against a throwaway postgres (tests/dbops-pg-test.sh).
package server

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// Result is one query's rows, as Postgres's text format (nil = NULL).
type Result struct {
	Columns   []string    `json:"columns"`
	Rows      [][]*string `json:"rows"`
	RowCount  int         `json:"row_count"`
	Bytes     int         `json:"bytes"`
	Truncated string      `json:"truncated,omitempty"` // "", "rows" or "bytes": more rows existed than the caps let through
	Tag       string      `json:"command,omitempty"`   // the command tag, e.g. "SELECT 3"
}

// RoleFacts is what the role check reads from the database, inside the read-only transaction and
// before the caller's statement runs.
type RoleFacts struct {
	Role           string   `json:"role"`
	Database       string   `json:"database"`
	ServerVersion  string   `json:"server_version"`
	Superuser      bool     `json:"superuser"`
	CreateRole     bool     `json:"createrole"`
	CreateDB       bool     `json:"createdb"`
	Replication    bool     `json:"replication"`
	BypassRLS      bool     `json:"bypassrls"`
	MemberOf       []string `json:"member_of"`
	WritableTables int      `json:"writable_tables"` // tables/views it may INSERT, UPDATE, DELETE, TRUNCATE, TRIGGER or REFERENCES
	CreateSchemas  []string `json:"create_schemas"`  // schemas it may CREATE in
	CreateOnDB     bool     `json:"create_on_database"`
	OwnsObjects    int      `json:"owns_objects"`
	PreparedXacts  int      `json:"max_prepared_transactions"` // must be 0: a PREPARE TRANSACTION would outlive the call
	TxReadOnly     string   `json:"transaction_read_only"` // current_setting('transaction_read_only'): must be "on"
	Readable       []string `json:"readable,omitempty"`    // schema.table it may SELECT (can only), capped
	ReadableMore   bool     `json:"readable_more,omitempty"`
}

// Problems lists every reason the role is not a read-only role. Empty means it passes. This is the gate
// that makes a misconfigured role (Tomas granted INSERT, used the app's own user, made it a member of a
// writer) refuse every query instead of relying on the transaction alone.
func (f *RoleFacts) Problems(allowMemberOf []string) []string {
	var p []string
	add := func(c bool, s string) {
		if c {
			p = append(p, s)
		}
	}
	add(f.Superuser, "superuser")
	add(f.CreateRole, "createrole")
	add(f.CreateDB, "createdb")
	add(f.Replication, "replication")
	add(f.BypassRLS, "bypassrls")
	for _, m := range f.MemberOf {
		add(!slices.Contains(allowMemberOf, m), "member_of:"+m)
	}
	add(f.WritableTables > 0, fmt.Sprintf("may_write_tables:%d", f.WritableTables))
	for _, s := range f.CreateSchemas {
		p = append(p, "create_in_schema:"+s)
	}
	add(f.CreateOnDB, "create_on_database")
	add(f.OwnsObjects > 0, fmt.Sprintf("owns_objects:%d", f.OwnsObjects))
	add(f.PreparedXacts > 0, fmt.Sprintf("max_prepared_transactions:%d", f.PreparedXacts))
	add(f.TxReadOnly != "on", "transaction_not_read_only")
	return p
}

// Conn is everything the backend needs to reach one database.
type Conn struct {
	Name           string
	DB             DB
	Password       string
	Caps           Caps
	ConnectTimeout time.Duration
}

// Gate is called with the role facts before the caller's statement; a non-nil error stops the query.
type Gate func(*RoleFacts) error

// Backend runs the two things the tools need. Every call is its own connection and its own read-only
// transaction, always rolled back: nothing a statement sets survives into another caller's call (one
// wrapped child serves every session).
type Backend interface {
	// Query opens a read-only transaction, reads the role facts, asks gate, then runs sql as ONE
	// statement (extended protocol) under the caps, and rolls back.
	Query(ctx context.Context, c Conn, gate Gate, sql string) (*Result, error)
	// Facts opens a read-only transaction and reads the role facts, with the readable tables.
	Facts(ctx context.Context, c Conn) (*RoleFacts, error)
}

// DBError is a failure the tool reports to the agent. Code is stable; Message is the database's own
// text for SQL errors (the agent's own query) and fixed text otherwise.
type DBError struct {
	Code     string `json:"error"`
	SQLState string `json:"sqlstate,omitempty"`
	Message  string `json:"message"`
}

func (e *DBError) Error() string { return e.Code + ": " + e.Message }

// collector applies the row and byte caps while rows are read, so a huge result is never held. Both
// backends use it, so the fake tests the caps the real one applies.
type collector struct {
	caps Caps
	out  *Result
}

func newCollector(c Caps) *collector {
	return &collector{caps: c, out: &Result{Columns: []string{}, Rows: [][]*string{}}}
}

// add takes one row (text values, nil = NULL). It returns false, with out.Truncated set, when the row
// would pass a cap: the caller stops reading.
func (c *collector) add(vals [][]byte) bool {
	if c.out.RowCount >= c.caps.MaxRows {
		c.out.Truncated = "rows"
		return false
	}
	size := 0
	for _, v := range vals {
		size += len(v) + 4 // a cell's JSON overhead, so a million NULLs still count
	}
	// measured before anything is copied, so a wide row is never held twice
	if c.out.Bytes+size > c.caps.MaxBytes {
		c.out.Truncated = "bytes"
		return false
	}
	row := make([]*string, len(vals))
	size = 0
	for i, v := range vals {
		if v != nil {
			x := string(v)
			if !utf8.ValidString(x) {
				x = strings.ToValidUTF8(x, "\ufffd")
			}
			row[i] = &x
			size += len(x)
		}
		size += 4 // a cell's JSON overhead, so a million NULLs still count
	}
	if c.out.Bytes+size > c.caps.MaxBytes {
		c.out.Truncated = "bytes"
		return false
	}
	c.out.Bytes += size
	c.out.Rows = append(c.out.Rows, row)
	c.out.RowCount++
	return true
}
