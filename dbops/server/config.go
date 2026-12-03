// config.go is the db-ops server's configuration: which databases it may reach (by name), where they
// are, which read-only role it logs in as, and the caps on each query. It exists so everything about
// a database except its password is in one root-owned file (/etc/ccsbx/db-ops.json, 0644, no secrets),
// and the passwords arrive as one env var from the wrapper's 0600 key file (docs/db-ops.md §3).
//
// The file is read strictly: unknown fields, a host/dbname/role outside a narrow charset, an sslmode
// that may fall back to plaintext (prefer/allow) or caps outside their bounds refuse the start. The
// connection string pgconn sees is built from these checked fields only, so no field can smuggle in
// another keyword (servicefile, passfile, options).
package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Bounds on the caps. A config may tighten or loosen within them, never beyond.
const (
	DefaultMaxRows        = 500
	DefaultMaxBytes       = 256 << 10
	DefaultStmtTimeoutMS  = 5000
	DefaultConnectTimeout = 5000
	MaxMaxRows            = 10000
	MaxMaxBytes           = 4 << 20
	MaxStmtTimeoutMS      = 60000
	MaxSQLBytes           = 32 << 10
	maxConfigBytes        = 1 << 20
)

// Caps bound one query. Zero means "use the default".
type Caps struct {
	MaxRows       int `json:"max_rows,omitempty"`
	MaxBytes      int `json:"max_bytes,omitempty"`
	StmtTimeoutMS int `json:"statement_timeout_ms,omitempty"`
}

// DB is one database the server may query, by its tool-facing name.
type DB struct {
	Host        string `json:"host"`
	Port        int    `json:"port,omitempty"`
	DBName      string `json:"dbname"`
	User        string `json:"user"`
	SSLMode     string `json:"sslmode"`
	SSLRootCert string `json:"sslrootcert,omitempty"`
	Caps
	// Allowed role memberships besides none at all (e.g. "pg_read_all_data"). The role check refuses
	// every other membership, since a member role can inherit write rights.
	AllowMemberOf []string `json:"allow_member_of,omitempty"`
}

// Config is the whole file.
type Config struct {
	Defaults         Caps          `json:"defaults"`
	ConnectTimeoutMS int           `json:"connect_timeout_ms,omitempty"`
	DBs              map[string]DB `json:"dbs"`
}

var (
	nameRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	identRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,62}$`)
	hostRe  = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,252}[A-Za-z0-9])?$|^[0-9a-fA-F:]{2,39}$`)
	pathRe  = regexp.MustCompile(`^/[A-Za-z0-9._/-]{1,255}$`)
)

var sslModes = map[string]bool{"disable": true, "require": true, "verify-ca": true, "verify-full": true}

// ValidName reports whether s can be a database's tool-facing name (and a Cedar Db::"<name>" id).
func ValidName(s string) bool { return nameRe.MatchString(s) }

// ValidIdent reports whether s is a plain Postgres identifier this tool will print unquoted.
func ValidIdent(s string) bool { return identRe.MatchString(s) }

// LoadConfig reads and checks the config file.
func LoadConfig(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if st.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("%s is mode %o: group/other may not write the db-ops config", path, st.Mode().Perm())
	}
	b, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxConfigBytes {
		return nil, fmt.Errorf("%s is over %d bytes", path, maxConfigBytes)
	}
	return ParseConfig(b)
}

// ParseConfig checks a config's bytes.
func ParseConfig(b []byte) (*Config, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("config: %v", err)
	}
	if dec.More() {
		return nil, errors.New("config: trailing data after the JSON object")
	}
	if err := checkCaps("defaults", c.Defaults); err != nil {
		return nil, err
	}
	if c.ConnectTimeoutMS < 0 || c.ConnectTimeoutMS > 60000 {
		return nil, errors.New("config: connect_timeout_ms must be 0..60000")
	}
	if len(c.DBs) == 0 {
		return nil, errors.New("config: no dbs")
	}
	for n, d := range c.DBs {
		if !ValidName(n) {
			return nil, fmt.Errorf("config: db name %q: want [a-z0-9][a-z0-9_-]{0,62}", n)
		}
		if !hostRe.MatchString(d.Host) {
			return nil, fmt.Errorf("config: db %s: host %q is not a host name or IP", n, d.Host)
		}
		if d.Port < 0 || d.Port > 65535 {
			return nil, fmt.Errorf("config: db %s: port out of range", n)
		}
		if !ValidIdent(d.DBName) || !ValidIdent(d.User) {
			return nil, fmt.Errorf("config: db %s: dbname and user must be plain identifiers [A-Za-z_][A-Za-z0-9_]*", n)
		}
		if !sslModes[d.SSLMode] {
			return nil, fmt.Errorf("config: db %s: sslmode %q: want disable, require, verify-ca or verify-full (prefer/allow can fall back to plaintext)", n, d.SSLMode)
		}
		if d.SSLRootCert != "" && !pathRe.MatchString(d.SSLRootCert) {
			return nil, fmt.Errorf("config: db %s: sslrootcert must be an absolute path of [A-Za-z0-9._/-]", n)
		}
		if err := checkCaps("db "+n, d.Caps); err != nil {
			return nil, err
		}
		for _, m := range d.AllowMemberOf {
			if !ValidIdent(m) {
				return nil, fmt.Errorf("config: db %s: allow_member_of %q is not a plain identifier", n, m)
			}
		}
	}
	return &c, nil
}

func checkCaps(where string, c Caps) error {
	switch {
	case c.MaxRows < 0 || c.MaxRows > MaxMaxRows:
		return fmt.Errorf("config: %s: max_rows must be 0..%d", where, MaxMaxRows)
	case c.MaxBytes < 0 || c.MaxBytes > MaxMaxBytes:
		return fmt.Errorf("config: %s: max_bytes must be 0..%d", where, MaxMaxBytes)
	case c.StmtTimeoutMS < 0 || c.StmtTimeoutMS > MaxStmtTimeoutMS:
		return fmt.Errorf("config: %s: statement_timeout_ms must be 0..%d", where, MaxStmtTimeoutMS)
	}
	return nil
}

// Limits are the caps in force for one database: its own, else the defaults, else the built-ins.
func (c *Config) Limits(name string) Caps {
	d := c.DBs[name]
	pick := func(a, b, z int) int {
		if a > 0 {
			return a
		}
		if b > 0 {
			return b
		}
		return z
	}
	return Caps{
		MaxRows:       pick(d.MaxRows, c.Defaults.MaxRows, DefaultMaxRows),
		MaxBytes:      pick(d.MaxBytes, c.Defaults.MaxBytes, DefaultMaxBytes),
		StmtTimeoutMS: pick(d.StmtTimeoutMS, c.Defaults.StmtTimeoutMS, DefaultStmtTimeoutMS),
	}
}

// ConnectTimeout is the dial + startup bound.
func (c *Config) ConnectTimeout() time.Duration {
	if c.ConnectTimeoutMS > 0 {
		return time.Duration(c.ConnectTimeoutMS) * time.Millisecond
	}
	return DefaultConnectTimeout * time.Millisecond
}

// Names lists the configured databases, sorted.
func (c *Config) Names() []string {
	ns := make([]string, 0, len(c.DBs))
	for n := range c.DBs {
		ns = append(ns, n)
	}
	sort.Strings(ns)
	return ns
}

// ParsePasswords reads the key env var: one printable token, URL-query form
// "name1=<escaped>&name2=<escaped>" (the wrapper's key file holds exactly this; `ccsbx-dbops key-set`
// writes it). A name that appears twice, or that is not a valid db name, refuses the start.
func ParsePasswords(s string) (map[string]string, error) {
	out := map[string]string{}
	if strings.TrimSpace(s) == "" {
		return out, nil
	}
	for _, kv := range strings.Split(s, "&") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || !ValidName(k) {
			return nil, errors.New("passwords: want name=<url-escaped password>&… (a part has no '=' or a bad name)")
		}
		if _, dup := out[k]; dup {
			return nil, fmt.Errorf("passwords: %s appears twice", k)
		}
		p, err := url.QueryUnescape(v)
		if err != nil || p == "" {
			return nil, fmt.Errorf("passwords: %s: not a URL-escaped, non-empty password", k)
		}
		out[k] = p
	}
	return out, nil
}

// FormatPasswords is ParsePasswords' inverse, sorted by name (key-set writes it).
func FormatPasswords(m map[string]string) string {
	ns := make([]string, 0, len(m))
	for n := range m {
		ns = append(ns, n)
	}
	sort.Strings(ns)
	parts := make([]string, len(ns))
	for i, n := range ns {
		parts[i] = n + "=" + url.QueryEscape(m[n])
	}
	return strings.Join(parts, "&")
}
