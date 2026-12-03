// ccsbx-dbops is the db-ops MCP server (docs/db-ops.md, mcp-layer-path step 4): read-only SQL on the
// databases Tomas names, through the MCP endpoint's policy check, on read-only roles whose passwords
// only its own uid holds. It exists to retire the "ask a Mac session to run psql" helper.
//
// It is its own binary in its own Go module (dbops/) because it links a Postgres driver (pgx): the main
// ccsbx module keeps zero third-party modules, and pgx then runs only under uid ccsbx-mcp-db-ops.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/landovsky/cc-sandbox/dbops/server"
)

var version = "dev"

const usage = `ccsbx-dbops — the db-ops MCP server (stdio): query_readonly(name, sql) and can(action, name).

Usage:
  ccsbx-dbops serve    [--config PATH] [--password-env NAME] [--max-inflight N]
  ccsbx-dbops check    [--config PATH] [--password-env NAME] [--connect]
  ccsbx-dbops role-sql --role ROLE --dbname DB [--schema S,...] [--owner ROLE] [--timeout-ms N] [--conn-limit N] [--drop]
  ccsbx-dbops key-set  --key-file PATH [--owner-uid N] NAME
  ccsbx-dbops version
  ccsbx-dbops <command> --help

  serve      speak MCP on stdin/stdout. Run by ` + "`ccsbx mcp wrap db-ops`" + ` (ccsbx-mcp-wrap@db-ops.service), which
             reads the key file and passes it as the one env var --password-env names.
  check      read the config and the password env var, list the databases and whether each has a password;
             --connect also logs in to each and prints the role check (what can() reports). Never prints a password.
  role-sql   print the SQL that creates a database's read-only role (an Owner: tomas step; review, then run it
             with psql as the database owner). --drop prints the rollback.
  key-set    set one database's password in the key file (name=<escaped>&…, 0600). The password is read from
             the terminal with echo off, or as one line from a pipe; never from argv.

Flags (each also as an env var CCSBX_DBOPS_<FLAG>, e.g. CCSBX_DBOPS_CONFIG):
  --config PATH        the database list, JSON, no secrets (default /etc/ccsbx/db-ops.json)
  --password-env NAME  the env var holding the passwords (default DBOPS_PASSWORDS; the registry's key_env)
  --max-inflight N     queries at once, across all callers (default 4)

The config (/etc/ccsbx/db-ops.json, root 0644):
  {"defaults": {"max_rows": 500, "max_bytes": 262144, "statement_timeout_ms": 5000},
   "connect_timeout_ms": 5000,
   "dbs": {"pharmacy": {"host": "10.0.0.5", "port": 5432, "dbname": "pharmacy_production",
                        "user": "ccsbx_ro_pharmacy", "sslmode": "require"}}}
  sslmode: disable | require | verify-ca | verify-full (sslrootcert PATH for verify-*). prefer/allow are refused.

Recipes:
  # the role, reviewed then run as the DB owner (prod: Owner: tomas)
  ccsbx-dbops role-sql --role ccsbx_ro_pharmacy --dbname pharmacy_production --owner pharmacy > ro.sql
  # its password into the key file the wrapper reads
  sudo ccsbx-dbops key-set --key-file /etc/ccsbx/mcp/db-ops.key --owner-uid $(id -u ccsbx-mcp-db-ops) pharmacy
  # is everything in place? (as the server's uid, so it reads what the server reads)
  sudo -u ccsbx-mcp-db-ops env DBOPS_PASSWORDS="$(sudo cat /etc/ccsbx/mcp/db-ops.key)" ccsbx-dbops check --connect
  # talk to it by hand (no database needed for tools/list)
  printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | ccsbx-dbops serve --config cfg.json
`

func main() { os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }

func envOr(flagName, def string) string {
	if v, ok := os.LookupEnv("CCSBX_DBOPS_" + strings.ToUpper(strings.ReplaceAll(flagName, "-", "_"))); ok {
		return v
	}
	return def
}

func helpFlag(args []string) bool {
	for _, a := range args {
		if a == "-h" || a == "--help" || a == "-help" {
			return true
		}
	}
	return false
}

func run(args []string, in io.Reader, out, errw io.Writer) int {
	if len(args) == 0 || args[0] == "help" || helpFlag(args[:1]) {
		io.WriteString(out, usage)
		return 0
	}
	cmd, rest := args[0], args[1:]
	if helpFlag(rest) {
		io.WriteString(out, usage)
		return 0
	}
	switch cmd {
	case "serve":
		return serve(rest, in, out, errw)
	case "check":
		return check(rest, out, errw)
	case "role-sql":
		return roleSQL(rest, out, errw)
	case "key-set":
		return keySet(rest, in, errw)
	case "version":
		fmt.Fprintln(out, version)
		return 0
	}
	fmt.Fprintf(errw, "ccsbx-dbops: unknown command %q (see --help)\n", cmd)
	return 2
}

type common struct {
	config, passwordEnv string
}

func (c *common) flags(fs *flag.FlagSet) {
	fs.StringVar(&c.config, "config", envOr("config", "/etc/ccsbx/db-ops.json"), "")
	fs.StringVar(&c.passwordEnv, "password-env", envOr("password-env", "DBOPS_PASSWORDS"), "")
}

// load reads the config and the passwords, then clears every PG* variable and the password variable
// from the environment, so pgconn's own env defaults (PGOPTIONS, PGSERVICEFILE, PGSSLMODE …) can't
// change a connection.
func (c *common) load() (*server.Config, map[string]string, error) {
	cfg, err := server.LoadConfig(c.config)
	if err != nil {
		return nil, nil, err
	}
	pw, err := server.ParsePasswords(os.Getenv(c.passwordEnv))
	if err != nil {
		return nil, nil, err
	}
	os.Unsetenv(c.passwordEnv)
	for _, kv := range os.Environ() {
		if k, _, _ := strings.Cut(kv, "="); strings.HasPrefix(k, "PG") {
			os.Unsetenv(k)
		}
	}
	return cfg, pw, nil
}

func newFlags(name string, errw io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(errw)
	fs.Usage = func() { fmt.Fprintf(errw, "ccsbx-dbops %s: see ccsbx-dbops --help\n", name) }
	return fs
}

func serve(args []string, in io.Reader, out, errw io.Writer) int {
	fs := newFlags("serve", errw)
	var c common
	c.flags(fs)
	defInflight, _ := strconv.Atoi(envOr("max-inflight", "4"))
	inflight := fs.Int("max-inflight", defInflight, "")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return 2
	}
	cfg, pw, err := c.load()
	if err != nil {
		fmt.Fprintf(errw, "ccsbx-dbops serve: %v\n", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	s := &server.Server{Cfg: cfg, Passwords: pw, Backend: server.PG{}, Log: errw, Version: version, MaxInflight: *inflight}
	fmt.Fprintf(errw, `{"event":"start","dbs":%d,"with_password":%d}`+"\n", len(cfg.DBs), len(pw))
	if err := s.Serve(ctx, in, out); err != nil {
		fmt.Fprintf(errw, "ccsbx-dbops serve: %v\n", err)
		return 1
	}
	return 0
}

func check(args []string, out, errw io.Writer) int {
	fs := newFlags("check", errw)
	var c common
	c.flags(fs)
	connect := fs.Bool("connect", false, "")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return 2
	}
	cfg, pw, err := c.load()
	if err != nil {
		fmt.Fprintf(errw, "ccsbx-dbops check: %v\n", err)
		return 1
	}
	rc := 0
	for _, n := range cfg.Names() {
		d := cfg.DBs[n]
		_, has := pw[n]
		l := cfg.Limits(n)
		port := d.Port
		if port == 0 {
			port = 5432
		}
		fmt.Fprintf(out, "%-16s %s@%s:%d/%s sslmode=%s password=%v rows=%d bytes=%d timeout_ms=%d\n",
			n, d.User, d.Host, port, d.DBName, d.SSLMode, has, l.MaxRows, l.MaxBytes, l.StmtTimeoutMS)
		if !has {
			rc = 1
		}
		if *connect && has {
			s := &server.Server{Cfg: cfg, Passwords: pw, Backend: server.PG{}}
			ans := canOnce(s, n)
			fmt.Fprintf(out, "  %s\n", ans)
			if !strings.Contains(ans, `"allowed":true`) {
				rc = 1
			}
		}
	}
	for n := range pw {
		if _, ok := cfg.DBs[n]; !ok {
			fmt.Fprintf(out, "%-16s password set but not in the config (unused)\n", n)
		}
	}
	return rc
}

// canOnce runs can(query_readonly, name) through the real server code and returns its text.
func canOnce(s *server.Server, name string) string {
	req := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"can","arguments":{"action":"query_readonly","name":%q}}}`+"\n", name)
	var buf strings.Builder
	s.Serve(context.Background(), strings.NewReader(req), &buf)
	var r struct {
		Result struct {
			Content []struct{ Text string } `json:"content"`
		} `json:"result"`
	}
	if json.Unmarshal([]byte(buf.String()), &r) != nil || len(r.Result.Content) == 0 {
		return strings.TrimSpace(buf.String())
	}
	return r.Result.Content[0].Text
}

func roleSQL(args []string, out, errw io.Writer) int {
	fs := newFlags("role-sql", errw)
	var r server.RoleSpec
	var schemas string
	fs.StringVar(&r.Role, "role", "", "")
	fs.StringVar(&r.DBName, "dbname", "", "")
	fs.StringVar(&schemas, "schema", "public", "")
	fs.StringVar(&r.Owner, "owner", "", "")
	fs.IntVar(&r.StmtTimeoutMS, "timeout-ms", server.DefaultStmtTimeoutMS, "")
	fs.IntVar(&r.ConnLimit, "conn-limit", 4, "")
	drop := fs.Bool("drop", false, "")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return 2
	}
	if r.Role == "" || (r.DBName == "" && !*drop) {
		fmt.Fprintln(errw, "ccsbx-dbops role-sql: --role and --dbname are required")
		return 2
	}
	for _, s := range strings.Split(schemas, ",") {
		if s = strings.TrimSpace(s); s != "" {
			r.Schemas = append(r.Schemas, s)
		}
	}
	var sql string
	var err error
	if *drop {
		sql, err = server.DropRoleSQL(r)
	} else {
		sql, err = server.RoleSQL(r)
	}
	if err != nil {
		fmt.Fprintf(errw, "ccsbx-dbops role-sql: %v\n", err)
		return 2
	}
	fmt.Fprint(out, sql)
	return 0
}

func keySet(args []string, in io.Reader, errw io.Writer) int {
	fs := newFlags("key-set", errw)
	keyFile := fs.String("key-file", "", "")
	ownerUID := fs.Int("owner-uid", -1, "")
	if fs.Parse(args) != nil || fs.NArg() != 1 || *keyFile == "" {
		fmt.Fprintln(errw, "ccsbx-dbops key-set: want --key-file PATH NAME")
		return 2
	}
	name := fs.Arg(0)
	if !server.ValidName(name) {
		fmt.Fprintf(errw, "ccsbx-dbops key-set: %q is not a db name\n", name)
		return 2
	}
	cur := map[string]string{}
	if b, err := os.ReadFile(*keyFile); err == nil {
		if cur, err = server.ParsePasswords(strings.TrimSpace(string(b))); err != nil {
			fmt.Fprintf(errw, "ccsbx-dbops key-set: the existing %s does not parse (%v); not touching it\n", *keyFile, err)
			return 1
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(errw, "ccsbx-dbops key-set: %v\n", err)
		return 1
	}
	pw, err := readSecret(in, errw, "password for "+name+" (hidden): ")
	if err != nil || pw == "" {
		fmt.Fprintln(errw, "ccsbx-dbops key-set: no password read")
		return 1
	}
	cur[name] = pw
	body := server.FormatPasswords(cur) + "\n"
	if len(body) > 4096 {
		fmt.Fprintln(errw, "ccsbx-dbops key-set: the key file would be over 4096 bytes (the wrapper's credential limit)")
		return 1
	}
	tmp, err := os.CreateTemp(filepath.Dir(*keyFile), ".db-ops.key.*")
	if err != nil {
		fmt.Fprintf(errw, "ccsbx-dbops key-set: %v\n", err)
		return 1
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err == nil {
		if *ownerUID >= 0 {
			err = tmp.Chown(*ownerUID, -1)
		}
		if err == nil {
			_, err = tmp.WriteString(body)
		}
		if err == nil {
			err = tmp.Sync()
		}
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), *keyFile)
	}
	if err != nil {
		fmt.Fprintf(errw, "ccsbx-dbops key-set: %v\n", err)
		return 1
	}
	fmt.Fprintf(errw, "ccsbx-dbops key-set: %s set in %s (%d databases); restart ccsbx-mcp-wrap@db-ops to use it\n", name, *keyFile, len(cur))
	return 0
}

// readSecret reads from the terminal with echo off, or one line from a pipe. Never argv.
func readSecret(in io.Reader, errw io.Writer, prompt string) (string, error) {
	if f, ok := in.(*os.File); ok {
		if fi, err := f.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
			tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
			if err != nil {
				return "", err
			}
			defer tty.Close()
			stty := func(arg string) { c := exec.Command("stty", arg); c.Stdin = tty; c.Run() }
			stty("-echo")
			defer stty("echo")
			fmt.Fprint(errw, prompt)
			line, err := bufio.NewReader(tty).ReadString('\n')
			fmt.Fprintln(errw)
			if err != nil && line == "" {
				return "", err
			}
			return strings.TrimRight(line, "\r\n"), nil
		}
	}
	line, err := bufio.NewReader(io.LimitReader(in, 4096)).ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}
