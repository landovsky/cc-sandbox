// Command ccsbx-policy is the policy server (docs/policy-server.md) and its admin CLI: `serve` runs the
// service under its own uid; list/show/approve/deny/revoke/template/bind/propose-host are what Tomas
// runs; `totp enroll` sets up the approval factor once. It is its own binary in its own Go module so
// Cedar (cedar-go) never enters the root-run ccsbx binaries (P1). Every flag also reads
// CCSBX_POLICY_<FLAG> (--socket: CCSBX_POLICY_SOCKET).
package main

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
	"os/user"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/landovsky/cc-sandbox/policy/server"
)

var version = "dev"

const usage = `ccsbx-policy — agent-proposed Cedar policies, approved by Tomas with a TOTP code (docs/policy-server.md)

Usage: ccsbx-policy <command> [flags]      (every command takes --help and then runs nothing)

  serve          run the server (as uid ccsbx-policy; units/systemd/ccsbx-policy.service)
  list           proposals, pending first                      [--state pending|approved|denied|rejected|revoked|expired]
  show ID        one proposal: render, diff against its template, digest
  approve ID     approve (asks for the code from the phone, echo off; --digest from show is required)
  deny ID        refuse a pending proposal (no code: it only takes away)       [--reason TEXT]
  revoke ID      withdraw an approved policy (no code)                         [--reason TEXT]
  template ls | add NAME --profile P --file F | rm NAME     templates (add and rm ask for a code)
  bind           --sid S --gen N --template T --resource 'Type::"id"'  the task's resource, named by you (code)
  propose-host   --file F [--why TEXT]   a policy for the shared hp-host principal (then approve it)
  totp enroll    [--force]   make the seed (run AS the policy uid) and print the otpauth:// URI to scan
  version

Client flags: --socket PATH (default /run/ccsbx-policy/policy.sock), --timeout D (default 10s).

Recipes:
  what waits?          ccsbx-policy list --state pending
  look, then approve   ccsbx-policy show p-…   →   /usr/local/bin/ccsbx-policy approve p-… --digest <digest from show>
  template for a task  ccsbx-policy template add onboard --profile dev-default --file onboard.cedar
                       ccsbx-policy bind --sid s1a2b3 --gen 1 --template onboard --resource 'Pharmacy::"123"'
  enroll (once, root)  sudo -u ccsbx-policy ccsbx-policy totp enroll --store /var/lib/ccsbx-policy | qrencode -t ansiutf8
  audit                sudo cat /var/lib/ccsbx-policy/audit.jsonl   (also journalctl -u ccsbx-policy)

Run approve as /usr/local/bin/ccsbx-policy (root-owned): a copy earlier in PATH could show you one policy
and submit another (docs/policy-server.md §7).
`

const serveUsage = `ccsbx-policy serve — the policy server (flags also CCSBX_POLICY_<NAME>)

  --socket PATH        unix socket, made 0666; access is per verb by the caller's uid  (default /run/ccsbx-policy/policy.sock)
  --store DIR          state, tallies, TOTP seed, audit.jsonl; must be 0700          (default /var/lib/ccsbx-policy)
  --admin-uids LIST    users/uids who may list/show/approve/deny/revoke/template/bind (default tomas)
  --propose-uids LIST  users/uids who may propose for a session (hostd)             (default ccsbx)
  --decide-uids LIST   users/uids who may decide/report (the MCP endpoint)           (default ccsbx-mcp)
  --report-uids LIST   users/uids who may only report web use to the tally (the egress door,
                       ccsbx-egress; see 'ccsbx egress --help' --policy-socket)       (default none)
  --escalate LIST      PROFILE=human|reject,... for proposals matching no template; * = default (default *=human)
  --entities LIST      SERVER=Type:arg,... the argument a server's tools act on, as the Cedar resource (default none)
  --policy-ttl D       an approved policy (and a pending proposal) lives this long  (default 24h)
  --max-pending-per N  pending proposals per principal                             (default 10)
  --max-pending N      pending proposals in all                                    (default 200)
  --max-fails N        wrong codes per --fail-window before code-gated verbs lock  (default 5)
  --fail-window D                                                                  (default 15m)

A LIST is comma-separated user names or numeric uids, or none; a name that does not resolve stops the start.
Fail closed: if the store or the audit log can't be written, the call is refused (503).
`

func env(name, def string) string {
	if v := os.Getenv("CCSBX_POLICY_" + strings.ToUpper(strings.ReplaceAll(name, "-", "_"))); v != "" {
		return v
	}
	return def
}

func main() { os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }

func isHelp(args []string) bool {
	for _, a := range args {
		if a == "-h" || a == "--help" || a == "-help" {
			return true
		}
	}
	return false
}

func run(args []string, in io.Reader, out, errw io.Writer) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprint(out, usage)
		return 0
	}
	cmd, rest := args[0], args[1:]
	if isHelp(rest) {
		if cmd == "serve" {
			fmt.Fprint(out, serveUsage)
		} else {
			fmt.Fprint(out, usage)
		}
		return 0
	}
	switch cmd {
	case "version":
		fmt.Fprintln(out, version)
		return 0
	case "serve":
		return serve(rest, errw)
	case "totp":
		return totp(rest, out, errw)
	case "list", "show", "approve", "deny", "revoke", "template", "bind", "propose-host":
		return client(cmd, rest, in, out, errw)
	}
	fmt.Fprintf(errw, "ccsbx-policy: unknown command %q (see --help)\n", cmd)
	return 2
}

// ---- serve --------------------------------------------------------------------------------------------------

func uids(list string) (map[int]bool, error) {
	m := map[int]bool{}
	if strings.TrimSpace(list) == "none" {
		return m, nil // nobody: every call of that kind is refused
	}
	for _, s := range strings.Split(list, ",") {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if n, err := strconv.Atoi(s); err == nil && n >= 0 {
			m[n] = true
			continue
		}
		u, err := user.Lookup(s)
		if err != nil {
			return nil, fmt.Errorf("user %q: %v", s, err)
		}
		n, _ := strconv.Atoi(u.Uid)
		m[n] = true
	}
	return m, nil
}

func pairs(list string) map[string]string {
	m := map[string]string{}
	for _, s := range strings.Split(list, ",") {
		if k, v, ok := strings.Cut(strings.TrimSpace(s), "="); ok {
			m[k] = v
		}
	}
	return m
}

func serve(args []string, errw io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(errw)
	sock := fs.String("socket", env("socket", "/run/ccsbx-policy/policy.sock"), "")
	store := fs.String("store", env("store", "/var/lib/ccsbx-policy"), "")
	admin := fs.String("admin-uids", env("admin-uids", "tomas"), "")
	prop := fs.String("propose-uids", env("propose-uids", "ccsbx"), "")
	dec := fs.String("decide-uids", env("decide-uids", "ccsbx-mcp"), "")
	rep := fs.String("report-uids", env("report-uids", "none"), "")
	esc := fs.String("escalate", env("escalate", "*=human"), "")
	ents := fs.String("entities", env("entities", ""), "")
	ttl := fs.Duration("policy-ttl", mustDur(env("policy-ttl", "24h")), "")
	mpp := fs.Int("max-pending-per", mustInt(env("max-pending-per", "10")), "")
	mp := fs.Int("max-pending", mustInt(env("max-pending", "200")), "")
	mf := fs.Int("max-fails", mustInt(env("max-fails", "5")), "")
	fw := fs.Duration("fail-window", mustDur(env("fail-window", "15m")), "")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg := server.Config{PolicyTTL: *ttl, MaxPendingPer: *mpp, MaxPending: *mp, MaxFails: *mf, FailWindow: *fw, Stderr: errw,
		Logf: func(f string, a ...any) { fmt.Fprintf(errw, f+"\n", a...) }}
	var err error
	for _, x := range []struct {
		dst  *map[int]bool
		list string
		name string
	}{{&cfg.AdminUIDs, *admin, "--admin-uids"}, {&cfg.ProposeUIDs, *prop, "--propose-uids"}, {&cfg.DecideUIDs, *dec, "--decide-uids"}, {&cfg.ReportUIDs, *rep, "--report-uids"}} {
		if *x.dst, err = uids(x.list); err != nil {
			fmt.Fprintf(errw, "ccsbx-policy: %s: %v\n", x.name, err)
			return 2
		}
	}
	cfg.Escalate = pairs(*esc)
	for p, m := range cfg.Escalate {
		if m != "human" && m != "reject" {
			fmt.Fprintf(errw, "ccsbx-policy: --escalate %s=%s: want human or reject\n", p, m)
			return 2
		}
	}
	cfg.Entities = map[string]server.EntityArg{}
	for srv, ta := range pairs(*ents) {
		t, a, ok := strings.Cut(ta, ":")
		if !ok || t == "" || a == "" {
			fmt.Fprintf(errw, "ccsbx-policy: --entities %s=%s: want SERVER=Type:arg\n", srv, ta)
			return 2
		}
		cfg.Entities[srv] = server.EntityArg{Type: t, Arg: a}
	}
	st, err := server.Open(*store)
	if err != nil {
		fmt.Fprintf(errw, "ccsbx-policy: store: %v\n", err)
		return 1
	}
	if _, err := server.LoadSeed(st.SeedPath()); err != nil {
		fmt.Fprintf(errw, "ccsbx-policy: warning: %v; decide works, nothing can be approved until it is enrolled\n", err)
	}
	srv, err := server.New(st, cfg)
	if err != nil {
		fmt.Fprintf(errw, "ccsbx-policy: %v\n", err)
		return 1
	}
	defer srv.Close()
	if fi, err := os.Lstat(*sock); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			fmt.Fprintf(errw, "ccsbx-policy: %s exists and is not a socket\n", *sock)
			return 1
		}
		os.Remove(*sock)
	}
	l, err := net.Listen("unix", *sock)
	if err != nil {
		fmt.Fprintf(errw, "ccsbx-policy: listen: %v\n", err)
		return 1
	}
	os.Chmod(*sock, 0o666) // reachability is not access: every verb checks the caller's uid
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() { <-ctx.Done(); l.Close() }()
	fmt.Fprintf(errw, "ccsbx-policy %s: serving on %s, store %s\n", version, *sock, *store)
	if err := srv.Serve(l); err != nil && ctx.Err() == nil {
		fmt.Fprintf(errw, "ccsbx-policy: %v\n", err)
		return 1
	}
	return 0
}

func mustDur(s string) time.Duration {
	d, err := time.ParseDuration(s)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ccsbx-policy: bad duration %q\n", s)
		os.Exit(2)
	}
	return d
}

func mustInt(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ccsbx-policy: bad number %q\n", s)
		os.Exit(2)
	}
	return n
}

// ---- totp ---------------------------------------------------------------------------------------------------

func totp(args []string, out, errw io.Writer) int {
	if len(args) == 0 || args[0] != "enroll" {
		fmt.Fprintln(errw, "ccsbx-policy totp enroll [--store DIR] [--force]")
		return 2
	}
	fs := flag.NewFlagSet("totp", flag.ContinueOnError)
	fs.SetOutput(errw)
	store := fs.String("store", env("store", "/var/lib/ccsbx-policy"), "")
	force := fs.Bool("force", false, "")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	st, err := server.Open(*store)
	if err != nil {
		fmt.Fprintf(errw, "ccsbx-policy: %v\n", err)
		return 1
	}
	uri, err := server.Enroll(st.SeedPath(), "ccsbx-policy", "tomas@"+hostname(), *force)
	if err != nil {
		fmt.Fprintf(errw, "ccsbx-policy: %v\n", err)
		return 1
	}
	fmt.Fprintln(errw, "scan this into the phone's authenticator now; it is not shown again (pipe to `qrencode -t ansiutf8` for a QR):")
	fmt.Fprintln(out, uri)
	return 0
}

func hostname() string { h, _ := os.Hostname(); return h }

// ---- client -------------------------------------------------------------------------------------------------

type cli struct {
	hc  *http.Client
	out io.Writer
	err io.Writer
	in  io.Reader
}

func (c *cli) do(method, path string, body any) (int, []byte, error) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, "http://policy"+path, rd)
	resp, err := c.hc.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return resp.StatusCode, b, nil
}

func client(cmd string, args []string, in io.Reader, out, errw io.Writer) int {
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(errw)
	sock := fs.String("socket", env("socket", "/run/ccsbx-policy/policy.sock"), "")
	timeout := fs.Duration("timeout", 10*time.Second, "")
	state := fs.String("state", "", "")
	digest := fs.String("digest", "", "")
	reason := fs.String("reason", "", "")
	profile := fs.String("profile", "", "")
	file := fs.String("file", "", "")
	why := fs.String("why", "", "")
	sid := fs.String("sid", "", "")
	gen := fs.Int("gen", 0, "")
	tmpl := fs.String("template", "", "")
	resource := fs.String("resource", "", "")
	asJSON := fs.Bool("json", false, "")
	// positional args may come before flags: pull them out first
	var pos []string
	var flags []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			flags = append(flags, a)
			if !strings.Contains(a, "=") && a != "--json" && i+1 < len(args) {
				flags = append(flags, args[i+1])
				i++
			}
			continue
		}
		pos = append(pos, a)
	}
	if err := fs.Parse(flags); err != nil {
		return 2
	}
	c := &cli{out: out, err: errw, in: in, hc: &http.Client{Timeout: *timeout, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", *sock)
		}}}}
	need := func(n int, what string) bool {
		if len(pos) < n {
			fmt.Fprintf(errw, "ccsbx-policy %s: %s missing (see --help)\n", cmd, what)
			return false
		}
		return true
	}
	var code int
	var body []byte
	var err error
	switch cmd {
	case "list":
		q := ""
		if *state != "" {
			q = "?state=" + *state
		}
		code, body, err = c.do("GET", "/v1/proposals"+q, nil)
		if err == nil && code == 200 && !*asJSON {
			return printList(out, body)
		}
	case "show":
		if !need(1, "ID") {
			return 2
		}
		code, body, err = c.do("GET", "/v1/proposals/"+pos[0], nil)
		if err == nil && code == 200 && !*asJSON {
			return printShow(out, body)
		}
	case "approve":
		if !need(1, "ID") {
			return 2
		}
		if *digest == "" {
			fmt.Fprintln(errw, "ccsbx-policy approve: --digest is required (copy it from `show`: you approve what you read)")
			return 2
		}
		k, err := readCode(in, errw)
		if err != nil {
			fmt.Fprintf(errw, "ccsbx-policy: %v\n", err)
			return 1
		}
		code, body, err = c.do("POST", "/v1/approve", map[string]string{"id": pos[0], "digest": *digest, "code": k})
		if err == nil && code == 200 && !*asJSON {
			var v map[string]any
			json.Unmarshal(body, &v)
			fmt.Fprintf(out, "APPROVED %s for %s until %v — the server stored exactly this:\n\n%s", oneLine(fmt.Sprint(v["id"]), 80), oneLine(fmt.Sprint(v["key"]), 80), v["expires"], lines(fmt.Sprint(v["render"])))
			return 0
		}
	case "deny", "revoke":
		if !need(1, "ID") {
			return 2
		}
		code, body, err = c.do("POST", "/v1/"+cmd, map[string]string{"id": pos[0], "reason": *reason})
	case "template":
		if !need(1, "ls|add|rm") {
			return 2
		}
		switch pos[0] {
		case "ls":
			code, body, err = c.do("GET", "/v1/templates", nil)
		case "add":
			if !need(2, "NAME") || *profile == "" || *file == "" {
				fmt.Fprintln(errw, "ccsbx-policy template add NAME --profile P --file F")
				return 2
			}
			text, rerr := os.ReadFile(*file)
			if rerr != nil {
				fmt.Fprintf(errw, "ccsbx-policy: %v\n", rerr)
				return 1
			}
			fmt.Fprintf(errw, "template %s for profile %s:\n%s\n", pos[1], *profile, text)
			k, kerr := readCode(in, errw)
			if kerr != nil {
				fmt.Fprintf(errw, "ccsbx-policy: %v\n", kerr)
				return 1
			}
			code, body, err = c.do("POST", "/v1/templates", map[string]string{"name": pos[1], "profile": *profile, "policy": string(text), "code": k})
		case "rm":
			if !need(2, "NAME") {
				return 2
			}
			k, kerr := readCode(in, errw)
			if kerr != nil {
				fmt.Fprintf(errw, "ccsbx-policy: %v\n", kerr)
				return 1
			}
			code, body, err = c.do("POST", "/v1/templates/remove", map[string]string{"name": pos[1], "code": k})
		default:
			fmt.Fprintln(errw, "ccsbx-policy template ls|add|rm")
			return 2
		}
	case "bind":
		if *sid == "" || *gen < 1 || *tmpl == "" || *resource == "" {
			fmt.Fprintln(errw, `ccsbx-policy bind --sid S --gen N --template T --resource 'Type::"id"'`)
			return 2
		}
		fmt.Fprintf(errw, "bind %s/g%d template %s to resource %s\n", *sid, *gen, *tmpl, *resource)
		k, kerr := readCode(in, errw)
		if kerr != nil {
			fmt.Fprintf(errw, "ccsbx-policy: %v\n", kerr)
			return 1
		}
		code, body, err = c.do("POST", "/v1/bind", map[string]any{"sid": *sid, "gen": *gen, "template": *tmpl, "resource": *resource, "code": k})
	case "propose-host":
		if *file == "" {
			fmt.Fprintln(errw, "ccsbx-policy propose-host --file F [--why TEXT]")
			return 2
		}
		text, rerr := os.ReadFile(*file)
		if rerr != nil {
			fmt.Fprintf(errw, "ccsbx-policy: %v\n", rerr)
			return 1
		}
		code, body, err = c.do("POST", "/v1/propose", map[string]any{"v": 1, "principal": map[string]string{"kind": "hp-host"}, "policy": string(text), "why": *why})
	}
	if err != nil {
		fmt.Fprintf(errw, "ccsbx-policy: the server is not reachable on %s (%v)\n", *sock, err)
		return 1
	}
	var pretty bytes.Buffer
	if json.Indent(&pretty, body, "", "  ") == nil {
		body = pretty.Bytes()
	}
	fmt.Fprintln(out, lines(strings.TrimSpace(string(body))))
	if code >= 300 {
		return 1
	}
	return 0
}

// readCode reads the TOTP code: from the terminal with echo off, or one line from a pipe. Never argv.
func readCode(in io.Reader, errw io.Writer) (string, error) {
	f, isFile := in.(*os.File)
	if isFile {
		if fi, err := f.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
			tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
			if err != nil {
				return "", err
			}
			defer tty.Close()
			stty := func(arg string) { c := exec.Command("stty", arg); c.Stdin = tty; c.Run() }
			stty("-echo")
			defer stty("echo")
			fmt.Fprint(errw, "code from the phone (hidden): ")
			line, err := bufio.NewReader(tty).ReadString('\n')
			fmt.Fprintln(errw)
			if err != nil && line == "" {
				return "", errors.New("no code read")
			}
			return strings.TrimSpace(line), nil
		}
	}
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && line == "" {
		return "", errors.New("no code read")
	}
	return strings.TrimSpace(line), nil
}

type row struct {
	ID        string           `json:"id"`
	Key       string           `json:"key"`
	Effective string           `json:"effective"`
	Principal server.Principal `json:"principal"`
	Why       string           `json:"why"`
	Template  string           `json:"template"`
	Created   time.Time        `json:"created"`
	Digest    string           `json:"digest"`
	Render    string           `json:"render"`
	Diff      string           `json:"diff"`
	Reason    string           `json:"reason"`
	DecidedBy string           `json:"decided_by"`
}

func printList(out io.Writer, body []byte) int {
	var rs []row
	if err := json.Unmarshal(body, &rs); err != nil {
		fmt.Fprintln(out, string(body))
		return 1
	}
	sort.SliceStable(rs, func(i, j int) bool { return rs[i].Effective == "pending" && rs[j].Effective != "pending" })
	fmt.Fprintf(out, "%-28s %-9s %-16s %-12s %-10s %s\n", "ID", "STATE", "PRINCIPAL", "PROFILE", "TEMPLATE", "WHY")
	for _, r := range rs {
		fmt.Fprintf(out, "%-28s %-9s %-16s %-12s %-10s %s\n", oneLine(r.ID, 40), oneLine(r.Effective, 12), oneLine(r.Key, 40), oneLine(r.Principal.Profile, 40), oneLine(r.Template, 40), oneLine(r.Why, 60))
	}
	return 0
}

// oneLine and lines are the only way agent-reachable text reaches the terminal: control and format
// characters become visible \u{..} escapes (server.Printable), so nothing can redraw what Tomas reads.
func oneLine(s string, n int) string {
	return server.Printable(strings.Join(strings.Fields(s), " "), n)
}

func lines(s string) string {
	ls := strings.Split(s, "\n")
	for i, l := range ls {
		ls[i] = server.Printable(l, 1<<20)
	}
	return strings.Join(ls, "\n")
}

func printShow(out io.Writer, body []byte) int {
	var r row
	if err := json.Unmarshal(body, &r); err != nil {
		fmt.Fprintln(out, string(body))
		return 1
	}
	fmt.Fprintf(out, "proposal  %s   state %s %s\nprincipal %s (profile %s)\ncreated   %s\nwhy (the agent's words, untrusted): %s\n\n",
		oneLine(r.ID, 80), oneLine(r.Effective, 20), oneLine(r.DecidedBy, 80), oneLine(r.Key, 80), oneLine(r.Principal.Profile, 80), r.Created.Format(time.RFC3339), oneLine(r.Why, 300))
	fmt.Fprint(out, lines(r.Render))
	if r.Diff != "" {
		fmt.Fprintf(out, "\ndiff against template %s (- template, + proposal):\n%s", oneLine(r.Template, 80), lines(r.Diff))
	} else if r.Template == "" {
		fmt.Fprintln(out, "\n(no template for this profile: read every line)")
	}
	fmt.Fprintf(out, "\ndigest %s\napprove: /usr/local/bin/ccsbx-policy approve %s --digest %s\n", r.Digest, r.ID, r.Digest)
	return 0
}
