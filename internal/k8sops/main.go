// main.go is `ccsbx k8s-ops`: serve (the stdio MCP server), check (ask the API what the token may do,
// per app and action: the install-day check) and rbac (print the RBAC objects for the apps file).
package k8sops

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"
)

// Defaults on hp.
const (
	DefaultApps   = "/etc/ccsbx/k8s-ops/apps.json"
	DefaultCA     = "/etc/ccsbx/k8s-ops/ca.crt"
	DefaultEnvVar = "KUBE_TOKEN"
)

// Usage is `ccsbx k8s-ops --help`.
const Usage = `ccsbx k8s-ops: the k8s-ops MCP server (docs/k8s-ops.md, plan step 3): four narrow tools on named
apps, run as a wrapped stdio server under its own uid, so only it holds the service-account token.

  ccsbx k8s-ops serve [flags]    stdio MCP server (newline-delimited JSON-RPC on stdin/stdout)
  ccsbx k8s-ops check [flags]    ask the API server what the token may do, per app and action; exit 1 if
                                 anything is refused (the install-day check; prints no token)
  ccsbx k8s-ops rbac [--apps F]  print the Namespace, ServiceAccount, token Secret, Roles and RoleBindings
                                 the apps file needs (docs/k8s-ops/rbac-proposal.yaml is this output)

Tools (on internal/mcpserve; names are fixed: policies are written against them, irreversible (c)):
  get_pods(app)                  pods of the app's deployments: phase, ready, restarts, start, node, images
  logs(app, since?)              every container's log for the last since (90s, 15m, 2h; default 15m)
  rollout_restart(app)           kubectl rollout restart of each of the app's deployments
  can(action, app)               mcpserve's standard can: may this server's service account run action on
                                 app? yes | no | unverified, checked with SelfSubjectAccessReview; never acts

Flags: (serve and check; each also CCSBX_K8S_OPS_<FLAG>, e.g. CCSBX_K8S_OPS_API_SERVER)
  --api-server URL        https://HOST[:PORT] of the API server                          (required)
  --ca-file FILE          the cluster CA (PEM); the only roots trusted. Owned by root or this uid,
                          not group/other-writable                     (default /etc/ccsbx/k8s-ops/ca.crt)
  --tls-server-name N     the name to verify the API server's certificate against  (default: URL host)
  --apps FILE             the apps file, {"apps":{"<app>":{"namespace":..,"deployments":[..]}}}; owned
                          like --ca-file                              (default /etc/ccsbx/k8s-ops/apps.json)
  --token-env VAR         read the token from this env var, then unset it (the wrapper's --key-env)
                                                                                    (default KUBE_TOKEN)
  --token-file FILE       read the token from this file instead (0600; for check, or running by hand)
  --max-since D           the longest span logs may read                                 (default 24h)
  --max-log-bytes N       logs returns at most this many bytes per call, all pods together (default 262144)
  --max-pods N            get_pods and logs read at most this many pods per call            (default 30)
  --call-timeout D        one tool call, all its API calls together                       (default 60s)
  --api-timeout D         one API request                                                  (default 30s)

Recipes:
  register on hp:   ccsbx mcp add k8s-ops --key-file /etc/ccsbx/mcp/k8s-ops.key --key-env KUBE_TOKEN -- \
                      /usr/local/bin/ccsbx k8s-ops serve --api-server https://<k3s-api>:6443
                    units/mcp-install.sh --wrap k8s-ops
  the policy names the app: ccsbx-policy serve --entities k8s-ops=App:app  (units/policy-install.sh does it)
  check the token:  sudo -u ccsbx-mcp-k8s-ops ccsbx k8s-ops check --api-server https://<k3s-api>:6443 \
                      --token-file /etc/ccsbx/mcp/k8s-ops.key
  try it by hand:   echo '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | \
                      ccsbx k8s-ops serve --api-server ... --token-file ... --apps etc/k8s-ops.apps.json --ca-file ...
  regenerate RBAC:  ccsbx k8s-ops rbac --apps etc/k8s-ops.apps.json > docs/k8s-ops/rbac-proposal.yaml
  who did what:     journalctl -u ccsbx-mcp-wrap@k8s-ops | grep '"event":"call"'
`

func helpAsked(args []string) bool {
	for _, a := range args {
		if a == "-h" || a == "--help" || a == "-help" {
			return true
		}
	}
	return false
}

func env(name, def string) string {
	if v := os.Getenv("CCSBX_K8S_OPS_" + name); v != "" {
		return v
	}
	return def
}

// Main is `ccsbx k8s-ops`. Exit 2 is a usage or config error.
func Main(args []string, stdin io.Reader, stdout, stderr io.Writer, version string) int {
	if len(args) == 0 || helpAsked(args) {
		fmt.Fprint(stdout, Usage)
		return 0
	}
	switch args[0] {
	case "serve", "check":
		return run(args[0], args[1:], stdin, stdout, stderr, version)
	case "rbac":
		fs := flag.NewFlagSet("rbac", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		apps := fs.String("apps", env("APPS", DefaultApps), "")
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() > 0 {
			fmt.Fprintln(stderr, "ccsbx k8s-ops rbac: bad arguments (see --help)")
			return 2
		}
		a, err := LoadAppsUnchecked(*apps)
		if err != nil {
			fmt.Fprintln(stderr, "ccsbx k8s-ops rbac:", err)
			return 2
		}
		fmt.Fprint(stdout, RBAC(a))
		return 0
	}
	fmt.Fprintf(stderr, "ccsbx k8s-ops: unknown command %q (see --help)\n", args[0])
	return 2
}

func run(cmd string, args []string, stdin io.Reader, stdout, stderr io.Writer, version string) int {
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	server := fs.String("api-server", env("API_SERVER", ""), "")
	ca := fs.String("ca-file", env("CA_FILE", DefaultCA), "")
	sni := fs.String("tls-server-name", env("TLS_SERVER_NAME", ""), "")
	appsF := fs.String("apps", env("APPS", DefaultApps), "")
	tokEnv := fs.String("token-env", env("TOKEN_ENV", DefaultEnvVar), "")
	tokFile := fs.String("token-file", env("TOKEN_FILE", ""), "")
	maxSince := fs.Duration("max-since", durEnv("MAX_SINCE", 24*time.Hour), "")
	maxLog := fs.Int64("max-log-bytes", int64(intEnv("MAX_LOG_BYTES", 262144)), "")
	maxPods := fs.Int("max-pods", intEnv("MAX_PODS", 30), "")
	callTO := fs.Duration("call-timeout", durEnv("CALL_TIMEOUT", 60*time.Second), "")
	apiTO := fs.Duration("api-timeout", durEnv("API_TIMEOUT", 30*time.Second), "")
	die := func(f string, a ...any) int {
		fmt.Fprintf(stderr, "ccsbx k8s-ops %s: %s\n", cmd, fmt.Sprintf(f, a...))
		return 2
	}
	if err := fs.Parse(args); err != nil {
		return die("%v (see --help)", err)
	}
	if fs.NArg() > 0 {
		return die("unexpected argument %q", fs.Arg(0))
	}
	if *server == "" {
		return die("--api-server is required")
	}
	if *maxSince < time.Second || *maxLog < 1 || *maxPods < 1 || *callTO <= 0 || *apiTO <= 0 {
		return die("limits must be positive")
	}
	if *maxLog > maxAPIBody {
		return die("--max-log-bytes is at most %d (one API answer's limit)", maxAPIBody)
	}
	if badEnv != "" {
		return die("%s does not parse", badEnv)
	}
	apps, err := LoadApps(*appsF)
	if err != nil {
		return die("%v", err)
	}
	tok, err := readToken(*tokEnv, *tokFile)
	if err != nil {
		return die("%v", err)
	}
	kube, err := NewKube(*server, *ca, *sni, tok, *apiTO)
	if err != nil {
		return die("%v", err)
	}
	ops := &Ops{Apps: apps, Kube: kube, MaxSince: *maxSince, MaxLogBytes: *maxLog, MaxPods: *maxPods, Now: time.Now}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	if cmd == "check" {
		return check(ctx, ops, stdout, stderr)
	}
	s := &Server{Ops: ops, Version: version, CallTimeout: *callTO, Log: stderr}
	if err := s.Serve(ctx, stdin, stdout); err != nil {
		fmt.Fprintln(stderr, "ccsbx k8s-ops serve:", err)
		return 1
	}
	return 0
}

// readToken takes the token from a file (0600, checked) or from an env var, which it then unsets so
// nothing this process might start inherits it.
func readToken(envVar, file string) (string, error) {
	if file != "" {
		fi, err := os.Stat(file)
		if err != nil {
			return "", err
		}
		if fi.Mode().Perm()&0o077 != 0 {
			return "", fmt.Errorf("%s: readable by group or others (%v): refused", file, fi.Mode().Perm())
		}
		if err := checkOwned(file); err != nil {
			return "", err
		}
		b, err := os.ReadFile(file)
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(b)), nil
	}
	if envVar == "" {
		return "", errors.New("give --token-env or --token-file")
	}
	t := os.Getenv(envVar)
	os.Unsetenv(envVar)
	return strings.TrimSpace(t), nil
}

func check(ctx context.Context, o *Ops, stdout, stderr io.Writer) int {
	tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "APP\tACTION\tALLOWED\tREFUSED CALLS")
	bad := 0
	for _, app := range o.Apps.Names() {
		a := o.Apps[app]
		for _, act := range Actions {
			ok, refused := true, []string{}
			for _, c := range checks(act, a) {
				allowed, err := o.Kube.CanI(ctx, c)
				if err != nil {
					fmt.Fprintf(stderr, "ccsbx k8s-ops check: %v\n", err)
					tw.Flush()
					return 1
				}
				if !allowed {
					ok = false
					refused = append(refused, accessString(c))
				}
			}
			if !ok {
				bad++
			}
			fmt.Fprintf(tw, "%s\t%s\t%v\t%s\n", app, act, ok, strings.Join(refused, " "))
		}
	}
	tw.Flush()
	if bad > 0 {
		fmt.Fprintf(stderr, "ccsbx k8s-ops check: %d app/action pairs refused by RBAC: apply docs/k8s-ops/rbac-proposal.yaml (regenerated) on the cluster\n", bad)
		return 1
	}
	return 0
}

func accessString(a Access) string {
	r := a.Resource
	if a.Subresource != "" {
		r += "/" + a.Subresource
	}
	if a.Name != "" {
		r += "/" + a.Name
	}
	return a.Verb + ":" + a.Namespace + "/" + r
}

// badEnv names the first CCSBX_K8S_OPS_* limit that did not parse: run refuses to start (exit 2)
// rather than fall back to the default without a word.
var badEnv string

func durEnv(name string, def time.Duration) time.Duration {
	if v := env(name, ""); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil && badEnv == "" {
			badEnv = "CCSBX_K8S_OPS_" + name
		}
		if err == nil {
			return d
		}
	}
	return def
}

func intEnv(name string, def int) int {
	if v := env(name, ""); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil && badEnv == "" {
			badEnv = "CCSBX_K8S_OPS_" + name
		}
		if err == nil {
			return n
		}
	}
	return def
}
