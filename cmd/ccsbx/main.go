// Command ccsbx is the cc-sandbox CLI: start fenced sessions, run the fence backend, and run
// the rule self-test. Zero third-party modules; every flag also reads CCSBX_<FLAG>.
package main

import (
	"io"
	"os"

	"github.com/landovsky/cc-sandbox/internal/cli"
	"github.com/landovsky/cc-sandbox/internal/egress"
	"github.com/landovsky/cc-sandbox/internal/fwd"
	"github.com/landovsky/cc-sandbox/internal/k8sops"
	"github.com/landovsky/cc-sandbox/internal/machines"
	"github.com/landovsky/cc-sandbox/internal/mcp"
	"github.com/landovsky/cc-sandbox/internal/model"
	"github.com/landovsky/cc-sandbox/internal/side"
	"github.com/landovsky/cc-sandbox/internal/stub"
	"github.com/landovsky/cc-sandbox/internal/token"
)

var version = "dev"

func app() *cli.App {
	return &cli.App{
		Name:    "ccsbx",
		Summary: "fenced Claude Code sessions (cc-sandbox)",
		Version: version,
		Cmds: []*cli.Command{
			runCmd(),
			gcCmd(),
			stopCmd(),
			pinCheckCmd(),
			pinPromoteCmd(),
			startCmd(),
			deliverCmd(),
			lsCmd(),
			eventsCmd(),
			cursorCmd(),
			pendingCmd(),
			cockpitCmd(),
			attachCmd(),
			promptCmd(),
			replaceCmd(),
			selftestCmd(),
			settingsCmd(),
			{
				Name: "fwd", Raw: true,
				Summary: "the per-session forwarder: holds the token, signs door calls (P2)",
				Run:     func(_ *cli.Flags, a []string, o, e io.Writer) int { return fwd.Main(a, os.Stdin, o, e) },
			},
			{
				Name: "side", Raw: true,
				Summary: "the pod sidecar: receives the token over exec, runs the forwarder (F3a)",
				Run:     func(_ *cli.Flags, a []string, o, e io.Writer) int { return side.Main(a, os.Stdin, o, e) },
			},
			{
				Name: "stub", Raw: true,
				Summary: "scripted model stub, local mode, e2e-* profiles only (C18)",
				Run:     func(_ *cli.Flags, a []string, o, e io.Writer) int { return stub.Main(a, o, e) },
			},
			{
				Name: "egress", Raw: true,
				Summary: "the egress door's web route: CONNECT to public hosts on 443, logged (FD4)",
				Run:     func(_ *cli.Flags, a []string, o, e io.Writer) int { return egress.Main(a, o, e) },
			},
			{
				Name: "model", Raw: true,
				Summary: "the model door: token in, subscription/API credential out, redacted, logged (FD2)",
				Run:     func(_ *cli.Flags, a []string, o, e io.Writer) int { return model.Main(a, o, e) },
			},
			{
				Name: "mcp", Raw: true,
				Summary: "the MCP endpoint: one address for every MCP server, a policy check on each tools/call",
				Run:     func(_ *cli.Flags, a []string, o, e io.Writer) int { return mcp.Main(a, o, e) },
			},
			{
				Name: "k8s-ops", Raw: true,
				Summary: "the k8s-ops MCP server: get_pods, logs, rollout_restart, can on named apps (mcp-layer-path step 3)",
				Run:     func(_ *cli.Flags, a []string, o, e io.Writer) int { return k8sops.Main(a, os.Stdin, o, e, version) },
			},
			{
				Name: "token", Raw: true,
				Summary: "mint and verify session tokens, dev key file (U5)",
				Run:     func(_ *cli.Flags, a []string, o, e io.Writer) int { return token.Main(a, o, e) },
			},
			{
				Name: "machines", Raw: true,
				Summary: "the trusted-key list: check, keyring lines, ConfigMap (M9)",
				Run: func(_ *cli.Flags, a []string, o, e io.Writer) int {
					return machines.Main(a, o, e, os.Getenv)
				},
			},
			steeringCheckCmd(), seccompCmd(),
		},
	}
}

func main() { os.Exit(app().Main(os.Args[1:], os.Stdout, os.Stderr)) }
