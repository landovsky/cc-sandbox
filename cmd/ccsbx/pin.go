// pin.go wires `ccsbx pin-check` and `ccsbx pin-promote` to internal/pins. It exists so the harness
// and image pins (invariant 26) can be checked and promoted from the CLI, never by hand edit.

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/landovsky/cc-sandbox/internal/cli"
	"github.com/landovsky/cc-sandbox/internal/pins"
	"github.com/landovsky/cc-sandbox/internal/profile"
	"github.com/landovsky/cc-sandbox/internal/rules"
)

func pinCheckCmd() *cli.Command {
	return &cli.Command{
		Name:    "pin-check",
		Summary: "say which channel an image may run on under a profile, or refuse it (H2)",
		Recipes: `  ccsbx pin-check --image ghcr.io/landovsky/ccsbx-fence@sha256:<64 hex> --profile dev-default
  ccsbx pin-check --image ccsbx-fence:dev --root direct     # a local dev tag: channel dev
  Exit 0 and the channel on stdout, or exit 2 with the reason.`,
		Setup: func(f *cli.Flags) {
			f.String("image", "", "image reference to check (required)")
			f.String("profile", "dev-default", "profile the session would run under")
			f.String("profiles", "profiles", "directory of <name>.json profiles")
			f.String("pins", "pins.toml", "production pins file")
			f.String("root", "direct", "direct allows local dev tags; anything else requires a digest")
		},
		Run: func(f *cli.Flags, _ []string, stdout, stderr io.Writer) int {
			get := func(n string) string { return f.Lookup(n).Value.String() }
			if get("image") == "" {
				fmt.Fprintln(stderr, "ccsbx pin-check: --image is required")
				return cli.ExitUsage
			}
			p, err := profile.Load(get("profiles"), get("profile"))
			if err != nil {
				fmt.Fprintln(stderr, "ccsbx pin-check:", err)
				return cli.ExitFail
			}
			pl, err := pins.Load(get("pins"))
			if err != nil {
				fmt.Fprintln(stderr, "ccsbx pin-check:", err)
				return cli.ExitFail
			}
			ch, err := pins.Check(pl, nil, get("image"), p, get("root") != "helper")
			if err != nil {
				fmt.Fprintln(stderr, "ccsbx pin-check: refused:", err)
				return cli.ExitRefused
			}
			fmt.Fprintln(stdout, ch)
			return cli.ExitOK
		},
	}
}

func pinPromoteCmd() *cli.Command {
	return &cli.Command{
		Name:    "pin-promote",
		Summary: "pin a candidate digest as production, only after a green full suite on every required host (H2)",
		Recipes: `  ccsbx pin-promote --ref ghcr.io/landovsky/ccsbx-fence@sha256:<64 hex> --cc 2.1.329 --result result.json \
      --selftest st-docker.json,st-unit.json
  result.json: {"suite":"full","ref":"<the same ref>","hosts":{"hp-ubuntu":"green","future-two":"green"}}
  --selftest: the 'ccsbx selftest --json' reports the result rests on. Each must be green as
  selftest defines it, recomputed here from its results: a sound table, no fail, and no SKIPPED
  twin (a skip exits 0 but tested nothing). A report with evidence=false is accepted and said so.
  Add the Mac to --hosts only when it is in scope (plan Q12). A red or missing host refuses.`,
		Setup: func(f *cli.Flags) {
			f.String("ref", "", "digest reference to promote (required)")
			f.String("cc", "", "Claude Code version inside the image (required)")
			f.String("result", "", "suite result JSON file (required)")
			f.String("hosts", "hp-ubuntu,future-two", "hosts that must be green, comma-separated")
			f.String("pins", "pins.toml", "production pins file to append to")
			f.String("selftest", "", "comma-separated 'ccsbx selftest --json' reports; each must be green (no fail, no skip) (required)")
		},
		Run: func(f *cli.Flags, _ []string, stdout, stderr io.Writer) int {
			get := func(n string) string { return f.Lookup(n).Value.String() }
			if get("ref") == "" || get("cc") == "" || get("result") == "" || get("selftest") == "" {
				fmt.Fprintln(stderr, "ccsbx pin-promote: --ref, --cc, --result and --selftest are required")
				return cli.ExitUsage
			}
			for _, sf := range strings.Split(get("selftest"), ",") {
				note, err := selftestGreen(sf)
				if err != nil {
					fmt.Fprintln(stderr, "ccsbx pin-promote: refused:", err)
					return cli.ExitRefused
				}
				if note != "" {
					fmt.Fprintln(stderr, "ccsbx pin-promote: note:", note)
				}
			}
			b, err := os.ReadFile(get("result"))
			if err != nil {
				fmt.Fprintln(stderr, "ccsbx pin-promote:", err)
				return cli.ExitFail
			}
			var res pins.Result
			if err := json.Unmarshal(b, &res); err != nil {
				fmt.Fprintln(stderr, "ccsbx pin-promote: result:", err)
				return cli.ExitFail
			}
			if err := pins.Promote(get("pins"), get("ref"), get("cc"), res, strings.Split(get("hosts"), ",")); err != nil {
				fmt.Fprintln(stderr, "ccsbx pin-promote:", err)
				return cli.ExitRefused
			}
			fmt.Fprintf(stdout, "pinned %s in %s\n", get("ref"), get("pins"))
			return cli.ExitOK
		},
	}
}

// selftestGreen reads one `ccsbx selftest --json` report and refuses it unless it is green. It does
// not trust the report's own "green" field: it recomputes from the results (rules.Green), so a
// report from before skips were counted, whose skips read as passes, cannot pass either: it has
// no "green" field and is refused for that.
func selftestGreen(path string) (note string, err error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	var rep struct {
		Green    *bool          `json:"green"`
		Evidence bool           `json:"evidence"`
		Root     string         `json:"root"`
		Problems []string       `json:"problems"`
		Results  []rules.Result `json:"results"`
	}
	if err := json.Unmarshal(b, &rep); err != nil {
		return "", fmt.Errorf("selftest report %s: %v", path, err)
	}
	if rep.Green == nil {
		return "", fmt.Errorf("selftest report %s has no green field: it is from a ccsbx that counted skips as passes; re-run selftest", path)
	}
	if rules.Counts(rep.Results)[rules.Pass] == 0 {
		return "", fmt.Errorf("selftest report %s has no passing twin: it tested nothing", path)
	}
	if !rules.Green(rep.Problems, rep.Results) || !*rep.Green {
		var bad []string
		for _, r := range rep.Results {
			if r.Status == rules.Fail || r.Status == rules.Skipped {
				bad = append(bad, fmt.Sprintf("T:%s (%s) %s", r.ID, r.Twin, r.Status))
			}
		}
		if len(bad) > 6 {
			bad = append(bad[:6], fmt.Sprintf("+%d more", len(bad)-6))
		}
		bad = append(rep.Problems, bad...)
		return "", fmt.Errorf("selftest report %s is not green: %s", path, strings.Join(bad, ", "))
	}
	if !rep.Evidence {
		return fmt.Sprintf("%s is green but not evidence (root=%s): what you promote on is attested, not proven", path, rep.Root), nil
	}
	return "", nil
}
