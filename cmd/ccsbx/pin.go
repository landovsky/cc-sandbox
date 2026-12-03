// pin.go wires `ccsbx pin-check` and `ccsbx pin-promote` to internal/pins. It exists so the harness
// and image pins (invariant 26) can be checked and promoted from the CLI, never by hand edit.

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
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
  --accept-red T:<id>[,T:<id>]: promote over a red twin, but only one of a rule that tests/rules.toml
  marks red_in = "<mode>" (red by design, with red_twin and red_why), only that twin, only in a
  report of that mode, and only
  when result.json lists the same ids under "accepted_red". Any other id is refused, and so is an
  accepted id that is not red in any report (a stale list). The ids are written into the pin
  (accepted_red = [...]); put them in the commit message too. A skip is never acceptable.
  Add the Mac to --hosts only when it is in scope (plan Q12). A red or missing host refuses.`,
		Setup: func(f *cli.Flags) {
			f.String("ref", "", "digest reference to promote (required)")
			f.String("cc", "", "Claude Code version inside the image (required)")
			f.String("result", "", "suite result JSON file (required)")
			f.String("hosts", "hp-ubuntu,future-two", "hosts that must be green, comma-separated")
			f.String("pins", "pins.toml", "production pins file to append to")
			f.String("selftest", "", "comma-separated 'ccsbx selftest --json' reports; each must be green (no fail, no skip) (required)")
			f.String("accept-red", "", "comma-separated T:<id> of red-by-design rules (rules.toml red_in) to promote over; must match result.json accepted_red")
			f.String("rules", "tests/rules.toml", "the rule table that says which rules are red by design (red_in, red_why)")
		},
		Run: func(f *cli.Flags, _ []string, stdout, stderr io.Writer) int {
			get := func(n string) string { return f.Lookup(n).Value.String() }
			if get("ref") == "" || get("cc") == "" || get("result") == "" || get("selftest") == "" {
				fmt.Fprintln(stderr, "ccsbx pin-promote: --ref, --cc, --result and --selftest are required")
				return cli.ExitUsage
			}
			accept, err := acceptedReds(get("accept-red"), get("rules"))
			if err != nil {
				fmt.Fprintln(stderr, "ccsbx pin-promote: refused:", err)
				return cli.ExitRefused
			}
			seenRed := map[string]bool{}
			for _, sf := range strings.Split(get("selftest"), ",") {
				notes, err := selftestGreen(sf, accept, seenRed)
				if err != nil {
					fmt.Fprintln(stderr, "ccsbx pin-promote: refused:", err)
					return cli.ExitRefused
				}
				for _, n := range notes {
					fmt.Fprintln(stderr, "ccsbx pin-promote: note:", n)
				}
			}
			for _, id := range sortedKeys(accept) {
				if !seenRed[id] {
					fmt.Fprintf(stderr, "ccsbx pin-promote: refused: --accept-red %s is not red in any --selftest report of its red_in mode (drop it from --accept-red and result.json)\n", id)
					return cli.ExitRefused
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
			if got, want := strings.Join(sortedIDs(res.AcceptedRed), ","), strings.Join(sortedKeys(accept), ","); got != want {
				fmt.Fprintf(stderr, "ccsbx pin-promote: refused: result.json accepted_red [%s] is not --accept-red [%s]: the attestation must name exactly the reds you promote over\n", got, want)
				return cli.ExitRefused
			}
			res.AcceptedRed = sortedKeys(accept)
			if err := pins.Promote(get("pins"), get("ref"), get("cc"), res, strings.Split(get("hosts"), ",")); err != nil {
				fmt.Fprintln(stderr, "ccsbx pin-promote:", err)
				return cli.ExitRefused
			}
			fmt.Fprintf(stdout, "pinned %s in %s\n", get("ref"), get("pins"))
			for _, id := range sortedKeys(accept) {
				fmt.Fprintf(stdout, "accepted red (name it in the commit message): %s %s twin (red in %s per %s: %s)\n", id, accept[id].RedTwin, accept[id].RedIn, get("rules"), accept[id].RedWhy)
			}
			return cli.ExitOK
		},
	}
}

// selftestGreen reads one `ccsbx selftest --json` report and refuses it unless it is green. It does
// not trust the report's own "green" field: it recomputes from the results, so a report from before
// skips were counted (no "green" field) is refused too. A failed twin is tolerated only when its
// rule is in accept (red by design, checked against rules.toml) and the report ran in that rule's
// red_in mode; seenRed records it. A skip is never tolerated.
func selftestGreen(path string, accept map[string]rules.Rule, seenRed map[string]bool) (notes []string, err error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var rep struct {
		Green    *bool          `json:"green"`
		Evidence bool           `json:"evidence"`
		Root     string         `json:"root"`
		Problems []string       `json:"problems"`
		Results  []rules.Result `json:"results"`
	}
	if err := json.Unmarshal(b, &rep); err != nil {
		return nil, fmt.Errorf("selftest report %s: %v", path, err)
	}
	if rep.Green == nil {
		return nil, fmt.Errorf("selftest report %s has no green field: it is from a ccsbx that counted skips as passes; re-run selftest", path)
	}
	if rules.Counts(rep.Results)[rules.Pass] == 0 {
		return nil, fmt.Errorf("selftest report %s has no passing twin: it tested nothing", path)
	}
	bad := append([]string{}, rep.Problems...)
	var tolerated []string
	for _, r := range rep.Results {
		id := "T:" + r.ID
		switch {
		case r.Status == rules.Fail && accept[id].RedIn != "" && accept[id].RedIn == rep.Root && accept[id].RedTwin == r.Twin:
			seenRed[id] = true
			tolerated = append(tolerated, fmt.Sprintf("%s (%s)", id, r.Twin))
		case r.Status == rules.Fail || r.Status == rules.Skipped:
			bad = append(bad, fmt.Sprintf("%s (%s) %s", id, r.Twin, r.Status))
		}
	}
	if len(bad) == 0 && !*rep.Green && len(tolerated) == 0 {
		bad = append(bad, `its "green" is false`)
	}
	if len(bad) > 0 {
		if len(bad) > 6 {
			bad = append(bad[:6], fmt.Sprintf("+%d more", len(bad)-6))
		}
		return nil, fmt.Errorf("selftest report %s is not green: %s", path, strings.Join(bad, ", "))
	}
	if len(tolerated) > 0 {
		notes = append(notes, fmt.Sprintf("%s: red by design and accepted (--accept-red): %s", path, strings.Join(tolerated, ", ")))
	}
	if !rep.Evidence {
		notes = append(notes, fmt.Sprintf("%s is green but not evidence (root=%s): what you promote on is attested, not proven", path, rep.Root))
	}
	return notes, nil
}

// acceptedReds parses --accept-red and refuses any id that rules.toml does not mark red by design.
func acceptedReds(list, rulesPath string) (map[string]rules.Rule, error) {
	out := map[string]rules.Rule{}
	if strings.TrimSpace(list) == "" {
		return out, nil
	}
	all, err := rules.Load(rulesPath)
	if err != nil {
		return nil, fmt.Errorf("--accept-red needs the rule table: %v", err)
	}
	if p := rules.Validate(all); len(p) > 0 {
		return nil, fmt.Errorf("--accept-red: %s is not sound: %s", rulesPath, p[0])
	}
	byID := map[string]rules.Rule{}
	for _, r := range all {
		byID["T:"+r.ID] = r
	}
	for _, id := range strings.Split(list, ",") {
		id = strings.TrimSpace(id)
		if !strings.HasPrefix(id, "T:") {
			return nil, fmt.Errorf("--accept-red %q: write it as T:<id>", id)
		}
		r, ok := byID[id]
		if !ok {
			return nil, fmt.Errorf("--accept-red %s: no such rule in %s", id, rulesPath)
		}
		if r.RedIn == "" {
			return nil, fmt.Errorf("--accept-red %s: %s does not mark it red by design (red_in, red_why); only such a rule can be accepted", id, rulesPath)
		}
		out[id] = r
	}
	return out, nil
}

func sortedKeys(m map[string]rules.Rule) []string {
	k := []string{}
	for id := range m {
		k = append(k, id)
	}
	sort.Strings(k)
	return k
}

func sortedIDs(l []string) []string {
	k := append([]string{}, l...)
	sort.Strings(k)
	return k
}
