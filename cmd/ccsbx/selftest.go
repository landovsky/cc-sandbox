// selftest.go is `ccsbx selftest`: it runs the allow/block table in tests/rules.toml on a backend and
// reports it. It exists because a security rule counts only while both its twins run (invariant 23, U19a).

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/landovsky/cc-sandbox/internal/cli"
	"github.com/landovsky/cc-sandbox/internal/rules"
	"github.com/landovsky/cc-sandbox/internal/start"
)

func selftestCmd() *cli.Command {
	return &cli.Command{
		Name:    "selftest",
		Summary: "run the allow/block rule table (tests/rules.toml) on a backend (U19a)",
		Recipes: `  ccsbx selftest --list                        # every rule, and how many lack a twin
  ccsbx selftest --suites fence --backend docker --json
  ccsbx selftest --strict                      # pending and skipped twins count as failures
  ccsbx selftest --backend docker --root helper --json   # after Gate M: image twins go through ccsbx-root
  Modes: --root direct (default; twins drive docker as you; evidence=false) or --root helper
  (refused unless /usr/local/sbin/ccsbx-root is installed and root-owned; twins get
  CCSBX_ROOT=helper and no docker, so an image twin either runs through sudo -n ccsbx-root or
  skips naming the verb it lacks). evidence=true only in helper mode when every image twin that
  ran reported the helper path; not_evidence_because says why not. green=false when anything
  failed or skipped: a skip exits 0 but is listed under "skips" and counted as "skipped".
  pin-promote --selftest refuses a report that is not green.`,
		Setup: func(f *cli.Flags) {
			f.String("rules", "tests/rules.toml", "the rule table; twins run from its parent's parent (the repo root)")
			f.String("suites", "", "comma-separated suites to run (default all)")
			f.String("backend", "docker", "backend to run for: docker | k8s | unit")
			f.String("where", "", "only rules for this machine class (hp|mac|mac-kubeconfig); default all")
			f.String("root", "direct", "privilege mode of this run: direct | helper | auto (helper if ccsbx-root is installed); helper is refused when ccsbx-root is not installed and root-owned; only helper can be evidence (invariant 14)")
			f.Int("timeout", 120, "seconds allowed per twin")
			f.Bool("list", false, "list rules and validate the table, run nothing")
			f.Bool("strict", false, "pending twins fail the run")
			f.Bool("json", false, "machine-readable output")
		},
		Run: runSelftest,
	}
}

type selftestReport struct {
	Evidence bool           `json:"evidence"`
	NotEvid  []string       `json:"not_evidence_because,omitempty"`
	Green    bool           `json:"green"` // table sound, no fail, no skip (rules.Green)
	Root     string         `json:"root"`
	Backend  string         `json:"backend"`
	Rules    int            `json:"rules"`
	Missing  int            `json:"rules_missing_a_twin"`
	Problems []string       `json:"problems,omitempty"`
	Counts   map[string]int `json:"counts"`
	Skips    []string       `json:"skips,omitempty"` // "T:<id> (<twin>): <reason>", one per skipped twin
	Results  []rules.Result `json:"results"`
}

func runSelftest(f *cli.Flags, _ []string, stdout, stderr io.Writer) int {
	get := func(n string) string { return f.Lookup(n).Value.String() }
	path := get("rules")
	all, err := rules.Load(path)
	if err != nil {
		fmt.Fprintln(stderr, "ccsbx selftest:", err)
		return cli.ExitFail
	}
	problems := rules.Validate(all)
	missing := 0
	for _, p := range problems {
		if strings.Contains(p, "no allow") || strings.Contains(p, "no block") {
			missing++
		}
	}
	root := get("root")
	if get("list") != "true" {
		// the mode is real, not a label: helper is refused when there is no trustworthy helper
		r, err := start.ResolveRoot(root)
		if err != nil {
			fmt.Fprintln(stderr, "ccsbx selftest:", err)
			return cli.ExitRefused
		}
		root = r
	}
	rep := selftestReport{
		Root: root, Backend: get("backend"), Rules: len(all), Missing: missing,
		Problems: problems, Counts: map[string]int{}, Results: []rules.Result{},
	}
	rep.Evidence, rep.NotEvid = rules.Evidence(root, rep.Results)
	if get("list") == "true" {
		rep.Evidence, rep.NotEvid = false, []string{"--list runs nothing"}
	}
	asJSON := get("json") == "true"
	emit := func() int {
		if asJSON {
			b, _ := json.MarshalIndent(rep, "", "  ")
			fmt.Fprintln(stdout, string(b))
		}
		return exitFor(rep, get("strict") == "true")
	}

	if len(problems) > 0 { // a broken table runs nothing: its results would mean nothing
		if !asJSON {
			fmt.Fprintf(stdout, "rules.toml invalid (%d rules missing a twin):\n", missing)
			for _, p := range problems {
				fmt.Fprintln(stdout, "  -", p)
			}
		}
		return emit()
	}
	var suites []string
	if s := get("suites"); s != "" {
		suites = strings.Split(s, ",")
	}
	sel := rules.Select(all, suites, get("backend"), get("where"))
	if get("list") == "true" {
		if !asJSON {
			fmt.Fprintf(stdout, "%d rules, %d missing a twin\n", len(all), missing)
			for _, r := range sel {
				fmt.Fprintf(stdout, "  T:%-28s %-9s %-14s allow=%s block=%s\n", r.ID, r.Suite, strings.Join(r.Backends, ","), short(r.Allow), short(r.Block))
			}
		}
		return emit()
	}
	secs := f.Lookup("timeout").Value.String()
	var n int
	fmt.Sscanf(secs, "%d", &n)
	rep.Results = rules.Run(sel, get("backend"), root, filepath.Dir(filepath.Dir(path)), time.Duration(n)*time.Second)
	rep.Counts = rules.Counts(rep.Results)
	rep.Evidence, rep.NotEvid = rules.Evidence(root, rep.Results)
	rep.Green = rules.Green(rep.Problems, rep.Results)
	for _, r := range rep.Results {
		if r.Status == rules.Skipped {
			rep.Skips = append(rep.Skips, fmt.Sprintf("T:%s (%s): %s", r.ID, r.Twin, r.Skip))
		}
	}
	if !asJSON {
		for _, r := range rep.Results {
			fmt.Fprintf(stdout, "%-8s T:%s (%s) [%s]\n", r.Status, r.ID, r.Twin, r.Suite)
			if r.Skip != "" {
				fmt.Fprintln(stdout, "         skip: "+r.Skip)
			}
			if r.Output != "" {
				fmt.Fprintln(stdout, "         "+strings.ReplaceAll(r.Output, "\n", "\n         "))
			}
		}
		fmt.Fprintf(stdout, "pass=%d fail=%d skipped=%d pending=%d  green=%v evidence=%v (root=%s)\n",
			rep.Counts[rules.Pass], rep.Counts[rules.Fail], rep.Counts[rules.Skipped], rep.Counts[rules.Pend], rep.Green, rep.Evidence, rep.Root)
		if !rep.Evidence {
			fmt.Fprintf(stdout, "NOT EVIDENCE (%d reasons):\n", len(rep.NotEvid))
			for i, w := range rep.NotEvid {
				if i == 10 {
					fmt.Fprintf(stdout, "  ... +%d more (--json lists all)\n", len(rep.NotEvid)-10)
					break
				}
				fmt.Fprintln(stdout, "  - "+w)
			}
		}
	}
	return emit()
}

func exitFor(r selftestReport, strict bool) int {
	if len(r.Problems) > 0 || r.Counts[rules.Fail] > 0 || (strict && (r.Counts[rules.Pend] > 0 || r.Counts[rules.Skipped] > 0)) {
		return cli.ExitFail
	}
	return cli.ExitOK
}

func short(s string) string {
	if len(s) > 24 {
		return s[:23] + "…"
	}
	return s
}
