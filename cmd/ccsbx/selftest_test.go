// Tests for `ccsbx selftest` and the pin-promote gate on its reports. They exist because before
// #455y `--root helper` was only a label (evidence=true with every image twin forcing direct mode)
// and a twin that skipped exited 0 and read as a pass, also to pin-promote.

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/landovsky/cc-sandbox/internal/rules"
	"github.com/landovsky/cc-sandbox/internal/start"
)

// table writes <dir>/tests/rules.toml with one docker rule per (id, allow, block, image) and
// returns its path; twins run from <dir>.
func table(t *testing.T, rows ...[4]string) string {
	t.Helper()
	d := t.TempDir()
	os.MkdirAll(filepath.Join(d, "tests"), 0o755)
	var b strings.Builder
	for _, r := range rows {
		b.WriteString("[[rule]]\nid = \"" + r[0] + "\"\ntitle = \"t\"\nsuite = \"fence\"\n")
		b.WriteString("allow = " + quote(r[1]) + "\nblock = " + quote(r[2]) + "\n")
		b.WriteString("invariants = [14]\nbackends = [\"docker\"]\nwhere = \"hp\"\n")
		if r[3] == "image" {
			b.WriteString("image = true\n")
		}
	}
	p := filepath.Join(d, "tests", "rules.toml")
	os.WriteFile(p, []byte(b.String()), 0o644)
	return p
}

func quote(s string) string { b, _ := json.Marshal(s); return string(b) }

// withHelper makes start.ResolveRoot("helper") succeed (a root-owned-looking helper file) or fail
// (no helper at all), whatever is installed on the machine running the tests.
func withHelper(t *testing.T, installed bool) {
	t.Helper()
	old := start.RootBin
	start.RootBin = filepath.Join(t.TempDir(), "ccsbx-root")
	if installed {
		os.WriteFile(start.RootBin, []byte("#!/bin/sh\nexit 2\n"), 0o755)
	}
	restore := start.SetTestRootUID(os.Getuid())
	t.Cleanup(func() { start.RootBin = old; restore() })
}

func runSelftestJSON(t *testing.T, args ...string) (selftestReport, int, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := app().Main(append([]string{"selftest", "--json"}, args...), &out, &errb)
	var rep selftestReport
	if out.Len() > 0 {
		if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
			t.Fatalf("not JSON: %v\n%s", err, out.String())
		}
	}
	return rep, code, errb.String()
}

const (
	viaHelper = `echo "path helper" >> "$CCSBX_TWIN_REPORT"`
	viaDirect = `echo "path direct" >> "$CCSBX_TWIN_REPORT"`
)

// execTwin runs a real tests/ twin from the repo root as the runner would in mode root, with a
// `docker` on PATH that records any call and fails. It returns the exit code; a docker call fails
// the test.
func execTwin(t *testing.T, report, root string, args ...string) int {
	t.Helper()
	bin := t.TempDir()
	called := filepath.Join(bin, "docker-was-called")
	os.WriteFile(filepath.Join(bin, "docker"), []byte("#!/bin/sh\necho \"$@\" >> "+called+"\nexit 1\n"), 0o755)
	c := exec.Command("bash", append([]string{"tests/" + args[0]}, args[1:]...)...)
	c.Dir = "../.."
	c.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "CCSBX_ROOT="+root, "CCSBX_TWIN_REPORT="+report, "DOCKER_HOST="+rules.NoDocker, "CCSBX_BIN=/nonexistent/ccsbx")
	out, err := c.CombinedOutput()
	if b, e := os.ReadFile(called); e == nil {
		t.Fatalf("the twin called docker in %s mode: %s\n%s", root, b, out)
	}
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode()
		}
		t.Fatal(err)
	}
	return 0
}

func TestSelftestRootIsAModeNotALabel(t *testing.T) {
	t.Run("--root helper without an installed ccsbx-root is refused, not reported as evidence", func(t *testing.T) {
		withHelper(t, false)
		rep, code, errs := runSelftestJSON(t, "--rules", table(t, [4]string{"a", viaHelper, viaHelper, "image"}), "--root", "helper")
		if code != 2 || rep.Evidence || !strings.Contains(errs, "ccsbx-root") {
			t.Fatalf("exit %d evidence=%v stderr=%s", code, rep.Evidence, errs)
		}
	})
	t.Run("helper mode where every image twin went through the helper is evidence", func(t *testing.T) {
		withHelper(t, true)
		rep, code, _ := runSelftestJSON(t, "--rules", table(t,
			[4]string{"img", viaHelper, viaHelper, "image"},
			[4]string{"go", "true", "true", ""}), "--root", "helper")
		if code != 0 || !rep.Evidence || !rep.Green || rep.Root != "helper" {
			t.Fatalf("exit %d %+v", code, rep)
		}
	})
	t.Run("helper mode is not evidence when an image twin drove docker directly: the old label lie", func(t *testing.T) {
		withHelper(t, true)
		rep, _, _ := runSelftestJSON(t, "--rules", table(t, [4]string{"img", viaHelper, viaDirect, "image"}), "--root", "helper")
		if rep.Evidence || len(rep.NotEvid) != 1 || !strings.Contains(rep.NotEvid[0], "T:img (block)") {
			t.Fatalf("%+v", rep)
		}
	})
	t.Run("twins are told the mode, so a real twin can pick the helper path", func(t *testing.T) {
		withHelper(t, true)
		t.Setenv("CCSBX_ROOT", "direct")
		rep, _, _ := runSelftestJSON(t, "--rules", table(t, [4]string{"a", `test "$CCSBX_ROOT" = helper`, "true", ""}), "--root", "helper")
		if rep.Counts["pass"] != 2 {
			t.Fatalf("%+v", rep.Results)
		}
	})
	t.Run("direct mode is never evidence", func(t *testing.T) {
		rep, code, _ := runSelftestJSON(t, "--rules", table(t, [4]string{"img", viaDirect, viaDirect, "image"}))
		if code != 0 || rep.Evidence || rep.Root != "direct" || !rep.Green {
			t.Fatalf("exit %d %+v", code, rep)
		}
	})
}

func TestSelftestSkipsAreVisible(t *testing.T) {
	p := table(t, [4]string{"mac", `echo "skip: needs the Mac"`, "true", ""})
	rep, code, _ := runSelftestJSON(t, "--rules", p)
	if code != 0 {
		t.Fatalf("a skip is not a failure of the run: exit %d", code)
	}
	if rep.Green || rep.Counts["skipped"] != 1 || rep.Counts["pass"] != 1 || len(rep.Skips) != 1 || !strings.Contains(rep.Skips[0], "T:mac (allow): needs the Mac") {
		t.Fatalf("the skip is hidden: %+v", rep)
	}
	if _, code, _ := runSelftestJSON(t, "--rules", p, "--strict"); code != 1 {
		t.Fatalf("--strict let a skip through: exit %d", code)
	}
}

// The real image twins, in helper mode, have no owner verb to drive the fence with (#455y): they
// must skip, say which verb, and never touch docker. This runs them for real, with no docker needed.
func TestRealImageTwinsSkipInHelperModeNamingTheVerb(t *testing.T) {
	for _, tw := range [][]string{
		{"fence-test.sh", "fence-flags", "allow"}, {"fence-test.sh", "no-internet", "block"},
		{"fence-test.sh", "outbox-per-gen", "allow"}, {"image-test.sh", "image-no-secret", "block"},
		{"gc-test.sh", "allow"}, {"resume-test.sh", "block"}, {"build-ccf-test.sh", "allow"},
	} {
		t.Run(strings.Join(tw, " "), func(t *testing.T) {
			rep := filepath.Join(t.TempDir(), "report")
			c := execTwin(t, rep, "helper", tw...)
			b, _ := os.ReadFile(rep)
			if c != 0 || !strings.HasPrefix(string(b), "skip helper mode: this twin needs ") || strings.Contains("\n"+string(b), "\npath ") {
				t.Fatalf("exit %d report %q", c, b)
			}
		})
	}
}

func TestSelftestJSONOfARealHelperRunIsNotEvidence(t *testing.T) {
	withHelper(t, true)
	rep, code, _ := runSelftestJSON(t, "--rules", "../../tests/rules.toml", "--suites", "outbox", "--backend", "docker", "--root", "helper")
	_ = code // the suite's Go twins may fail here (HOME is a tmpdir under make test); only the image twins matter
	skipped := 0
	for _, r := range rep.Results {
		if r.Image {
			if r.Status != "skipped" || !strings.Contains(r.Skip, "needs") {
				t.Errorf("image twin T:%s (%s) in helper mode: %s %q", r.ID, r.Twin, r.Status, r.Skip)
			}
			skipped++
		}
	}
	if skipped == 0 || rep.Evidence || rep.Green || len(rep.NotEvid) < skipped {
		t.Fatalf("%+v", rep)
	}
}

func TestPinPromoteRefusesARunWithSkips(t *testing.T) {
	ref := "ghcr.io/landovsky/ccsbx-fence@sha256:" + strings.Repeat("a", 64)
	d := t.TempDir()
	res := filepath.Join(d, "result.json")
	os.WriteFile(res, []byte(`{"suite":"full","ref":"`+ref+`","hosts":{"hp-ubuntu":"green"}}`), 0o644)
	pins := filepath.Join(d, "pins.toml")
	os.WriteFile(pins, []byte("# pins\n"), 0o644)
	report := func(name string, rep selftestReport) string {
		p := filepath.Join(d, name)
		b, _ := json.Marshal(rep)
		os.WriteFile(p, b, 0o644)
		return p
	}
	promote := func(st string) (int, string) {
		var out, errb bytes.Buffer
		args := []string{"pin-promote", "--ref", ref, "--cc", "2.1.0", "--result", res, "--hosts", "hp-ubuntu", "--pins", pins}
		if st != "" {
			args = append(args, "--selftest", st)
		}
		code := app().Main(args, &out, &errb)
		return code, errb.String()
	}
	pass := runSelftestReport(t, table(t, [4]string{"a", "true", "true", ""}))
	skip := runSelftestReport(t, table(t, [4]string{"a", `echo "skip: no image"`, "true", ""}))
	legacy := `{"evidence":false,"root":"direct","results":[{"id":"a","twin":"allow","status":"pass"}]}`
	os.WriteFile(filepath.Join(d, "legacy.json"), []byte(legacy), 0o644)

	if code, _ := promote(""); code != 64 {
		t.Fatalf("promote without --selftest: exit %d", code)
	}
	if code, errs := promote(report("pass.json", pass) + "," + report("skip.json", skip)); code != 2 || !strings.Contains(errs, "T:a (allow) skipped") {
		t.Fatalf("a run with a skip was promoted: exit %d %s", code, errs)
	}
	if code, errs := promote(filepath.Join(d, "legacy.json")); code != 2 || !strings.Contains(errs, "no green field") {
		t.Fatalf("a pre-#455y report (skips read as passes) was promoted: exit %d %s", code, errs)
	}
	lie := skip
	lie.Green = true // a report that claims green while a twin skipped
	if code, _ := promote(report("lie.json", lie)); code != 2 {
		t.Fatalf("a report's own green field was trusted over its results: exit %d", code)
	}
	allPending := runSelftestReport(t, table(t, [4]string{"a", "pending", "pending", ""}))
	if code, errs := promote(report("pending.json", allPending)); code != 2 || !strings.Contains(errs, "tested nothing") {
		t.Fatalf("a report where every twin is pending was promoted: exit %d %s", code, errs)
	}
	if b, _ := os.ReadFile(pins); strings.Contains(string(b), ref) {
		t.Fatal("pins.toml changed by a refused promote")
	}
	code, errs := promote(report("pass.json", pass))
	if b, _ := os.ReadFile(pins); code != 0 || !strings.Contains(string(b), ref) || !strings.Contains(errs, "not evidence") {
		t.Fatalf("a green run was not promoted, or its direct mode not said: exit %d %s", code, errs)
	}
}

func runSelftestReport(t *testing.T, rules string) selftestReport {
	t.Helper()
	rep, _, _ := runSelftestJSON(t, "--rules", rules)
	return rep
}

// `go test` exits 0 when a test calls t.Skip; the Go twin wrappers must report it, or a skipped
// security test reads as a pass.
func TestGoTwinWrappersReportSkippedTests(t *testing.T) {
	for _, w := range [][]string{{"twin-go.sh", "./x", "TestX"}, {"go-test.sh", "./x", "TestX$"}} {
		t.Run(w[0], func(t *testing.T) {
			d := t.TempDir()
			fake := filepath.Join(d, "go")
			os.WriteFile(fake, []byte("#!/bin/sh\necho '=== RUN   TestX'\necho '    --- SKIP: TestX/needs_docker (0.00s)'\necho '--- PASS: TestX (0.00s)'\n"), 0o755)
			rep := filepath.Join(d, "report")
			c := exec.Command("sh", append([]string{"tests/" + w[0]}, w[1:]...)...)
			c.Dir = "../.."
			c.Env = append(os.Environ(), "GO="+fake, "CCSBX_TWIN_REPORT="+rep)
			out, err := c.CombinedOutput()
			b, _ := os.ReadFile(rep)
			if err != nil || !strings.Contains(string(b), "skip go test skipped: TestX/needs_docker") {
				t.Fatalf("err %v report %q out %s", err, b, out)
			}
		})
	}
}

// --accept-red (#455y, manager's decision a): a pin may be promoted over a red twin only when
// rules.toml marks that rule red by design for the report's mode, and the attestation names it.
// Anything wider would let an ordinary red slip into production under a flag.
func TestPinPromoteAcceptsOnlyARedTheTableMarksRedByDesign(t *testing.T) {
	ref := "ghcr.io/landovsky/ccsbx-fence@sha256:" + strings.Repeat("b", 64)
	d := t.TempDir()
	os.MkdirAll(filepath.Join(d, "tests"), 0o755)
	rulesPath := filepath.Join(d, "tests", "rules.toml")
	row := func(id, extra string) string {
		return "[[rule]]\nid = \"" + id + "\"\ntitle = \"t\"\nsuite = \"outbox\"\nallow = \"true\"\nblock = \"exit 1\"\ninvariants = [10]\nbackends = [\"docker\"]\nwhere = \"hp\"\n" + extra
	}
	os.WriteFile(rulesPath, []byte(row("by-design", "red_in = \"direct\"\nred_twin = \"block\"\nred_why = \"the split needs gate M\"\n")+row("plain", "")), 0o644)
	pinsPath := filepath.Join(d, "pins.toml")
	resultPath := filepath.Join(d, "result.json")
	result := func(accepted string) {
		os.WriteFile(resultPath, []byte(`{"suite":"full","ref":"`+ref+`","hosts":{"hp-ubuntu":"green"}`+accepted+`}`), 0o644)
	}
	// fail entries are "<id>" (its block twin fails) or "<id>/allow"
	report := func(name, root string, fail ...string) string {
		var rs []map[string]string
		for _, id := range []string{"by-design", "plain"} {
			st := map[string]string{"allow": "pass", "block": "pass"}
			for _, f := range fail {
				if f == id {
					st["block"] = "fail"
				}
				if f == id+"/allow" {
					st["allow"] = "fail"
				}
			}
			rs = append(rs, map[string]string{"id": id, "twin": "allow", "status": st["allow"]}, map[string]string{"id": id, "twin": "block", "status": st["block"]})
		}
		b, _ := json.Marshal(map[string]any{"green": len(fail) == 0, "evidence": false, "root": root, "results": rs})
		p := filepath.Join(d, name)
		os.WriteFile(p, b, 0o644)
		return p
	}
	promote := func(st, accept string) (int, string, string) {
		os.WriteFile(pinsPath, []byte("# pins\n"), 0o644)
		var out, errb bytes.Buffer
		args := []string{"pin-promote", "--ref", ref, "--cc", "2.1.0", "--result", resultPath, "--hosts", "hp-ubuntu", "--pins", pinsPath, "--rules", rulesPath, "--selftest", st}
		if accept != "" {
			args = append(args, "--accept-red", accept)
		}
		code := app().Main(args, &out, &errb)
		return code, out.String(), errb.String()
	}
	pinned := func() string { b, _ := os.ReadFile(pinsPath); return string(b) }
	withRed := `,"accepted_red":["T:by-design"]`

	t.Run("a red-by-design twin still refuses the promote unless it is named", func(t *testing.T) {
		result("")
		if code, _, errs := promote(report("r1.json", "direct", "by-design"), ""); code != 2 || !strings.Contains(errs, "T:by-design (block) fail") {
			t.Fatalf("exit %d %s", code, errs)
		}
	})
	t.Run("an ordinary red cannot be accepted: the table does not mark it red by design", func(t *testing.T) {
		result(`,"accepted_red":["T:plain"]`)
		code, _, errs := promote(report("r2.json", "direct", "plain"), "T:plain")
		if code != 2 || !strings.Contains(errs, "does not mark it red by design") || strings.Contains(pinned(), ref) {
			t.Fatalf("exit %d %s", code, errs)
		}
	})
	t.Run("accepting one red does not let another red through", func(t *testing.T) {
		result(withRed)
		if code, _, errs := promote(report("r3.json", "direct", "by-design", "plain"), "T:by-design"); code != 2 || !strings.Contains(errs, "T:plain (block) fail") {
			t.Fatalf("exit %d %s", code, errs)
		}
	})
	t.Run("a rule red by design in direct mode is not accepted from a helper-mode report", func(t *testing.T) {
		result(withRed)
		if code, _, errs := promote(report("r4.json", "helper", "by-design"), "T:by-design"); code != 2 {
			t.Fatalf("exit %d %s", code, errs)
		}
	})
	t.Run("only the twin marked red is accepted: a broken allow twin of the same rule still refuses", func(t *testing.T) {
		result(withRed)
		if code, _, errs := promote(report("r8.json", "direct", "by-design", "by-design/allow"), "T:by-design"); code != 2 || !strings.Contains(errs, "T:by-design (allow) fail") {
			t.Fatalf("exit %d %s", code, errs)
		}
	})
	t.Run("the attestation (result.json) must name the accepted red too", func(t *testing.T) {
		result("")
		if code, _, errs := promote(report("r5.json", "direct", "by-design"), "T:by-design"); code != 2 || !strings.Contains(errs, "accepted_red") {
			t.Fatalf("exit %d %s", code, errs)
		}
	})
	t.Run("a stale accept (the rule is no longer red) is refused, so the list cannot rot", func(t *testing.T) {
		result(withRed)
		if code, _, errs := promote(report("r6.json", "direct"), "T:by-design"); code != 2 || !strings.Contains(errs, "not red in any") {
			t.Fatalf("exit %d %s", code, errs)
		}
	})
	t.Run("a named, marked, attested red is promoted over and written into the pin and the output", func(t *testing.T) {
		result(withRed)
		code, out, errs := promote(report("r7.json", "direct", "by-design"), "T:by-design")
		if code != 0 || !strings.Contains(pinned(), `accepted_red = ["T:by-design"]`) || !strings.Contains(out, "accepted red (name it in the commit message): T:by-design") || !strings.Contains(errs, "red by design and accepted") {
			t.Fatalf("exit %d out %s err %s pins %s", code, out, errs, pinned())
		}
	})
}
