// Tests for the rule catalogue. They guard against a rule with only one twin, a catalogue row that
// does not parse, and a meta-test that stops being able to go red (invariant 23).

package rules

import (
	"strings"
	"testing"
	"time"
)

const goodRow = `
[[rule]]
id = "demo"
title = "t"
suite = "fence"
allow = "true"
block = "true"
invariants = [3]
backends = ["docker"]
where = "hp"
`

func mustParse(t *testing.T, src string) []Rule {
	t.Helper()
	rs, err := Parse(src)
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

// Invariant 23: this is the twin meta-test over the real catalogue. If someone adds a rule with
// only a block (or only an allow), `make test` goes red here.
func TestRealCatalogueHasBothTwinsOnEveryRule(t *testing.T) {
	rs, err := Load("../../tests/rules.toml")
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) == 0 {
		t.Fatal("tests/rules.toml has no rules")
	}
	for _, p := range Validate(rs) {
		t.Error(p)
	}
}

func TestMetaTest(t *testing.T) {
	t.Run("a sound row passes", func(t *testing.T) {
		if p := Validate(mustParse(t, goodRow)); len(p) != 0 {
			t.Fatal(p)
		}
	})

	t.Run("a rule row without block = fails: a fence that allows everything would pass it", func(t *testing.T) {
		src := strings.Replace(goodRow, `block = "true"`+"\n", "", 1)
		p := Validate(mustParse(t, src))
		if len(p) != 1 || !strings.Contains(p[0], "no block") {
			t.Fatalf("got %v", p)
		}
	})

	t.Run("a rule row without allow = fails: a fence that blocks everything would pass it", func(t *testing.T) {
		src := strings.Replace(goodRow, `allow = "true"`+"\n", "", 1)
		p := Validate(mustParse(t, src))
		if len(p) != 1 || !strings.Contains(p[0], "no allow") {
			t.Fatalf("got %v", p)
		}
	})

	t.Run("an empty block string is as bad as a missing one", func(t *testing.T) {
		src := strings.Replace(goodRow, `block = "true"`, `block = "  "`, 1)
		if p := Validate(mustParse(t, src)); len(p) != 1 {
			t.Fatalf("got %v", p)
		}
	})

	t.Run("a typo'd backend can't make a rule silently never run", func(t *testing.T) {
		src := strings.Replace(goodRow, `"docker"`, `"dokcer"`, 1)
		if p := Validate(mustParse(t, src)); len(p) != 1 || !strings.Contains(p[0], "unknown backend") {
			t.Fatalf("got %v", p)
		}
	})

	t.Run("duplicate ids are refused so T:<id> names one rule", func(t *testing.T) {
		if p := Validate(mustParse(t, goodRow+goodRow)); len(p) != 1 || !strings.Contains(p[0], "duplicate") {
			t.Fatalf("got %v", p)
		}
	})

	t.Run("an unknown key is a parse error, not a dropped field", func(t *testing.T) {
		if _, err := Parse(strings.Replace(goodRow, `title = "t"`, `blok = "x"`, 1)); err == nil {
			t.Fatal("expected error")
		}
	})
}

func TestRun(t *testing.T) {
	mk := func(allow, block string) []Rule {
		return []Rule{{ID: "x", Suite: "fence", Allow: allow, Block: block, Backends: []string{"docker"}}}
	}
	t.Run("a twin's exit code decides pass or fail", func(t *testing.T) {
		res := Run(mk("true", "exit 3"), "docker", "direct", ".", 5*time.Second)
		if res[0].Status != Pass || res[1].Status != Fail {
			t.Fatalf("%+v", res)
		}
	})
	t.Run("pending is reported as pending, never as a pass", func(t *testing.T) {
		res := Run(mk("pending", "pending"), "docker", "direct", ".", time.Second)
		if c := Counts(res); c[Pend] != 2 || c[Pass] != 0 {
			t.Fatalf("%v", c)
		}
	})
	t.Run("twins learn which backend and rule they run for", func(t *testing.T) {
		res := Run(mk(`test "$CCSBX_BACKEND/$CCSBX_RULE/$CCSBX_TWIN" = docker/x/allow`, "true"), "docker", "direct", ".", time.Second)
		if res[0].Status != Pass {
			t.Fatalf("%+v", res[0])
		}
	})
	t.Run("a twin that skips exits 0, yet is reported skipped with its reason, never as a pass", func(t *testing.T) {
		res := Run(mk(`echo "skip $CCSBX_RULE: needs the Mac" >> "$CCSBX_TWIN_REPORT"; echo "skip: needs the Mac"`, "true"), "docker", "direct", ".", time.Second)
		if res[0].Status != Skipped || res[0].Skip != "x: needs the Mac" || Counts(res)[Pass] != 1 {
			t.Fatalf("%+v", res)
		}
	})
	t.Run("an unconverted twin that only prints skip: is still caught, so a hidden skip cannot read as green", func(t *testing.T) {
		res := Run(mk(`echo "skip: image session-bus:local is not present"; exit 0`, "true"), "docker", "direct", ".", time.Second)
		if res[0].Status != Skipped || !strings.Contains(res[0].Skip, "session-bus:local") {
			t.Fatalf("%+v", res[0])
		}
	})
	t.Run("a twin that reports a skip and then fails is a failure: red beats skipped", func(t *testing.T) {
		res := Run(mk(`echo "skip x" >> "$CCSBX_TWIN_REPORT"; exit 1`, "true"), "docker", "direct", ".", time.Second)
		if res[0].Status != Fail {
			t.Fatalf("%+v", res[0])
		}
	})
	t.Run("twins learn the run's privilege mode, whatever the caller's environment says", func(t *testing.T) {
		t.Setenv("CCSBX_ROOT", "direct")
		res := Run(mk(`test "$CCSBX_ROOT" = helper`, "true"), "docker", "helper", ".", time.Second)
		if res[0].Status != Pass {
			t.Fatalf("%+v", res[0])
		}
	})
	t.Run("in helper mode a twin cannot reach docker itself, so it cannot quietly run direct", func(t *testing.T) {
		t.Setenv("DOCKER_HOST", "unix:///var/run/docker.sock")
		t.Setenv("DOCKER_CONTEXT", "default")
		res := Run(mk(`test "$DOCKER_HOST" = "`+NoDocker+`" && test -z "${DOCKER_CONTEXT:-}"`, `test "$DOCKER_HOST" = unix:///var/run/docker.sock`), "docker", "helper", ".", time.Second)
		if res[0].Status != Pass || res[1].Status != Fail {
			t.Fatalf("%+v", res)
		}
	})
	t.Run("the path a twin reports is kept, so evidence can check it", func(t *testing.T) {
		res := Run(mk(`echo "path helper" >> "$CCSBX_TWIN_REPORT"`, "true"), "docker", "helper", ".", time.Second)
		if res[0].Path != "helper" || res[1].Path != "" {
			t.Fatalf("%+v", res)
		}
	})
	t.Run("a hung twin is killed, not waited on", func(t *testing.T) {
		res := Run(mk("sleep 5", "true"), "docker", "direct", ".", 200*time.Millisecond)
		if res[0].Status != Fail || !strings.Contains(res[0].Output, "timeout") {
			t.Fatalf("%+v", res[0])
		}
	})
}

func TestSelect(t *testing.T) {
	rs := mustParse(t, goodRow)
	if len(Select(rs, []string{"fence"}, "docker", "hp")) != 1 {
		t.Fatal("should match")
	}
	if len(Select(rs, []string{"doors"}, "", "")) != 0 {
		t.Fatal("suite filter")
	}
	if len(Select(rs, nil, "k8s", "")) != 0 {
		t.Fatal("backend filter")
	}
}

// Evidence used to be the --root label alone: `selftest --root helper` said evidence=true while
// every image twin forced direct mode and drove docker itself (#455y).
func TestEvidenceNeedsEveryImageTwinThroughTheHelper(t *testing.T) {
	img := func(status, path string) Result {
		return Result{ID: "fence-flags", Twin: "allow", Image: true, Status: status, Path: path}
	}
	unit := Result{ID: "u", Twin: "allow", Status: Pass}
	cases := []struct {
		name string
		root string
		rs   []Result
		want bool
	}{
		{"direct mode is never evidence, even when every twin passed", "direct", []Result{img(Pass, "direct"), unit}, false},
		{"helper mode with every image twin through the helper is evidence", "helper", []Result{img(Pass, "helper"), img(Fail, "helper"), unit}, true},
		{"a label alone is not evidence: an image twin that drove docker directly", "helper", []Result{img(Pass, "direct")}, false},
		{"an image twin that reported no path cannot be counted", "helper", []Result{img(Pass, "")}, false},
		{"a skipped image twin tested nothing, so the run proves nothing about it", "helper", []Result{img(Skipped, "")}, false},
		{"a pending image twin is a declared gap, reported apart", "helper", []Result{img(Pend, ""), img(Pass, "helper")}, true},
		{"a run with no image twin (unit) went through nothing, so helper mode proves nothing", "helper", []Result{unit}, false},
		{"a run in which nothing ran is no evidence of anything", "helper", nil, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, why := Evidence(c.root, c.rs)
			if got != c.want {
				t.Fatalf("evidence=%v want %v (why: %v)", got, c.want, why)
			}
			if !got && len(why) == 0 {
				t.Fatal("not evidence, but no reason given")
			}
		})
	}
}

// A skip exits 0. It used to count as a pass, so a run that tested nothing could promote a pin.
func TestASkipIsNotGreen(t *testing.T) {
	if !Green(nil, []Result{{Status: Pass}, {Status: Pend}}) {
		t.Fatal("pass + pending should be green (pending is a declared gap)")
	}
	if Green(nil, []Result{{Status: Pass}, {Status: Skipped}}) {
		t.Fatal("a skipped twin made the run green")
	}
	if Green(nil, []Result{{Status: Fail}}) || Green([]string{"bad table"}, nil) {
		t.Fatal("a failure or a broken table made the run green")
	}
}

func TestAnImageTwinMustBeMarked(t *testing.T) {
	src := strings.Replace(goodRow, `allow = "true"`, `allow = "tests/fence-test.sh demo allow"`, 1)
	p := Validate(mustParse(t, src))
	if len(p) != 1 || !strings.Contains(p[0], "image = true") {
		t.Fatalf("an unmarked image twin would escape the helper-mode evidence check: %v", p)
	}
	if p := Validate(mustParse(t, src+"image = true\n")); len(p) != 0 {
		t.Fatalf("marked: %v", p)
	}
	if _, err := Parse(goodRow + "image = \"yes\"\n"); err == nil {
		t.Fatal("image must be a boolean")
	}
}

// red_in is what pin-promote --accept-red trusts, so a red-by-design mark must carry its reason
// and name a real mode.
func TestARedByDesignMarkMustSayWhyAndWhere(t *testing.T) {
	if p := Validate(mustParse(t, goodRow+"red_in = \"direct\"\nred_twin = \"block\"\nred_why = \"needs gate M\"\n")); len(p) != 0 {
		t.Fatalf("a sound mark: %v", p)
	}
	if p := Validate(mustParse(t, goodRow+"red_in = \"direct\"\nred_twin = \"block\"\n")); len(p) != 1 || !strings.Contains(p[0], "red_why") {
		t.Fatalf("a mark without a reason: %v", p)
	}
	if p := Validate(mustParse(t, goodRow+"red_in = \"always\"\nred_twin = \"block\"\nred_why = \"x\"\n")); len(p) != 1 || !strings.Contains(p[0], "red_in") {
		t.Fatalf("an unknown mode: %v", p)
	}
}
