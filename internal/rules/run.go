// run.go executes the twins of selected rules and tallies pass, fail and pending. It exists so
// `ccsbx selftest` and the nightly job share one runner and one definition of red.

package rules

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Status of one twin.
const (
	Pass    = "pass"
	Fail    = "fail"
	Pend    = "pending"
	Skipped = "skipped"
)

// Result is one twin's outcome.
type Result struct {
	ID      string `json:"id"`
	Suite   string `json:"suite"`
	Twin    string `json:"twin"` // allow | block
	Backend string `json:"backend"`
	Status  string `json:"status"`
	Ms      int64  `json:"ms"`
	Output  string `json:"output,omitempty"` // tail of the twin's output, failures only
	// Image: the rule's twins run the fence image (rules.toml image = true).
	Image bool `json:"image,omitempty"`
	// Path is the privilege path the twin says it drove the image through: helper | direct, or
	// "" when it reported none (a twin that never touches the image).
	Path string `json:"path,omitempty"`
	// Skip is why the twin did not test anything (status skipped). A skip exits 0, so without
	// this it would read as a pass.
	Skip string `json:"skip,omitempty"`
}

// NoDocker is the DOCKER_HOST twins get in helper mode: a socket that does not exist, so a twin
// that calls docker itself fails instead of quietly running in direct mode as whoever still can.
// It is a tripwire for twin bugs, not the boundary (after Gate M the caller has no docker group).
const NoDocker = "unix:///nonexistent/ccsbx-selftest-helper-mode-has-no-docker.sock"

// The twin report protocol: a twin appends lines to the file named by $CCSBX_TWIN_REPORT
// (tests/twin-lib.sh does it):
//
//	skip <reason>          nothing was tested; the twin then exits 0
//	path helper|direct     the privilege path the twin drove the image through
//
// A twin that exits 0 and prints a line starting with "skip:" without reporting is a skip too.
const ReportEnv = "CCSBX_TWIN_REPORT"

// Run executes both twins of every rule. dir is the repo root (twins run from there). Each twin
// gets CCSBX_BACKEND so one script can serve several backends, CCSBX_ROOT=root (the privilege mode
// of this run: direct or helper), and $CCSBX_TWIN_REPORT. In helper mode docker is cut off (NoDocker).
func Run(rs []Rule, backend, root, dir string, timeout time.Duration) []Result {
	var out []Result
	repDir, err := os.MkdirTemp("", "ccsbx-twin-report-")
	if err != nil {
		repDir = "" // twins then cannot report; a skip still shows through its "skip:" line
	} else {
		defer os.RemoveAll(repDir)
	}
	env := twinEnv(root)
	n := 0
	for _, r := range rs {
		for _, tw := range []struct{ name, cmd string }{{"allow", r.Allow}, {"block", r.Block}} {
			res := Result{ID: r.ID, Suite: r.Suite, Twin: tw.name, Backend: backend, Image: r.Image}
			if strings.TrimSpace(tw.cmd) == Pending {
				res.Status = Pend
				out = append(out, res)
				continue
			}
			start := time.Now()
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			c := exec.CommandContext(ctx, "sh", "-c", tw.cmd)
			c.Dir = dir
			n++
			rep := ""
			if repDir != "" {
				rep = filepath.Join(repDir, "twin-"+strconv.Itoa(n))
			}
			c.Env = append(append([]string{}, env...), "CCSBX_BACKEND="+backend, "CCSBX_RULE="+r.ID, "CCSBX_TWIN="+tw.name, ReportEnv+"="+rep)
			b, err := c.CombinedOutput()
			cancel()
			res.Ms = time.Since(start).Milliseconds()
			skip, path := readReport(rep)
			if skip == "" {
				skip = skipLine(string(b))
			}
			res.Path = path
			switch {
			case err != nil:
				res.Status = Fail
				res.Output = tail(string(b), 800)
				if ctx.Err() == context.DeadlineExceeded { // not just != nil: cancel() above has run
					res.Output = "timeout after " + timeout.String() + "\n" + res.Output
				}
			case skip != "":
				res.Status, res.Skip = Skipped, skip
			default:
				res.Status = Pass
			}
			out = append(out, res)
		}
	}
	return out
}

// twinEnv is the caller's environment minus what the runner sets itself, with CCSBX_ROOT pinned to
// this run's mode and, in helper mode, docker cut off.
func twinEnv(root string) []string {
	var env []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		switch k {
		case "CCSBX_ROOT", ReportEnv, "CCSBX_BACKEND", "CCSBX_RULE", "CCSBX_TWIN":
			continue
		case "DOCKER_HOST", "DOCKER_CONTEXT":
			if root == "helper" {
				continue
			}
		}
		env = append(env, kv)
	}
	env = append(env, "CCSBX_ROOT="+root)
	if root == "helper" {
		env = append(env, "DOCKER_HOST="+NoDocker)
	}
	return env
}

// readReport reads a twin's report file: the skip reasons (joined) and the last path line.
func readReport(path string) (skip, via string) {
	if path == "" {
		return "", ""
	}
	f, err := os.Open(path)
	if err != nil {
		return "", ""
	}
	defer f.Close()
	var skips []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, _ := strings.Cut(strings.TrimSpace(sc.Text()), " ")
		v = strings.TrimSpace(v)
		switch k {
		case "skip":
			if v == "" {
				v = "(no reason given)"
			}
			skips = append(skips, v)
		case "path":
			via = v
		}
	}
	return strings.Join(skips, "; "), via
}

// skipLine finds the "skip: <reason>" line an unconverted twin prints before exiting 0.
func skipLine(out string) string {
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		if len(l) >= 5 && strings.EqualFold(l[:5], "skip:") {
			if r := strings.TrimSpace(l[5:]); r != "" {
				return r
			}
			return "(no reason given)"
		}
	}
	return ""
}

func tail(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return "…" + s[len(s)-n:]
	}
	return s
}

// Counts tallies results by status.
func Counts(rs []Result) map[string]int {
	m := map[string]int{}
	for _, r := range rs {
		m[r.Status]++
	}
	return m
}

// Evidence says whether a run is root-path evidence (invariant 14) and, when it is not, why. It is
// evidence only in helper mode, only when at least one image twin ran, and only when every image
// twin that was built (not pending) ran and reported the helper path: a skipped image twin, one that
// drove docker some other way, or a run with no image twin at all (unit) is not.
func Evidence(root string, rs []Result) (bool, []string) {
	if root != "helper" {
		return false, []string{"root=" + root + ": direct mode, invariant 14 waived"}
	}
	if len(rs) == 0 {
		return false, []string{"no twin ran"}
	}
	var why []string
	ran := 0
	for _, r := range rs {
		if !r.Image || r.Status == Pend {
			continue
		}
		ran++
		who := "T:" + r.ID + " (" + r.Twin + ")"
		switch {
		case r.Status == Skipped:
			why = append(why, who+" skipped: "+r.Skip)
		case r.Path != "helper":
			p := r.Path
			if p == "" {
				p = "none reported"
			}
			why = append(why, who+" did not run through the helper (path: "+p+")")
		}
	}
	if ran == 0 {
		why = append(why, "no image twin ran: nothing in this run went through the helper")
	}
	return len(why) == 0, why
}

// Green says whether a run may count as green: the table is sound, nothing failed and nothing was
// skipped. Pending twins are declared gaps, reported apart (and red under --strict).
func Green(problems []string, rs []Result) bool {
	if len(problems) > 0 {
		return false
	}
	for _, r := range rs {
		if r.Status == Fail || r.Status == Skipped {
			return false
		}
	}
	return true
}
