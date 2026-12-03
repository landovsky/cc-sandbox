// helper.go is the helper-mode Root: hostd (the service user, no access to the owner's gitdir) asks
// ccsbx-root to do the git work as the session's owner: `sudo -n ccsbx-root git-commit|git-push|git-pr
// -- <sid>`, the request JSON on stdin, one JSON reply line on stdout. Root parses and checks it all
// again; this side only carries it.
package gitship

import (
	"bytes"
	"context"
	"encoding/json"
	"os/exec"
	"strings"
	"time"

	"github.com/landovsky/cc-sandbox/internal/hostd"
	"github.com/landovsky/cc-sandbox/internal/start"
)

// HelperGit runs the git verbs through ccsbx-root.
type HelperGit struct {
	Timeout time.Duration // per call (default 5m: a push or a commit of a large worktree)
	Logf    func(format string, args ...any)
	// Sudo and RootBin default to start.SudoBin and start.RootBin (tests point them at a fake).
	Sudo, RootBin string
}

func (h HelperGit) Git(verb, sid string, payload []byte) hostd.Reply {
	if !start.ValidSid(sid) {
		return refused("unknown_session")
	}
	to, sudo, root := h.Timeout, h.Sudo, h.RootBin
	if to == 0 {
		to = 5 * time.Minute
	}
	if sudo == "" {
		sudo = start.SudoBin
	}
	if root == "" {
		root = start.RootBin
	}
	logf := h.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	ctx, cancel := context.WithTimeout(context.Background(), to)
	defer cancel()
	c := exec.CommandContext(ctx, sudo, "-n", root, verb, "--", sid)
	c.Env = []string{"PATH=/usr/bin:/bin", "LANG=C.UTF-8"}
	c.Stdin = bytes.NewReader(payload)
	c.WaitDelay = 2 * time.Second
	var out, errb bytes.Buffer
	c.Stdout, c.Stderr = &out, &errb
	if err := c.Run(); err != nil {
		logf("gitship: %s: ccsbx-root %s: %v: %q", sid, verb, err, strings.TrimSpace(errb.String()))
		return hostd.Reply{Status: "error", Result: map[string]string{"code": "root_refused"}}
	}
	if s := strings.TrimSpace(errb.String()); s != "" {
		logf("gitship: %s: ccsbx-root %s said: %q", sid, verb, s)
	}
	var r struct {
		Status string            `json:"status"`
		Result map[string]string `json:"result"`
	}
	line := strings.TrimSpace(out.String())
	if json.Unmarshal([]byte(line), &r) != nil || r.Status == "" {
		logf("gitship: %s: ccsbx-root %s gave no reply", sid, verb)
		return hostd.Reply{Status: "error", Result: map[string]string{"code": "root_refused"}}
	}
	// only fixed keys go back to the fence: codes, ids, the branch and the PR URL
	res := map[string]string{}
	for _, k := range []string{"code", "sha", "branch", "base", "url"} {
		if v, ok := r.Result[k]; ok && len(v) <= 300 {
			res[k] = v
		}
	}
	return hostd.Reply{Status: r.Status, Result: res}
}
