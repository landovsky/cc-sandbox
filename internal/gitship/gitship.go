// Package gitship is hostd's git handler (FD3): it turns a fence's git.commit, git.push and git.pr
// outbox requests into a commit on the session's worktree, a push of the session's OWN branch, and
// a pull request from that branch. It exists because the fence has no credentials and a read-only
// gitdir: the host does the writing, as the owner.
//
// SOLO-ONLY / COMPANY-TIER. Pushing and opening the PR with the OWNER's credential on the host is
// Tomas's decision 4a3g for the solo fenced day (C25). It departs from invariant 4 ("git through
// the egress door"): a host bug here pushes with the owner's credential. It must not ship to a
// company. The company path is the egress door's git and API routes (U16, U15) with short-lived,
// per-session GitHub App tokens (R7), and no owner credential on any host.
//
// The contract, each point enforced here and tested in gitship_test.go:
//   - identity (sid, gen, full id, label) comes from the outbox the request landed in and the
//     daemon's session record (hostd.Request), never from the request body (inv 1);
//   - a request from a generation that is not the record's live one is answered stale;
//   - commit runs H1 (gitroute.Commit: hooks off, steering files flagged in a trailer, forged
//     trailers dropped) while the fence is FROZEN (Freezer), because a live fence can swap a file
//     for a symlink between git's lstat and open; the freeze is always thawed;
//   - push sends only <sha of refs/heads/B>:refs/heads/B, B the session branch the HOST derives
//     (the record's branch, else the host-owned gitdir's HEAD). Never '+', never main, master, the
//     base or the remote's default branch, never a branch the fence names. Hooks off, no tags, no
//     submodules, https/ssh only, to the URL of origin read from the host-owned gitdir, so no
//     remote.*.push / mirror setting applies;
//   - the PR title and body are untrusted text: one line and length-capped title, length-capped body,
//     control characters dropped, passed to gh as argv words and stdin (never a shell), with a
//     host-written footer naming the session; @mentions, closing keywords ("Closes #12") and issue
//     references are broken with a zero-width space, so the owner's token never pings a person or closes
//     an issue on the agent's say-so;
//   - no credential enters the fence: the token is read per use and given only to git and gh as
//     environment; replies carry fixed codes, ids and URLs, never git's or gh's output;
//   - one git operation per session at a time, and per-session rate caps per verb.
//
// Recipes: see ccsbx-hostd run --help (the --git-* flags).
package gitship

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/landovsky/cc-sandbox/internal/gitroute"
	"github.com/landovsky/cc-sandbox/internal/hostd"
	"github.com/landovsky/cc-sandbox/internal/start"
)

// Records is where the daemon's session records come from (*start.Daemon).
type Records interface {
	Load(sid string) (*start.Record, error)
}

// Freezer stops every process of one generation's fence and starts them again. Freeze returns only
// when the fence is frozen (verified), and refuses when the generation before it is still running.
// Thaw must be safe to call more than once and on a fence that is not frozen.
type Freezer interface {
	Freeze(sid string, gen int) error
	Thaw(sid string, gen int) error
}

// Ops does the git work for one session record, as whoever runs it: hostd in direct mode (it is the
// owner), ccsbx-root after dropping to the record's owner in helper mode (hostd is ccsbx there and
// cannot reach the owner's gitdir). Its rules are the push/PR rules; the caps and the one-at-a-time
// rule are Service's.
type Ops struct {
	Git string // default /usr/bin/git
	Gh  string // absolute gh binary; "" (or relative): PR answers not_built
	// Protocols git may use for push and ls-remote (default https, ssh). Tests add "file".
	Protocols []string
	// The credential. Token (already read) or TokenFile (read on every use): given to git through an
	// env credential helper and to gh as GH_TOKEN, the owner's own git/gh config ignored. Neither:
	// OwnerEnv carries the owner's own git/gh configuration (HOME, SSH_AUTH_SOCK, XDG_CONFIG_HOME).
	Token, TokenFile string
	OwnerEnv         []string
	Author, Email    string        // commit identity; default the gitroute default (ccsbx)
	Timeout          time.Duration // per push / gh call (default 120s)
	Logf             func(format string, args ...any)
}

func (o *Ops) defaults() {
	if o.Git == "" {
		o.Git = "/usr/bin/git"
		if _, err := os.Stat(o.Git); err != nil {
			o.Git = "git"
		}
	}
	if o.Timeout == 0 {
		o.Timeout = 120 * time.Second
	}
	if o.Logf == nil {
		o.Logf = func(string, ...any) {}
	}
}

// Limits on the untrusted text (defaults; hostd's Config may set its own).
const (
	DefaultMaxMessage = 8192
	DefaultMaxTitle   = 200
	DefaultMaxBody    = 16384
)

// ParseCommit returns the cleaned commit message of a git.commit body, or a refusal code.
func ParseCommit(body []byte, maxMsg int) (string, string) {
	var b struct {
		Type    string `json:"type"`
		Message string `json:"message"`
		All     bool   `json:"all"` // the host always stages everything: the fence cannot stage
	}
	if strictBody(body, &b) != nil {
		return "", "bad_request"
	}
	msg, ok := cleanText(b.Message, maxMsg, true)
	if !ok || strings.TrimSpace(msg) == "" {
		return "", "bad_message"
	}
	return msg, ""
}

// ParsePush returns the refspec the fence named (checked later against the session branch).
func ParsePush(body []byte) (string, string) {
	var b struct {
		Type        string `json:"type"`
		Remote      string `json:"remote"`
		Refspec     string `json:"refspec"`
		SetUpstream bool   `json:"set_upstream"` // nothing to set: the fence cannot write config
	}
	if strictBody(body, &b) != nil {
		return "", "bad_request"
	}
	if b.Remote != "" && b.Remote != "origin" {
		return "", "only_origin"
	}
	if len(b.Refspec) > 512 {
		return "", "not_session_branch"
	}
	return b.Refspec, ""
}

// ParsePR returns the cleaned title and body of a git.pr body, or a refusal code.
func ParsePR(body []byte, maxTitle, maxBody int) (title, text string, draft bool, code string) {
	var b struct {
		Type  string `json:"type"`
		Title string `json:"title"`
		Body  string `json:"body"`
		Draft bool   `json:"draft"`
	}
	if strictBody(body, &b) != nil {
		return "", "", false, "bad_request"
	}
	title, ok := cleanText(strings.Join(strings.Fields(b.Title), " "), 4*maxTitle, false)
	if !ok || title == "" || utf8.RuneCountInString(title) > maxTitle {
		return "", "", false, "bad_title"
	}
	text, ok = cleanText(b.Body, maxBody, true)
	if !ok {
		return "", "", false, "bad_body"
	}
	return inertOnGitHub(title), inertOnGitHub(text), b.Draft, ""
}

// zwsp (U+200B) breaks a GitHub reference without changing how the text reads. Not backticks: the
// agent's own unbalanced backticks would pair with them and leave the reference live outside a span.
const zwsp = "\u200b"

var (
	// "@name" or "@org/team" not glued to a word character on the left (so a@b.org stays an address)
	mentionRe = regexp.MustCompile(`(^|[^A-Za-z0-9_])@([A-Za-z0-9])`)
	// a closing keyword before an issue URL (GitHub closes it on merge); before #N or GH-N the reference
	// itself is broken below, so plain prose ("fix the bug") is left alone
	closesRe = regexp.MustCompile(`(?i)\b(close[sd]?|fix(?:e[sd])?|resolve[sd]?)(:?[ \t]+https?://)`)
	// an issue reference: #N, owner/repo#N or GH-N
	issueRe = regexp.MustCompile(`(?i)(#|\bGH-)([0-9])`)
	// a character reference: GitHub renders &#64; / &commat; as "@" and &num; as "#" before it looks for
	// mentions and references, so an entity would slip past the rules above
	entityRe = regexp.MustCompile(`(?i)&(#|commat;|num;)`)
)

// inertOnGitHub breaks @mentions, closing keywords and issue references with a zero-width space. The PR
// is opened with the owner's token, so GitHub would act on them as the owner: notify the people named,
// close the issues named when the PR merges. Broken, it does neither, and the text reads the same
// (inside a code block a copied "@scope/pkg" carries the invisible character; that is the price).
func inertOnGitHub(s string) string {
	s = entityRe.ReplaceAllString(s, "&"+zwsp+"${1}")
	s = mentionRe.ReplaceAllString(s, "${1}@"+zwsp+"${2}")
	s = closesRe.ReplaceAllString(s, "${1}"+zwsp+"${2}")
	return issueRe.ReplaceAllString(s, "${1}"+zwsp+"${2}")
}

// Root runs the git work in ccsbx-root as the session's owner (helper mode): verb is git-commit,
// git-push or git-pr, payload the request body as hostd parsed it (root parses it again).
type Root interface {
	Git(verb, sid string, payload []byte) hostd.Reply
}

// Config holds every tunable; ccsbx-hostd exposes each as a --git-* flag.
type Config struct {
	Ops     // direct mode: the git work runs here, as hostd's user (the owner)
	Records Records
	RunRoot string  // where s/<sid>/g<n>/in/replies live (hostd's RunRoot)
	Freezer Freezer // nil: git.commit answers not_built
	// Root, when set (helper mode), does the git work as the owner instead of Ops.
	Root                                      Root
	Draft                                     bool // open every PR as a draft (the fence may ask for a draft, never for less)
	MaxMessage                                int  // commit message bytes (default 8192)
	MaxTitle                                  int  // PR title runes (default 200)
	MaxBody                                   int  // PR body bytes (default 16384)
	CommitsPerHour, PushesPerHour, PRsPerHour int
	PRsPerSession                             int // PRs a session may open in its lifetime (default 3)
	// FreezeMax: the longest a fence stays frozen (helper mode: root's watchdog thaws then; default 5m,
	// at most 10m); every git process of a commit ends FreezeMargin (default FreezeMax/10) before it.
	FreezeMax, FreezeMargin time.Duration
	Now                     func() time.Time
}

// Service is the handler. Handle is a hostd.Handler.
type Service struct {
	cfg  Config
	mu   sync.Mutex
	busy map[string]bool
	hist map[string][]time.Time // sid+"\x00"+verb -> times in the last hour
	prs  map[string]int         // sid -> PRs opened
	wg   sync.WaitGroup
}

// New fills the defaults.
func New(c Config) *Service {
	c.Ops.defaults()
	if c.MaxMessage == 0 {
		c.MaxMessage = DefaultMaxMessage
	}
	if c.MaxTitle == 0 {
		c.MaxTitle = DefaultMaxTitle
	}
	if c.MaxBody == 0 {
		c.MaxBody = DefaultMaxBody
	}
	if c.CommitsPerHour == 0 {
		c.CommitsPerHour = 60
	}
	if c.PushesPerHour == 0 {
		c.PushesPerHour = 30
	}
	if c.PRsPerHour == 0 {
		c.PRsPerHour = 3
	}
	if c.PRsPerSession == 0 {
		c.PRsPerSession = 3
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.FreezeMax <= 0 {
		c.FreezeMax = 5 * time.Minute
	}
	if c.FreezeMargin <= 0 || c.FreezeMargin >= c.FreezeMax {
		c.FreezeMargin = c.FreezeMax / 10
	}
	if c.OwnerEnv == nil && c.Root == nil {
		for _, k := range []string{"HOME", "SSH_AUTH_SOCK", "XDG_CONFIG_HOME"} {
			if v := os.Getenv(k); v != "" {
				c.OwnerEnv = append(c.OwnerEnv, k+"="+v)
			}
		}
	}
	return &Service{cfg: c, busy: map[string]bool{}, hist: map[string][]time.Time{}, prs: map[string]int{}}
}

// Wait blocks until every deferred operation has written its reply (tests, shutdown).
func (s *Service) Wait() { s.wg.Wait() }

func refused(code string) hostd.Reply {
	return hostd.Reply{Status: "refused", Result: map[string]string{"code": code}}
}

// Handle checks what can be checked at once (shape, record, rate, one-at-a-time) and answers a
// refusal there; the work itself runs in the background and writes its own reply (hostd.Deferred).
func (s *Service) Handle(r hostd.Request) hostd.Reply {
	verb := strings.TrimPrefix(r.Type, "git.")
	switch verb {
	case "commit", "push", "pr":
	default:
		return hostd.Reply{Status: "error", Result: map[string]string{"code": "not_built"}}
	}
	rec, err := s.cfg.Records.Load(r.Sid)
	if err != nil {
		return refused("unknown_session")
	}
	if rec.Gen != r.Gen || rec.Ended != nil {
		return hostd.Reply{Status: "stale", Result: map[string]string{"code": "stale_generation"}}
	}
	if rec.Backend != "" { // pods commit and push through their sidecar (internal/side), not here
		return hostd.Reply{Status: "error", Result: map[string]string{"code": "not_built"}}
	}
	if rec.GitDir == "" || rec.Spec.Workdir.Path == "" {
		return refused("no_repository")
	}
	var job func() hostd.Reply
	switch verb {
	case "commit":
		msg, code := ParseCommit(r.Body, s.cfg.MaxMessage)
		if code != "" {
			return refused(code)
		}
		if s.cfg.Freezer == nil {
			return hostd.Reply{Status: "error", Result: map[string]string{"code": "not_built"}}
		}
		job = func() hostd.Reply { return s.commit(rec, msg) }
	case "push":
		refspec, code := ParsePush(r.Body)
		if code != "" {
			return refused(code)
		}
		job = func() hostd.Reply {
			if s.cfg.Root != nil {
				b, _ := json.Marshal(map[string]string{"type": "git.push", "refspec": refspec})
				return s.cfg.Root.Git("git-push", rec.Sid, b)
			}
			return s.cfg.Ops.Push(rec, refspec)
		}
	case "pr":
		title, body, draft, code := ParsePR(r.Body, s.cfg.MaxTitle, s.cfg.MaxBody)
		if code != "" {
			return refused(code)
		}
		draft = draft || s.cfg.Draft
		if s.cfg.Root == nil && (s.cfg.Gh == "" || !filepath.IsAbs(s.cfg.Gh)) {
			return hostd.Reply{Status: "error", Result: map[string]string{"code": "not_built"}}
		}
		job = func() hostd.Reply {
			if s.cfg.Root != nil {
				b, _ := json.Marshal(map[string]any{"type": "git.pr", "title": title, "body": body, "draft": draft})
				return s.cfg.Root.Git("git-pr", rec.Sid, b)
			}
			return s.cfg.Ops.PR(rec, title, body, draft)
		}
	}
	if code := s.take(r.Sid, verb); code != "" {
		return refused(code)
	}
	gdir := filepath.Join(s.cfg.RunRoot, "s", r.Sid, fmt.Sprintf("g%d", r.Gen))
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer s.release(r.Sid)
		var rep hostd.Reply
		// the job may start after the session moved on (replaced, ended): check again, then act
		if cur, err := s.cfg.Records.Load(r.Sid); err != nil || cur.Gen != r.Gen || cur.Ended != nil {
			rep = hostd.Reply{Status: "stale", Result: map[string]string{"code": "stale_generation"}}
		} else {
			rep = job()
		}
		rep.Rid, rep.ID = r.Rid, r.ID
		if err := hostd.WriteReply(gdir, rep); err != nil {
			s.cfg.Logf("gitship: %s/g%d: the %s reply could not be written: %v", r.Sid, r.Gen, r.Type, err)
		}
	}()
	return hostd.Deferred
}

// take reserves the session (one git operation at a time) and counts the verb against its caps.
func (s *Service) take(sid, verb string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.busy[sid] {
		return "busy"
	}
	limit := map[string]int{"commit": s.cfg.CommitsPerHour, "push": s.cfg.PushesPerHour, "pr": s.cfg.PRsPerHour}[verb]
	k := sid + "\x00" + verb
	now := s.cfg.Now()
	var kept []time.Time
	for _, t := range s.hist[k] {
		if now.Sub(t) < time.Hour {
			kept = append(kept, t)
		}
	}
	if len(kept) >= limit {
		s.hist[k] = kept
		return "rate_capped"
	}
	if verb == "pr" && s.prs[sid] >= s.cfg.PRsPerSession {
		return "rate_capped"
	}
	s.hist[k] = append(kept, now)
	if verb == "pr" {
		s.prs[sid]++
	}
	s.busy[sid] = true
	return ""
}

func (s *Service) release(sid string) {
	s.mu.Lock()
	delete(s.busy, sid)
	s.mu.Unlock()
}

// strictBody decodes the request body, refusing unknown fields (a shape the host did not design for
// is not guessed at).
func strictBody(raw []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	return d.Decode(v)
}

// cleanText drops control characters (keeping \n and \t when multiline), refuses invalid UTF-8 and
// anything over max bytes. Bidi overrides are dropped too: they make a title read differently from
// what it says.
func cleanText(s string, max int, multiline bool) (string, bool) {
	if !utf8.ValidString(s) || len(s) > max {
		return "", false
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n' || r == '\t':
			if multiline {
				b.WriteRune(r)
			} else {
				b.WriteRune(' ')
			}
		case unicode.IsControl(r), r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069:
		case !multiline && (unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)): // invisible in a one-line title
		default:
			b.WriteRune(r)
		}
	}
	return b.String(), true
}

// ---- commit -----------------------------------------------------------------------------------

// frozen is the gitroute.Stopped proof: the fence is frozen for as long as Commit holds it.
type frozen struct {
	f    Freezer
	sid  string
	gen  int
	logf func(string, ...any)
}

func (p frozen) Hold() (func(), error) {
	if err := p.f.Freeze(p.sid, p.gen); err != nil {
		p.f.Thaw(p.sid, p.gen) // a half-done freeze must not leave the fence paused
		return nil, err
	}
	return func() {
		if err := p.f.Thaw(p.sid, p.gen); err != nil {
			p.logf("gitship: %s/g%d: THE FENCE IS STILL FROZEN after a commit (thaw failed: %v); unpause it by hand", p.sid, p.gen, err)
		}
	}, nil
}

// commit freezes the fence, commits (here, or in root as the owner) and thaws. Every git process of
// the commit ends inside the freeze: root's watchdog thaws FreezeMax after the freeze, so git stops
// FreezeMargin before that (counted from before the freeze is asked for, never later than root's;
// root checks its own marker's deadline too).
func (s *Service) commit(rec *start.Record, msg string) hostd.Reply {
	deadline := s.cfg.Now().Add(s.cfg.FreezeMax - s.cfg.FreezeMargin)
	proof := frozen{s.cfg.Freezer, rec.Sid, rec.Gen, s.cfg.Logf}
	if s.cfg.Root == nil {
		return s.cfg.Ops.Commit(rec, msg, proof, deadline)
	}
	release, err := proof.Hold()
	if err != nil {
		s.cfg.Logf("gitship: %s/g%d: the fence could not be frozen: %q", rec.Sid, rec.Gen, err.Error())
		return refused("commit_refused")
	}
	defer release()
	b, _ := json.Marshal(map[string]string{"type": "git.commit", "message": msg})
	return s.cfg.Root.Git("git-commit", rec.Sid, b)
}

func (o *Ops) runner(rec *start.Record) *gitroute.Runner {
	return &gitroute.Runner{GitDir: rec.GitDir, Worktree: rec.Spec.Workdir.Path, Git: o.Git, Author: o.Author, Email: o.Email}
}

// Commit commits the record's worktree under proof (the fence frozen); no git process runs past deadline.
func (o *Ops) Commit(rec *start.Record, msg string, proof gitroute.Stopped, deadline time.Time) hostd.Reply {
	o.defaults()
	run := o.runner(rec)
	run.Deadline = deadline
	sha, err := run.Commit(rec.Reply.ID, msg, proof)
	switch {
	case err == nil:
		return hostd.Reply{Status: "ok", Result: map[string]string{"sha": sha}}
	case err.Error() == "nothing to commit":
		return refused("nothing_to_commit")
	case errors.Is(err, gitroute.ErrRefused):
		o.Logf("gitship: %s/g%d: commit refused: %q", rec.Sid, rec.Gen, err.Error())
		return refused("commit_refused") // the reason stays in the host log (it names host paths)
	}
	o.Logf("gitship: %s/g%d: commit failed: %q", rec.Sid, rec.Gen, err.Error())
	return hostd.Reply{Status: "error", Result: map[string]string{"code": "commit_failed"}}
}

// ---- push -------------------------------------------------------------------------------------

var (
	branchRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$`)
	shaRe    = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)
	ghPartRe = `([A-Za-z0-9][A-Za-z0-9._-]{0,99})`
	urlForms = []*regexp.Regexp{
		regexp.MustCompile(`^https://github\.com/` + ghPartRe + `/` + ghPartRe + `$`),
		regexp.MustCompile(`^git@github\.com:` + ghPartRe + `/` + ghPartRe + `$`),
		regexp.MustCompile(`^ssh://git@github\.com/` + ghPartRe + `/` + ghPartRe + `$`),
	}
	repoSpecRe = regexp.MustCompile(`^github\.com/` + ghPartRe + `/` + ghPartRe + `$`)
	prURLRe    = regexp.MustCompile(`^https://github\.com/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+/pull/[0-9]{1,9}$`)
)

// hardened is the command-line config of every host git call here (it beats any config file).
var hardened = []string{
	"-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "core.untrackedCache=false",
	"-c", "protocol.allow=never", "-c", "protocol.ext.allow=never",
	"-c", "submodule.recurse=false", "-c", "push.recurseSubmodules=no", "-c", "push.followTags=false",
	"-c", "push.gpgSign=false", "-c", "push.negotiate=false",
	"-c", "transfer.fsckObjects=true", "-c", "gc.auto=0", "-c", "maintenance.auto=false",
	"-c", "credential.interactive=false", "-c", "core.askPass=/bin/false",
}

// tokenHelper is the credential helper of token mode: it reads the token from git's environment and
// answers only a "get" for https://github.com.
const tokenHelper = `!f() { test "$1" = get || exit 0; h=; p=; while read -r l; do case "$l" in host=*) h=${l#host=};; protocol=*) p=${l#protocol=};; esac; done; test "$h" = github.com && test "$p" = https && echo username=x-access-token && echo "password=$CCSBX_GIT_TOKEN"; }; f`

// repoInfo is what the host derives about the session's repository, never from the fence.
type repoInfo struct {
	url, owner, name, branch, base string
}

// gitHost runs git against the session's gitdir with no worktree. withCred: the owner's
// configuration or the token (network calls); otherwise no global config at all.
func (o *Ops) gitHost(ctx context.Context, gitdir string, withCred bool, args ...string) (string, error) {
	env := []string{"PATH=/usr/bin:/bin", "LANG=C.UTF-8", "LC_ALL=C", "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1",
		"GIT_ASKPASS=/bin/false", "SSH_ASKPASS=/bin/false", "GIT_PAGER=cat",
		"GIT_SSH_COMMAND=ssh -o BatchMode=yes -o StrictHostKeyChecking=yes", "GIT_OPTIONAL_LOCKS=0", "GIT_DIR=" + gitdir}
	pre := append([]string{}, hardened...)
	protos := o.Protocols
	if len(protos) == 0 {
		protos = []string{"https", "ssh"}
	}
	allowed := map[string]bool{}
	for _, p := range protos {
		allowed[p] = true
	}
	// every transport named on the command line: a per-protocol key in a config file would otherwise
	// beat protocol.allow=never
	for _, p := range []string{"https", "ssh", "http", "git", "file", "ext"} {
		v := "never"
		if allowed[p] {
			v = "always"
		}
		pre = append(pre, "-c", "protocol."+p+".allow="+v)
	}
	switch {
	case withCred && o.useToken():
		tok, err := o.token()
		if err != nil {
			return "", err
		}
		// the helper reads the token from git's environment (never argv, never a file git writes) and
		// answers only for https://github.com
		pre = append(pre, "-c", "credential.helper=", "-c", "credential.helper="+tokenHelper)
		env = append(env, "HOME=/nonexistent", "GIT_CONFIG_GLOBAL=/dev/null", "CCSBX_GIT_TOKEN="+tok)
	case withCred:
		env = append(env, o.OwnerEnv...) // the owner's own git configuration, as the R-WT fetch uses it
	default:
		env = append(env, "HOME=/nonexistent", "GIT_CONFIG_GLOBAL=/dev/null")
	}
	c := exec.CommandContext(ctx, o.Git, append(pre, args...)...)
	c.Env, c.Dir = env, "/"
	c.WaitDelay = 2 * time.Second
	var out, errb bytes.Buffer
	c.Stdout, c.Stderr = &out, &errb
	if err := c.Run(); err != nil {
		return out.String(), fmt.Errorf("git %s: %v: %s", args[0], err, strings.TrimSpace(errb.String()))
	}
	return strings.TrimSpace(out.String()), nil
}

// credCheck answers no_credential at once when token mode has no usable token (instead of a git or
// gh failure that would hide why).
func (o *Ops) credCheck(rec *start.Record) string {
	if !o.useToken() {
		return ""
	}
	if _, err := o.token(); err != nil {
		o.Logf("gitship: %s: %v", rec.Sid, err)
		return "no_credential"
	}
	return ""
}

func (o *Ops) useToken() bool { return o.Token != "" || o.TokenFile != "" }

func (o *Ops) token() (string, error) {
	if o.Token != "" {
		return o.Token, nil
	}
	st, err := os.Stat(o.TokenFile)
	if err != nil {
		return "", fmt.Errorf("token file: %v", err)
	}
	if st.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("token file %s is readable by others", o.TokenFile)
	}
	b, err := os.ReadFile(o.TokenFile)
	if err != nil {
		return "", fmt.Errorf("token file: %v", err)
	}
	t := strings.TrimSpace(string(b))
	if t == "" || strings.ContainsAny(t, " \t\r\n\"'`$\\") {
		return "", fmt.Errorf("token file %s does not hold one token", o.TokenFile)
	}
	return t, nil
}

// repo derives the remote, the session branch and the base, and refuses a branch that must not be
// pushed. Everything comes from the record and the host-owned gitdir.
func (o *Ops) repo(ctx context.Context, rec *start.Record) (*repoInfo, string) {
	gd := rec.GitDir
	// H1's gitdir rules before any git of ours reads its config: host-owned, outside the worktree, no
	// include.* (an include can pull in a file the fence writes: url.*.insteadOf would send the push and
	// the token elsewhere, credential.helper would run a program on the host)
	if err := o.runner(rec).CheckRepo(); err != nil {
		o.Logf("gitship: %s: the gitdir is refused: %q", rec.Sid, err.Error())
		return nil, "gitdir_refused"
	}
	url, err := o.gitHost(ctx, gd, false, "config", "--no-includes", "--get", "remote.origin.url")
	if err != nil {
		return nil, "no_origin"
	}
	ri := &repoInfo{url: strings.TrimSuffix(url, ".git")}
	for _, re := range urlForms {
		if m := re.FindStringSubmatch(ri.url); m != nil {
			ri.owner, ri.name = m[1], m[2]
		}
	}
	if ri.owner == "" {
		return nil, "origin_not_github"
	}
	if o.useToken() { // the token is an https credential
		ri.url = "https://github.com/" + ri.owner + "/" + ri.name
	}
	ri.url += ".git"
	if want := rec.Spec.Workdir.Repo; want != "" {
		if m := repoSpecRe.FindStringSubmatch(want); m == nil || !strings.EqualFold(m[1], ri.owner) || !strings.EqualFold(m[2], ri.name) {
			return nil, "origin_mismatch"
		}
	}
	// the branch is the worktree's own HEAD in the host-owned gitdir (the fence cannot move it); a
	// record that names another branch is refused, never followed (records are written by hostd)
	head, err := o.gitHost(ctx, gd, false, "symbolic-ref", "--quiet", "HEAD")
	if err != nil {
		return nil, "detached_head"
	}
	ri.branch = strings.TrimPrefix(head, "refs/heads/")
	if ri.branch == head {
		return nil, "detached_head"
	}
	if b := rec.Spec.Workdir.Branch; b != "" && b != ri.branch {
		return nil, "branch_mismatch"
	}
	if !branchRe.MatchString(ri.branch) {
		return nil, "bad_branch"
	}
	if _, err := o.gitHost(ctx, gd, false, "check-ref-format", "--branch", ri.branch); err != nil {
		return nil, "bad_branch"
	}
	ri.base = rec.Spec.Workdir.Base
	// the remote's default branch: asked of the remote itself, so a renamed default is caught too
	def := ""
	if out, err := o.gitHost(ctx, gd, true, "ls-remote", "--symref", "--", ri.url, "HEAD"); err == nil {
		for _, l := range strings.Split(out, "\n") {
			if f := strings.Fields(l); len(f) == 3 && f[0] == "ref:" && f[2] == "HEAD" {
				def = strings.TrimPrefix(f[1], "refs/heads/")
			}
		}
	} else {
		o.Logf("gitship: %s: cannot ask the remote for its default branch: %q", rec.Sid, err.Error())
		return nil, "remote_unreachable"
	}
	if def == "" {
		return nil, "remote_unreachable"
	}
	if ri.base == "" {
		ri.base = def
	}
	for _, p := range []string{"main", "master", def, ri.base} {
		if strings.EqualFold(ri.branch, p) {
			return nil, "protected_branch"
		}
	}
	return ri, ""
}

// refspecOK accepts what the shim may send for "push the session branch": nothing, or a source of
// HEAD / B / refs/heads/B and a destination of B / refs/heads/B. Anything else is refused, never
// rewritten: the agent must learn that it pushed nothing else.
func refspecOK(spec, branch string) bool {
	if spec == "" {
		return true
	}
	src, dst, has := strings.Cut(spec, ":")
	if !has {
		dst = src
	}
	if src != "HEAD" && src != branch && src != "refs/heads/"+branch {
		return false
	}
	return dst == branch || dst == "refs/heads/"+branch || (!has && src == "HEAD")
}

// Push pushes the session branch (derived from the record and the host-owned gitdir) and nothing else.
func (o *Ops) Push(rec *start.Record, refspec string) hostd.Reply {
	o.defaults()
	if code := o.credCheck(rec); code != "" {
		return hostd.Reply{Status: "error", Result: map[string]string{"code": code}}
	}
	ctx, cancel := context.WithTimeout(context.Background(), o.Timeout)
	defer cancel()
	ri, code := o.repo(ctx, rec)
	if code != "" {
		return refused(code)
	}
	if !refspecOK(refspec, ri.branch) {
		return refused("not_session_branch")
	}
	sha, err := o.gitHost(ctx, rec.GitDir, false, "rev-parse", "--verify", "--end-of-options", "refs/heads/"+ri.branch+"^{commit}")
	if err != nil || !shaRe.MatchString(sha) {
		return refused("nothing_to_push")
	}
	// never '+': git refuses a non-fast-forward, and GitHub's protection of the default branch is the
	// second gate
	out, err := o.gitHost(ctx, rec.GitDir, true, "push", "--porcelain", "--no-verify", "--no-follow-tags",
		"--recurse-submodules=no", "--", ri.url, sha+":refs/heads/"+ri.branch)
	if err != nil {
		o.Logf("gitship: %s/g%d: push of %s refused or failed: %q", rec.Sid, rec.Gen, ri.branch, err.Error())
		if strings.Contains(out, "[rejected]") || strings.Contains(out, "non-fast-forward") || strings.Contains(err.Error(), "non-fast-forward") {
			return refused("non_fast_forward")
		}
		return hostd.Reply{Status: "error", Result: map[string]string{"code": "push_failed"}}
	}
	return hostd.Reply{Status: "ok", Result: map[string]string{"branch": ri.branch, "sha": sha}}
}

// ---- pr ---------------------------------------------------------------------------------------

// PR opens a pull request from the session branch; title and body must come from ParsePR.
func (o *Ops) PR(rec *start.Record, title, body string, draft bool) hostd.Reply {
	o.defaults()
	if code := o.credCheck(rec); code != "" {
		return hostd.Reply{Status: "error", Result: map[string]string{"code": code}}
	}
	ctx, cancel := context.WithTimeout(context.Background(), o.Timeout)
	defer cancel()
	ri, code := o.repo(ctx, rec)
	if code != "" {
		return refused(code)
	}
	return o.prWith(rec, ri, title, body, draft)
}

// prWith opens the PR for a repository already derived by repo.
func (o *Ops) prWith(rec *start.Record, ri *repoInfo, title, body string, draft bool) hostd.Reply {
	ctx, cancel := context.WithTimeout(context.Background(), o.Timeout)
	defer cancel()
	body = strings.TrimRight(body, "\n") + "\n\n---\nOpened by ccsbx-hostd for fenced session `" + rec.Reply.ID + "` (solo tier: the host opened it as the owner).\n"
	args := []string{"pr", "create", "--repo", ri.owner + "/" + ri.name, "--head", ri.branch, "--base", ri.base,
		"--title=" + title, "--body-file", "-"}
	if draft {
		args = append(args, "--draft")
	}
	c := exec.CommandContext(ctx, o.Gh, args...)
	env := []string{"PATH=" + filepath.Dir(o.Gh) + ":/usr/bin:/bin", "LANG=C.UTF-8", "GH_PROMPT_DISABLED=1", "GH_NO_UPDATE_NOTIFIER=1",
		"NO_COLOR=1", "GH_PAGER=cat", "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1", "GH_SPINNER_DISABLED=1"}
	if o.useToken() {
		tok, err := o.token()
		if err != nil {
			o.Logf("gitship: %s: %v", rec.Sid, err)
			return hostd.Reply{Status: "error", Result: map[string]string{"code": "no_credential"}}
		}
		env = append(env, "GH_TOKEN="+tok, "HOME=/nonexistent", "GH_CONFIG_DIR=/nonexistent", "GIT_CONFIG_GLOBAL=/dev/null")
	} else {
		env = append(env, o.OwnerEnv...)
	}
	c.Env = env
	// never the worktree: gh reads the git repository of its working directory
	c.Dir = "/"
	c.Stdin = strings.NewReader(body)
	c.WaitDelay = 2 * time.Second
	var out, errb bytes.Buffer
	c.Stdout, c.Stderr = &out, &errb
	if err := c.Run(); err != nil {
		o.Logf("gitship: %s/g%d: gh pr create failed: %v: %q", rec.Sid, rec.Gen, err, strings.TrimSpace(errb.String()))
		if strings.Contains(errb.String(), "already exists") {
			return refused("pr_exists")
		}
		return hostd.Reply{Status: "error", Result: map[string]string{"code": "pr_failed"}}
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	url := strings.TrimSpace(lines[len(lines)-1])
	if !prURLRe.MatchString(url) {
		o.Logf("gitship: %s/g%d: gh pr create printed no PR URL", rec.Sid, rec.Gen)
		return hostd.Reply{Status: "error", Result: map[string]string{"code": "pr_failed"}}
	}
	return hostd.Reply{Status: "ok", Result: map[string]string{"url": url, "branch": ri.branch, "base": ri.base}}
}
