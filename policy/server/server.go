// server.go is the policy server's HTTP API on its unix socket (docs/policy-server.md §3): propose,
// list/show, approve/deny/revoke, templates, bind, decide and report, each gated on the caller's uid
// (SO_PEERCRED) and the granting ones on a TOTP code. It exists so the rules "only Tomas approves",
// "a policy is used only by the session it is bound to" and "every step is audited" sit in one place.
package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/cedar-policy/cedar-go"
)

var (
	sidRe    = regexp.MustCompile(`^s[0-9a-z]{4,32}$`)
	nameRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	actionRe = regexp.MustCompile(`^mcp__[A-Za-z0-9_-]{1,64}__[A-Za-z0-9_.-]{1,128}$`)
	partRe   = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
)

// Config is every tunable of the server (all reachable as ccsbx-policy serve flags).
type Config struct {
	AdminUIDs, ProposeUIDs, DecideUIDs map[int]bool
	// ReportUIDs may only report web use (the egress door); DecideUIDs may report too.
	ReportUIDs map[int]bool
	Escalate   map[string]string // profile -> human|reject; "*" is the default
	// Entities maps a server to the entity its tools act on: the argument named Arg (a string) becomes
	// the Cedar resource Type::"<value>", a child of Tool::"<server>/<tool>". A server with no entry,
	// or a call without that argument, has the resource Tool::"<server>/<tool>".
	Entities                  map[string]EntityArg
	PolicyTTL                 time.Duration // an approved policy (and a pending proposal) lives this long
	MaxPendingPer, MaxPending int           // pending proposals per principal / in all
	FailWindow                time.Duration // wrong-code window
	MaxFails                  int           // wrong codes per window before code-gated verbs lock
	Now                       func() time.Time
	Logf                      func(string, ...any)
	Stderr                    io.Writer // audit lines go here too (journald)
}

func (c *Config) defaults() {
	if c.PolicyTTL == 0 {
		c.PolicyTTL = 24 * time.Hour
	}
	if c.MaxPendingPer == 0 {
		c.MaxPendingPer = 10
	}
	if c.MaxPending == 0 {
		c.MaxPending = 200
	}
	if c.FailWindow == 0 {
		c.FailWindow = 15 * time.Minute
	}
	if c.MaxFails == 0 {
		c.MaxFails = 5
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Logf == nil {
		c.Logf = func(string, ...any) {}
	}
}

// EntityArg is one server's entity mapping (--entities SERVER=Type:arg).
type EntityArg struct{ Type, Arg string }

// Server is the policy server. One mutex guards the store: every check-and-change is atomic.
type Server struct {
	cfg   Config
	mu    sync.Mutex
	st    *Store
	audit *os.File
}

// New opens the audit log (0600, append) next to the store.
func New(st *Store, cfg Config) (*Server, error) {
	cfg.defaults()
	f, err := os.OpenFile(st.AuditPath(), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if fi, err := f.Stat(); err != nil || fi.Mode().Perm()&0o077 != 0 {
		f.Close()
		return nil, fmt.Errorf("%s must be mode 0600", st.AuditPath())
	}
	return &Server{cfg: cfg, st: st, audit: f}, nil
}

// Close closes the audit log.
func (s *Server) Close() error { return s.audit.Close() }

// auditLine appends one record and fsyncs it. A failure is returned: the caller refuses rather than
// grant or allow without a trace.
func (s *Server) auditLine(rec map[string]any) error {
	rec["ts"] = s.cfg.Now().UTC().Format(time.RFC3339Nano)
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if s.cfg.Stderr != nil {
		s.cfg.Stderr.Write(b)
	}
	if _, err := s.audit.Write(b); err != nil {
		return err
	}
	return s.audit.Sync()
}

type ctxKey struct{}

// Serve answers on l until it is closed. The caller's uid is read once per connection.
func (s *Server) Serve(l net.Listener) error {
	hs := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			uid, ok := peerUID(c)
			if !ok {
				uid = -1
			}
			return context.WithValue(ctx, ctxKey{}, uid)
		},
	}
	return hs.Serve(l)
}

func callerUID(r *http.Request) int {
	if v, ok := r.Context().Value(ctxKey{}).(int); ok {
		return v
	}
	return -1
}

// Handler is the API.
func (s *Server) Handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("POST /v1/propose", s.propose)
	m.HandleFunc("POST /v1/status", s.status)
	m.HandleFunc("GET /v1/proposals", s.list)
	m.HandleFunc("GET /v1/proposals/{id}", s.show)
	m.HandleFunc("POST /v1/approve", s.approve)
	m.HandleFunc("POST /v1/deny", func(w http.ResponseWriter, r *http.Request) { s.close(w, r, Pending, Denied, "deny") })
	m.HandleFunc("POST /v1/revoke", func(w http.ResponseWriter, r *http.Request) { s.close(w, r, Approved, Revoked, "revoke") })
	m.HandleFunc("GET /v1/templates", s.templates)
	m.HandleFunc("POST /v1/templates", s.addTemplate)
	m.HandleFunc("POST /v1/templates/remove", s.removeTemplate)
	m.HandleFunc("POST /v1/bind", s.bind)
	m.HandleFunc("POST /v1/decide", s.decide)
	m.HandleFunc("POST /v1/report", s.report)
	return http.MaxBytesHandler(m, MaxArgsBytes+MaxPolicyBytes+8<<10)
}

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, errCode, msg string) {
	reply(w, code, map[string]string{"error": errCode, "message": msg})
}

func decode(r *http.Request, v any) error {
	dec := json.NewDecoder(r.Body)
	return dec.Decode(v)
}

// gate refuses a caller whose uid is not in the set; it says which verb, never echoes input.
func (s *Server) gate(w http.ResponseWriter, r *http.Request, sets ...map[int]bool) (int, bool) {
	uid := callerUID(r)
	for _, set := range sets {
		if uid >= 0 && set[uid] {
			return uid, true
		}
	}
	s.auditLine(map[string]any{"event": "refused_caller", "path": r.URL.Path, "uid": uid})
	fail(w, http.StatusForbidden, "caller_not_allowed", "this uid may not call "+r.URL.Path)
	return uid, false
}

func newID(now time.Time) string {
	b := make([]byte, 4)
	rand.Read(b)
	return "p-" + now.UTC().Format("20060102t150405") + "-" + hex.EncodeToString(b)
}

// ---- propose ----------------------------------------------------------------------------------------------

type proposeReq struct {
	V         int       `json:"v"`
	Principal Principal `json:"principal"`
	Policy    string    `json:"policy"`
	Why       string    `json:"why"`
	Template  string    `json:"template"`
}

// propose stores a proposal under the principal the CALLER named: hostd for a session (from its own
// stamp), an admin for the shared hp-host principal. Exact template match approves it at once.
func (s *Server) propose(w http.ResponseWriter, r *http.Request) {
	uid, ok := s.gate(w, r, s.cfg.ProposeUIDs, s.cfg.AdminUIDs)
	if !ok {
		return
	}
	var req proposeReq
	if err := decode(r, &req); err != nil || req.V != 1 {
		fail(w, 400, "bad_request", "want {v:1, principal, policy, why}")
		return
	}
	switch req.Principal.Kind {
	case "session":
		if !s.cfg.ProposeUIDs[uid] {
			fail(w, 403, "caller_not_allowed", "only hostd proposes for a session")
			return
		}
	case "hp-host":
		if !s.cfg.AdminUIDs[uid] {
			fail(w, 403, "caller_not_allowed", "only an admin proposes for hp-host")
			return
		}
		req.Principal = Principal{Kind: "hp-host", Profile: "hp-host"}
	}
	key, err := req.Principal.Key()
	if err != nil {
		fail(w, 400, "bad_principal", err.Error())
		return
	}
	req.Why = Printable(req.Why, 2000)
	c, err := Check(req.Policy)
	if err != nil {
		var pe *ErrPolicy
		if errors.As(err, &pe) {
			fail(w, 400, pe.Code, pe.Msg)
			return
		}
		fail(w, 400, "bad_policy", "refused")
		return
	}
	if req.Template != "" && !nameRe.MatchString(req.Template) {
		fail(w, 400, "bad_template", "template name")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.cfg.Now()
	per, all := 0, 0
	for _, p := range s.st.State.Proposals {
		if p.State == Pending && now.Before(p.Created.Add(s.cfg.PolicyTTL)) {
			all++
			if p.Key == key {
				per++
			}
		}
	}
	if per >= s.cfg.MaxPendingPer || all >= s.cfg.MaxPending {
		s.auditLine(map[string]any{"event": "propose_refused", "key": key, "reason": "too_many_pending", "uid": uid})
		fail(w, 429, "too_many_pending", "too many proposals wait for a decision")
		return
	}
	p := &Proposal{ID: newID(now), Principal: req.Principal, Key: key, Canonical: c.Canonical, Digest: c.Digest,
		Why: req.Why, State: Pending, ProposedBy: uid, Created: now}
	if name, ok := s.matchTemplate(p, req.Template); ok {
		p.Template, p.State, p.Decided, p.DecidedBy, p.Expires = name, Approved, now, "template:"+name, now.Add(s.cfg.PolicyTTL)
		p.Reason = "exact template match"
	} else {
		p.Template = name
		mode := s.escalation(req.Principal)
		if mode == "reject" {
			p.State, p.Reason, p.Decided, p.DecidedBy = Rejected, "no_template_match", now, "escalation:reject"
		} else {
			p.Reason = "waits for Tomas"
		}
	}
	if err := s.auditLine(map[string]any{"event": "propose", "id": p.ID, "key": key, "profile": req.Principal.Profile,
		"state": p.State, "by": p.DecidedBy, "template": p.Template, "digest": p.Digest, "uid": uid}); err != nil {
		fail(w, 503, "audit_unavailable", "audit log not writable; nothing stored")
		return
	}
	s.st.State.Proposals[p.ID] = p
	if err := s.st.SaveState(); err != nil {
		delete(s.st.State.Proposals, p.ID)
		s.auditLine(map[string]any{"event": "rollback", "id": p.ID, "why": "state not writable"})
		fail(w, 503, "store_unavailable", "store not writable")
		return
	}
	reply(w, 200, map[string]any{"id": p.ID, "state": p.State, "reason": p.Reason, "digest": p.Digest})
}

// escalation is the profile's mode for a proposal that matches no template.
func (s *Server) escalation(p Principal) string {
	if p.Kind == "hp-host" {
		return "human"
	}
	if m, ok := s.cfg.Escalate[p.Profile]; ok {
		return m
	}
	if m, ok := s.cfg.Escalate["*"]; ok {
		return m
	}
	return "human"
}

// templatesFor lists the templates of the principal's profile (a named one only, if named), by name.
func (s *Server) templatesFor(p Principal, named string) []*Template {
	var out []*Template
	for _, t := range s.st.State.Templates {
		if t.Profile == p.Profile && (named == "" || t.Name == named) {
			out = append(out, t)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// filled is a template with this principal's binding put in, checked like a proposal.
func (s *Server) filled(t *Template, key string) (*Checked, error) {
	var res *cedar.EntityUID
	if b := s.st.State.Bindings[key+"|"+t.Name]; b != nil {
		e, err := ParseEntity(b.Resource)
		if err != nil {
			return nil, err
		}
		res = &e
	}
	text, err := Fill(t.Policy, res)
	if err != nil {
		return nil, err
	}
	return Check(text)
}

// matchTemplate reports whether the proposal is exactly one of its profile's filled templates. The name
// it returns is the match, or (no match) the template to diff against: the named one or the only one.
func (s *Server) matchTemplate(p *Proposal, named string) (string, bool) {
	ts := s.templatesFor(p.Principal, named)
	for _, t := range ts {
		if c, err := s.filled(t, p.Key); err == nil && c.Canonical == p.Canonical {
			return t.Name, true
		}
	}
	if len(ts) == 1 {
		return ts[0].Name, false
	}
	return "", false // a name outside this profile's templates is never shown as the diff base
}

// ---- status (hostd, for the session that proposed) ---------------------------------------------------------

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.gate(w, r, s.cfg.ProposeUIDs); !ok {
		return
	}
	var req struct {
		ID        string    `json:"id"`
		Principal Principal `json:"principal"`
	}
	if err := decode(r, &req); err != nil {
		fail(w, 400, "bad_request", "want {id, principal}")
		return
	}
	key, err := req.Principal.Key()
	if err != nil {
		fail(w, 400, "bad_principal", err.Error())
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.st.State.Proposals[req.ID]
	if p == nil || p.Key != key { // another session's proposal is "not found", never its state
		fail(w, 404, "not_found", "no such proposal for this session")
		return
	}
	reply(w, 200, map[string]any{"id": p.ID, "state": s.effState(p), "reason": p.Reason})
}

// effState is the state with expiry applied.
func (s *Server) effState(p *Proposal) string {
	now := s.cfg.Now()
	switch {
	case p.State == Approved && !p.Expires.IsZero() && !now.Before(p.Expires):
		return "expired"
	case p.State == Pending && !now.Before(p.Created.Add(s.cfg.PolicyTTL)):
		return "expired"
	}
	return p.State
}

// ---- list / show (admin) -----------------------------------------------------------------------------------

type view struct {
	*Proposal
	Effective    string `json:"effective"`
	Render       string `json:"render,omitempty"`
	Diff         string `json:"diff,omitempty"`
	TemplateText string `json:"template_text,omitempty"`
}

func (s *Server) list(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.gate(w, r, s.cfg.AdminUIDs); !ok {
		return
	}
	want := r.URL.Query().Get("state")
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []view{}
	for _, p := range s.st.State.Proposals {
		if e := s.effState(p); want == "" || e == want {
			out = append(out, view{Proposal: p, Effective: e})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if (out[i].Effective == Pending) != (out[j].Effective == Pending) {
			return out[i].Effective == Pending
		}
		return out[i].Created.After(out[j].Created)
	})
	reply(w, 200, out)
}

func (s *Server) show(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.gate(w, r, s.cfg.AdminUIDs); !ok {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.st.State.Proposals[r.PathValue("id")]
	if p == nil {
		fail(w, 404, "not_found", "no such proposal")
		return
	}
	v := view{Proposal: p, Effective: s.effState(p)}
	if c, err := Check(p.Canonical); err == nil {
		v.Render = Render(c)
	}
	if t := s.st.State.Templates[p.Template]; t != nil {
		if c, err := s.filled(t, p.Key); err == nil {
			v.TemplateText = c.Canonical
			v.Diff = Diff(c.Canonical, p.Canonical)
		} else {
			v.Diff = "(template " + t.Name + " can't be filled for this session: " + err.Error() + ")"
		}
	}
	reply(w, 200, v)
}

// ---- the TOTP gate -----------------------------------------------------------------------------------------

// codeOK checks a code under the lock and the replay rule. On success the step is recorded in memory;
// the caller's SaveState persists it with the change it gates. On failure the failure is saved now.
func (s *Server) codeOK(w http.ResponseWriter, uid int, code, what string) bool {
	now := s.cfg.Now()
	t := &s.st.State.TOTP
	if now.Before(t.LockedUntil) {
		s.auditLine(map[string]any{"event": "code_locked", "what": what, "uid": uid, "until": t.LockedUntil})
		fail(w, 429, "code_locked", "too many wrong codes; locked until "+t.LockedUntil.UTC().Format(time.RFC3339))
		return false
	}
	// A week with no wrong code forgets earlier lock rounds; an attacker who keeps guessing never gets there.
	if n := len(t.Fails); t.Locks > 0 && (n == 0 || now.Sub(t.Fails[n-1]) > 7*24*time.Hour) && now.Sub(t.LockedUntil) > 7*24*time.Hour {
		t.Locks = 0
	}
	seed, err := LoadSeed(s.st.SeedPath())
	if err != nil {
		s.cfg.Logf("ccsbx-policy: %v", err)
		fail(w, 503, "no_factor", "no TOTP seed enrolled; nothing can be approved")
		return false
	}
	step, err := Verify(seed, code, now, t.LastStep)
	if err != nil {
		kept := t.Fails[:0]
		for _, f := range t.Fails {
			if now.Sub(f) < s.cfg.FailWindow {
				kept = append(kept, f)
			}
		}
		t.Fails = append(kept, now)
		if len(t.Fails) >= s.cfg.MaxFails {
			// Each lock round lasts twice the last one (capped at a day): 6 digits at ±1 step would fall to a
			// steady 5 guesses per window in about a year; escalation keeps it to ~5 a day.
			win := s.cfg.FailWindow << min(t.Locks, 16)
			if win > 24*time.Hour || win <= 0 {
				win = 24 * time.Hour
			}
			t.LockedUntil, t.Locks, t.Fails = now.Add(win), t.Locks+1, nil
		}
		s.st.SaveState()
		s.auditLine(map[string]any{"event": "code_failed", "what": what, "uid": uid})
		fail(w, 403, "bad_code", "wrong, expired or already used code")
		return false
	}
	t.LastStep = step
	return true
}

// commit audits then saves; on a save failure it runs undo and answers 503.
func (s *Server) commit(w http.ResponseWriter, rec map[string]any, undo func()) bool {
	if err := s.auditLine(rec); err != nil {
		undo()
		fail(w, 503, "audit_unavailable", "audit log not writable; nothing changed")
		return false
	}
	if err := s.st.SaveState(); err != nil {
		undo()
		s.auditLine(map[string]any{"event": "rollback", "of": rec["event"], "why": "state not writable"})
		fail(w, 503, "store_unavailable", "store not writable; nothing changed")
		return false
	}
	return true
}

// ---- approve / deny / revoke -------------------------------------------------------------------------------

func (s *Server) approve(w http.ResponseWriter, r *http.Request) {
	uid, ok := s.gate(w, r, s.cfg.AdminUIDs)
	if !ok {
		return
	}
	var req struct{ ID, Digest, Code string }
	if err := decode(r, &req); err != nil {
		fail(w, 400, "bad_request", "want {id, digest, code}")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.st.State.Proposals[req.ID]
	if p == nil {
		fail(w, 404, "not_found", "no such proposal")
		return
	}
	if e := s.effState(p); e != Pending {
		fail(w, 409, "not_pending", "proposal is "+e)
		return
	}
	if req.Digest == "" || req.Digest != p.Digest {
		fail(w, 409, "digest_mismatch", "the digest is not the one shown for this proposal")
		return
	}
	prevStep := s.st.State.TOTP.LastStep
	if !s.codeOK(w, uid, req.Code, "approve "+p.ID) {
		return
	}
	now := s.cfg.Now()
	old := *p
	p.State, p.Decided, p.DecidedBy, p.Expires, p.Reason = Approved, now, fmt.Sprintf("totp:uid=%d", uid), now.Add(s.cfg.PolicyTTL), "approved by Tomas"
	if !s.commit(w, map[string]any{"event": "approve", "id": p.ID, "key": p.Key, "digest": p.Digest, "uid": uid, "expires": p.Expires},
		func() { *p = old; s.st.State.TOTP.LastStep = prevStep }) {
		return
	}
	c, _ := Check(p.Canonical)
	out := map[string]any{"id": p.ID, "state": p.State, "key": p.Key, "expires": p.Expires}
	if c != nil {
		out["render"] = Render(c)
	}
	reply(w, 200, out)
}

// close moves a proposal from one state to another without a code: deny and revoke only take away.
func (s *Server) close(w http.ResponseWriter, r *http.Request, from, to, event string) {
	uid, ok := s.gate(w, r, s.cfg.AdminUIDs)
	if !ok {
		return
	}
	var req struct{ ID, Reason string }
	if err := decode(r, &req); err != nil {
		fail(w, 400, "bad_request", "want {id, reason}")
		return
	}
	if len(req.Reason) > 500 {
		req.Reason = req.Reason[:500]
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.st.State.Proposals[req.ID]
	if p == nil {
		fail(w, 404, "not_found", "no such proposal")
		return
	}
	if p.State != from {
		fail(w, 409, "wrong_state", "proposal is "+p.State)
		return
	}
	old := *p
	p.State, p.Decided, p.DecidedBy, p.Reason = to, s.cfg.Now(), fmt.Sprintf("uid=%d", uid), req.Reason
	if !s.commit(w, map[string]any{"event": event, "id": p.ID, "key": p.Key, "uid": uid}, func() { *p = old }) {
		return
	}
	reply(w, 200, map[string]any{"id": p.ID, "state": p.State})
}

// ---- templates and bindings (admin + code) -----------------------------------------------------------------

func (s *Server) templates(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.gate(w, r, s.cfg.AdminUIDs); !ok {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []*Template{}
	for _, t := range s.st.State.Templates {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	reply(w, 200, map[string]any{"templates": out, "bindings": s.st.State.Bindings})
}

func (s *Server) addTemplate(w http.ResponseWriter, r *http.Request) {
	uid, ok := s.gate(w, r, s.cfg.AdminUIDs)
	if !ok {
		return
	}
	var req struct{ Name, Profile, Policy, Code string }
	if err := decode(r, &req); err != nil || !nameRe.MatchString(req.Name) || !nameRe.MatchString(req.Profile) {
		fail(w, 400, "bad_request", "want {name, profile, policy, code}; name and profile [a-z0-9._-]")
		return
	}
	probe := Template{Policy: req.Policy}
	dummy := cedar.NewEntityUID("Resource", "probe")
	text, _ := Fill(probe.Policy, &dummy)
	if _, err := Check(text); err != nil {
		fail(w, 400, "bad_policy", err.Error())
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	prevStep := s.st.State.TOTP.LastStep
	if !s.codeOK(w, uid, req.Code, "template add "+req.Name) {
		return
	}
	old := s.st.State.Templates[req.Name]
	t := &Template{Name: req.Name, Profile: req.Profile, Policy: req.Policy, Added: s.cfg.Now(), By: fmt.Sprintf("totp:uid=%d", uid)}
	s.st.State.Templates[req.Name] = t
	c, _ := Check(text)
	if !s.commit(w, map[string]any{"event": "template_add", "name": t.Name, "profile": t.Profile, "digest": c.Digest, "replaced": old != nil, "uid": uid},
		func() {
			if old != nil {
				s.st.State.Templates[req.Name] = old
			} else {
				delete(s.st.State.Templates, req.Name)
			}
			s.st.State.TOTP.LastStep = prevStep
		}) {
		return
	}
	reply(w, 200, map[string]any{"name": t.Name, "profile": t.Profile})
}

func (s *Server) removeTemplate(w http.ResponseWriter, r *http.Request) {
	uid, ok := s.gate(w, r, s.cfg.AdminUIDs)
	if !ok {
		return
	}
	var req struct{ Name, Code string }
	if err := decode(r, &req); err != nil {
		fail(w, 400, "bad_request", "want {name, code}")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.st.State.Templates[req.Name]
	if old == nil {
		fail(w, 404, "not_found", "no such template")
		return
	}
	prevStep := s.st.State.TOTP.LastStep
	if !s.codeOK(w, uid, req.Code, "template remove "+req.Name) {
		return
	}
	delete(s.st.State.Templates, req.Name)
	if !s.commit(w, map[string]any{"event": "template_remove", "name": req.Name, "uid": uid},
		func() { s.st.State.Templates[req.Name] = old; s.st.State.TOTP.LastStep = prevStep }) {
		return
	}
	reply(w, 200, map[string]any{"removed": req.Name})
}

// bind records the resource the task's starter named for one session's template, then approves any of
// that session's pending proposals that now match exactly.
func (s *Server) bind(w http.ResponseWriter, r *http.Request) {
	uid, ok := s.gate(w, r, s.cfg.AdminUIDs)
	if !ok {
		return
	}
	var req struct {
		Sid      string `json:"sid"`
		Gen      int    `json:"gen"`
		Template string `json:"template"`
		Resource string `json:"resource"`
		Code     string `json:"code"`
	}
	if err := decode(r, &req); err != nil {
		fail(w, 400, "bad_request", "want {sid, gen, template, resource, code}")
		return
	}
	key, err := Principal{Kind: "session", Sid: req.Sid, Gen: req.Gen}.Key()
	if err != nil {
		fail(w, 400, "bad_principal", err.Error())
		return
	}
	e, err := ParseEntity(req.Resource)
	if err != nil {
		fail(w, 400, "bad_resource", `resource must be one entity UID, e.g. Pharmacy::"123"`)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.st.State.Templates[req.Template]
	if t == nil {
		fail(w, 404, "not_found", "no such template")
		return
	}
	prevStep := s.st.State.TOTP.LastStep
	if !s.codeOK(w, uid, req.Code, "bind "+key) {
		return
	}
	bk := key + "|" + t.Name
	old := s.st.State.Bindings[bk]
	b := &Binding{Key: key, Template: t.Name, Resource: string(e.MarshalCedar()), Added: s.cfg.Now(), By: fmt.Sprintf("totp:uid=%d", uid)}
	s.st.State.Bindings[bk] = b
	now := s.cfg.Now()
	var approved []string
	saved := map[string]Proposal{}
	for _, p := range s.st.State.Proposals {
		if p.Key != key || s.effState(p) != Pending || p.Principal.Profile != t.Profile {
			continue
		}
		if c, err := s.filled(t, key); err == nil && c.Canonical == p.Canonical {
			saved[p.ID] = *p
			p.Template, p.State, p.Decided, p.DecidedBy, p.Expires, p.Reason = t.Name, Approved, now, "template:"+t.Name, now.Add(s.cfg.PolicyTTL), "exact template match after bind"
			approved = append(approved, p.ID)
		}
	}
	sort.Strings(approved)
	if !s.commit(w, map[string]any{"event": "bind", "key": key, "template": t.Name, "resource": b.Resource, "auto_approved": approved, "uid": uid},
		func() {
			if old != nil {
				s.st.State.Bindings[bk] = old
			} else {
				delete(s.st.State.Bindings, bk)
			}
			for id, p := range saved {
				*s.st.State.Proposals[id] = p
			}
			s.st.State.TOTP.LastStep = prevStep
		}) {
		return
	}
	reply(w, 200, map[string]any{"key": key, "template": t.Name, "resource": b.Resource, "auto_approved": approved})
}

// ---- decide / report (the MCP endpoint) --------------------------------------------------------------------

// DecideReq is the contract agreed with the MCP endpoint (#4x62).
type DecideReq struct {
	V         int                           `json:"v"`
	Principal Principal                     `json:"principal"`
	Action    string                        `json:"action"`
	Resource  struct{ Server, Tool string } `json:"resource"`
	Arguments json.RawMessage               `json:"arguments"`
	Context   json.RawMessage               `json:"context"`
	RequestID string                        `json:"request_id"`
}

// Decision is the answer; Reason is a stable code safe to show the agent.
type Decision struct {
	Decision string `json:"decision"`
	Reason   string `json:"reason"`
	PolicyID string `json:"policy_id,omitempty"`
}

func (s *Server) decide(w http.ResponseWriter, r *http.Request) {
	uid, ok := s.gate(w, r, s.cfg.DecideUIDs)
	if !ok {
		return
	}
	var req DecideReq
	if err := decode(r, &req); err != nil || req.V != 1 {
		reply(w, 200, Decision{"deny", "bad_request", ""})
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d, charge := s.evaluate(&req)
	key, _ := req.Principal.Key()
	if err := s.auditLine(map[string]any{"event": "decide", "key": key, "action": req.Action, "decision": d.Decision,
		"reason": d.Reason, "policy": d.PolicyID, "request_id": trunc(req.RequestID, 64), "uid": uid}); err != nil {
		fail(w, 503, "audit_unavailable", "audit log not writable")
		return
	}
	if d.Decision == "allow" && charge != nil {
		t := s.st.Tally[key]
		if t == nil {
			t = &Tally{ByAction: map[string]int64{}}
			s.st.Tally[key] = t
		}
		prev := *t
		prevBy := t.ByAction[req.Action]
		t.Calls++
		t.ByAction[req.Action]++
		t.BytesOut += charge.bytesOut
		if err := s.st.SaveTally(); err != nil {
			*t = prev
			t.ByAction[req.Action] = prevBy
			s.auditLine(map[string]any{"event": "rollback", "of": "decide", "key": key, "why": "tally not writable"})
			fail(w, 503, "store_unavailable", "tally not writable")
			return
		}
	}
	reply(w, 200, d)
}

type charge struct{ bytesOut int64 }

func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// evaluate is the decision with no side effects. Any Cedar evaluation error denies: a forbid that errors
// would otherwise be skipped and let a permit through.
func (s *Server) evaluate(req *DecideReq) (Decision, *charge) {
	deny := func(r string) (Decision, *charge) { return Decision{"deny", r, ""}, nil }
	key, err := req.Principal.Key()
	if err != nil || !actionRe.MatchString(req.Action) || !partRe.MatchString(req.Resource.Server) || !partRe.MatchString(req.Resource.Tool) ||
		req.Action != "mcp__"+req.Resource.Server+"__"+req.Resource.Tool || strings.Contains(req.Resource.Server, "__") {
		return deny("bad_request")
	}
	args, err := Args(req.Arguments)
	if err != nil {
		return deny("arguments_not_checkable")
	}
	facts := cedar.RecordMap{}
	var bytesOut int64
	if len(req.Context) > 0 && string(req.Context) != "null" {
		cr, err := Args(req.Context)
		if err != nil {
			return deny("bad_request")
		}
		for k, v := range cr.Map() {
			if k == "args" || k == "tally" {
				continue // server-owned: the caller can't fill them
			}
			facts[k] = v
			if k == "bytes_out" {
				if n, ok := v.(cedar.Long); ok && n >= 0 {
					bytesOut = int64(n)
				}
			}
		}
	}
	now := s.cfg.Now()
	ps := cedar.NewPolicySet()
	n, expired := 0, false
	ids := []string{}
	for _, p := range s.st.State.Proposals {
		if p.Key != key || p.State != Approved {
			continue
		}
		if !now.Before(p.Expires) {
			expired = true
			continue
		}
		ids = append(ids, p.ID)
	}
	sort.Strings(ids)
	for _, id := range ids {
		list, err := cedar.NewPolicyListFromBytes(id, []byte(s.st.State.Proposals[id].Canonical))
		if err != nil {
			return deny("not_permitted") // a stored policy that no longer parses: fail closed
		}
		for i, pol := range list {
			ps.Add(cedar.PolicyID(fmt.Sprintf("%s#%d", id, i+1)), pol)
			n++
		}
	}
	if n == 0 {
		if expired {
			return deny("expired")
		}
		return deny("no_policy")
	}
	t := s.st.Tally[key]
	if t == nil {
		t = &Tally{}
	}
	tool := cedar.NewEntityUID("Tool", cedar.String(req.Resource.Server+"/"+req.Resource.Tool))
	res := tool
	ents := entities(req.Principal)
	ents[tool] = cedar.Entity{UID: tool}
	if em, ok := s.cfg.Entities[req.Resource.Server]; ok {
		if v, ok := args.Get(cedar.String(em.Arg)); ok {
			str, ok := v.(cedar.String)
			if !ok {
				// the entity named any other way (a number, a record) would fall back to the tool and skip a
				// forbid written against the entity
				return deny("arguments_not_checkable")
			}
			res = cedar.NewEntityUID(cedar.EntityType(em.Type), str)
			ents[res] = cedar.Entity{UID: res, Parents: cedar.NewEntityUIDSet(tool)}
		}
	}
	mk := func(t *Tally) cedar.Request {
		by := cedar.RecordMap{cedar.String(req.Action): cedar.Long(0)}
		for a, c := range t.ByAction {
			by[cedar.String(a)] = cedar.Long(c)
		}
		ctx := cedar.RecordMap{}
		for k, v := range facts {
			ctx[k] = v
		}
		ctx["args"] = args
		ctx["tally"] = cedar.NewRecord(cedar.RecordMap{
			"calls": cedar.NewRecord(by), "total_calls": cedar.Long(t.Calls),
			"bytes_in": cedar.Long(t.BytesIn), "bytes_out": cedar.Long(t.BytesOut),
			"web_requests": cedar.Long(t.WebRequests), "web_bytes_out": cedar.Long(t.WebBytesOut), "web_bytes_in": cedar.Long(t.WebBytesIn),
		})
		return cedar.Request{
			Principal: principalUID(req.Principal),
			Action:    cedar.NewEntityUID("Action", cedar.String(req.Action)),
			Resource:  res,
			Context:   cedar.NewRecord(ctx),
		}
	}
	dec, diag := cedar.Authorize(ps, ents, mk(t))
	if len(diag.Errors) > 0 {
		return deny("not_permitted")
	}
	if dec == cedar.Allow {
		pid := ""
		if len(diag.Reasons) > 0 {
			pid, _, _ = strings.Cut(string(diag.Reasons[0].PolicyID), "#")
		}
		return Decision{"allow", "allowed", pid}, &charge{bytesOut}
	}
	if len(diag.Reasons) > 0 {
		pid, _, _ := strings.Cut(string(diag.Reasons[0].PolicyID), "#")
		return Decision{"deny", "forbidden", pid}, nil
	}
	// Denied with no forbid: would it pass on a fresh tally? Then the quota is what stopped it.
	if d2, diag2 := cedar.Authorize(ps, ents, mk(&Tally{})); d2 == cedar.Allow && len(diag2.Errors) == 0 {
		return deny("quota")
	}
	return deny("not_permitted")
}

func principalUID(p Principal) cedar.EntityUID {
	if p.Kind == "hp-host" {
		return cedar.NewEntityUID("Host", "hp-host")
	}
	return cedar.NewEntityUID("Session", cedar.String(fmt.Sprintf("%s/g%d", p.Sid, p.Gen)))
}

func entities(p Principal) cedar.EntityMap {
	uid := principalUID(p)
	attrs := cedar.RecordMap{}
	if p.Kind == "hp-host" {
		attrs["uid"] = cedar.Long(p.Uid)
	} else {
		attrs["sid"], attrs["gen"], attrs["profile"] = cedar.String(p.Sid), cedar.Long(p.Gen), cedar.String(p.Profile)
	}
	return cedar.EntityMap{uid: cedar.Entity{UID: uid, Attributes: cedar.NewRecord(attrs)}}
}

// report adds a call's after-the-fact sizes to the principal's tally: the MCP endpoint's bytes_in, and
// the egress door's web use (web_requests, web_bytes_out, web_bytes_in; #5qvc). A --report-uids
// caller (the door) may send web fields only, so it can't charge MCP bytes.
func (s *Server) report(w http.ResponseWriter, r *http.Request) {
	uid, ok := s.gate(w, r, s.cfg.DecideUIDs, s.cfg.ReportUIDs)
	if !ok {
		return
	}
	var req struct {
		V           int       `json:"v"`
		RequestID   string    `json:"request_id"`
		Principal   Principal `json:"principal"`
		BytesIn     int64     `json:"bytes_in"`
		WebRequests int64     `json:"web_requests"`
		WebBytesOut int64     `json:"web_bytes_out"`
		WebBytesIn  int64     `json:"web_bytes_in"`
	}
	if err := decode(r, &req); err != nil || req.V != 1 || req.BytesIn < 0 || req.WebRequests < 0 || req.WebBytesOut < 0 || req.WebBytesIn < 0 {
		fail(w, 400, "bad_request", "want {v:1, request_id, principal, bytes_in, web_requests?, web_bytes_out?, web_bytes_in?}, none negative")
		return
	}
	if !s.cfg.DecideUIDs[uid] && (req.BytesIn != 0 || req.Principal.Kind != "session") {
		s.auditLine(map[string]any{"event": "refused_caller", "path": r.URL.Path, "uid": uid, "why": "report-only caller: web use of a session only"})
		fail(w, http.StatusForbidden, "caller_not_allowed", "this uid may report a session's web use only")
		return
	}
	key, err := req.Principal.Key()
	if err != nil {
		fail(w, 400, "bad_principal", err.Error())
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.st.Tally[key]
	if t == nil {
		t = &Tally{ByAction: map[string]int64{}}
		s.st.Tally[key] = t
	}
	prev := *t
	t.BytesIn += req.BytesIn
	t.WebRequests += req.WebRequests
	t.WebBytesOut += req.WebBytesOut
	t.WebBytesIn += req.WebBytesIn
	line := map[string]any{"event": "report", "key": key, "bytes_in": req.BytesIn, "request_id": trunc(req.RequestID, 64)}
	if req.WebRequests != 0 || req.WebBytesOut != 0 || req.WebBytesIn != 0 {
		line["web_requests"], line["web_bytes_out"], line["web_bytes_in"] = req.WebRequests, req.WebBytesOut, req.WebBytesIn
	}
	s.auditLine(line)
	if err := s.st.SaveTally(); err != nil {
		*t = prev
		fail(w, 503, "store_unavailable", "tally not writable")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
