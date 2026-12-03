// store.go is the policy server's state: proposals bound to a principal, templates, resource bindings,
// the TOTP replay/lockout state, and the per-principal tallies. It exists so the one process that owns
// the state keeps it on disk with fsync + rename under one mutex (docs/policy-server.md P5): no other
// daemon, no network listener, nothing the agent can reach.
package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Principal is who a policy is for and who asks. It always comes from the caller (hostd's stamp, the
// endpoint's verified session pass), never from a body the agent wrote.
type Principal struct {
	Kind    string `json:"kind"` // "session" | "hp-host"
	Sid     string `json:"sid,omitempty"`
	Gen     int    `json:"gen,omitempty"`
	Profile string `json:"profile,omitempty"`
	Uid     int    `json:"uid,omitempty"`
}

// Key is the storage key: policies and tallies are found only under it.
func (p Principal) Key() (string, error) {
	switch p.Kind {
	case "session":
		if !sidRe.MatchString(p.Sid) || p.Gen < 1 {
			return "", errors.New("session principal needs a valid sid and gen >= 1")
		}
		return fmt.Sprintf("%s/g%d", p.Sid, p.Gen), nil
	case "hp-host":
		return "hp-host", nil
	}
	return "", errors.New("principal kind must be session or hp-host")
}

// Proposal states.
const (
	Pending  = "pending"
	Approved = "approved"
	Denied   = "denied"
	Rejected = "rejected" // refused at propose: no template match and the profile escalates to reject
	Revoked  = "revoked"
)

// Proposal is one proposed policy set and its fate.
type Proposal struct {
	ID         string    `json:"id"`
	Principal  Principal `json:"principal"`
	Key        string    `json:"key"`
	Canonical  string    `json:"canonical"`
	Digest     string    `json:"digest"`
	Why        string    `json:"why,omitempty"`
	Template   string    `json:"template,omitempty"` // the template it was compared with
	State      string    `json:"state"`
	Reason     string    `json:"reason,omitempty"`
	ProposedBy int       `json:"proposed_by"` // caller uid
	Created    time.Time `json:"created"`
	Decided    time.Time `json:"decided,omitzero"`
	DecidedBy  string    `json:"decided_by,omitempty"` // "totp:uid=1000" | "template:<name>" | "uid=1000"
	Expires    time.Time `json:"expires,omitzero"`
}

// Template is an admin-written policy text for one profile; `?resource` is filled from a binding.
type Template struct {
	Name    string    `json:"name"`
	Profile string    `json:"profile"`
	Policy  string    `json:"policy"`
	Added   time.Time `json:"added"`
	By      string    `json:"by"`
}

// Binding is the resource the human who started a task named for one session's template.
type Binding struct {
	Key      string    `json:"key"` // principal key
	Template string    `json:"template"`
	Resource string    `json:"resource"` // Cedar-printed entity UID
	Added    time.Time `json:"added"`
	By       string    `json:"by"`
}

// Tally is what a principal has used, charged only on allow.
type Tally struct {
	Calls    int64            `json:"calls"`
	ByAction map[string]int64 `json:"by_action"`
	BytesIn  int64            `json:"bytes_in"`
	BytesOut int64            `json:"bytes_out"`
	// Web use, reported by the egress door (#5qvc): tunnels opened and their bytes, fence→host (out)
	// and host→fence (in). Reported after the fact, never decided: a cap on them detects.
	WebRequests int64 `json:"web_requests,omitempty"`
	WebBytesOut int64 `json:"web_bytes_out,omitempty"`
	WebBytesIn  int64 `json:"web_bytes_in,omitempty"`
}

// TOTPState is the replay and wrong-code state; durable so a restart does not reset either.
type TOTPState struct {
	LastStep int64       `json:"last_step"`
	Fails    []time.Time `json:"fails,omitempty"`
	// Locks counts lock rounds (each twice as long as the last); LockedUntil is the current one's end.
	Locks       int       `json:"locks,omitempty"`
	LockedUntil time.Time `json:"locked_until,omitzero"`
}

// State is everything but the tallies and the seed.
type State struct {
	Proposals map[string]*Proposal `json:"proposals"`
	Templates map[string]*Template `json:"templates"`
	Bindings  map[string]*Binding  `json:"bindings"` // key + "|" + template
	TOTP      TOTPState            `json:"totp"`
}

// Store reads and writes the state files under Dir. The caller holds the server's mutex.
type Store struct {
	Dir    string
	State  State
	Tally  map[string]*Tally
	loaded bool
}

func (s *Store) statePath() string { return filepath.Join(s.Dir, "state.json") }
func (s *Store) tallyPath() string { return filepath.Join(s.Dir, "tallies.json") }

// SeedPath is the TOTP seed file (0600, written by `ccsbx-policy totp enroll`).
func (s *Store) SeedPath() string { return filepath.Join(s.Dir, "totp.seed") }

// AuditPath is the append-only audit log.
func (s *Store) AuditPath() string { return filepath.Join(s.Dir, "audit.jsonl") }

// Open makes Dir (0700) and loads the state; missing files are an empty store. A directory that group or
// others can enter, or a state file they can read, is refused: the store holds the grants and the seed.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	st, err := os.Stat(dir)
	if err != nil {
		return nil, err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("store %s is mode %o; it must be 0700", dir, st.Mode().Perm())
	}
	s := &Store{Dir: dir}
	s.State = State{Proposals: map[string]*Proposal{}, Templates: map[string]*Template{}, Bindings: map[string]*Binding{}}
	s.Tally = map[string]*Tally{}
	if err := readJSON(s.statePath(), &s.State); err != nil {
		return nil, err
	}
	if err := readJSON(s.tallyPath(), &s.Tally); err != nil {
		return nil, err
	}
	if s.State.Proposals == nil {
		s.State.Proposals = map[string]*Proposal{}
	}
	if s.State.Templates == nil {
		s.State.Templates = map[string]*Template{}
	}
	if s.State.Bindings == nil {
		s.State.Bindings = map[string]*Binding{}
	}
	if s.Tally == nil {
		s.Tally = map[string]*Tally{}
	}
	s.loaded = true
	return s, nil
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%s is corrupt (%v): refusing to start on a guess", path, err)
	}
	return nil
}

// SaveState writes state.json (temp + fsync + rename + dir fsync).
func (s *Store) SaveState() error { return writeJSON(s.statePath(), s.State) }

// SaveTally writes tallies.json the same way.
func (s *Store) SaveTally() error { return writeJSON(s.tallyPath(), s.Tally) }

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}
