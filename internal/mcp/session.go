// session.go is the fenced side of the endpoint (plan step 7): a caller on --listen is a fenced
// session coming through its forwarder, and the only identity it has is the session pass. It exists
// so the principal the policy server sees is the signed (sid, gen, profile), never anything the
// request says (irreversible (b)), so a session reaches only the servers its profile grants, and so
// a revoked generation loses its tools at once, open streams included.

package mcp

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/landovsky/cc-sandbox/internal/profile"
	"github.com/landovsky/cc-sandbox/internal/token"
)

// DefaultAud is the audience a session pass must list for the endpoint (fwd signs proofs for door
// "mcp" as "ccsbx-mcp").
const DefaultAud = "ccsbx-mcp"

// SessionAuth verifies the session pass and its proof of possession over the method, RequestURI and
// body the endpoint received (internal/token, the doors' check). The principal is taken from the
// verified claims only. live reports whether the generation is still live (not revoked, superseded or
// expired), for the stream watcher.
func SessionAuth(v *token.Verifier, now func() time.Time) AuthFunc {
	if now == nil {
		now = time.Now
	}
	return func(r *http.Request, body []byte) (Principal, int, error) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		c, err := v.Verify(tok, r.Header.Get(token.ProofHeader), r.Method, token.ProofPath(r), body, now())
		if err != nil {
			return Principal{}, http.StatusUnauthorized, err
		}
		return Principal{Kind: "session", SID: c.SID(), Gen: c.Gen(), Profile: c.Profile, UID: -1,
			live: func() bool { return v.Live(c, now()) }}, 0, nil
	}
}

// ProfileGrants is the step 7 grant check: a session may reach only the servers its (signed) profile
// lists in "mcp". load is profiles.Load (the profiles compiled into this binary). An unfenced
// hp-host caller is not limited here (D4).
func ProfileGrants(load func(string) (*profile.Profile, error)) func(Principal, string) error {
	return func(p Principal, server string) error {
		if p.Kind != "session" {
			return nil
		}
		prof, err := load(p.Profile)
		if err != nil {
			return fmt.Errorf("profile %q: %v", p.Profile, err)
		}
		if !prof.GrantsMCP(server) {
			return errors.New("not granted by profile " + p.Profile)
		}
		return nil
	}
}
