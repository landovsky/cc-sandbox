// Package door is the front half every ccsbx door shares: the token verifier built from a keyring
// file or the trusted-key list (M9), and the state file that keeps max_gen and revocations across
// restarts. It exists so the scripted stub (C18) and the egress door (FD4) check tokens the same way.
package door

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/landovsky/cc-sandbox/internal/machines"
	"github.com/landovsky/cc-sandbox/internal/token"
)

// Verifier builds a door's token verifier from exactly one key source. With a machines dir the
// verifier asks the reloader for the ring on every request (so an expired list ends trust at once) and
// a goroutine keeps re-reading the list; the returned verifier stops following it only with the process.
func Verifier(keyring, machinesDir, aud string, poll, maxStale time.Duration, logf func(string, ...any)) (*token.Verifier, error) {
	if (keyring == "") == (machinesDir == "") {
		return nil, errors.New("give exactly one of --keyring and --machines-dir")
	}
	if machinesDir == "" {
		ring, err := token.LoadPublicKeyring(keyring)
		if err != nil {
			return nil, err
		}
		return token.NewVerifier(ring, aud), nil
	}
	if poll <= 0 || maxStale < poll {
		return nil, errors.New("--machines-poll must be positive and --machines-max-stale at least the poll")
	}
	rl, err := machines.NewReloader(machinesDir)
	if err != nil {
		return nil, err
	}
	rl.Every, rl.MaxStale, rl.Logf = poll, maxStale, logf
	v := token.NewVerifier(rl.Ring(), aud)
	v.SetRingSource(rl.Ring)
	go rl.Run(context.Background(), nil)
	return v, nil
}

// DefaultState is where a door keeps max_gen and revocations when --state is not given. The listen
// port is part of the name: two doors with one audience must not share a file.
func DefaultState(aud, listen string) string {
	_, port, _ := net.SplitHostPort(listen)
	base := os.Getenv("XDG_STATE_HOME")
	if base == "" {
		h, _ := os.UserHomeDir()
		base = filepath.Join(h, ".local", "state")
	}
	return filepath.Join(base, "ccsbx", aud+"-"+port+".json")
}

// Persist gives the verifier durable state. Review S5: a door that forgets revocations and max_gen
// on restart fails open against T:token-gen-bump and T:token-after-exit, so there is no
// memory-only mode: an empty path means the default one. The directory is 0700 (the state file
// itself is written 0600 by token.PersistTo).
func Persist(v *token.Verifier, state, aud, listen string) error {
	if state == "" {
		state = DefaultState(aud, listen)
	}
	if err := os.MkdirAll(filepath.Dir(state), 0o700); err != nil {
		return err
	}
	return v.PersistTo(state)
}

// IsLoopback accepts IP literals only: a name like "localhost" would be resolved later, by
// whatever /etc/hosts or NSS says, and "loopback only" must not depend on that.
func IsLoopback(h string) bool {
	ip := net.ParseIP(strings.Trim(h, "[]"))
	return ip != nil && ip.IsLoopback()
}

// ServeOwner binds the owner listener (POST /_ccsbx/revoke for hostd) on a loopback address and
// serves it in the background. It binds BEFORE returning, so a taken port or a bad address stops
// the door at start: a door that can't hear revocations would keep honouring a dead generation's
// token until it expires (inv 9, fail closed).
func ServeOwner(addr string, h http.Handler, logf func(string, ...any)) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || !IsLoopback(host) {
		return fmt.Errorf("--owner-listen must be a loopback host:port, got %q", addr)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("owner listener: %w", err)
	}
	go func() {
		o := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}
		if err := o.Serve(ln); err != nil && err != http.ErrServerClosed && logf != nil {
			logf("owner listener stopped: %v", err)
		}
	}()
	return nil
}

// Logger writes records as JSON lines to every writer. A failed write is an error: the caller
// refuses the request rather than act without a trace (inv 17). It keeps writing to the other
// writers when one fails, so stderr (journald) still gets the line.
type Logger struct {
	mu sync.Mutex
	W  []io.Writer
}

// Write logs one record (any JSON-marshalable value).
func (l *Logger) Write(r any) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	var errs []error
	for _, w := range l.W {
		if _, err := w.Write(b); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// OpenLogFile opens (creating 0600) an append-only log file. An existing file that group or others
// can read or write is refused: a door log names every session and what it reached.
func OpenLogFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if st.Mode().Perm()&0o077 != 0 {
		f.Close()
		return nil, fmt.Errorf("%s is mode %o; a door log must be 0600", path, st.Mode().Perm())
	}
	return f, nil
}
