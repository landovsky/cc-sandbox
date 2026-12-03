// totp.go is the approval factor (docs/policy-server.md P4): RFC 6238 TOTP (HMAC-SHA1, 30 s, 6 digits)
// checked against a seed only the policy uid can read. It exists because every unfenced session runs
// as tomas, so "a command run as tomas" proves no human; a code from Tomas's phone does.
package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"
)

// TOTP tunables.
const (
	TOTPStep   = 30 * time.Second
	TOTPDigits = 6
	TOTPSkew   = 1 // steps either side accepted (clock drift)
)

// Code computes the code for one time step.
func Code(seed []byte, step int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	m := hmac.New(sha1.New, seed)
	m.Write(msg[:])
	h := m.Sum(nil)
	off := h[len(h)-1] & 0x0f
	v := (binary.BigEndian.Uint32(h[off:off+4]) & 0x7fffffff) % 1000000
	return fmt.Sprintf("%06d", v)
}

// Step is the TOTP time step for t.
func Step(t time.Time) int64 { return t.Unix() / int64(TOTPStep/time.Second) }

// Verify returns the matching step (> last, so a code is single use) or an error. It compares in
// constant time and checks every candidate step.
func Verify(seed []byte, code string, now time.Time, last int64) (int64, error) {
	code = strings.TrimSpace(code)
	if len(code) != TOTPDigits {
		return 0, errors.New("bad code")
	}
	cur := Step(now)
	var found int64 = -1
	for s := cur - TOTPSkew; s <= cur+TOTPSkew; s++ {
		if subtle.ConstantTimeCompare([]byte(Code(seed, s)), []byte(code)) == 1 && s > last && found < 0 {
			found = s
		}
	}
	if found < 0 {
		return 0, errors.New("bad code")
	}
	return found, nil
}

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// LoadSeed reads the seed file: base32, owned by this uid, mode 0600. Anything else is refused, so a
// seed others can read is never trusted.
func LoadSeed(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("no TOTP seed (%v): enroll with `ccsbx-policy totp enroll` as the policy uid", err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm() != 0o600 {
		return nil, fmt.Errorf("%s must be a regular file, mode 0600", path)
	}
	if uid, ok := fileUID(st); ok && uid != os.Getuid() {
		return nil, fmt.Errorf("%s is not owned by this uid", path)
	}
	b := make([]byte, 256)
	n, _ := f.Read(b)
	seed, err := b32.DecodeString(strings.ToUpper(strings.TrimSpace(string(b[:n]))))
	if err != nil || len(seed) < 16 {
		return nil, fmt.Errorf("%s is not a base32 seed of >= 16 bytes", path)
	}
	return seed, nil
}

// Enroll writes a new 20-byte seed (0600, O_EXCL unless force) and returns the otpauth URI to scan.
func Enroll(path, issuer, account string, force bool) (string, error) {
	seed := make([]byte, 20)
	if _, err := rand.Read(seed); err != nil {
		return "", err
	}
	enc := b32.EncodeToString(seed)
	flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if force {
		os.Remove(path)
	}
	f, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		return "", fmt.Errorf("%v (a seed exists: re-enroll with --force, which voids the old phone entry)", err)
	}
	if _, err := f.WriteString(enc + "\n"); err != nil {
		f.Close()
		return "", err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	v := url.Values{"secret": {enc}, "issuer": {issuer}, "algorithm": {"SHA1"}, "digits": {"6"}, "period": {"30"}}
	return "otpauth://totp/" + url.PathEscape(issuer+":"+account) + "?" + v.Encode(), nil
}
