// oauth.go is OAuth custody for shape C (plan docs/mcp-layer-path.md step 6; docs/mcp-endpoint.md
// "OAuth custody"): the token store the endpoint keeps for a vendor-hosted MCP server that uses OAuth,
// and the refresh. It exists so the agent never holds a vendor token and never sees an auth challenge
// (a 401 or WWW-Authenticate reaching Claude Code would start an OAuth flow inside the fence): the
// endpoint (uid ccsbx-mcp) holds the tokens, refreshes them, and when it can't, answers a tool error
// that names the human fix, `ccsbx mcp login NAME`.
//
// The store is one JSON file per server, <dir>/<name>.json, 0600, owned by the endpoint's uid, written
// atomically (temp file, fsync, rename, fsync dir). Login, logout and every refresh hold an exclusive
// flock on <dir>/<name>.lock while they read-modify-write it, and the endpoint holds a per-server mutex
// as well, so two refreshes never race: with rotating refresh tokens a second refresh would present an
// already-used token, which vendors treat as theft and answer by revoking the whole login.
//
// Tokens are never logged, never printed and never sent anywhere but the registered resource's origin
// (access token) and the token endpoint recorded at login (refresh token).

package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// DefaultOAuthDir is where the endpoint keeps OAuth tokens on hp (the unit's StateDirectory, 0700).
const DefaultOAuthDir = "/var/lib/ccsbx-mcp/oauth"

// maxStore bounds a token store file and any OAuth response body read.
const maxStore = 1 << 20

// TokenStore is one server's login: what the endpoint needs to use and refresh its tokens.
type TokenStore struct {
	V      int    `json:"v"`
	Server string `json:"server"`
	// Resource is the registry URL this login was made for. A registry entry that now points
	// elsewhere gets no token (the token would go to a host it wasn't issued for).
	Resource string `json:"resource"`
	// Audience is the RFC 8707 resource indicator sent at login and refresh (the protected resource
	// metadata's "resource", same origin as Resource).
	Audience           string `json:"audience"`
	Issuer             string `json:"issuer"`
	TokenEndpoint      string `json:"token_endpoint"`
	RevocationEndpoint string `json:"revocation_endpoint,omitempty"`
	ClientID           string `json:"client_id"`
	ClientSecret       string `json:"client_secret,omitempty"`
	// TokenAuth is how the client authenticates at the token endpoint: none, client_secret_post or
	// client_secret_basic.
	TokenAuth    string `json:"token_auth"`
	Scope        string `json:"scope,omitempty"`
	AccessToken  string `json:"access_token"`
	ExpiresAt    int64  `json:"expires_at,omitempty"` // unix seconds; 0 = the vendor didn't say
	RefreshToken string `json:"refresh_token,omitempty"`
	LoggedInAt   string `json:"logged_in_at"`
	RefreshedAt  string `json:"refreshed_at,omitempty"`
}

// ErrNoLogin: the server has no token store file.
var ErrNoLogin = errors.New("not logged in")

// tokenOK: a token goes into a header as is, so it must be one printable ASCII word, at most 8 KiB.
func tokenOK(t string) bool {
	if t == "" || len(t) > 8192 {
		return false
	}
	for i := 0; i < len(t); i++ {
		if t[i] < 0x21 || t[i] > 0x7e {
			return false
		}
	}
	return true
}

func httpsURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.Fragment == ""
}

func (s *TokenStore) validate(name string) error {
	switch {
	case s.V != 1:
		return fmt.Errorf("store version %d, want 1", s.V)
	case s.Server != name:
		return errors.New("store names another server")
	case !httpsURL(s.Resource) || !httpsURL(s.Audience) || !httpsURL(s.Issuer) || !httpsURL(s.TokenEndpoint):
		return errors.New("store has a URL that is not https")
	case s.RevocationEndpoint != "" && !httpsURL(s.RevocationEndpoint):
		return errors.New("store has a revocation endpoint that is not https")
	case s.ClientID == "":
		return errors.New("store has no client_id")
	case !tokenOK(s.AccessToken):
		return errors.New("store has no usable access token")
	case s.RefreshToken != "" && !tokenOK(s.RefreshToken):
		return errors.New("store has an unusable refresh token")
	}
	switch s.TokenAuth {
	case "none":
	case "client_secret_post", "client_secret_basic":
		if s.ClientSecret == "" {
			return errors.New("store says " + s.TokenAuth + " but has no client secret")
		}
	default:
		return errors.New("store has an unknown token_auth")
	}
	return nil
}

// storePath is <dir>/<name>.json; name is a ValidName (no "/", no "..").
func storePath(dir, name string) string { return filepath.Join(dir, name+".json") }

// CheckOAuthDir refuses a token directory that isn't a real directory owned by uid with no group or
// other access.
func CheckOAuthDir(dir string, uid int) error {
	st, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	if st.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s is mode %o; the token directory must be 0700", dir, st.Mode().Perm())
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok && int(sys.Uid) != uid {
		return fmt.Errorf("%s is owned by uid %d, not %d (run as the endpoint's user: sudo -u ccsbx-mcp ...)", dir, sys.Uid, uid)
	}
	return nil
}

// ReadStore reads one server's login. The file must be a regular file, 0600, owned by uid. Errors
// name the path and what is wrong, never the content.
func ReadStore(dir, name string, uid int) (*TokenStore, error) {
	if !ValidName(name) {
		return nil, ErrNoLogin
	}
	p := storePath(dir, name)
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNoLogin
		}
		return nil, fmt.Errorf("cannot open %s: %v", p, errors.Unwrap(err))
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("cannot stat %s", p)
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", p)
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s is mode %o; a token store must be 0600", p, st.Mode().Perm())
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok && int(sys.Uid) != uid {
		return nil, fmt.Errorf("%s is owned by uid %d, the endpoint runs as %d", p, sys.Uid, uid)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxStore+1))
	if err != nil || len(b) > maxStore {
		return nil, fmt.Errorf("cannot read %s (or larger than %d bytes)", p, maxStore)
	}
	var s TokenStore
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("%s is not a token store (bad JSON or unknown field)", p) // fixed: decode errors can quote content
	}
	if err := s.validate(name); err != nil {
		return nil, fmt.Errorf("%s: %v", p, err)
	}
	return &s, nil
}

// WriteStore writes s atomically, 0600: a crash leaves the old file or the new one, never half of
// either (losing a rotated refresh token means a new login).
func WriteStore(dir string, s *TokenStore) error {
	if err := s.validate(s.Server); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+s.Server+".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(b, '\n')); err != nil {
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
	if err := os.Rename(tmp.Name(), storePath(dir, s.Server)); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}

// lockStore takes the exclusive cross-process lock for one server's store (login, logout, refresh).
func lockStore(dir, name string) (func(), error) {
	f, err := os.OpenFile(filepath.Join(dir, name+".lock"), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return func() { syscall.Flock(int(f.Fd()), syscall.LOCK_UN); f.Close() }, nil
}

// OAuthError is why the endpoint has no token to send. Code is a fixed word (it reaches the agent
// and the log); Login says whether a new login is the fix (false: a transient failure, try again).
type OAuthError struct {
	Code   string
	Login  bool
	Detail string // for the log only: paths, modes, HTTP status; never a token
}

func (e *OAuthError) Error() string { return e.Code + ": " + e.Detail }

// LoginHint is the text the agent gets in place of an auth challenge: what failed, the human fix,
// and that it is not the agent's to do.
func LoginHint(server string, e *OAuthError) string {
	fix := "run `sudo -u ccsbx-mcp ccsbx mcp login " + server + "` on hp (Owner: tomas)"
	if !e.Login {
		return "MCP server " + server + ": the endpoint could not refresh its login (" + e.Code + "). Try again shortly; if it keeps failing, the fix is a human step: " + fix + ". Tell the user; do not try to log in yourself."
	}
	return "MCP server " + server + " needs a login (" + e.Code + "). The fix is a human step: " + fix + ". Tell the user; do not try to log in yourself."
}

// Custody hands the endpoint a usable access token for an OAuth server, refreshing it when needed.
type Custody struct {
	Dir string
	UID int
	// Client talks to token endpoints; nil = OAuthClient(Timeout).
	Client *http.Client
	// Before: refresh when the access token expires within this (default 60s).
	Before time.Duration
	// Timeout bounds one refresh (default 15s). A refresh is not cut when the caller goes away: its
	// answer may carry a rotated refresh token that must be kept.
	Timeout time.Duration
	Now     func() time.Time
	Logf    func(string, ...any)

	mu    sync.Mutex
	locks map[string]*sync.Mutex
	// unsaved holds a refreshed login whose store write failed: the vendor has rotated the refresh
	// token, so the copy on disk is spent. It is used (and its write retried) until saved or until a
	// new login replaces the file. Guarded by the server's lock.
	unsaved map[string]*TokenStore
}

func (c *Custody) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Custody) serverLock(name string) *sync.Mutex {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.locks == nil {
		c.locks = map[string]*sync.Mutex{}
	}
	m, ok := c.locks[name]
	if !ok {
		m = &sync.Mutex{}
		c.locks[name] = m
	}
	return m
}

func (c *Custody) usable(s *TokenStore, rejected string) bool {
	if s.AccessToken == rejected {
		return false
	}
	if s.ExpiresAt == 0 {
		return true
	}
	before := c.Before
	if before <= 0 {
		before = 60 * time.Second
	}
	return c.now().Add(before).Before(time.Unix(s.ExpiresAt, 0))
}

// Token returns the access token to send to srv. rejected is a token the vendor just answered 401
// to ("" if none): it is refreshed even if it looks unexpired. Any failure is an *OAuthError.
func (c *Custody) Token(srv *Server, rejected string) (string, error) {
	m := c.serverLock(srv.Name)
	m.Lock()
	defer m.Unlock()
	s, err := c.read(srv)
	if err != nil {
		return "", err
	}
	if c.usable(s, rejected) {
		return s.AccessToken, nil
	}
	unlock, err := lockStore(c.Dir, srv.Name)
	if err != nil {
		return "", &OAuthError{Code: "store_unusable", Login: true, Detail: "cannot lock the token store: " + err.Error()}
	}
	defer unlock()
	// a login (or another endpoint process) may have replaced it while we waited for the lock
	if s, err = c.read(srv); err != nil {
		return "", err
	}
	if c.usable(s, rejected) {
		return s.AccessToken, nil
	}
	if s.RefreshToken == "" {
		return "", &OAuthError{Code: "no_refresh_token", Login: true, Detail: "the access token expired or was refused and the vendor gave no refresh token"}
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	client := c.Client
	if client == nil {
		client = OAuthClient(timeout)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	tr, err := tokenRequest(ctx, client, s, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {s.RefreshToken}})
	if err != nil {
		var oe *OAuthError
		if errors.As(err, &oe) {
			return "", oe
		}
		return "", &OAuthError{Code: "refresh_failed", Detail: err.Error()}
	}
	s.AccessToken = tr.AccessToken
	s.ExpiresAt = tr.expiresAt(c.now())
	if tr.RefreshToken != "" {
		s.RefreshToken = tr.RefreshToken
	}
	if tr.Scope != "" {
		s.Scope = tr.Scope
	}
	s.RefreshedAt = c.now().UTC().Format(time.RFC3339)
	if err := WriteStore(c.Dir, s); err != nil {
		// the vendor may have rotated the refresh token: keep it in memory and retry the write on the
		// next request; only a restart before then loses it
		c.setUnsaved(srv.Name, s)
		if c.Logf != nil {
			c.Logf("mcp: oauth %s: REFRESHED BUT NOT SAVED (%v): kept in memory, write retried per request; a restart before it is saved means `ccsbx mcp login %s`", srv.Name, err, srv.Name)
		}
	}
	if c.Logf != nil {
		c.Logf("mcp: oauth %s: token refreshed (expires_in %ds, refresh token rotated: %t)", srv.Name, tr.ExpiresIn, tr.RefreshToken != "")
	}
	return s.AccessToken, nil
}

// read returns the server's login: the unsaved refreshed copy while it is newer than the file
// (whose write is retried here), else the file. Call with the server's lock held.
func (c *Custody) read(srv *Server) (*TokenStore, error) {
	s, err := c.readDisk(srv)
	c.mu.Lock()
	u := c.unsaved[srv.Name]
	c.mu.Unlock()
	if u == nil {
		return s, err
	}
	var oe *OAuthError
	if (s != nil && s.LoggedInAt != u.LoggedInAt) || (errors.As(err, &oe) && oe.Code == "no_login") {
		// a new login replaced the file, or a logout deleted it: the file's state wins
		c.setUnsaved(srv.Name, nil)
		return s, err
	}
	if u.Resource != srv.URL {
		return nil, &OAuthError{Code: "login_for_other_url", Login: true, Detail: "the login was made for another URL than the registry's"}
	}
	if werr := WriteStore(c.Dir, u); werr == nil {
		c.setUnsaved(srv.Name, nil)
	}
	cp := *u
	return &cp, nil
}

func (c *Custody) setUnsaved(name string, s *TokenStore) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if s == nil {
		delete(c.unsaved, name)
		return
	}
	if c.unsaved == nil {
		c.unsaved = map[string]*TokenStore{}
	}
	cp := *s
	c.unsaved[name] = &cp
}

func (c *Custody) readDisk(srv *Server) (*TokenStore, error) {
	s, err := ReadStore(c.Dir, srv.Name, c.UID)
	if errors.Is(err, ErrNoLogin) {
		return nil, &OAuthError{Code: "no_login", Login: true, Detail: "no token store for this server"}
	}
	if err != nil {
		return nil, &OAuthError{Code: "store_unusable", Login: true, Detail: err.Error()}
	}
	if s.Resource != srv.URL {
		return nil, &OAuthError{Code: "login_for_other_url", Login: true, Detail: "the login was made for another URL than the registry's"}
	}
	return s, nil
}

// OAuthClient is the HTTP client for discovery, registration and token calls: no proxy from the
// environment, a timeout, and no redirect except GET to https (a 307 would re-send a POST body that
// carries a code, a secret or a refresh token to wherever the vendor points).
func OAuthClient(timeout time.Duration) *http.Client {
	tr := DefaultTransport()
	tr.ResponseHeaderTimeout = timeout
	return &http.Client{Transport: tr, Timeout: timeout, CheckRedirect: oauthRedirect}
}

func oauthRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 || via[0].Method != http.MethodGet || req.URL.Scheme != "https" {
		return http.ErrUseLastResponse
	}
	return nil
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	Scope        string `json:"scope"`
}

func (t *tokenResponse) expiresAt(now time.Time) int64 {
	if t.ExpiresIn <= 0 {
		return 0
	}
	if t.ExpiresIn > 366*24*3600 { // a vendor's huge number must not wrap into "always expired"
		t.ExpiresIn = 366 * 24 * 3600
	}
	return now.Unix() + t.ExpiresIn
}

var oauthCodeRe = regexp.MustCompile(`^[a-z_]{1,64}$`)

// loginCodes are token endpoint errors that a new login fixes (RFC 6749 §5.2).
var loginCodes = map[string]bool{"invalid_grant": true, "invalid_client": true, "unauthorized_client": true, "invalid_scope": true}

// tokenRequest POSTs form to s's token endpoint with the client's authentication and the resource
// indicator, and parses a token answer. A refusal is an *OAuthError whose Code is the vendor's error
// word (or "token_endpoint_http_<status>"), never its free text.
func tokenRequest(ctx context.Context, client *http.Client, s *TokenStore, form url.Values) (*tokenResponse, error) {
	if s.Audience != "" {
		form.Set("resource", s.Audience)
	}
	addClientAuth(form, s)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if s.TokenAuth == "client_secret_basic" {
		req.SetBasicAuth(url.QueryEscape(s.ClientID), url.QueryEscape(s.ClientSecret))
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("token endpoint: %v", trimErr(err))
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, maxStore))
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		json.Unmarshal(b, &e)
		if oauthCodeRe.MatchString(e.Error) {
			return nil, &OAuthError{Code: "refresh_refused_" + e.Error, Login: loginCodes[e.Error], Detail: "token endpoint answered " + strconv.Itoa(resp.StatusCode) + " " + e.Error}
		}
		return nil, &OAuthError{Code: "token_endpoint_http_" + strconv.Itoa(resp.StatusCode), Login: resp.StatusCode == 400 || resp.StatusCode == 401, Detail: "token endpoint answered " + strconv.Itoa(resp.StatusCode)}
	}
	var t tokenResponse
	if err := json.Unmarshal(b, &t); err != nil {
		return nil, &OAuthError{Code: "token_answer_unreadable", Detail: "the token endpoint's answer is not JSON"}
	}
	if !strings.EqualFold(t.TokenType, "bearer") || !tokenOK(t.AccessToken) || (t.RefreshToken != "" && !tokenOK(t.RefreshToken)) {
		return nil, &OAuthError{Code: "token_answer_unusable", Detail: "the token endpoint's answer has no bearer token this endpoint can send"}
	}
	return &t, nil
}

func addClientAuth(form url.Values, s *TokenStore) {
	switch s.TokenAuth {
	case "client_secret_post":
		form.Set("client_id", s.ClientID)
		form.Set("client_secret", s.ClientSecret)
	case "client_secret_basic":
	default:
		form.Set("client_id", s.ClientID)
	}
}

// trimErr keeps an HTTP client error short and free of the request URL's query (url.Error quotes it).
func trimErr(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	return trunc(err.Error(), 200)
}
