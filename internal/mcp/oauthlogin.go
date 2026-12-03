// oauthlogin.go is `ccsbx mcp login NAME` and `ccsbx mcp logout NAME` (plan step 6): the one-time
// browser login that fills the endpoint's token store, and its undo. It exists because the endpoint
// must hold a vendor's OAuth tokens without the agent ever taking part, so a human logs in once, out
// of band, and the endpoint refreshes from then on.
//
// The login follows the MCP authorization spec (2025-06-18):
//  1. Discovery: an unauthenticated initialize to the server's URL; its 401's WWW-Authenticate names
//     the protected resource metadata (RFC 9728), else the well-known URL under the server's origin.
//     The metadata names the authorization server, whose own metadata (RFC 8414, then OpenID) gives
//     the endpoints. A server with no resource metadata (MCP 2025-03-26) is its own authorization
//     server. Every URL must be https; the metadata's resource must share the server's origin and the
//     authorization server's issuer must equal the URL it was found under.
//  2. Client: dynamic client registration (RFC 7591) when the vendor offers it, else --client-id
//     (and --client-secret-file) from the vendor's console.
//  3. Authorization code with PKCE S256, a random state, and the resource indicator (RFC 8707). The
//     redirect goes to a loopback URI (default http://localhost:8096/callback): the command listens
//     there and also reads the redirected address pasted from the browser, whichever comes first, so
//     the browser can be on another machine (decision O1 in docs/mcp-endpoint.md).
//  4. Code exchange, then the store is written (0600, the endpoint's uid) under the store's lock.
//
// It must run as the endpoint's user (sudo -u ccsbx-mcp), because the store is that user's 0700
// directory. It prints the authorization URL and the outcome, never a code, a secret or a token.

package mcp

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/landovsky/cc-sandbox/internal/model"
)

// DefaultRedirect is the login's redirect URI: loopback, so no inbound route and no DNS name is
// registered with any vendor.
const DefaultRedirect = "http://localhost:8096/callback"

// LoginConfig is what `ccsbx mcp login` needs; tests fill it directly.
type LoginConfig struct {
	Name     string
	Registry string
	Dir      string // token store directory
	UID      int    // the store's owner: this process's uid, which must be the endpoint's (sudo -u ccsbx-mcp)
	Redirect string
	// Listen: serve the redirect URI's port on 127.0.0.1 (off: paste only).
	Listen           bool
	ClientID         string
	ClientSecretFile string
	Scope            string
	Wait             time.Duration // how long to wait for the browser
	HTTP             *http.Client
	In               io.Reader // the pasted redirect address
	Out              io.Writer
	Now              func() time.Time
}

type resourceMeta struct {
	Resource             string   `json:"resource"`
	AuthorizationServers []string `json:"authorization_servers"`
	ScopesSupported      []string `json:"scopes_supported"`
}

type asMeta struct {
	Issuer                            string   `json:"issuer"`
	AuthorizationEndpoint             string   `json:"authorization_endpoint"`
	TokenEndpoint                     string   `json:"token_endpoint"`
	RegistrationEndpoint              string   `json:"registration_endpoint"`
	RevocationEndpoint                string   `json:"revocation_endpoint"`
	CodeChallengeMethodsSupported     []string `json:"code_challenge_methods_supported"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported"`
	IssParameterSupported             bool     `json:"authorization_response_iss_parameter_supported"`
}

func getJSON(ctx context.Context, c *http.Client, u string, v any) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return 0, errors.New(trimErr(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, fmt.Errorf("%s answered %d", u, resp.StatusCode)
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, maxStore))
	if err := json.Unmarshal(b, v); err != nil {
		return resp.StatusCode, fmt.Errorf("%s: not JSON metadata", u)
	}
	return resp.StatusCode, nil
}

// challengeParam reads one parameter of a Bearer challenge (resource_metadata, scope).
func challengeParam(h []string, name string) string {
	for _, v := range h {
		i := strings.Index(v, name+"=")
		if i < 0 {
			continue
		}
		rest := v[i+len(name)+1:]
		if strings.HasPrefix(rest, `"`) {
			if j := strings.Index(rest[1:], `"`); j >= 0 {
				return rest[1 : j+1]
			}
			continue
		}
		if j := strings.IndexAny(rest, ", "); j >= 0 {
			rest = rest[:j]
		}
		return rest
	}
	return ""
}

func origin(u *url.URL) string { return u.Scheme + "://" + u.Host }

// wellKnown is <origin>/.well-known/<kind><path> (RFC 8414 §3.1 path insertion).
func wellKnown(u *url.URL, kind string) string {
	return origin(u) + "/.well-known/" + kind + strings.TrimSuffix(u.EscapedPath(), "/")
}

// discover finds the resource metadata and the authorization server's metadata for server URL su.
func discover(ctx context.Context, c *http.Client, su string, out io.Writer) (*resourceMeta, *asMeta, string, error) {
	srvURL, _ := url.Parse(su)
	// 1. the unauthenticated request's challenge
	probe := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"ccsbx-mcp-login","version":"1"}}}`
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, su, strings.NewReader(probe))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	var prmURL, chScope string
	if resp, err := c.Do(req); err == nil {
		io.Copy(io.Discard, io.LimitReader(resp.Body, maxStore))
		resp.Body.Close()
		if resp.StatusCode == http.StatusUnauthorized {
			prmURL = challengeParam(resp.Header.Values("WWW-Authenticate"), "resource_metadata")
			chScope = challengeParam(resp.Header.Values("WWW-Authenticate"), "scope")
		} else if resp.StatusCode/100 == 2 {
			fmt.Fprintf(out, "note: %s answered %d without a token; logging in anyway\n", su, resp.StatusCode)
		}
	} else {
		return nil, nil, "", fmt.Errorf("cannot reach %s: %s", su, trimErr(err))
	}
	var prm resourceMeta
	found := false
	cands := []string{}
	if prmURL != "" {
		if !httpsURL(prmURL) {
			return nil, nil, "", fmt.Errorf("the server's resource_metadata %q is not https", prmURL)
		}
		cands = append(cands, prmURL)
	} else {
		cands = append(cands, wellKnown(srvURL, "oauth-protected-resource"), origin(srvURL)+"/.well-known/oauth-protected-resource")
	}
	for _, u := range slices.Compact(cands) {
		if _, err := getJSON(ctx, c, u, &prm); err == nil {
			found = true
			break
		}
	}
	if found {
		ru, err := url.Parse(prm.Resource)
		if prm.Resource == "" || err != nil || !httpsURL(prm.Resource) || origin(ru) != origin(srvURL) {
			return nil, nil, "", fmt.Errorf("the resource metadata names resource %q, not on %s", prm.Resource, origin(srvURL))
		}
		if len(prm.AuthorizationServers) == 0 {
			return nil, nil, "", errors.New("the resource metadata names no authorization server")
		}
	} else {
		// MCP 2025-03-26: no resource metadata, the server's origin is the authorization server
		fmt.Fprintf(out, "note: no protected resource metadata; trying %s as the authorization server\n", origin(srvURL))
		prm = resourceMeta{Resource: su, AuthorizationServers: []string{origin(srvURL)}}
	}
	if chScope == "" && len(prm.ScopesSupported) > 0 {
		chScope = strings.Join(prm.ScopesSupported, " ")
	}
	issuer := prm.AuthorizationServers[0]
	if !httpsURL(issuer) {
		return nil, nil, "", fmt.Errorf("authorization server %q is not https", issuer)
	}
	iu, _ := url.Parse(issuer)
	var as asMeta
	var lastErr error
	for _, u := range slices.Compact([]string{wellKnown(iu, "oauth-authorization-server"), wellKnown(iu, "openid-configuration"),
		strings.TrimSuffix(issuer, "/") + "/.well-known/openid-configuration"}) {
		as = asMeta{}
		if _, lastErr = getJSON(ctx, c, u, &as); lastErr == nil {
			break
		}
	}
	if lastErr != nil {
		return nil, nil, "", fmt.Errorf("no authorization server metadata for %s: %v", issuer, lastErr)
	}
	if strings.TrimSuffix(as.Issuer, "/") != strings.TrimSuffix(issuer, "/") {
		return nil, nil, "", fmt.Errorf("authorization server metadata names issuer %q, found under %q (RFC 8414 §3.3)", as.Issuer, issuer)
	}
	for _, e := range []string{as.AuthorizationEndpoint, as.TokenEndpoint} {
		if !httpsURL(e) {
			return nil, nil, "", fmt.Errorf("authorization server endpoint %q is not https", e)
		}
	}
	for _, e := range []string{as.RegistrationEndpoint, as.RevocationEndpoint} {
		if e != "" && !httpsURL(e) {
			return nil, nil, "", fmt.Errorf("authorization server endpoint %q is not https", e)
		}
	}
	if len(as.CodeChallengeMethodsSupported) > 0 && !slices.Contains(as.CodeChallengeMethodsSupported, "S256") {
		return nil, nil, "", errors.New("the authorization server does not support PKCE S256; refusing to log in without it")
	}
	return &prm, &as, chScope, nil
}

func randomB64(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// register does dynamic client registration and returns the client's id, secret and auth method.
func register(ctx context.Context, c *http.Client, as *asMeta, redirect string) (id, secret, auth string, err error) {
	body, _ := json.Marshal(map[string]any{
		"client_name": "ccsbx MCP endpoint (hp)", "redirect_uris": []string{redirect},
		"grant_types": []string{"authorization_code", "refresh_token"}, "response_types": []string{"code"},
		"token_endpoint_auth_method": "none",
	})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, as.RegistrationEndpoint, strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return "", "", "", fmt.Errorf("client registration: %s", trimErr(err))
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, maxStore))
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		json.Unmarshal(b, &e)
		if !oauthCodeRe.MatchString(e.Error) {
			e.Error = "?"
		}
		return "", "", "", fmt.Errorf("client registration refused: %d %s (give --client-id instead)", resp.StatusCode, e.Error)
	}
	var r struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
		AuthMethod   string `json:"token_endpoint_auth_method"`
	}
	if err := json.Unmarshal(b, &r); err != nil || r.ClientID == "" {
		return "", "", "", errors.New("client registration answered no client_id")
	}
	auth = r.AuthMethod
	if auth == "" {
		auth = "none"
		if r.ClientSecret != "" {
			auth = "client_secret_basic"
		}
	}
	if auth != "none" && auth != "client_secret_post" && auth != "client_secret_basic" {
		return "", "", "", fmt.Errorf("client registration chose token auth %q, which this endpoint doesn't do", trunc(auth, 40))
	}
	if auth != "none" && r.ClientSecret == "" {
		return "", "", "", errors.New("client registration chose a secret auth method but gave no secret")
	}
	return r.ClientID, r.ClientSecret, auth, nil
}

// checkRedirect accepts an http loopback redirect URI with an explicit port.
func checkRedirect(r string) (*url.URL, error) {
	u, err := url.Parse(r)
	if err != nil || u.Scheme != "http" || u.Port() == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return nil, fmt.Errorf("--redirect-uri %q must be http://localhost:PORT/PATH (or 127.0.0.1)", r)
	}
	if h := u.Hostname(); h != "localhost" && !(net.ParseIP(h) != nil && net.ParseIP(h).IsLoopback()) {
		return nil, fmt.Errorf("--redirect-uri %q must be on loopback", r)
	}
	return u, nil
}

// callbackResult is the code from one redirect, or why it was refused.
type callbackResult struct {
	code string
	err  error
}

// parseRedirect reads a redirected address (full URL, or its query) against the login's state.
func parseRedirect(s, state, issuer string, issRequired bool) (code string, retry bool, err error) {
	s = strings.TrimSpace(s)
	if i := strings.Index(s, "?"); i >= 0 {
		s = s[i+1:]
	}
	q, perr := url.ParseQuery(s)
	if perr != nil {
		return "", true, errors.New("that is not the redirected address")
	}
	if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(state)) != 1 {
		return "", true, errors.New("state does not match this login (an old or foreign redirect)")
	}
	if e := q.Get("error"); e != "" {
		if !oauthCodeRe.MatchString(e) {
			e = "?"
		}
		return "", false, fmt.Errorf("the authorization server refused the login: %s", e)
	}
	if iss := q.Get("iss"); iss != "" || issRequired {
		if strings.TrimSuffix(iss, "/") != strings.TrimSuffix(issuer, "/") {
			return "", false, errors.New("the redirect's iss is not the authorization server this login started with (mix-up, RFC 9207)")
		}
	}
	code = q.Get("code")
	if code == "" {
		return "", true, errors.New("the redirected address has no code")
	}
	return code, false, nil
}

// Login runs one login and writes the store.
func Login(ctx context.Context, c LoginConfig) error {
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	srv, err := Registry{Dir: c.Registry}.Get(c.Name)
	if err != nil {
		return fmt.Errorf("server %s: %v", c.Name, err)
	}
	if !srv.OAuth {
		return fmt.Errorf("server %s is not an oauth server (ccsbx mcp add %s --url URL --oauth --force)", c.Name, c.Name)
	}
	if c.Redirect == "" {
		c.Redirect = DefaultRedirect
	}
	ru, err := checkRedirect(c.Redirect)
	if err != nil {
		return err
	}
	if err := os.Mkdir(c.Dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return fmt.Errorf("token directory: %v (run as the endpoint's user: sudo -u ccsbx-mcp)", err)
	}
	if err := CheckOAuthDir(c.Dir, c.UID); err != nil {
		return err
	}
	hc := c.HTTP
	if hc == nil {
		hc = OAuthClient(30 * time.Second)
	}
	prm, as, scope, err := discover(ctx, hc, srv.URL, c.Out)
	if err != nil {
		return err
	}
	if c.Scope != "" {
		scope = c.Scope
	}
	st := &TokenStore{V: 1, Server: c.Name, Resource: srv.URL, Audience: prm.Resource, Issuer: as.Issuer,
		TokenEndpoint: as.TokenEndpoint, RevocationEndpoint: as.RevocationEndpoint}
	switch {
	case c.ClientID != "":
		st.ClientID, st.TokenAuth = c.ClientID, "none"
		if c.ClientSecretFile != "" {
			sec, err := model.ReadCredential(c.ClientSecretFile, c.UID)
			if err != nil {
				return fmt.Errorf("--client-secret-file: %v", err)
			}
			st.ClientSecret, st.TokenAuth = sec, "client_secret_basic"
			if len(as.TokenEndpointAuthMethodsSupported) > 0 && !slices.Contains(as.TokenEndpointAuthMethodsSupported, "client_secret_basic") &&
				slices.Contains(as.TokenEndpointAuthMethodsSupported, "client_secret_post") {
				st.TokenAuth = "client_secret_post"
			}
		}
	case as.RegistrationEndpoint != "":
		if st.ClientID, st.ClientSecret, st.TokenAuth, err = register(ctx, hc, as, c.Redirect); err != nil {
			return err
		}
	default:
		return fmt.Errorf("%s offers no dynamic client registration: register a client in the vendor's console with redirect URI %s, then give --client-id (and --client-secret-file)", as.Issuer, c.Redirect)
	}

	verifier, state := randomB64(32), randomB64(32)
	sum := sha256.Sum256([]byte(verifier))
	au, _ := url.Parse(as.AuthorizationEndpoint)
	q := au.Query()
	q.Set("response_type", "code")
	q.Set("client_id", st.ClientID)
	q.Set("redirect_uri", c.Redirect)
	q.Set("code_challenge", base64.RawURLEncoding.EncodeToString(sum[:]))
	q.Set("code_challenge_method", "S256")
	q.Set("state", state)
	q.Set("resource", prm.Resource)
	if scope != "" {
		q.Set("scope", scope)
	}
	au.RawQuery = q.Encode()

	got := make(chan callbackResult, 4)
	if c.Listen {
		ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", ru.Port()))
		if err != nil {
			fmt.Fprintf(c.Out, "note: cannot listen on 127.0.0.1:%s (%v); paste the address instead\n", ru.Port(), err)
		} else {
			hs := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != ru.Path {
					http.NotFound(w, r)
					return
				}
				code, retry, err := parseRedirect(r.URL.RawQuery, state, as.Issuer, as.IssParameterSupported)
				if err != nil && retry {
					http.Error(w, "not this login's redirect", http.StatusBadRequest)
					return
				}
				if err != nil {
					io.WriteString(w, "Login failed; see the terminal.\n")
				} else {
					io.WriteString(w, "Logged in. You can close this tab.\n")
				}
				got <- callbackResult{code, err}
			})}
			go hs.Serve(ln)
			defer hs.Close()
		}
	}
	fmt.Fprintf(c.Out, "Log in to %s (%s) in a browser; your laptop is fine:\n\n  %s\n\n", c.Name, as.Issuer, au.String())
	fmt.Fprintf(c.Out, "The browser then goes to %s?code=... That page loads only if port %s is forwarded\n", c.Redirect, ru.Port())
	fmt.Fprintf(c.Out, "(ssh -L %s:127.0.0.1:%s hp-ubuntu); if it doesn't, copy the whole address from the\n", ru.Port(), ru.Port())
	fmt.Fprintf(c.Out, "address bar, paste it here and press Enter.\n")
	if c.In != nil {
		go func() {
			sc := bufio.NewScanner(c.In)
			sc.Buffer(make([]byte, 64<<10), 64<<10)
			for sc.Scan() {
				if strings.TrimSpace(sc.Text()) == "" {
					continue
				}
				code, retry, err := parseRedirect(sc.Text(), state, as.Issuer, as.IssParameterSupported)
				if err != nil && retry {
					fmt.Fprintf(c.Out, "%v; paste the address again\n", err)
					continue
				}
				got <- callbackResult{code, err}
				return
			}
		}()
	}
	wait := c.Wait
	if wait <= 0 {
		wait = 10 * time.Minute
	}
	var res callbackResult
	select {
	case res = <-got:
	case <-time.After(wait):
		return fmt.Errorf("no login within %s", wait)
	case <-ctx.Done():
		return ctx.Err()
	}
	if res.err != nil {
		return res.err
	}
	tr, err := tokenRequest(ctx, hc, st, url.Values{"grant_type": {"authorization_code"}, "code": {res.code},
		"redirect_uri": {c.Redirect}, "code_verifier": {verifier}})
	if err != nil {
		var oe *OAuthError
		if errors.As(err, &oe) {
			return fmt.Errorf("code exchange refused: %s", strings.TrimPrefix(oe.Code, "refresh_refused_"))
		}
		return err
	}
	st.AccessToken, st.RefreshToken, st.Scope = tr.AccessToken, tr.RefreshToken, tr.Scope
	if st.Scope == "" {
		st.Scope = scope
	}
	st.ExpiresAt = tr.expiresAt(now())
	st.LoggedInAt = now().UTC().Format(time.RFC3339)
	unlock, err := lockStore(c.Dir, c.Name)
	if err != nil {
		return err
	}
	defer unlock()
	if err := WriteStore(c.Dir, st); err != nil {
		return err
	}
	exp := "no expiry given"
	if tr.ExpiresIn > 0 {
		exp = "access token for " + (time.Duration(tr.ExpiresIn) * time.Second).String()
	}
	fmt.Fprintf(c.Out, "logged in: %s (%s; refresh token: %t; client %s). The endpoint uses it from the next call.\n",
		c.Name, exp, tr.RefreshToken != "", map[bool]string{true: "registered now", false: "from --client-id"}[c.ClientID == ""])
	if tr.RefreshToken == "" {
		fmt.Fprintf(c.Out, "WARNING: no refresh token: once the access token expires, %s needs this login again\n", c.Name)
	}
	return nil
}

// Logout revokes the login at the vendor (RFC 7009, when it offers it and revoke is set) and deletes
// the store. The store is deleted even if the vendor can't be reached; the outcome is reported.
func Logout(ctx context.Context, dir, name string, uid int, revoke bool, hc *http.Client, out io.Writer) error {
	if !ValidName(name) {
		return fmt.Errorf("%q is not a server name", name)
	}
	if err := CheckOAuthDir(dir, uid); err != nil {
		return err
	}
	unlock, err := lockStore(dir, name)
	if err != nil {
		return err
	}
	defer unlock()
	st, err := ReadStore(dir, name, uid)
	if errors.Is(err, ErrNoLogin) {
		fmt.Fprintf(out, "%s: not logged in\n", name)
		return nil
	}
	if err == nil && revoke {
		if hc == nil {
			hc = OAuthClient(15 * time.Second)
		}
		if st.RevocationEndpoint == "" {
			fmt.Fprintf(out, "%s: the vendor offers no revocation endpoint; revoke the grant in its web console too\n", name)
		} else {
			for _, t := range []struct{ tok, hint string }{{st.RefreshToken, "refresh_token"}, {st.AccessToken, "access_token"}} {
				if t.tok == "" {
					continue
				}
				fmt.Fprintf(out, "%s: revoke %s: %s\n", name, t.hint, revokeOne(ctx, hc, st, t.tok, t.hint))
			}
		}
	} else if err != nil {
		fmt.Fprintf(out, "%s: store unreadable (%v); deleting it without revoking\n", name, err)
	}
	if err := os.Remove(storePath(dir, name)); err != nil {
		return err
	}
	fmt.Fprintf(out, "%s: logged out (token store deleted); calls now answer \"needs a login\"\n", name)
	return nil
}

func revokeOne(ctx context.Context, hc *http.Client, st *TokenStore, tok, hint string) string {
	form := url.Values{"token": {tok}, "token_type_hint": {hint}}
	addClientAuth(form, st)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, st.RevocationEndpoint, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if st.TokenAuth == "client_secret_basic" {
		req.SetBasicAuth(url.QueryEscape(st.ClientID), url.QueryEscape(st.ClientSecret))
	}
	resp, err := hc.Do(req)
	if err != nil {
		return "failed (" + trimErr(err) + ")"
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		return "ok"
	}
	return "failed (HTTP " + strconv.Itoa(resp.StatusCode) + ")"
}
