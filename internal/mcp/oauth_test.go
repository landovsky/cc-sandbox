// oauth_test.go proves step 6 (shape C, OAuth custody) against a fake vendor that is both an MCP
// server and its OAuth authorization server: a human logs in once, the endpoint holds and refreshes
// the tokens, and the agent never sees a token, a 401 or a WWW-Authenticate challenge (which would
// start an OAuth flow inside the fence). When the login is dead the agent gets a tool error that names
// the human fix.

package mcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/landovsky/cc-sandbox/internal/door"
)

// vendor is a fake OAuth-protected MCP server with rotating refresh tokens and reuse detection
// (a refresh token presented twice revokes the whole login, as real vendors do).
type vendor struct {
	t   *testing.T
	srv *httptest.Server
	hc  *http.Client

	mu         sync.Mutex
	n          int
	access     map[string]bool
	refresh    string // the one live refresh token
	usedRT     map[string]bool
	codes      map[string]url.Values // code -> the authorize request
	expiresIn  int64
	refreshes  int
	mcpCalls   int
	mcpAuth    []string
	registered []map[string]any
	revoked    []string
	noS256     bool
	noDCR      bool
	refuseAll  bool
	onRefresh  func()
	tokenForms []url.Values
}

func newVendor(t *testing.T) *vendor {
	v := &vendor{t: t, access: map[string]bool{}, usedRT: map[string]bool{}, codes: map[string]url.Values{}, expiresIn: 3600}
	mux := http.NewServeMux()
	mux.HandleFunc("/mcp", v.mcp)
	mux.HandleFunc("/.well-known/oauth-protected-resource/mcp", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"resource": v.base() + "/mcp", "authorization_servers": []string{v.base() + "/as"}, "scopes_supported": []string{"tools"}})
	})
	mux.HandleFunc("/.well-known/oauth-authorization-server/as", func(w http.ResponseWriter, r *http.Request) {
		m := map[string]any{"issuer": v.base() + "/as", "authorization_endpoint": v.base() + "/as/authorize",
			"token_endpoint": v.base() + "/as/token", "revocation_endpoint": v.base() + "/as/revoke",
			"code_challenge_methods_supported": []string{"S256"}}
		if v.noS256 {
			m["code_challenge_methods_supported"] = []string{"plain"}
		}
		if !v.noDCR {
			m["registration_endpoint"] = v.base() + "/as/register"
		}
		json.NewEncoder(w).Encode(m)
	})
	mux.HandleFunc("/as/register", func(w http.ResponseWriter, r *http.Request) {
		var m map[string]any
		json.NewDecoder(r.Body).Decode(&m)
		v.mu.Lock()
		v.registered = append(v.registered, m)
		v.mu.Unlock()
		w.WriteHeader(201)
		json.NewEncoder(w).Encode(map[string]any{"client_id": "client-1", "token_endpoint_auth_method": "none"})
	})
	mux.HandleFunc("/as/authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		v.mu.Lock()
		v.n++
		code := fmt.Sprintf("code-%d", v.n)
		v.codes[code] = q
		v.mu.Unlock()
		http.Redirect(w, r, q.Get("redirect_uri")+"?code="+code+"&state="+url.QueryEscape(q.Get("state"))+"&iss="+url.QueryEscape(v.base()+"/as"), http.StatusFound)
	})
	mux.HandleFunc("/as/token", v.token)
	mux.HandleFunc("/as/revoke", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		v.mu.Lock()
		v.revoked = append(v.revoked, r.PostForm.Get("token"))
		delete(v.access, r.PostForm.Get("token"))
		if r.PostForm.Get("token") == v.refresh {
			v.refresh = ""
		}
		v.mu.Unlock()
	})
	v.srv = httptest.NewUnstartedServer(mux)
	v.srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	v.srv.StartTLS()
	t.Cleanup(v.srv.Close)
	v.hc = &http.Client{Transport: v.srv.Client().Transport, Timeout: 5 * time.Second, CheckRedirect: oauthRedirect}
	return v
}

func (v *vendor) base() string { return v.srv.URL }

func (v *vendor) issue() map[string]any {
	v.n++
	at, rt := fmt.Sprintf("at-%d-SECRET", v.n), fmt.Sprintf("rt-%d-SECRET", v.n)
	v.access[at], v.refresh = true, rt
	return map[string]any{"access_token": at, "token_type": "Bearer", "expires_in": v.expiresIn, "refresh_token": rt, "scope": "tools"}
}

func (v *vendor) token(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	f := r.PostForm
	v.mu.Lock()
	defer v.mu.Unlock()
	v.tokenForms = append(v.tokenForms, f)
	w.Header().Set("Content-Type", "application/json")
	bad := func(code string) {
		w.WriteHeader(400)
		io.WriteString(w, `{"error":"`+code+`","error_description":"rt-LEAK-in-description"}`)
	}
	if f.Get("resource") != v.base()+"/mcp" {
		bad("invalid_target")
		return
	}
	switch f.Get("grant_type") {
	case "authorization_code":
		q, ok := v.codes[f.Get("code")]
		delete(v.codes, f.Get("code"))
		sum := sha256.Sum256([]byte(f.Get("code_verifier")))
		if !ok || q.Get("code_challenge_method") != "S256" || base64.RawURLEncoding.EncodeToString(sum[:]) != q.Get("code_challenge") ||
			f.Get("redirect_uri") != q.Get("redirect_uri") || f.Get("client_id") != q.Get("client_id") || q.Get("resource") != v.base()+"/mcp" {
			bad("invalid_grant")
			return
		}
	case "refresh_token":
		v.refreshes++
		if v.onRefresh != nil {
			v.onRefresh()
		}
		rt := f.Get("refresh_token")
		if v.usedRT[rt] { // reuse: theft, revoke everything
			v.refresh, v.access = "", map[string]bool{}
			bad("invalid_grant")
			return
		}
		v.usedRT[rt] = true
		if rt == "" || rt != v.refresh || f.Get("client_id") != "client-1" {
			bad("invalid_grant")
			return
		}
	default:
		bad("unsupported_grant_type")
		return
	}
	json.NewEncoder(w).Encode(v.issue())
}

func (v *vendor) mcp(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	v.mu.Lock()
	tok, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	ok := v.access[tok] && !v.refuseAll
	v.mcpCalls++
	v.mcpAuth = append(v.mcpAuth, r.Header.Get("Authorization"))
	v.mu.Unlock()
	if !ok {
		w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+v.base()+`/.well-known/oauth-protected-resource/mcp", scope="tools"`)
		w.WriteHeader(401)
		io.WriteString(w, `{"error":"invalid_token"}`)
		return
	}
	var m struct{ ID json.RawMessage }
	json.Unmarshal(b, &m)
	w.Header().Set("Content-Type", "application/json")
	io.WriteString(w, `{"jsonrpc":"2.0","id":`+string(m.ID)+`,"result":{"content":[{"type":"text","text":"done"}]}}`)
}

// oauthRig is a registry with the vendor as oauth server "vend", a token dir, and an endpoint.
type oauthRig struct {
	v      *vendor
	reg    string
	dir    string
	log    *syncBuf
	errlog *syncBuf
	dec    *fakeDecider
	ep     *Endpoint
	srv    *httptest.Server
}

func newOAuthRig(t *testing.T, answer func(*DecideRequest) (Decision, error)) *oauthRig {
	t.Helper()
	r := &oauthRig{v: newVendor(t), reg: t.TempDir(), dir: filepath.Join(t.TempDir(), "oauth"), log: &syncBuf{}, errlog: &syncBuf{}, dec: &fakeDecider{answer: answer}}
	if err := WriteServer(r.reg, &Server{Name: "vend", URL: r.v.base() + "/mcp", OAuth: true}, false); err != nil {
		t.Fatal(err)
	}
	logf := func(f string, a ...any) { fmt.Fprintf(r.errlog, f+"\n", a...) }
	r.ep = &Endpoint{Reg: Registry{Dir: r.reg}, Decider: r.dec, Log: &door.Logger{W: []io.Writer{r.log}}, Auth: LocalAuth(nil),
		CheckHost: LoopbackHost, Transport: r.v.srv.Client().Transport, Logf: logf,
		OAuth: &Custody{Dir: r.dir, UID: os.Getuid(), Client: r.v.hc, Logf: logf}}
	r.srv = httptest.NewServer(r.ep)
	t.Cleanup(r.srv.Close)
	return r
}

// login runs `ccsbx mcp login vend` with a scripted browser. paste: the browser's redirected address
// is pasted on stdin; otherwise the browser follows the redirect to the command's own listener.
func (r *oauthRig) login(t *testing.T, paste bool, mutate func(*LoginConfig)) (string, error) {
	t.Helper()
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	pr, pw := io.Pipe()
	out := &syncBuf{}
	c := LoginConfig{Name: "vend", Registry: r.reg, Dir: r.dir, UID: os.Getuid(), Redirect: fmt.Sprintf("http://127.0.0.1:%d/callback", port),
		Listen: !paste, HTTP: r.v.hc, In: pr, Out: out, Wait: 5 * time.Second}
	if mutate != nil {
		mutate(&c)
	}
	done := make(chan error, 1)
	go func() { done <- Login(context.Background(), c) }()
	go func() { // the browser
		authRe := regexp.MustCompile(`https://\S+/as/authorize\?\S+`)
		for i := 0; i < 200; i++ {
			if u := authRe.FindString(out.String()); u != "" {
				resp, err := r.v.hc.Get(u) // the vendor's login page redirects at once
				if err != nil {
					return
				}
				resp.Body.Close()
				loc := resp.Header.Get("Location")
				if paste {
					io.WriteString(pw, "not the address\n"+strings.Replace(loc, "state=", "state=x", 1)+"\n"+loc+"\n")
				} else {
					http.Get(loc)
				}
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	err := <-done
	pw.Close()
	return out.String(), err
}

func (r *oauthRig) post(t *testing.T, body string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest("POST", r.srv.URL+"/mcp/vend", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer agent-made-up")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

func (r *oauthRig) store(t *testing.T) *TokenStore {
	t.Helper()
	s, err := ReadStore(r.dir, "vend", os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// noSecrets fails if any token the vendor issued, or a challenge, reached the agent or the log.
func (r *oauthRig) noSecrets(t *testing.T, resp *http.Response, body string) {
	t.Helper()
	if resp.StatusCode == 401 || resp.Header.Get("WWW-Authenticate") != "" {
		t.Fatalf("an auth challenge reached the agent (Claude Code would start OAuth in the fence): %d %v", resp.StatusCode, resp.Header)
	}
	var hdrs bytes.Buffer
	resp.Header.Write(&hdrs)
	for where, s := range map[string]string{"reply body": body, "reply headers": hdrs.String(), "log": r.log.String(), "stderr": r.errlog.String()} {
		if strings.Contains(s, "SECRET") || strings.Contains(s, "LEAK") || strings.Contains(s, "resource_metadata") {
			t.Fatalf("a token or challenge is in the %s: %s", where, s)
		}
	}
}

func (r *oauthRig) lastDone(t *testing.T) Record {
	t.Helper()
	var last Record
	for _, l := range strings.Split(strings.TrimSpace(r.log.String()), "\n") {
		var rec Record
		json.Unmarshal([]byte(l), &rec)
		if rec.Event == "done" {
			last = rec
		}
	}
	return last
}

func TestLoginOnceThenTheEndpointHoldsTheToken(t *testing.T) {
	for _, paste := range []bool{true, false} {
		name := map[bool]string{true: "browser on the laptop: the redirected address is pasted back", false: "port forwarded: the redirect reaches the command's listener"}[paste]
		t.Run(name, func(t *testing.T) {
			r := newOAuthRig(t, allow)
			out, err := r.login(t, paste, nil)
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			if strings.Contains(out, "SECRET") || strings.Contains(out, "code-") {
				t.Fatalf("login printed a code or token:\n%s", out)
			}
			if paste && !strings.Contains(out, "state does not match") {
				t.Fatalf("a foreign redirect (wrong state) must be refused and the login keep waiting:\n%s", out)
			}
			st, _ := os.Stat(storePath(r.dir, "vend"))
			if st.Mode().Perm() != 0o600 {
				t.Fatalf("store mode %o", st.Mode().Perm())
			}
			if len(r.v.registered) != 1 || r.v.registered[0]["token_endpoint_auth_method"] != "none" {
				t.Fatalf("dynamic client registration: %v", r.v.registered)
			}

			resp, body := r.post(t, callBody)
			if resp.StatusCode != 200 || !strings.Contains(body, `"done"`) {
				t.Fatalf("%d %s", resp.StatusCode, body)
			}
			if got := r.v.mcpAuth[len(r.v.mcpAuth)-1]; got != "Bearer "+r.store(t).AccessToken {
				t.Fatalf("upstream got %q, not the stored token (and never the agent's)", got)
			}
			r.noSecrets(t, resp, body)
		})
	}
}

func TestExpiringTokenIsRefreshedOnceAndTheRotationIsKept(t *testing.T) {
	r := newOAuthRig(t, allow)
	if out, err := r.login(t, true, nil); err != nil {
		t.Fatal(err, out)
	}
	old := r.store(t)
	// ten calls at once with a token about to expire: one refresh, or the vendor's reuse detection
	// (a rotated refresh token presented twice) would revoke the login
	s := r.store(t)
	s.ExpiresAt = time.Now().Add(10 * time.Second).Unix()
	WriteStore(r.dir, s)
	var wg sync.WaitGroup
	codes := make(chan int, 10)
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); resp, _ := r.post(t, callBody); codes <- resp.StatusCode }()
	}
	wg.Wait()
	close(codes)
	for c := range codes {
		if c != 200 {
			t.Fatalf("a call got %d", c)
		}
	}
	if r.v.refreshes != 1 {
		t.Fatalf("refreshes %d, want exactly 1 (parallel refreshes trip reuse detection)", r.v.refreshes)
	}
	now := r.store(t)
	if now.RefreshToken == old.RefreshToken || now.RefreshToken != r.v.refresh || now.AccessToken == old.AccessToken {
		t.Fatal("the rotated refresh token was not saved: the next refresh would need a new login")
	}
	if !strings.Contains(r.errlog.String(), "oauth vend: token refreshed") {
		t.Fatalf("a refresh is logged (without the token): %s", r.errlog.String())
	}
}

func TestVendorRefusingTheTokenGetsOneRefreshAndRetry(t *testing.T) {
	r := newOAuthRig(t, allow)
	if out, err := r.login(t, true, nil); err != nil {
		t.Fatal(err, out)
	}
	r.v.mu.Lock()
	r.v.access = map[string]bool{} // the vendor dropped the access token early
	before := r.v.mcpCalls
	r.v.mu.Unlock()
	resp, body := r.post(t, callBody)
	if resp.StatusCode != 200 || !strings.Contains(body, `"done"`) || r.v.refreshes != 1 || r.v.mcpCalls-before != 2 {
		t.Fatalf("%d %s refreshes=%d calls=%d", resp.StatusCode, body, r.v.refreshes, r.v.mcpCalls)
	}
	r.noSecrets(t, resp, body)
}

func TestDeadLoginIsAToolErrorNamingTheFixNeverAChallenge(t *testing.T) {
	cases := map[string]func(r *oauthRig){
		"never logged in": func(r *oauthRig) { os.Remove(storePath(r.dir, "vend")) },
		"refresh refused (the vendor revoked the grant)": func(r *oauthRig) {
			r.v.mu.Lock()
			r.v.refresh, r.v.access = "", map[string]bool{}
			r.v.mu.Unlock()
		},
		"expired and the vendor gave no refresh token": func(r *oauthRig) {
			s := r.store(t)
			s.RefreshToken, s.ExpiresAt = "", 1
			WriteStore(r.dir, s)
		},
		"the vendor refuses even a fresh token": func(r *oauthRig) {
			r.v.mu.Lock()
			r.v.refuseAll = true
			r.v.mu.Unlock()
		},
		"the store is readable by others (0644)": func(r *oauthRig) { os.Chmod(storePath(r.dir, "vend"), 0o644) },
		"the registry now points the server elsewhere": func(r *oauthRig) {
			WriteServer(r.reg, &Server{Name: "vend", URL: r.v.base() + "/other/mcp", OAuth: true}, true)
		},
	}
	for why, breakIt := range cases {
		t.Run(why, func(t *testing.T) {
			r := newOAuthRig(t, allow)
			if out, err := r.login(t, true, nil); err != nil {
				t.Fatal(err, out)
			}
			breakIt(r)
			before := r.v.mcpCalls
			resp, body := r.post(t, callBody)
			if resp.StatusCode != 200 {
				t.Fatalf("a tools/call must get a tool error (HTTP 200), got %d %s", resp.StatusCode, body)
			}
			var rep struct {
				ID     int `json:"id"`
				Result struct {
					IsError bool `json:"isError"`
					Content []struct{ Text string }
				}
			}
			json.Unmarshal([]byte(body), &rep)
			if rep.ID != 7 || !rep.Result.IsError || len(rep.Result.Content) != 1 || !strings.Contains(rep.Result.Content[0].Text, "ccsbx mcp login vend") {
				t.Fatalf("the tool error must name the fix: %s", body)
			}
			r.noSecrets(t, resp, body)
			if d := r.lastDone(t); d.Result != "needs-login" || d.Tool != "logs" {
				t.Fatalf("done line %+v", d)
			}
			if why == "the registry now points the server elsewhere" && r.v.mcpCalls != before {
				t.Fatal("a token went to a URL its login wasn't made for")
			}

			// initialize (Claude Code's first request) gets a JSON-RPC error with the same fix, not a 401
			resp, body = r.post(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
			if resp.StatusCode != 200 || !strings.Contains(body, `"error"`) || !strings.Contains(body, "ccsbx mcp login vend") {
				t.Fatalf("initialize: %d %s", resp.StatusCode, body)
			}
			r.noSecrets(t, resp, body)
		})
	}
}

func TestDecisionStillComesFirst(t *testing.T) {
	r := newOAuthRig(t, deny)
	if out, err := r.login(t, true, nil); err != nil {
		t.Fatal(err, out)
	}
	s := r.store(t)
	s.ExpiresAt = 1
	WriteStore(r.dir, s)
	_, body := r.post(t, callBody)
	if !strings.Contains(body, "denied by policy") || r.v.refreshes != 0 || r.v.mcpCalls != 1 /* login's probe */ {
		t.Fatalf("a denied call must not refresh or reach the vendor: %s refreshes=%d calls=%d", body, r.v.refreshes, r.v.mcpCalls)
	}
}

func TestLoginRefusesUnsafeVendors(t *testing.T) {
	for why, c := range map[string]struct {
		vendor func(*vendor)
		cfg    func(*LoginConfig)
		want   string
	}{
		"no PKCE S256":                       {vendor: func(v *vendor) { v.noS256 = true }, want: "S256"},
		"no dynamic registration, no client": {vendor: func(v *vendor) { v.noDCR = true }, want: "--client-id"},
		"a redirect URI off loopback":        {cfg: func(c *LoginConfig) { c.Redirect = "http://evil.example:8096/callback" }, want: "loopback"},
	} {
		t.Run(why, func(t *testing.T) {
			r := newOAuthRig(t, allow)
			if c.vendor != nil {
				c.vendor(r.v)
			}
			r.v.n = 0
			cfg := c.cfg
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			lc := LoginConfig{Name: "vend", Registry: r.reg, Dir: r.dir, UID: os.Getuid(), HTTP: r.v.hc, Out: io.Discard, Wait: time.Second}
			if cfg != nil {
				cfg(&lc)
			}
			err := Login(ctx, lc)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want an error naming %q, got %v", c.want, err)
			}
			if _, err := os.Stat(storePath(r.dir, "vend")); err == nil {
				t.Fatal("a refused login wrote a store")
			}
		})
	}
	t.Run("a vendor without registration works with a console client id", func(t *testing.T) {
		r := newOAuthRig(t, allow)
		r.v.noDCR = true
		if out, err := r.login(t, true, func(c *LoginConfig) { c.ClientID = "client-1" }); err != nil {
			t.Fatal(err, out)
		}
		if r.store(t).ClientID != "client-1" || len(r.v.registered) != 0 {
			t.Fatal("console client id not used")
		}
	})
}

func TestLogoutRevokesAtTheVendorAndDeletesTheStore(t *testing.T) {
	r := newOAuthRig(t, allow)
	if out, err := r.login(t, true, nil); err != nil {
		t.Fatal(err, out)
	}
	s := r.store(t)
	var out bytes.Buffer
	if err := Logout(context.Background(), r.dir, "vend", os.Getuid(), true, r.v.hc, &out); err != nil {
		t.Fatal(err)
	}
	if len(r.v.revoked) != 2 || r.v.revoked[0] != s.RefreshToken || r.v.revoked[1] != s.AccessToken {
		t.Fatalf("revoked %v", r.v.revoked)
	}
	if strings.Contains(out.String(), "SECRET") {
		t.Fatal("logout printed a token")
	}
	if _, err := os.Stat(storePath(r.dir, "vend")); !os.IsNotExist(err) {
		t.Fatal("store still there")
	}
	resp, body := r.post(t, callBody)
	if !strings.Contains(body, "ccsbx mcp login vend") {
		t.Fatalf("after logout calls need a login: %s", body)
	}
	r.noSecrets(t, resp, body)
}

func TestOAuthClientNeverResendsABodyOnRedirect(t *testing.T) {
	post, _ := http.NewRequest("POST", "https://as.example/token", nil)
	next, _ := http.NewRequest("POST", "https://elsewhere.example/token", nil)
	if oauthRedirect(next, []*http.Request{post}) == nil {
		t.Fatal("a 307 from a token endpoint would re-send the refresh token to wherever it points")
	}
	get, _ := http.NewRequest("GET", "https://as.example/.well-known/x", nil)
	plain, _ := http.NewRequest("GET", "http://as.example/x", nil)
	if oauthRedirect(plain, []*http.Request{get}) == nil {
		t.Fatal("discovery must not be redirected to plain http")
	}
}

func TestOAuthRegistryEntries(t *testing.T) {
	for _, s := range []*Server{
		{Name: "v", URL: "http://127.0.0.1:9/mcp", OAuth: true},
		{Name: "v", URL: "https://x.example/mcp", OAuth: true, KeyFile: "/k", Header: "Authorization"},
		{Name: "v", Run: []string{"/bin/x"}, OAuth: true},
	} {
		if s.Validate() == nil {
			t.Errorf("accepted %+v: a token goes only over https, and an oauth server holds no key", s)
		}
	}
	s := &Server{Name: "v", URL: "https://x.example/mcp", OAuth: true}
	if s.Validate() != nil || s.Shape() != "url+oauth" {
		t.Fatal(s.Validate(), s.Shape())
	}
}

func TestASessionRevokedDuringARefreshGetsNothingOut(t *testing.T) {
	// review of step 6, MUST: a refresh takes seconds; the revoke check must come after it, not only
	// before (the stream watcher ticks every Recheck, here an hour)
	r := newOAuthRig(t, allow)
	if out, err := r.login(t, true, nil); err != nil {
		t.Fatal(err, out)
	}
	var revoked atomic.Bool
	r.ep.Recheck = time.Hour
	r.ep.Auth = func(*http.Request, []byte) (Principal, int, error) {
		return Principal{Kind: "session", SID: "s1", Gen: 1, UID: -1, live: func() bool { return !revoked.Load() }}, 0, nil
	}
	r.v.onRefresh = func() { revoked.Store(true) } // hostd revokes while the vendor answers the refresh
	s := r.store(t)
	s.ExpiresAt = time.Now().Add(time.Second).Unix()
	WriteStore(r.dir, s)
	before := r.v.mcpCalls
	resp, body := r.post(t, callBody)
	if r.v.mcpCalls != before || strings.Contains(body, `"done"`) {
		t.Fatalf("a revoked generation's call reached the vendor: %d %s", resp.StatusCode, body)
	}
	if r.store(t).RefreshToken != r.v.refresh {
		t.Fatal("the refresh itself must still be saved (the vendor rotated the token)")
	}
}

func TestARefreshThatCannotBeSavedIsKeptInMemory(t *testing.T) {
	// review of step 6, SHOULD: with a disk error after a rotating refresh, the file holds a spent
	// refresh token; using it would trip the vendor's reuse detection and revoke the login
	r := newOAuthRig(t, allow)
	if out, err := r.login(t, true, nil); err != nil {
		t.Fatal(err, out)
	}
	s := r.store(t)
	s.ExpiresAt = time.Now().Add(time.Second).Unix()
	WriteStore(r.dir, s)
	os.Chmod(r.dir, 0o500) // no new files: the atomic write fails
	t.Cleanup(func() { os.Chmod(r.dir, 0o700) })
	if resp, body := r.post(t, callBody); resp.StatusCode != 200 || !strings.Contains(body, `"done"`) {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	if !strings.Contains(r.errlog.String(), "REFRESHED BUT NOT SAVED") {
		t.Fatal("an unsaved refresh must be logged loudly")
	}
	// the in-memory access token is expired too now: the next refresh must use the rotated token
	r.ep.OAuth.unsaved["vend"].ExpiresAt = 1
	if resp, body := r.post(t, callBody); resp.StatusCode != 200 || !strings.Contains(body, `"done"`) {
		t.Fatalf("second refresh used the spent token from disk: %d %s", resp.StatusCode, body)
	}
	os.Chmod(r.dir, 0o700)
	r.post(t, callBody)
	if r.store(t).RefreshToken != r.v.refresh || len(r.ep.OAuth.unsaved) != 0 {
		t.Fatal("once the disk works again the kept login is written")
	}
}
