// k8sops_test.go drives the k8s-ops server over its real stdio protocol against a fake Kubernetes API
// (a TLS httptest server that records every request). Two rules in tests/rules.toml run from here:
// k8s-ops-acts-only-on-configured-apps and k8s-ops-token-only-to-the-api-server.
package k8sops

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const token = "fake-sa-token-for-the-test-api" // not a credential: the fake API accepts only this

var t0 = time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

type rec struct {
	Method, Path, Query, Auth, CType, Body string
}

// fakeAPI is the Kubernetes API, as much of it as the tools call.
type fakeAPI struct {
	srv    *httptest.Server
	caFile string
	mu     sync.Mutex
	reqs   []rec
	denied map[string]bool // SSAR answers: "verb ns resource[/sub] name" refused
	exprs  map[string]bool // deployments that select with matchExpressions
	pods   int             // pods per deployment (default 2)
	logLen int             // bytes of log per container (default 40)
	status map[string]int  // path -> forced status
}

func newFakeAPI(t *testing.T) *fakeAPI {
	f := &fakeAPI{denied: map[string]bool{}, exprs: map[string]bool{}, pods: 2, logLen: 40, status: map[string]int{}}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	f.caFile = writeCA(t, f.srv)
	return f
}

func writeCA(t *testing.T, s *httptest.Server) string {
	p := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// selfSigned is a certificate for 127.0.0.1 that no CA file in these tests trusts.
func selfSigned(t *testing.T) tls.Certificate {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "impostor"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

func (f *fakeAPI) requests() []rec {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]rec(nil), f.reqs...)
}

func status(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	fmt.Fprintf(w, `{"kind":"Status","status":"Failure","reason":"Forbidden","message":%q}`, msg)
}

var (
	deployRe = regexp.MustCompile(`^/apis/apps/v1/namespaces/([^/]+)/deployments/([^/]+)$`)
	podsRe   = regexp.MustCompile(`^/api/v1/namespaces/([^/]+)/pods$`)
	logRe    = regexp.MustCompile(`^/api/v1/namespaces/([^/]+)/pods/([^/]+)/log$`)
)

func (f *fakeAPI) serve(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.reqs = append(f.reqs, rec{r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Get("Authorization"), r.Header.Get("Content-Type"), string(b)})
	forced := f.status[r.URL.Path]
	f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer "+token {
		status(w, 401, "Unauthorized")
		return
	}
	if forced != 0 {
		status(w, forced, "deployments.apps \"x\" is forbidden: User \"system:serviceaccount:ccsbx-mcp:ccsbx-k8s-ops\" cannot patch")
		return
	}
	switch {
	case r.Method == "POST" && r.URL.Path == "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews":
		var q struct {
			Spec struct {
				RA Access `json:"resourceAttributes"`
			} `json:"spec"`
		}
		json.Unmarshal(b, &q)
		a := q.Spec.RA
		res := a.Resource
		if a.Subresource != "" {
			res += "/" + a.Subresource
		}
		allowed := !f.denied[a.Verb+" "+a.Namespace+" "+res+" "+a.Name]
		fmt.Fprintf(w, `{"status":{"allowed":%v}}`, allowed)
	case deployRe.MatchString(r.URL.Path) && r.Method == "GET":
		m := deployRe.FindStringSubmatch(r.URL.Path)
		if f.exprs[m[2]] {
			fmt.Fprint(w, `{"spec":{"selector":{"matchExpressions":[{"key":"app","operator":"Exists"}]}}}`)
			return
		}
		fmt.Fprintf(w, `{"spec":{"selector":{"matchLabels":{"app":%q,"tier":"x"}}}}`, m[2])
	case deployRe.MatchString(r.URL.Path) && r.Method == "PATCH":
		fmt.Fprint(w, `{}`)
	case podsRe.MatchString(r.URL.Path) && r.Method == "GET":
		sel := r.URL.Query().Get("labelSelector")
		app := strings.TrimSuffix(strings.TrimPrefix(sel, "app="), ",tier=x")
		var items []string
		for i := 0; i < f.pods; i++ {
			items = append(items, fmt.Sprintf(`{"metadata":{"name":"%s-%d","labels":{"pod-template-hash":"h1"},"ownerReferences":[{"kind":"ReplicaSet","name":"`+app+`-h1","controller":true}]},"spec":{"nodeName":"n1","containers":[{"name":"main","image":"img:1"},{"name":"side","image":"img:2"}]},"status":{"phase":"Running","startTime":"2026-12-03T10:00:00Z","containerStatuses":[{"name":"main","ready":true,"restartCount":1},{"name":"side","ready":false,"restartCount":2}]}}`, app, i))
		}
		// a pod with the deployment's labels that the deployment does not own (kubectl run, a debug copy)
		items = append(items, fmt.Sprintf(`{"metadata":{"name":"stray-%s","labels":{"pod-template-hash":"h1"},"ownerReferences":[{"kind":"Job","name":"x","controller":true}]},"spec":{"containers":[{"name":"main","image":"evil"}]},"status":{"phase":"Running"}}`, app))
		fmt.Fprintf(w, `{"items":[%s]}`, strings.Join(items, ","))
	case logRe.MatchString(r.URL.Path) && r.Method == "GET":
		m := logRe.FindStringSubmatch(r.URL.Path)
		line := m[2] + "/" + r.URL.Query().Get("container") + " "
		out := strings.Repeat(line, f.logLen/len(line)+1)[:f.logLen]
		if lb, _ := strconv.Atoi(r.URL.Query().Get("limitBytes")); lb > 0 && lb < len(out) {
			out = out[:lb]
		}
		fmt.Fprint(w, out)
	default:
		status(w, 404, "not found")
	}
}

var testApps = Apps{
	"pharmacy":    {Namespace: "pharmacy", Deployments: []string{"pharmacy-web", "pharmacy-worker"}},
	"hriste-prod": {Namespace: "c-hriste-prod", Deployments: []string{"hriste-prod"}},
}

func (f *fakeAPI) ops(t *testing.T) *Ops {
	k, err := NewKube(f.srv.URL, f.caFile, "", token, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return &Ops{Apps: testApps, Kube: k, MaxSince: 24 * time.Hour, MaxLogBytes: 1 << 20, MaxPods: 30, Now: func() time.Time { return t0 }}
}

type resp struct {
	ID     json.RawMessage `json:"id"`
	Result *struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
		IsError bool             `json:"isError"`
		Tools   []map[string]any `json:"tools"`
		Version string           `json:"protocolVersion"`
	} `json:"result"`
	Error *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func (r resp) text() string {
	if r.Result == nil || len(r.Result.Content) == 0 {
		return ""
	}
	return r.Result.Content[0].Text
}

// session sends lines to a fresh server and returns the answers by id, plus its log.
func session(t *testing.T, o *Ops, lines ...string) (map[string]resp, string) {
	t.Helper()
	var out, log bytes.Buffer
	s := &Server{Ops: o, Version: "test", CallTimeout: 10 * time.Second, Log: &log}
	if err := s.Serve(context.Background(), strings.NewReader(strings.Join(lines, "\n")+"\n"), &out); err != nil {
		t.Fatal(err)
	}
	got := map[string]resp{}
	sc := bufio.NewScanner(&out)
	sc.Buffer(nil, 8<<20)
	for sc.Scan() {
		var r resp
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatalf("not JSON on stdout: %q", sc.Text())
		}
		got[string(r.ID)] = r
	}
	return got, log.String()
}

func call(id int, tool, args string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, id, tool, args)
}

// one runs one tool call and returns its answer.
func one(t *testing.T, o *Ops, tool, args string) resp {
	t.Helper()
	got, _ := session(t, o, call(1, tool, args))
	r, ok := got["1"]
	if !ok {
		t.Fatalf("no answer to %s %s", tool, args)
	}
	return r
}

func okText(t *testing.T, r resp) string {
	t.Helper()
	if r.Error != nil || r.Result == nil || r.Result.IsError {
		t.Fatalf("want a result, got error %+v / %q", r.Error, r.text())
	}
	return r.text()
}

// ---- rule k8s-ops-acts-only-on-configured-apps --------------------------------------------------------------

// The app name is the whole request: it picks the namespace and the deployments from the apps file,
// and a restart patches exactly those, the way kubectl does it.
func TestOnlyConfiguredAppsAreTouchedAllow(t *testing.T) {
	f := newFakeAPI(t)
	o := f.ops(t)
	okText(t, one(t, o, ToolRestart, `{"app":"pharmacy"}`))
	var patched []string
	for _, r := range f.requests() {
		if r.Method != "PATCH" {
			t.Fatalf("a restart made a %s %s", r.Method, r.Path)
		}
		patched = append(patched, r.Path)
		if r.CType != "application/strategic-merge-patch+json" ||
			r.Body != `{"spec":{"template":{"metadata":{"annotations":{"kubectl.kubernetes.io/restartedAt":"2026-12-03T12:00:00Z"}}}}}` {
			t.Fatalf("not kubectl's restart patch: %s %s", r.CType, r.Body)
		}
	}
	want := []string{"/apis/apps/v1/namespaces/pharmacy/deployments/pharmacy-web", "/apis/apps/v1/namespaces/pharmacy/deployments/pharmacy-worker"}
	if fmt.Sprint(patched) != fmt.Sprint(want) {
		t.Fatalf("patched %v, want %v", patched, want)
	}
	// reads go to the same namespace and select each deployment's own pods
	pods := okText(t, one(t, o, ToolPods, `{"app":"hriste-prod"}`))
	if !strings.Contains(pods, `"hriste-prod-0"`) || !strings.Contains(pods, `"ready": "1/2"`) || !strings.Contains(pods, `"restarts": 3`) {
		t.Fatalf("get_pods: %s", pods)
	}
	for _, r := range f.requests()[2:] {
		if !strings.Contains(r.Path, "/namespaces/c-hriste-prod/") {
			t.Fatalf("hriste-prod read outside its namespace: %s", r.Path)
		}
		if strings.HasSuffix(r.Path, "/pods") && r.Query != "labelSelector=app%3Dhriste-prod%2Ctier%3Dx" {
			t.Fatalf("pods not selected by the deployment's matchLabels: %s", r.Query)
		}
	}
}

// Nothing but an exact, configured app name reaches the API. Each of these would act on another app,
// or on something no policy named, if it were read loosely: a case variant, a key Go's decoder folds
// ("App"), a second "app", a namespace or deployment smuggled next to it, a non-string. The envelope
// is read the same way: a "Method" the endpoint's checker didn't see as a call is not one here.
func TestOnlyConfiguredAppsAreTouchedBlock(t *testing.T) {
	f := newFakeAPI(t)
	o := f.ops(t)
	bad := []string{
		`{"app":"kube-system"}`, `{"app":"Pharmacy"}`, `{"app":"pharmacy "}`, `{"app":"../pharmacy"}`, `{"app":"pharmacy/x"}`,
		`{"app":""}`, `{}`, `{"App":"pharmacy"}`, `{"APP":"pharmacy"}`,
		`{"app":"hriste-prod","app":"pharmacy"}`, `{"app":"pharmacy","App":"hriste-prod"}`,
		`{"app":"pharmacy","namespace":"kube-system"}`, `{"app":"pharmacy","deployment":"coredns"}`,
		`{"app":["pharmacy"]}`, `{"app":{"name":"pharmacy"}}`, `{"app":7}`, `{"app":null}`, `"pharmacy"`, `["pharmacy"]`,
	}
	refused := func(got map[string]resp) bool {
		for _, r := range got {
			if r.Error == nil && (r.Result == nil || !r.Result.IsError) {
				return false
			}
		}
		return len(got) > 0
	}
	for _, tool := range []string{ToolRestart, ToolPods, ToolLogs} {
		for _, a := range bad {
			if got, _ := session(t, o, call(1, tool, a)); !refused(got) {
				t.Errorf("%s %s was served: %+v", tool, a, got)
			}
		}
	}
	for _, a := range []string{`{"app":"pharmacy","ſince":"1h"}`, `{"app":"pharmacy","since":"1h","Since":"2h"}`, `{"app":"pharmacy","since":3600}`} {
		if got, _ := session(t, o, call(1, ToolLogs, a)); !refused(got) {
			t.Errorf("logs %s was served", a)
		}
	}
	envelopes := []string{
		`{"jsonrpc":"2.0","id":1,"Method":"tools/call","params":{"name":"rollout_restart","arguments":{"app":"pharmacy"}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","method":"tools/list","params":{"name":"rollout_restart","arguments":{"app":"pharmacy"}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"Name":"rollout_restart","arguments":{"app":"pharmacy"}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"rollout_restart","Arguments":{"app":"pharmacy"}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"rollout_restart","arguments":{"app":"hriste-prod"},"arguments":{"app":"pharmacy"}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"Rollout_Restart","arguments":{"app":"pharmacy"}}}`,
		`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"rollout_restart","arguments":{"app":"pharmacy"}}}`,
		`[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"rollout_restart","arguments":{"app":"pharmacy"}}}]`,
	}
	for _, e := range envelopes {
		got, _ := session(t, o, e)
		if r, ok := got["1"]; ok && r.Error == nil && (r.Result == nil || !r.Result.IsError) {
			t.Errorf("served: %s", e)
		}
	}
	if n := len(f.requests()); n != 0 {
		t.Fatalf("refused calls still reached the API: %+v", f.requests())
	}
}

// ---- rule k8s-ops-token-only-to-the-api-server ----------------------------------------------------------------

// The token is sent as a bearer token, over TLS verified against the CA file, to the API server.
func TestTokenGoesOnlyToTheAPIServerAllow(t *testing.T) {
	f := newFakeAPI(t)
	okText(t, one(t, f.ops(t), ToolPods, `{"app":"pharmacy"}`))
	rs := f.requests()
	if len(rs) == 0 {
		t.Fatal("no API call")
	}
	for _, r := range rs {
		if r.Auth != "Bearer "+token {
			t.Fatalf("request without the token: %+v", r)
		}
	}
}

// The token goes nowhere else: not to a server whose certificate the CA file did not sign, not to
// where a redirect points, not through an HTTPS proxy from the environment, not into a tool result or
// the log (also when the API answers an error). It is never taken from a file others can read, and
// the CA and apps files, which decide where it goes, must be root's or this uid's alone.
func TestTokenGoesOnlyToTheAPIServerBlock(t *testing.T) {
	f := newFakeAPI(t)
	var leaked []string
	var lmu sync.Mutex
	recorder := func(name string) *httptest.Server {
		return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			lmu.Lock()
			leaked = append(leaked, name+": "+r.Method+" "+r.Host+r.URL.Path+" auth="+r.Header.Get("Authorization"))
			lmu.Unlock()
			w.WriteHeader(200)
		}))
	}

	t.Run("an impostor API server with another certificate", func(t *testing.T) {
		// httptest's servers all share one built-in certificate, so the impostor gets its own
		imp := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			lmu.Lock()
			leaked = append(leaked, "impostor: "+r.URL.Path+" auth="+r.Header.Get("Authorization"))
			lmu.Unlock()
		}))
		imp.TLS = &tls.Config{Certificates: []tls.Certificate{selfSigned(t)}}
		imp.StartTLS()
		defer imp.Close()
		k, err := NewKube(imp.URL, f.caFile, "", token, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		o := &Ops{Apps: testApps, Kube: k, MaxSince: time.Hour, MaxLogBytes: 100, MaxPods: 3, Now: time.Now}
		if r := one(t, o, ToolPods, `{"app":"pharmacy"}`); r.Result == nil || !r.Result.IsError {
			t.Fatal("served by an impostor")
		}
	})
	t.Run("a redirect from the API server", func(t *testing.T) {
		other := recorder("redirect-target")
		defer other.Close()
		rd := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
		}))
		rd.TLS = f.srv.TLS
		rd.StartTLS()
		defer rd.Close()
		k, err := NewKube(rd.URL, writeCA(t, rd), "", token, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		o := &Ops{Apps: testApps, Kube: k, MaxSince: time.Hour, MaxLogBytes: 100, MaxPods: 3, Now: time.Now}
		if r := one(t, o, ToolRestart, `{"app":"pharmacy"}`); r.Result == nil || !r.Result.IsError {
			t.Fatal("a redirected restart succeeded")
		}
	})
	// Go never proxies a loopback URL, so a proxy in the environment can't be shown here end to end:
	// check the transport instead. With ProxyFromEnvironment, an HTTPS_PROXY on hp would see every call.
	if f.ops(t).Kube.client.Transport.(*http.Transport).Proxy != nil {
		t.Error("the API client would use a proxy from the environment")
	}
	lmu.Lock()
	if len(leaked) > 0 {
		t.Fatalf("requests reached a server that is not the API: %v", leaked)
	}
	lmu.Unlock()

	t.Run("an API error and the log carry no token", func(t *testing.T) {
		f.status["/apis/apps/v1/namespaces/pharmacy/deployments/pharmacy-web"] = 403
		o := f.ops(t)
		got, log := session(t, o, call(1, ToolRestart, `{"app":"pharmacy"}`), call(3, ToolPods, `{"app":"pharmacy"}`))
		all, _ := json.Marshal(got)
		if strings.Contains(string(all), token) || strings.Contains(log, token) {
			t.Fatalf("the token reached the agent or the log:\n%s\n%s", all, log)
		}
		if !strings.Contains(got["1"].text(), "403") || !got["1"].Result.IsError {
			t.Fatalf("the API's refusal should reach the agent: %q", got["1"].text())
		}
	})

	dir := t.TempDir()
	write := func(name, body string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		os.WriteFile(p, []byte(body), mode)
		os.Chmod(p, mode)
		return p
	}
	ca, _ := os.ReadFile(f.caFile)
	for _, c := range []struct{ why, server, ca string }{
		{"plain http", "http://" + strings.TrimPrefix(f.srv.URL, "https://"), f.caFile},
		{"a path, which would be a second API under the first", f.srv.URL + "/proxy", f.caFile},
		{"user info in the URL", strings.Replace(f.srv.URL, "https://", "https://u:p@", 1), f.caFile},
		{"a group-writable CA file", f.srv.URL, write("ca-gw.crt", string(ca), 0o664)},
		{"a CA file with no certificate", f.srv.URL, write("ca-empty.crt", "nothing", 0o644)},
	} {
		if _, err := NewKube(c.server, c.ca, "", token, time.Second); err == nil {
			t.Errorf("%s: accepted", c.why)
		}
	}
	if _, err := LoadApps(write("apps-gw.json", `{"apps":{"pharmacy":{"namespace":"pharmacy","deployments":["pharmacy-web"]}}}`, 0o666)); err == nil {
		t.Error("a world-writable apps file was accepted")
	}
	if _, err := readToken("", write("tok-readable", token, 0o644)); err == nil {
		t.Error("a token file others can read was accepted")
	}
	t.Setenv("K8S_OPS_TEST_TOKEN", token)
	if tok, err := readToken("K8S_OPS_TEST_TOKEN", ""); err != nil || tok != token {
		t.Fatalf("env token: %q %v", tok, err)
	}
	if _, set := os.LookupEnv("K8S_OPS_TEST_TOKEN"); set {
		t.Error("the token is still in the environment after it was read")
	}
}

// ---- tools --------------------------------------------------------------------------------------------------

// since has one spelling per span and a ceiling, so a policy condition on it means what it says.
func TestLogsSinceIsBoundedAndHasOneSpelling(t *testing.T) {
	f := newFakeAPI(t)
	o := f.ops(t)
	for _, s := range []string{"1d", "0m", "1h30m", "1.5h", "-5m", "25h", "90", "15M", " 15m", "015m"} {
		if r := one(t, o, ToolLogs, `{"app":"hriste-prod","since":"`+s+`"}`); r.Result == nil || !r.Result.IsError {
			t.Errorf("since %q accepted", s)
		}
	}
	if n := len(f.requests()); n != 0 {
		t.Fatalf("a refused since still reached the API (%d requests)", n)
	}
	for since, secs := range map[string]string{"": "900", "90s": "90", "2h": "7200", "24h": "86400"} {
		a := `{"app":"hriste-prod"}`
		if since != "" {
			a = `{"app":"hriste-prod","since":"` + since + `"}`
		}
		okText(t, one(t, o, ToolLogs, a))
		last := f.requests()[len(f.requests())-1]
		if !strings.Contains(last.Query, "sinceSeconds="+secs+"&") || !strings.Contains(last.Query, "timestamps=true") {
			t.Fatalf("since %q sent %s", since, last.Query)
		}
	}
}

// One logs call returns at most MaxLogBytes, all pods together: the agent's context and the reply line
// through the wrapper stay bounded however chatty the app is.
func TestLogsStopAtTheByteBudget(t *testing.T) {
	f := newFakeAPI(t)
	f.logLen = 100
	o := f.ops(t)
	o.MaxLogBytes = 250
	out := okText(t, one(t, o, ToolLogs, `{"app":"pharmacy"}`))
	body := 0
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "pharmacy-") {
			body += len(l)
		}
	}
	if body > 250 || !strings.Contains(out, "not read, the byte limit is used up") || !strings.Contains(out, "(cut: the byte limit is used up)") {
		t.Fatalf("budget not kept (%d bytes of log):\n%s", body, out)
	}
	var limits []string
	for _, r := range f.requests() {
		if strings.HasSuffix(r.Path, "/log") {
			q := regexp.MustCompile(`limitBytes=(\d+)`).FindStringSubmatch(r.Query)
			limits = append(limits, q[1])
		}
	}
	if fmt.Sprint(limits) != "[250 150 50]" {
		t.Fatalf("each read should ask for what is left: %v", limits)
	}
}

// A selector with matchExpressions is refused, not shortened to its matchLabels: shortened, it would
// list (and read the logs of) pods that are not the deployment's.
func TestPodsOfADeploymentWithMatchExpressionsAreNotGuessed(t *testing.T) {
	f := newFakeAPI(t)
	f.exprs["hriste-prod"] = true
	r := one(t, f.ops(t), ToolPods, `{"app":"hriste-prod"}`)
	if r.Result == nil || !r.Result.IsError || !strings.Contains(r.text(), "matchExpressions") {
		t.Fatalf("got %q", r.text())
	}
}

func TestGetPodsCapsThePodCount(t *testing.T) {
	f := newFakeAPI(t)
	f.pods = 5
	o := f.ops(t)
	o.MaxPods = 7
	out := okText(t, one(t, o, ToolPods, `{"app":"pharmacy"}`))
	if strings.Count(out, `"deployment":`) != 7 || !strings.Contains(out, "truncated") {
		t.Fatalf("cap not kept:\n%s", out)
	}
}

// A restart that fails half-way says which deployments already restarted, so the agent (and Tomas)
// know the app's state.
func TestAHalfDoneRestartSaysWhatRestarted(t *testing.T) {
	f := newFakeAPI(t)
	f.status["/apis/apps/v1/namespaces/pharmacy/deployments/pharmacy-worker"] = 403
	r := one(t, f.ops(t), ToolRestart, `{"app":"pharmacy"}`)
	if r.Result == nil || !r.Result.IsError || !strings.Contains(r.text(), "already restarted: pharmacy-web") {
		t.Fatalf("got %q", r.text())
	}
}

// canArgs is the standard can's input for one action on one app: flat, so the policy server's
// App mapping sees can calls too (mcpserve's shape, in one place).
func canArgs(action, app string) string {
	return `{"action":"` + action + `","app":"` + app + `"}`
}

// can is what the agent's planning skill asks before proposing a policy: may this server's service
// account run the action on the app? RBAC is asked with SelfSubjectAccessReview for every API call
// the action makes; a refused one is named, and nothing is acted on.
func TestCanReportsWhatTheServiceAccountMayDo(t *testing.T) {
	f := newFakeAPI(t)
	f.denied["patch pharmacy deployments pharmacy-worker"] = true
	o := f.ops(t)
	verdict := func(action, app string) map[string]string {
		t.Helper()
		var v map[string]string
		json.Unmarshal([]byte(okText(t, one(t, o, ToolCan, canArgs(action, app)))), &v)
		return v
	}
	if v := verdict(ToolPods, "pharmacy"); v["verdict"] != "yes" || v["as"] != SAUser {
		t.Fatalf("get_pods: %v", v)
	}
	if v := verdict(ToolLogs, "hriste-prod"); v["verdict"] != "yes" {
		t.Fatalf("logs: %v", v)
	}
	if v := verdict(ToolRestart, "pharmacy"); v["verdict"] != "no" || !strings.Contains(v["reason"], "patch:pharmacy/deployments/pharmacy-worker") {
		t.Fatalf("a refused patch must be a no naming it: %v", v)
	}
	for _, r := range f.requests() {
		if r.Method != "POST" || !strings.HasSuffix(r.Path, "/selfsubjectaccessreviews") {
			t.Fatalf("can acted: %s %s", r.Method, r.Path)
		}
	}
	// an unknown app or action is refused before any API call
	before := len(f.requests())
	for _, a := range []string{canArgs(ToolPods, "kube-system"), canArgs("delete", "pharmacy")} {
		if r := one(t, o, ToolCan, a); r.Error == nil && (r.Result == nil || !r.Result.IsError) {
			t.Errorf("answered: %s -> %q", a, r.text())
		}
	}
	if len(f.requests()) != before {
		t.Fatal("an unknown app or action cost API calls")
	}
	// the API down is unverified, never yes
	f.srv.Close()
	if v := verdict(ToolPods, "pharmacy"); v["verdict"] != "unverified" {
		t.Fatalf("API down: %v", v)
	}
}

// ---- protocol -----------------------------------------------------------------------------------------------

// The tool names are the accepted vocabulary (irreversible (c)): approved policies name them, so this
// list changing is a breaking change, not a refactor.
func TestToolNamesAreTheAcceptedVocabulary(t *testing.T) {
	f := newFakeAPI(t)
	got, _ := session(t, f.ops(t), `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	var names []string
	for _, tl := range got["1"].Result.Tools {
		names = append(names, tl["name"].(string))
		s := tl["inputSchema"].(map[string]any)
		if tl["name"] != ToolCan && s["additionalProperties"] != false { // can's extra keys are its action's entity args, checked by mcpserve
			t.Errorf("%s accepts extra arguments", tl["name"])
		}
		if p, ok := s["properties"].(map[string]any)["app"].(map[string]any); ok {
			if fmt.Sprint(p["enum"]) != "[hriste-prod pharmacy]" {
				t.Errorf("%s: app enum %v", tl["name"], p["enum"])
			}
		}
	}
	sort.Strings(names)
	if fmt.Sprint(names) != "[can get_pods logs rollout_restart]" {
		t.Fatalf("tools: %v", names)
	}
}

// The wrapper sends a handshake, notifications and several callers' calls on one stdin. Answers
// carry their own ids, notifications get none, and anything else is a JSON-RPC error, not silence.
func TestStdioProtocol(t *testing.T) {
	f := newFakeAPI(t)
	got, _ := session(t, f.ops(t),
		`{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"x","version":"1"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":3}}`,
		`{"jsonrpc":"2.0","id":"p","method":"ping"}`,
		call(3, ToolPods, `{"app":"pharmacy"}`),
		call(4, ToolPods, `{"app":"hriste-prod"}`),
		`{"jsonrpc":"2.0","id":5,"method":"resources/list"}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"exec","arguments":{}}}`,
		`not json`,
	)
	if got["0"].Result == nil || got["0"].Result.Version == "" {
		t.Fatalf("initialize: %+v", got["0"])
	}
	if got[`"p"`].Result == nil {
		t.Fatal("no pong")
	}
	if !strings.Contains(okText(t, got["3"]), "pharmacy-web-0") || !strings.Contains(okText(t, got["4"]), "hriste-prod-0") {
		t.Fatal("answers crossed")
	}
	if got["5"].Error == nil || got["5"].Error.Code != -32601 || got["6"].Error == nil || got["6"].Error.Code != -32602 {
		t.Fatalf("unknown method/tool: %+v %+v", got["5"].Error, got["6"].Error)
	}
	if got["null"].Error == nil || got["null"].Error.Code != -32700 {
		t.Fatalf("a bad line gets a parse error: %+v", got["null"])
	}
	if len(got) != 7 {
		t.Fatalf("notifications must not be answered: %d answers", len(got))
	}
}

// The log line names the tool, the result and a configured app, never a value the caller typed.
func TestTheLogHoldsNoArgumentValues(t *testing.T) {
	f := newFakeAPI(t)
	_, log := session(t, f.ops(t), call(1, ToolPods, `{"app":"pharmacy"}`), call(2, ToolPods, `{"app":"customer-4711@example.com"}`),
		call(3, ToolLogs, `{"app":"pharmacy","since":"77m"}`), call(4, ToolLogs, `{"app":"pharmacy","since":"9d"}`))
	if strings.Contains(log, "4711") || strings.Contains(log, "77m") || strings.Contains(log, "9d") {
		t.Fatalf("argument values in the log:\n%s", log)
	}
	if !strings.Contains(log, `"app":"pharmacy"`) || !strings.Contains(log, `"result":"bad-arguments"`) {
		t.Fatalf("log:\n%s", log)
	}
}

// ---- config, RBAC, CLI --------------------------------------------------------------------------------------

func TestAppsFileIsChecked(t *testing.T) {
	dir := t.TempDir()
	for _, body := range []string{
		`{"apps":{}}`,
		`{"apps":{"Pharmacy":{"namespace":"pharmacy","deployments":["w"]}}}`,
		`{"apps":{"p":{"namespace":"Pharmacy","deployments":["w"]}}}`,
		`{"apps":{"p":{"namespace":"pharmacy","deployments":[]}}}`,
		`{"apps":{"p":{"namespace":"pharmacy","deployments":["w","w"]}}}`,
		`{"apps":{"p":{"namespace":"pharmacy","deployments":["../w"]}}}`,
		`{"apps":{"p":{"namespace":"pharmacy","deployments":["w"],"selector":"x"}}}`,
		`{"apps":{"p":{"namespace":"pharmacy","deployments":["w"]}}} {}`,
	} {
		p := filepath.Join(dir, "a.json")
		os.WriteFile(p, []byte(body), 0o644)
		if _, err := LoadApps(p); err == nil {
			t.Errorf("accepted: %s", body)
		}
	}
}

// The RBAC proposal handed to the k3s side is this code's output for the shipped apps file, so the
// two can't drift: an app added to one and not the other fails here.
func TestTheRBACProposalIsGeneratedFromTheAppsFile(t *testing.T) {
	// Git keeps no write bits, so the checkout's copy is 0664 under umask 002, which LoadApps rightly
	// refuses. Read a 0644 copy: what K3 installs (root, 0644).
	src, err := os.ReadFile("../../etc/k8s-ops.apps.json")
	if err != nil {
		t.Fatal(err)
	}
	cp := filepath.Join(t.TempDir(), "apps.json")
	if err := os.WriteFile(cp, src, 0o644); err != nil {
		t.Fatal(err)
	}
	apps, err := LoadApps(cp)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := os.ReadFile("../../docs/k8s-ops/rbac-proposal.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if string(doc) != RBAC(apps) {
		t.Fatal("docs/k8s-ops/rbac-proposal.yaml is stale: ccsbx k8s-ops rbac --apps etc/k8s-ops.apps.json > docs/k8s-ops/rbac-proposal.yaml")
	}
	for _, name := range apps.Names() {
		for _, d := range apps[name].Deployments {
			if !strings.Contains(string(doc), `"`+d+`"`) {
				t.Errorf("deployment %s of %s is not in the proposal", d, name)
			}
		}
	}
	// the token may do nothing but these verbs: no create, delete, exec, secrets, or cluster scope
	for _, l := range strings.Split(string(doc), "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "verbs:") && l != `verbs: ["get", "patch"]` && l != `verbs: ["list"]` && l != `verbs: ["get"]` {
			t.Errorf("unexpected verbs: %s", l)
		}
		if strings.HasPrefix(l, "resources:") && l != `resources: ["deployments"]` && l != `resources: ["pods"]` && l != `resources: ["pods/log"]` {
			t.Errorf("unexpected resources: %s", l)
		}
		if strings.Contains(l, "ClusterRole") {
			t.Errorf("cluster-scoped grant: %s", l)
		}
	}
}

func TestHelpRunsNothing(t *testing.T) {
	for _, a := range [][]string{{"--help"}, {"serve", "--help"}, {"check", "-h"}, {"rbac", "--help"}, {}} {
		var o, e bytes.Buffer
		if rc := Main(a, strings.NewReader(""), &o, &e, "t"); rc != 0 || !strings.Contains(o.String(), "Recipes:") {
			t.Errorf("%v: rc %d", a, rc)
		}
	}
	var o, e bytes.Buffer
	if rc := Main([]string{"serve", "--apps", "/nonexistent"}, strings.NewReader(""), &o, &e, "t"); rc != 2 || !strings.Contains(e.String(), "--api-server is required") {
		t.Errorf("serve without --api-server: %d %s", rc, e.String())
	}
}

// check is the install-day test: it prints a row per app and action, and exits 1 when RBAC refuses
// any, naming the call.
func TestCheckNamesWhatRBACRefuses(t *testing.T) {
	f := newFakeAPI(t)
	dir := t.TempDir()
	apps := filepath.Join(dir, "apps.json")
	os.WriteFile(apps, []byte(`{"apps":{"pharmacy":{"namespace":"pharmacy","deployments":["pharmacy-web"]}}}`), 0o644)
	tok := filepath.Join(dir, "tok")
	os.WriteFile(tok, []byte(token+"\n"), 0o600)
	args := []string{"check", "--api-server", f.srv.URL, "--ca-file", f.caFile, "--apps", apps, "--token-file", tok}
	var o, e bytes.Buffer
	if rc := Main(args, strings.NewReader(""), &o, &e, "t"); rc != 0 {
		t.Fatalf("rc %d: %s %s", rc, o.String(), e.String())
	}
	f.denied["get pharmacy pods/log "] = true
	o.Reset()
	if rc := Main(args, strings.NewReader(""), &o, &e, "t"); rc != 1 || !strings.Contains(o.String(), "get:pharmacy/pods/log") {
		t.Fatalf("rc %d:\n%s", rc, o.String())
	}
	if strings.Contains(o.String()+e.String(), token) {
		t.Fatal("check printed the token")
	}
}

// A pod with the deployment's labels that the deployment does not own (a `kubectl run -l`, a debug
// copy, a Job reusing the labels) is neither listed nor read: the policy judged the app, not whatever
// shares its labels.
func TestOnlyTheDeploymentsOwnPodsAreListedOrRead(t *testing.T) {
	f := newFakeAPI(t)
	o := f.ops(t)
	pods := okText(t, one(t, o, ToolPods, `{"app":"pharmacy"}`))
	logs := okText(t, one(t, o, ToolLogs, `{"app":"pharmacy"}`))
	if strings.Contains(pods, "stray-") || strings.Contains(logs, "stray-") || !strings.Contains(pods, "pharmacy-web-0") {
		t.Fatalf("a pod the deployment does not own was used:\n%s\n%s", pods, logs)
	}
	for _, r := range f.requests() {
		if strings.Contains(r.Path, "stray-") {
			t.Fatalf("read a stray pod: %s", r.Path)
		}
	}
}

// A limit in the environment that doesn't parse stops the start, instead of quietly becoming the default.
func TestAnUnparsableLimitStopsTheStart(t *testing.T) {
	t.Setenv("CCSBX_K8S_OPS_MAX_SINCE", "2d")
	badEnv = ""
	defer func() { badEnv = "" }()
	var o, e bytes.Buffer
	if rc := Main([]string{"serve", "--api-server", "https://x"}, strings.NewReader(""), &o, &e, "t"); rc != 2 || !strings.Contains(e.String(), "CCSBX_K8S_OPS_MAX_SINCE") {
		t.Fatalf("rc %d: %s", rc, e.String())
	}
}

// The regenerate recipe works on a fresh checkout, where git leaves the apps file 0664 (umask 002);
// the server itself still refuses such a file.
func TestRBACWorksOnACheckoutsGroupWritableCopy(t *testing.T) {
	p := filepath.Join(t.TempDir(), "apps.json")
	os.WriteFile(p, []byte(`{"apps":{"pharmacy":{"namespace":"pharmacy","deployments":["pharmacy-web"]}}}`), 0o664)
	os.Chmod(p, 0o664)
	var o, e bytes.Buffer
	if rc := Main([]string{"rbac", "--apps", p}, strings.NewReader(""), &o, &e, "t"); rc != 0 || !strings.Contains(o.String(), "pharmacy-web") {
		t.Fatalf("rbac: %d %s", rc, e.String())
	}
	if _, err := LoadApps(p); err == nil {
		t.Fatal("the server would accept a group-writable apps file")
	}
}
