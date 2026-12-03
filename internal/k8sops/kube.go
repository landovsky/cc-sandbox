// kube.go is the Kubernetes API client: plain HTTPS with the service-account token as a bearer
// token. It exists because client-go is a third-party module and the server needs five calls (get and
// patch a deployment, list pods, read a pod's log, a SelfSubjectAccessReview).
//
// The token's safety rests on three things here: TLS is verified against the CA file only (no system
// roots, no "insecure" switch), redirects are never followed (a 3xx is an error, so the token is never
// re-sent to a Location the server names), and no error text carries a request header.
package k8sops

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Kube talks to one API server.
type Kube struct {
	base   *url.URL
	token  string
	client *http.Client
}

// maxAPIBody bounds what one API answer may be (a pod list of a big namespace stays well under it).
const maxAPIBody = 8 << 20

// NewKube checks the server URL (https only) and the CA file (owned, a PEM certificate).
func NewKube(server, caFile, serverName, token string, timeout time.Duration) (*Kube, error) {
	u, err := url.Parse(server)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, fmt.Errorf("--api-server %q: want https://HOST[:PORT] (no path, query or user)", server)
	}
	u.Path = ""
	if token == "" {
		return nil, errors.New("no token (--token-env names an empty or unset variable, or --token-file is empty)")
	}
	if strings.ContainsAny(token, "\r\n\t ") {
		return nil, errors.New("the token holds whitespace: refused")
	}
	if err := checkOwned(caFile); err != nil {
		return nil, err
	}
	pem, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%s: no PEM certificate in it", caFile)
	}
	tr := &http.Transport{
		TLSClientConfig:       &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12, ServerName: serverName},
		Proxy:                 nil, // never through an HTTPS_PROXY: the token goes to the API server only
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: timeout,
		MaxIdleConns:          4,
		IdleConnTimeout:       90 * time.Second,
	}
	return &Kube{base: u, token: token, client: &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("redirect refused")
		},
	}}, nil
}

// APIError is a non-2xx answer: the status and the API's own short message (Status.message).
type APIError struct {
	Code   int
	Reason string
	Msg    string
}

func (e *APIError) Error() string {
	if e.Msg == "" {
		return fmt.Sprintf("kubernetes API %d %s", e.Code, e.Reason)
	}
	return fmt.Sprintf("kubernetes API %d %s: %s", e.Code, e.Reason, e.Msg)
}

// do sends one request. path is already escaped; q may be nil. It returns the body of a 2xx.
func (k *Kube) do(ctx context.Context, method, path string, q url.Values, ctype string, body []byte) ([]byte, error) {
	u := *k.base
	u.RawPath = path
	p, err := url.PathUnescape(path)
	if err != nil {
		return nil, err
	}
	u.Path = p
	if q != nil {
		u.RawQuery = q.Encode()
	}
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+k.token)
	req.Header.Set("Accept", "application/json, */*")
	req.Header.Set("User-Agent", "ccsbx-k8s-ops")
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	resp, err := k.client.Do(req)
	if err != nil {
		// url.Error names the URL (no secret in it) and the cause; the header is never part of it
		return nil, fmt.Errorf("kubernetes API: %v", unwrapURL(err))
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxAPIBody+1))
	if err != nil {
		return nil, fmt.Errorf("kubernetes API: reading the answer: %v", err)
	}
	if len(b) > maxAPIBody {
		return nil, errors.New("kubernetes API: answer over 8 MiB")
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var st struct {
			Reason  string `json:"reason"`
			Message string `json:"message"`
		}
		json.Unmarshal(b, &st)
		return nil, &APIError{Code: resp.StatusCode, Reason: clean(st.Reason, 40), Msg: clean(st.Message, 300)}
	}
	return b, nil
}

func unwrapURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

// ownedBy: the pod's controller is a ReplicaSet of deployment d (named d-<pod-template-hash>, the
// way the deployment controller names them). A label match alone would also take a `kubectl run`
// pod, a debug copy or a Job that reuses the labels.
func (p *Pod) ownedBy(d string) bool {
	h := p.Metadata.Labels["pod-template-hash"]
	if h == "" {
		return false
	}
	for _, o := range p.Metadata.OwnerReferences {
		if o.Controller && o.Kind == "ReplicaSet" && o.Name == d+"-"+h {
			return true
		}
	}
	return false
}

// clean keeps an API string printable and short: it reaches the agent.
func clean(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return ' '
	}, s)
	if len(s) > n {
		for n > 0 && !utf8.RuneStart(s[n]) {
			n-- // don't cut a character in two
		}
		s = s[:n] + "…"
	}
	return s
}

func deployPath(ns, name string) string {
	return "/apis/apps/v1/namespaces/" + url.PathEscape(ns) + "/deployments/" + url.PathEscape(name)
}

func podsPath(ns string) string { return "/api/v1/namespaces/" + url.PathEscape(ns) + "/pods" }

// Deployment is the part of a deployment the tools read.
type Deployment struct {
	Spec struct {
		Selector struct {
			MatchLabels      map[string]string `json:"matchLabels"`
			MatchExpressions []json.RawMessage `json:"matchExpressions"`
		} `json:"selector"`
	} `json:"spec"`
}

// GetDeployment reads one deployment.
func (k *Kube) GetDeployment(ctx context.Context, ns, name string) (*Deployment, error) {
	b, err := k.do(ctx, "GET", deployPath(ns, name), nil, "", nil)
	if err != nil {
		return nil, err
	}
	var d Deployment
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, fmt.Errorf("deployment %s/%s: %v", ns, name, err)
	}
	return &d, nil
}

// RestartDeployment is `kubectl rollout restart`: it stamps the pod template with the time, so the
// deployment rolls its pods. The same annotation kubectl writes, so the two are interchangeable.
func (k *Kube) RestartDeployment(ctx context.Context, ns, name string, at time.Time) error {
	patch, _ := json.Marshal(map[string]any{"spec": map[string]any{"template": map[string]any{"metadata": map[string]any{
		"annotations": map[string]string{"kubectl.kubernetes.io/restartedAt": at.UTC().Format(time.RFC3339)}}}}})
	_, err := k.do(ctx, "PATCH", deployPath(ns, name), nil, "application/strategic-merge-patch+json", patch)
	return err
}

// Pod is the part of a pod the tools read.
type Pod struct {
	Metadata struct {
		Name              string            `json:"name"`
		CreationTimestamp string            `json:"creationTimestamp"`
		Labels            map[string]string `json:"labels"`
		OwnerReferences   []struct {
			Kind       string `json:"kind"`
			Name       string `json:"name"`
			Controller bool   `json:"controller"`
		} `json:"ownerReferences"`
	} `json:"metadata"`
	Spec struct {
		NodeName   string `json:"nodeName"`
		Containers []struct {
			Name  string `json:"name"`
			Image string `json:"image"`
		} `json:"containers"`
	} `json:"spec"`
	Status struct {
		Phase             string `json:"phase"`
		StartTime         string `json:"startTime"`
		ContainerStatuses []struct {
			Name         string `json:"name"`
			Ready        bool   `json:"ready"`
			RestartCount int    `json:"restartCount"`
		} `json:"containerStatuses"`
	} `json:"status"`
}

// ListPods lists the pods matching a label selector.
func (k *Kube) ListPods(ctx context.Context, ns, selector string) ([]Pod, error) {
	b, err := k.do(ctx, "GET", podsPath(ns), url.Values{"labelSelector": {selector}}, "", nil)
	if err != nil {
		return nil, err
	}
	var l struct {
		Items []Pod `json:"items"`
	}
	if err := json.Unmarshal(b, &l); err != nil {
		return nil, fmt.Errorf("pods in %s: %v", ns, err)
	}
	return l.Items, nil
}

// PodLog reads one container's log since sinceSeconds, at most limitBytes.
func (k *Kube) PodLog(ctx context.Context, ns, pod, container string, sinceSeconds, limitBytes int64) ([]byte, error) {
	q := url.Values{"container": {container}, "sinceSeconds": {fmt.Sprint(sinceSeconds)},
		"limitBytes": {fmt.Sprint(limitBytes)}, "timestamps": {"true"}}
	return k.do(ctx, "GET", podsPath(ns)+"/"+url.PathEscape(pod)+"/log", q, "", nil)
}

// Access is one SelfSubjectAccessReview question.
type Access struct {
	Namespace   string `json:"namespace"`
	Verb        string `json:"verb"`
	Group       string `json:"group,omitempty"`
	Resource    string `json:"resource"`
	Subresource string `json:"subresource,omitempty"`
	Name        string `json:"name,omitempty"`
}

// CanI asks the API server whether this token may do a (SelfSubjectAccessReview: every authenticated
// user may ask it about itself, so it needs no extra RBAC).
func (k *Kube) CanI(ctx context.Context, a Access) (bool, error) {
	body, _ := json.Marshal(map[string]any{"apiVersion": "authorization.k8s.io/v1", "kind": "SelfSubjectAccessReview",
		"spec": map[string]any{"resourceAttributes": a}})
	b, err := k.do(ctx, "POST", "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", nil, "application/json", body)
	if err != nil {
		return false, err
	}
	var r struct {
		Status struct {
			Allowed bool `json:"allowed"`
		} `json:"status"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return false, fmt.Errorf("selfsubjectaccessreview: %v", err)
	}
	return r.Status.Allowed, nil
}
