// tools.go is the four tools. Names are action + entity (irreversible (c) in docs/mcp-layer-path.md
// §5): policies and templates are written as Action::"mcp__k8s-ops__<tool>" and App::"<app>", so a
// rename breaks every approved policy.
//
// Arguments are read strictly: exact key spelling, no unknown key, no duplicate, strings only. The
// policy server maps the argument "app" to the Cedar resource App::"<app>" (--entities
// k8s-ops=App:app). If this server read {"App":"x"} or {"app":"a","app":"b"} the way Go's
// encoding/json does (case-folded, last wins), the policy would judge one app and this server would
// act on another.
package k8sops

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Tool names. Fixed: see the file header.
const (
	ToolRestart = "rollout_restart"
	ToolLogs    = "logs"
	ToolPods    = "get_pods"
	ToolCan     = "can"
)

// Actions are the tools that act on an app, in the order can("*") reports them.
var Actions = []string{ToolPods, ToolLogs, ToolRestart}

// Ops holds what a call needs.
type Ops struct {
	Apps        Apps
	Kube        *Kube
	MaxSince    time.Duration
	MaxLogBytes int64
	MaxPods     int
	Now         func() time.Time
}

// errArgs is a bad call by the agent: a tool error it can read and correct, never an API call.
type errArgs struct{ msg string }

func (e errArgs) Error() string { return e.msg }

func argErr(f string, a ...any) error { return errArgs{fmt.Sprintf(f, a...)} }

// strictObject reads one JSON object's top level: keys exactly as written, values raw. Duplicate keys
// and keys equal under case folding are refused, since another parser may pick either of them.
func strictObject(raw json.RawMessage) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	t, err := dec.Token()
	if err != nil || t != json.Delim('{') {
		return nil, errors.New("want a JSON object")
	}
	out := map[string]json.RawMessage{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, errors.New("bad JSON")
		}
		k, _ := t.(string)
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, errors.New("bad JSON")
		}
		for seen := range out {
			// EqualFold is Unicode simple folding, the same as encoding/json's (ſ = s, Kelvin = k)
			if strings.EqualFold(seen, k) {
				return nil, fmt.Errorf("key %q given twice (or twice up to case)", clean(k, 40))
			}
		}
		out[k] = v
	}
	if t, err := dec.Token(); err != nil || t != json.Delim('}') {
		return nil, errors.New("bad JSON")
	}
	if _, err := dec.Token(); err == nil {
		return nil, errors.New("trailing data after the object")
	}
	return out, nil
}

// args reads a tool's arguments: only the keys in allowed, each a string; required ones present.
func args(raw json.RawMessage, required []string, optional ...string) (map[string]string, error) {
	if len(bytes.TrimSpace(raw)) == 0 || string(bytes.TrimSpace(raw)) == "null" {
		raw = json.RawMessage(`{}`)
	}
	obj, err := strictObject(raw)
	if err != nil {
		return nil, argErr("arguments: %v", err)
	}
	ok := map[string]bool{}
	for _, k := range append(append([]string{}, required...), optional...) {
		ok[k] = true
	}
	out := map[string]string{}
	for k, v := range obj {
		if !ok[k] {
			return nil, argErr("unknown argument %q (this tool takes %s)", clean(k, 40), strings.Join(append(append([]string{}, required...), optional...), ", "))
		}
		var s string
		if err := json.Unmarshal(v, &s); err != nil {
			return nil, argErr("argument %q must be a string", k)
		}
		out[k] = s
	}
	for _, k := range required {
		if _, has := out[k]; !has {
			return nil, argErr("missing argument %q", k)
		}
	}
	return out, nil
}

func (o *Ops) app(name string) (App, error) {
	a, ok := o.Apps[name]
	if !ok {
		return App{}, argErr("unknown app %q: this server knows %s", clean(name, 64), strings.Join(o.Apps.Names(), ", "))
	}
	return a, nil
}

// Call runs one tool. A tool-level failure (bad arguments, an API error) is text with isError; only
// an unknown tool name is a protocol error (errUnknownTool).
func (o *Ops) Call(ctx context.Context, tool string, raw json.RawMessage) (string, error) {
	switch tool {
	case ToolRestart:
		a, err := args(raw, []string{"app"})
		if err != nil {
			return "", err
		}
		return o.restart(ctx, a["app"])
	case ToolPods:
		a, err := args(raw, []string{"app"})
		if err != nil {
			return "", err
		}
		return o.pods(ctx, a["app"])
	case ToolLogs:
		a, err := args(raw, []string{"app"}, "since")
		if err != nil {
			return "", err
		}
		return o.logs(ctx, a["app"], a["since"])
	case ToolCan:
		a, err := args(raw, []string{"action", "entity"})
		if err != nil {
			return "", err
		}
		return o.can(ctx, a["action"], a["entity"])
	}
	return "", errUnknownTool
}

var errUnknownTool = errors.New("unknown tool")

func jsonText(v any) string {
	b, _ := json.MarshalIndent(v, "", "  ")
	return string(b)
}

// ---- rollout_restart ----------------------------------------------------------------------------------------

func (o *Ops) restart(ctx context.Context, name string) (string, error) {
	a, err := o.app(name)
	if err != nil {
		return "", err
	}
	at := o.Now()
	var done []string
	for _, d := range a.Deployments {
		if err := o.Kube.RestartDeployment(ctx, a.Namespace, d, at); err != nil {
			// say what already restarted: a retry restarts those again, which is harmless but visible
			return "", fmt.Errorf("restart %s/%s: %v (already restarted: %s)", a.Namespace, d, err, orNone(done))
		}
		done = append(done, d)
	}
	return jsonText(map[string]any{"app": name, "namespace": a.Namespace, "restarted": done,
		"restarted_at": at.UTC().Format(time.RFC3339), "next": "get_pods(app) shows the new pods as they roll"}), nil
}

func orNone(s []string) string {
	if len(s) == 0 {
		return "none"
	}
	return strings.Join(s, ", ")
}

// ---- get_pods -----------------------------------------------------------------------------------------------

// selector builds a label selector from a deployment's matchLabels. matchExpressions are refused, not
// dropped: dropped, the selector would match more pods than the deployment's.
func selector(ns, name string, d *Deployment) (string, error) {
	if len(d.Spec.Selector.MatchExpressions) > 0 {
		return "", fmt.Errorf("deployment %s/%s selects pods with matchExpressions, which this server does not read", ns, name)
	}
	if len(d.Spec.Selector.MatchLabels) == 0 {
		return "", fmt.Errorf("deployment %s/%s has no matchLabels", ns, name)
	}
	var ks []string
	for k := range d.Spec.Selector.MatchLabels {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	var parts []string
	for _, k := range ks {
		parts = append(parts, k+"="+d.Spec.Selector.MatchLabels[k])
	}
	return strings.Join(parts, ","), nil
}

type podSet struct {
	deployment string
	pods       []Pod
}

// podsOf lists each deployment's pods, at most MaxPods in all.
func (o *Ops) podsOf(ctx context.Context, a App) ([]podSet, bool, error) {
	var out []podSet
	n, cut := 0, false
	for _, dn := range a.Deployments {
		d, err := o.Kube.GetDeployment(ctx, a.Namespace, dn)
		if err != nil {
			return nil, false, fmt.Errorf("deployment %s/%s: %v", a.Namespace, dn, err)
		}
		sel, err := selector(a.Namespace, dn, d)
		if err != nil {
			return nil, false, err
		}
		ps, err := o.Kube.ListPods(ctx, a.Namespace, sel)
		if err != nil {
			return nil, false, fmt.Errorf("pods of %s/%s: %v", a.Namespace, dn, err)
		}
		sort.Slice(ps, func(i, j int) bool { return ps[i].Metadata.Name < ps[j].Metadata.Name })
		if n+len(ps) > o.MaxPods {
			ps, cut = ps[:o.MaxPods-n], true
		}
		n += len(ps)
		out = append(out, podSet{dn, ps})
	}
	return out, cut, nil
}

func (o *Ops) pods(ctx context.Context, name string) (string, error) {
	a, err := o.app(name)
	if err != nil {
		return "", err
	}
	sets, cut, err := o.podsOf(ctx, a)
	if err != nil {
		return "", err
	}
	type row struct {
		Name       string   `json:"name"`
		Deployment string   `json:"deployment"`
		Phase      string   `json:"phase"`
		Ready      string   `json:"ready"`
		Restarts   int      `json:"restarts"`
		Started    string   `json:"started,omitempty"`
		Node       string   `json:"node,omitempty"`
		Images     []string `json:"images"`
	}
	rows := []row{}
	for _, s := range sets {
		for _, p := range s.pods {
			r := row{Name: p.Metadata.Name, Deployment: s.deployment, Phase: p.Status.Phase, Started: p.Status.StartTime, Node: p.Spec.NodeName, Images: []string{}}
			ready := 0
			for _, c := range p.Status.ContainerStatuses {
				if c.Ready {
					ready++
				}
				r.Restarts += c.RestartCount
			}
			r.Ready = strconv.Itoa(ready) + "/" + strconv.Itoa(len(p.Spec.Containers))
			for _, c := range p.Spec.Containers {
				r.Images = append(r.Images, c.Image)
			}
			rows = append(rows, r)
		}
	}
	out := map[string]any{"app": name, "namespace": a.Namespace, "pods": rows}
	if cut {
		out["truncated"] = fmt.Sprintf("more than %d pods; the rest are not shown", o.MaxPods)
	}
	return jsonText(out), nil
}

// ---- logs ---------------------------------------------------------------------------------------------------

// sinceRe: a whole number of seconds, minutes or hours ("90s", "15m", "2h"). Stricter than
// time.ParseDuration on purpose: one obvious spelling, so a policy condition on context.args.since
// can't be passed by writing the same span another way.
var sinceRe = regexp.MustCompile(`^([1-9][0-9]{0,5})([smh])$`)

// DefaultSince is the span logs reads when since is not given.
const DefaultSince = 15 * time.Minute

func parseSince(s string, max time.Duration) (time.Duration, error) {
	if s == "" {
		return DefaultSince, nil
	}
	m := sinceRe.FindStringSubmatch(s)
	if m == nil {
		return 0, argErr("since %q: want a whole number and s, m or h, such as 90s, 15m, 2h", clean(s, 20))
	}
	n, _ := strconv.Atoi(m[1])
	d := time.Duration(n) * map[string]time.Duration{"s": time.Second, "m": time.Minute, "h": time.Hour}[m[2]]
	if d > max {
		return 0, argErr("since %s is longer than this server allows (%s)", s, max)
	}
	return d, nil
}

func (o *Ops) logs(ctx context.Context, name, since string) (string, error) {
	a, err := o.app(name)
	if err != nil {
		return "", err
	}
	d, err := parseSince(since, o.MaxSince)
	if err != nil {
		return "", err
	}
	sets, cut, err := o.podsOf(ctx, a)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	left := o.MaxLogBytes
	fmt.Fprintf(&b, "# logs of app %s (namespace %s), last %s, at most %d bytes in all\n", name, a.Namespace, d, o.MaxLogBytes)
	if cut {
		fmt.Fprintf(&b, "# more than %d pods: only the first %d are read\n", o.MaxPods, o.MaxPods)
	}
	for _, s := range sets {
		if len(s.pods) == 0 {
			fmt.Fprintf(&b, "\n== deployment %s: no pods\n", s.deployment)
		}
		for _, p := range s.pods {
			for _, c := range p.Spec.Containers {
				if left <= 0 {
					fmt.Fprintf(&b, "\n== %s/%s: not read, the byte limit is used up\n", p.Metadata.Name, c.Name)
					continue
				}
				fmt.Fprintf(&b, "\n== pod %s container %s (deployment %s)\n", p.Metadata.Name, c.Name, s.deployment)
				lg, err := o.Kube.PodLog(ctx, a.Namespace, p.Metadata.Name, c.Name, int64(d/time.Second), left)
				if err != nil {
					fmt.Fprintf(&b, "(could not read: %v)\n", err)
					continue
				}
				if int64(len(lg)) > left {
					lg = lg[:left]
				}
				left -= int64(len(lg))
				b.Write(lg)
				if len(lg) > 0 && lg[len(lg)-1] != '\n' {
					b.WriteByte('\n')
				}
				if left <= 0 {
					b.WriteString("(cut: the byte limit is used up)\n")
				}
			}
		}
	}
	return b.String(), nil
}

// ---- can ----------------------------------------------------------------------------------------------------

// entityRe is the Cedar form App::"<name>"; a bare name is accepted too.
var entityRe = regexp.MustCompile(`^App::"([^"\\]*)"$`)

// checks is what each action needs from the API, per deployment where it has a name.
func checks(action string, a App) []Access {
	var out []Access
	for _, d := range a.Deployments {
		switch action {
		case ToolRestart:
			out = append(out, Access{Namespace: a.Namespace, Verb: "patch", Group: "apps", Resource: "deployments", Name: d})
		case ToolPods, ToolLogs:
			out = append(out, Access{Namespace: a.Namespace, Verb: "get", Group: "apps", Resource: "deployments", Name: d})
		}
	}
	switch action {
	case ToolPods:
		out = append(out, Access{Namespace: a.Namespace, Verb: "list", Resource: "pods"})
	case ToolLogs:
		out = append(out, Access{Namespace: a.Namespace, Verb: "list", Resource: "pods"},
			Access{Namespace: a.Namespace, Verb: "get", Resource: "pods", Subresource: "log"})
	}
	return out
}

func (o *Ops) can(ctx context.Context, action, entity string) (string, error) {
	name := entity
	if m := entityRe.FindStringSubmatch(entity); m != nil {
		name = m[1]
	}
	var acts []string
	switch action {
	case "*":
		acts = Actions
	case ToolRestart, ToolLogs, ToolPods:
		acts = []string{action}
	default:
		return "", argErr("action %q: want one of %s, %s, %s or * (all)", clean(action, 40), ToolPods, ToolLogs, ToolRestart)
	}
	type check struct {
		Access
		Allowed bool   `json:"allowed"`
		Error   string `json:"error,omitempty"`
	}
	type answer struct {
		Action  string  `json:"action"`
		Cedar   string  `json:"cedar_action"`
		Allowed bool    `json:"allowed"`
		Why     string  `json:"why"`
		Checks  []check `json:"checks,omitempty"`
	}
	out := map[string]any{"entity": `App::"` + clean(name, 64) + `"`,
		"note": "what this server and its service account can do on the entity. Whether this session may is the policy server's decision: propose a Cedar policy that asks for no more than this."}
	a, known := o.Apps[name]
	var answers []answer
	for _, act := range acts {
		an := answer{Action: act, Cedar: `Action::"mcp__k8s-ops__` + act + `"`}
		if !known {
			an.Why = "unknown app: this server acts only on " + strings.Join(o.Apps.Names(), ", ")
			answers = append(answers, an)
			continue
		}
		an.Allowed = true
		for _, c := range checks(act, a) {
			ok, err := o.Kube.CanI(ctx, c)
			ch := check{Access: c, Allowed: ok}
			if err != nil {
				ch.Error = err.Error()
			}
			if !ok {
				an.Allowed = false
			}
			an.Checks = append(an.Checks, ch)
		}
		if an.Allowed {
			an.Why = "the app is configured here and the service account's RBAC allows every API call the action makes"
		} else {
			an.Why = "the service account's RBAC refuses at least one API call the action makes (see checks)"
		}
		answers = append(answers, an)
	}
	out["actions"] = answers
	return jsonText(out), nil
}
