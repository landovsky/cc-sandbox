// Package k8sops is the k8s-ops MCP server (`ccsbx k8s-ops serve`, docs/k8s-ops.md, plan step 3 in
// docs/mcp-layer-path.md): a stdio MCP server with four narrow tools, rollout_restart(app),
// logs(app, since), get_pods(app) and can(action, entity). It exists to retire the kubectl Mac
// helper: hp agents ask for these actions over MCP, the endpoint asks the policy server, and only
// this process, under its own uid (ccsbx-mcp-wrap@k8s-ops), holds the service-account token.
//
// Why a ccsbx subcommand and not its own binary or client-go: the main module has zero third-party
// modules (client-go is hundreds), the API surface is five calls over plain HTTPS, and the ccsbx
// binary is already installed at /usr/local/bin/ccsbx, so step 3 adds no install artifact.
//
// config.go is the apps file: which apps exist, and for each its namespace and deployments. It is the
// only thing that says what an app name means, so it is checked like a credential: a file anyone but
// root (or this uid) could write is refused.
package k8sops

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"syscall"
)

// App is one app: the deployments the tools act on, in one namespace.
type App struct {
	Namespace   string   `json:"namespace"`
	Deployments []string `json:"deployments"`
}

// Apps maps an app name (the Cedar entity App::"<name>") to its App.
type Apps map[string]App

// appRe is an app name: what policies write as App::"<name>". No dots, slashes or upper case, so
// it never needs escaping in Cedar, a URL or a label.
var appRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// dnsLabel is a Kubernetes namespace or deployment name (RFC 1123 label).
var dnsLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// LoadApps reads and checks the apps file, refusing one others could have written (the server).
func LoadApps(path string) (Apps, error) {
	if err := checkOwned(path); err != nil {
		return nil, err
	}
	return parseApps(path)
}

// LoadAppsUnchecked reads the apps file without the owner check: for `rbac`, which only prints YAML
// and holds no token, so it also works on a checkout's copy (git keeps no write bits; umask 002
// makes it 0664).
func LoadAppsUnchecked(path string) (Apps, error) { return parseApps(path) }

func parseApps(path string) (Apps, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f struct {
		About string `json:"about"` // what the file is, for the reader (JSON has no comments)
		Apps  Apps   `json:"apps"`
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	if dec.More() {
		return nil, fmt.Errorf("%s: trailing data", path)
	}
	if len(f.Apps) == 0 {
		return nil, fmt.Errorf("%s: no apps", path)
	}
	for name, a := range f.Apps {
		if !appRe.MatchString(name) {
			return nil, fmt.Errorf("%s: app name %q: want [a-z0-9-], at most 63", path, name)
		}
		if !dnsLabel.MatchString(a.Namespace) {
			return nil, fmt.Errorf("%s: app %s: namespace %q is not a DNS label", path, name, a.Namespace)
		}
		if len(a.Deployments) == 0 {
			return nil, fmt.Errorf("%s: app %s: no deployments", path, name)
		}
		seen := map[string]bool{}
		for _, d := range a.Deployments {
			if !dnsLabel.MatchString(d) || seen[d] {
				return nil, fmt.Errorf("%s: app %s: deployment %q is not a DNS label or is listed twice", path, name, d)
			}
			seen[d] = true
		}
	}
	return f.Apps, nil
}

// Names is the sorted app names.
func (a Apps) Names() []string {
	var n []string
	for k := range a {
		n = append(n, k)
	}
	sort.Strings(n)
	return n
}

// checkOwned refuses a file that someone other than root or this uid could have written: a group- or
// other-writable file, or one owned by another user. The apps file says what an app name reaches and
// the CA file says whom the token is sent to, so either one swapped is the token sent elsewhere.
func checkOwned(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s: not a regular file", path)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s: group- or other-writable (%v): refused", path, fi.Mode().Perm())
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New(path + ": cannot read its owner")
	}
	if st.Uid != 0 && int(st.Uid) != os.Getuid() {
		return fmt.Errorf("%s: owned by uid %d, not root or this uid: refused", path, st.Uid)
	}
	return nil
}
