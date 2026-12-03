// gitsecret.go: refuse a git config that carries a credential. The gitdir (and, for a linked worktree,
// its commondir) is mounted read-only into the fence, so its `config` is readable there: a token in a
// remote URL, an http.extraheader or a credential file kept in the repository would be a secret in the
// fence (invariant: no secret in the fence). ccsbx start (ResolveGitDir), every docker generation
// (Spec.Prepare) and ccsbx-root run check it and fail closed, naming the fix.
//
// What counts: an http(s)/ftp(s) URL with any userinfo (a token is often the user part), any URL with a
// password (user:pass@), in remote.*.url / pushurl and in url.<base> / http.<url> / credential.<url>
// section names; any http.extraheader (the header is the credential); a credential.helper given
// --file (the store or cache file the repo points at). An ssh user alone (ssh://git@host, git@host:o/r)
// is not a secret and passes. Known limit: [include]/[includeIf] files are not followed (they are not
// mounted into the fence unless they sit in the gitdir, where `config` is the only file git reads).
package backend

import (
	"bufio"
	"bytes"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// GitConfigSecret returns an error naming the first credential-bearing setting in a git config file's
// text, or nil. A section header it cannot read is refused (fail closed).
func GitConfigSecret(name string, data []byte) error {
	section, sub := "", ""
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	ln := 0
	for sc.Scan() {
		ln++
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '[' {
			end := strings.LastIndexByte(line, ']')
			if end < 0 {
				return fmt.Errorf("%s:%d: a section header git config refuses to read; fix or remove it", name, ln)
			}
			hdr := strings.TrimSpace(line[1:end])
			sub = ""
			if i := strings.IndexByte(hdr, '"'); i >= 0 {
				section = strings.ToLower(strings.TrimSpace(hdr[:i]))
				sub = strings.TrimSuffix(hdr[i+1:], `"`)
				sub = strings.NewReplacer(`\"`, `"`, `\\`, `\`).Replace(sub)
			} else if i := strings.IndexByte(hdr, '.'); i >= 0 { // legacy [section.sub]
				section, sub = strings.ToLower(hdr[:i]), hdr[i+1:]
			} else {
				section = strings.ToLower(hdr)
			}
			if (section == "url" || section == "http" || section == "credential" || section == "remote") && urlSecret(sub) {
				return fmt.Errorf("%s:%d: [%s \"%s\"] has a credential in its URL: %s", name, ln, section, redactURL(sub), fixHint)
			}
			rest := strings.TrimSpace(line[end+1:])
			if rest == "" || rest[0] == '#' || rest[0] == ';' {
				continue
			}
			line = rest // "[section] key = value" on one line
		}
		key, val, _ := strings.Cut(line, "=")
		key = strings.ToLower(strings.TrimSpace(key))
		val = configValue(val)
		switch {
		case section == "remote" && (key == "url" || key == "pushurl") && urlSecret(val):
			return fmt.Errorf("%s:%d: remote %q %s has a credential in it (%s): %s", name, ln, sub, key, redactURL(val), fixHint)
		case section == "http" && key == "extraheader":
			return fmt.Errorf("%s:%d: http.extraheader is set (the header is a credential): %s", name, ln, fixHint)
		case section == "credential" && key == "helper" && strings.Contains(val, "--file"):
			return fmt.Errorf("%s:%d: credential.helper keeps a credential file (%q): %s", name, ln, val, fixHint)
		}
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("%s: %v", name, err)
	}
	return nil
}

const fixHint = "the gitdir is readable in the fence, so no credential may live in its config: remove it (git remote set-url <name> <url without user:token@>; git config --unset-all http.extraheader) and keep credentials in the owner's ~/.gitconfig or a credential helper outside the repo"

// configValue is a value as git reads it, closely enough to judge it: comments outside quotes dropped,
// quotes removed.
func configValue(v string) string {
	var b strings.Builder
	q := false
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c == '\\' && i+1 < len(v):
			i++
			b.WriteByte(v[i])
		case c == '"':
			q = !q
		case !q && (c == '#' || c == ';'):
			return strings.TrimSpace(b.String())
		default:
			b.WriteByte(c)
		}
	}
	return strings.TrimSpace(b.String())
}

// urlSecret: an http(s)/ftp(s) URL with any userinfo, or any URL with a password.
func urlSecret(s string) bool {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || u.User == nil {
		return false
	}
	if _, has := u.User.Password(); has {
		return true
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "ftp", "ftps":
		return true
	}
	return false
}

// redactURL drops the userinfo, so the error never prints the credential.
func redactURL(s string) string {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || u.User == nil {
		return "<url>"
	}
	u.User = url.User("***")
	return u.String()
}

// checkGitConfigSecrets runs GitConfigSecret on a git directory's config and config.worktree.
func checkGitConfigSecrets(dir string) error {
	for _, n := range []string{"config", "config.worktree"} {
		p := filepath.Join(dir, n)
		b, err := readSmall(p, 1<<20)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return fmt.Errorf("%s: %w", p, err)
		}
		if err := GitConfigSecret(p, b); err != nil {
			return err
		}
	}
	return nil
}
