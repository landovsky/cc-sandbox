// Tests of the git-config credential refusal. Why: the gitdir (and a linked worktree's commondir) is
// mounted read-only into the fence, so a token in its config is a secret the agent can read. The
// start, every generation and ccsbx-root run must refuse it, fail closed, without printing it, and
// must not refuse the ordinary ssh and https remotes every repo has.
package backend

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const tok = "ghp_SECRETSECRETSECRET"

// context: the ways a credential ends up in a repo's config (a clone with a token in the URL, a CI
// recipe's extraheader, a store helper pointed at a file) must each be refused.
func TestACredentialInTheRepoConfigIsRefused(t *testing.T) {
	for why, cfg := range map[string]string{
		"a token as the URL's user (git clone https://TOKEN@github.com/...)": "[remote \"origin\"]\n\turl = https://" + tok + "@github.com/acme/w.git\n",
		"user and token in the URL":                                   "[remote \"origin\"]\n\turl = https://x-access-token:" + tok + "@github.com/acme/w.git\n",
		"a token in the push URL only":                                "[remote \"origin\"]\n\turl = https://github.com/acme/w.git\n\tpushurl = https://" + tok + "@github.com/acme/w.git\n",
		"quoted, odd case":                                            "[Remote \"origin\"]\n\tURL = \"https://" + tok + "@github.com/acme/w.git\" # c\n",
		"an insteadOf base carrying the token":                        "[url \"https://" + tok + "@github.com/\"]\n\tinsteadOf = https://github.com/\n",
		"http.extraheader (actions/checkout's AUTHORIZATION header)":  "[http \"https://github.com/\"]\n\textraheader = AUTHORIZATION: basic " + tok + "\n",
		"plain http.extraheader":                                      "[http]\n\textraHeader = Authorization: Bearer " + tok + "\n",
		"a store helper keeping its file in the repo":                 "[credential]\n\thelper = store --file=.git/creds\n",
		"an ssh URL with a password":                                  "[remote \"o\"]\n\turl = ssh://git:" + tok + "@host/r.git\n",
		"legacy [remote.origin] header":                               "[remote.origin]\n\turl = https://" + tok + "@github.com/a/b\n",
		"a header git cannot read (fail closed)":                      "[remote \"origin\"\n\turl = https://github.com/a/b\n",
		"a raw % in the password (url.Parse fails)":                   "[remote \"o\"]\n\turl = https://u:p%zz" + tok + "@h/x\n",
		"scp-like user:password@host:path":                            "[remote \"o\"]\n\turl = user:" + tok + "@h:o/r\n",
		"a proxy with a password":                                     "[http]\n\tproxy = http://u:" + tok + "@px:3128\n",
		"a remote's proxy with a password":                            "[remote \"o\"]\n\tproxy = http://u:" + tok + "@px:3128\n",
		"a submodule URL with a token (git submodule init copies it)": "[submodule \"s\"]\n\turl = https://" + tok + "@h/x\n",
		"a UTF-8 BOM before the first header":                         "\xef\xbb\xbf[remote \"o\"]\n\turl = https://" + tok + "@h/x\n",
		"a value continued with a backslash":                          "[remote \"o\"]\n\turl = \\\nhttps://" + tok + "@h/x\n",
		"CRLF line ends":                                              "[remote \"o\"]\r\n\turl = https://" + tok + "@h/x\r\n",
		"a header comment with a ] in it":                             "[http \"https://" + tok + "@h/\"] # see [1]\n\tsslVerify = true\n",
		"an inline helper echoing a password":                         "[credential]\n\thelper = \"!f() { echo password=" + tok + "; }; f\"\n",
	} {
		err := GitConfigSecret("config", []byte(cfg))
		if err == nil {
			t.Errorf("%s: not refused", why)
			continue
		}
		if strings.Contains(err.Error(), tok) {
			t.Errorf("%s: the refusal prints the credential: %v", why, err)
		}
	}
}

// context: the remotes every repo has carry no secret; refusing them would make every start fail.
func TestOrdinaryRemotesPass(t *testing.T) {
	cfg := `[core]
	repositoryformatversion = 0
[remote "origin"]
	url = git@github.com:acme/w.git
	fetch = +refs/heads/*:refs/remotes/origin/*
[remote "up"]
	url = ssh://git@github.com/acme/w.git
[remote "https"]
	url = https://github.com/acme/w.git ; a comment
[credential]
	helper = cache
[credential "https://github.com"]
	username = tomas
[branch "main"]
	remote = origin
`
	if err := GitConfigSecret("config", []byte(cfg)); err != nil {
		t.Fatalf("an ordinary config was refused: %v", err)
	}
}

// context: the start (ResolveGitDir) must refuse before anything is mounted, on a plain repo and on a
// linked worktree, whose commondir's config is the one that holds the remotes.
func TestStartRefusesARepoWhoseConfigHoldsAToken(t *testing.T) {
	s, repo, wt, _ := linkedSpec(t) // resolved while the config was clean
	cfg := filepath.Join(repo, ".git", "config")
	b, _ := os.ReadFile(cfg)
	if err := os.WriteFile(cfg, append(b, []byte("[remote \"origin\"]\n\turl = https://"+tok+"@github.com/acme/w.git\n")...), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{wt, repo} {
		_, err := ResolveGitDir(w, os.Getuid())
		if err == nil || !strings.Contains(err.Error(), "credential") || strings.Contains(err.Error(), tok) {
			t.Errorf("%s: want a refusal naming the credential, without it: %v", w, err)
		}
	}
	// and every later generation: Prepare re-checks the recorded gitdir and its commondir
	if err := s.Prepare(); err == nil || !strings.Contains(err.Error(), "credential") {
		t.Errorf("a generation started with a token in the mounted config: %v", err)
	}
}
