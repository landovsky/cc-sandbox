// Tests for the docker fence's forwarder in `ccsbx-root run` (FD1). They guard that the token is minted
// by root from the validated record only (the caller adds nothing), that it travels to the backend for
// fwd's stdin and nowhere else, that the fence is pointed at fwd's routes, and that the generation's
// token is revoked when it ends.

package rootcmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/landovsky/cc-sandbox/internal/backend"
	"github.com/landovsky/cc-sandbox/internal/token"
)

const fwdImg = "ghcr.io/landovsky/ccsbx@sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"

const dockerDoors = "docker_fwd_image = \"" + fwdImg + "\"\ndocker_doors = [\"model=http://172.31.250.1:8443\", \"egress=http://172.31.250.1:8081\"]\n"

// seenBackend is the fake backend, plus a copy of the forwarder's secrets as Run received them (root
// clears its own copy afterwards).
type seenBackend struct {
	*fakeBackend
	secrets []byte
}

func (b *seenBackend) Run(s backend.Spec, files map[string][]byte, stage Stager, in io.Reader, out, errw io.Writer) (int, error) {
	if s.Fwd != nil {
		b.secrets = append([]byte(nil), s.Fwd.Secrets...)
	}
	return b.fakeBackend.Run(s, files, stage, in, out, errw)
}

type mintRec struct {
	claims  []token.Claims
	revokes []token.RevokeBody
}

func fwdFx(t *testing.T, extra string, mintErr error) (*fx, *seenBackend, *mintRec) {
	f := newFx(t)
	f.writeConfig(extra)
	sb := &seenBackend{fakeBackend: f.fb}
	f.d.NewBackend = func(docker string, m Mounter) Backend { f.fb.docker = docker; return sb }
	now := time.Unix(1_800_000_000, 0)
	f.d.Now = func() time.Time { return now }
	m := &mintRec{}
	f.d.MintFwd = func(_ context.Context, _ *Config, c token.Claims) ([]byte, error) {
		m.claims = append(m.claims, c)
		if mintErr != nil {
			return nil, mintErr
		}
		return []byte(`{"token":"tok-S3CRET-9f3","key":"key-S3CRET-9f3"}`), nil
	}
	f.d.RevokeToken = func(_ context.Context, _ *Config, b token.RevokeBody) error {
		m.revokes = append(m.revokes, b)
		return nil
	}
	return f, sb, m
}

func managedEnv(t *testing.T, f *fx) map[string]string {
	t.Helper()
	var ms struct {
		Env map[string]string `json:"env"`
	}
	if err := json.Unmarshal(f.fb.files["managed/managed-settings.json"], &ms); err != nil {
		t.Fatal(err)
	}
	return ms.Env
}

// context "the docker fence's model and web calls have to leave through a forwarder that alone holds
// the token (Q8)": root mints it from the record it validated and hands it to the backend for fwd.
func TestRunMintsTheTokenFromTheRecordAndGivesItToTheForwarderOnly(t *testing.T) {
	f, sb, m := fwdFx(t, dockerDoors, nil)
	code, out := f.call("run", sid)
	if code != 7 || len(f.fb.ran) != 1 {
		t.Fatalf("exit %d: %s", code, out)
	}
	if len(m.claims) != 1 {
		t.Fatalf("minted %d times", len(m.claims))
	}
	c := m.claims[0]
	if c.Sub != "tomas/hp-ubuntu/"+sid+"/g2" || c.Label != f.rec.Label || c.Billing != "stub" || c.Profile != "dev-default" ||
		strings.Join(c.Aud, ",") != "ccsbx-model,ccsbx-egress" || c.Exp != f.d.Now().Add(12*time.Hour).Unix() {
		t.Errorf("claims %+v", c)
	}
	s := f.fb.ran[0]
	if s.Fwd == nil || s.Fwd.Image != fwdImg || !s.Fwd.Web || s.Fwd.DoorsNet != "ccsbx-doors" || s.Fwd.DoorsSubnet != "172.31.250.0/24" || len(s.Fwd.Doors) != 2 {
		t.Fatalf("forwarder %+v", s.Fwd)
	}
	if string(sb.secrets) != `{"token":"tok-S3CRET-9f3","key":"key-S3CRET-9f3"}` {
		t.Errorf("the backend got %q", sb.secrets)
	}
	if bytes.Contains(s.Fwd.Secrets, []byte("S3CRET")) {
		t.Error("root kept its copy of the secrets after the run")
	}
	for name, b := range f.fb.files {
		if bytes.Contains(b, []byte("S3CRET")) {
			t.Errorf("the secrets are in the fence's file %s", name)
		}
	}
	if strings.Contains(out, "S3CRET") {
		t.Error("the token reached the caller's output")
	}
	env := managedEnv(t, f)
	if env["ANTHROPIC_BASE_URL"] != "http://fwd:8080/model" || env["HTTPS_PROXY"] != "http://fwd:8081" {
		t.Errorf("the fence is not pointed at fwd's routes: base %q proxy %q", env["ANTHROPIC_BASE_URL"], env["HTTPS_PROXY"])
	}
}

// context "fwd routes /<door>/<path>": without /model the fence's /v1/messages would be refused as
// "not a door route", so the shipped default carries it.
func TestTheDefaultModelRouteNamesTheModelDoor(t *testing.T) {
	if Defaults().BaseURL != "http://fwd:8080/model" {
		t.Fatalf("base_url default %q", Defaults().BaseURL)
	}
}

// context "no web route configured": no HTTPS_PROXY rather than one that leads nowhere.
func TestNoEgressDoorMeansNoProxyInTheFence(t *testing.T) {
	f, _, _ := fwdFx(t, "docker_fwd_image = \""+fwdImg+"\"\ndocker_doors = [\"model=http://172.31.250.1:8443\"]\n", nil)
	if code, out := f.call("run", sid); code != 7 {
		t.Fatalf("exit %d: %s", code, out)
	}
	if _, ok := managedEnv(t, f)["HTTPS_PROXY"]; ok || f.fb.ran[0].Fwd.Web {
		t.Error("a web route without an egress door")
	}
}

// context "a fence must not start with a way out it cannot use": a failed mint stops the run before
// docker is asked for anything.
func TestRunStopsWhenTheTokenCannotBeMinted(t *testing.T) {
	f, _, m := fwdFx(t, dockerDoors, errors.New("signer refused: root signs only tokens bound to a generation key"))
	code, out := f.call("run", sid)
	if code == 0 || code == 7 || len(f.fb.ran) != 0 {
		t.Fatalf("exit %d, ran %d: %s", code, len(f.fb.ran), out)
	}
	if !strings.Contains(out, "mint the session token") || len(m.revokes) != 0 {
		t.Errorf("%s (revokes %d)", out, len(m.revokes))
	}
}

// context "the generation is over": the token is revoked at the doors (fwd, its only holder, is gone).
func TestRunRevokesTheTokenWhenTheGenerationEnds(t *testing.T) {
	f, _, m := fwdFx(t, dockerDoors+"revoke_doors = [\"http://172.31.250.1:9443\"]\n", nil)
	if code, out := f.call("run", sid); code != 7 {
		t.Fatalf("exit %d: %s", code, out)
	}
	if len(m.revokes) != 1 || m.revokes[0] != (token.RevokeBody{Owner: "tomas", Machine: "hp-ubuntu", Sid: sid, Gen: 2}) {
		t.Errorf("revokes %+v", m.revokes)
	}
}

// context "before the doors exist (FD2, FD4)": a root config without docker_doors still runs the fence,
// says out loud that it has no way out, and mints nothing.
func TestRunWithoutDoorsSaysTheFenceHasNoWayOut(t *testing.T) {
	f, _, m := fwdFx(t, "", nil)
	code, out := f.call("run", sid)
	if code != 7 || f.fb.ran[0].Fwd != nil || len(m.claims) != 0 {
		t.Fatalf("exit %d fwd %v minted %d: %s", code, f.fb.ran[0].Fwd, len(m.claims), out)
	}
	if !strings.Contains(out, "no forwarder") {
		t.Errorf("silent: %s", out)
	}
}

// context "the root config is root's policy for every docker session's way out": a forwarder that
// could not be what it says is refused when the file loads, not at the first session.
func TestDockerForwarderConfigIsChecked(t *testing.T) {
	f := newFx(t)
	p := filepath.Join(f.dir, "etc", "c.toml")
	base := "allowed_roots = [\"" + f.roots + "\"]\nmachine = \"m\"\n"
	for why, extra := range map[string]string{
		"doors with no fwd image":    "docker_doors = [\"model=http://172.31.250.1:8443\"]\n",
		"a tag as the fwd image":     "docker_fwd_image = \"ghcr.io/landovsky/ccsbx:latest\"\ndocker_doors = [\"model=http://172.31.250.1:8443\"]\n",
		"an image from elsewhere":    "docker_fwd_image = \"ghcr.io/evil/ccsbx@sha256:" + strings.Repeat("e", 64) + "\"\ndocker_doors = [\"model=http://172.31.250.1:8443\"]\n",
		"a door that is no URL":      "docker_fwd_image = \"" + fwdImg + "\"\ndocker_doors = [\"model\"]\n",
		"a web proxy with no egress": "docker_fwd_image = \"" + fwdImg + "\"\ndocker_doors = [\"model=http://172.31.250.1:8443\"]\nfetch_url = \"http://fwd:8081\"\n",
		"a token longer than 12 h":   dockerDoors + "docker_token_hours = 13\n",
		"a doors net with a flag":    dockerDoors + "docker_doors_net = \"--driver=host\"\n",
		"a relative signer socket":   dockerDoors + "docker_signer_socket = \"sign.sock\"\n",
	} {
		put(t, p, base+extra, 0o644)
		if _, err := LoadConfig(p, os.Getuid()); err == nil {
			t.Errorf("accepted: %s", why)
		}
	}
	put(t, p, base+dockerDoors, 0o644)
	if _, err := LoadConfig(p, os.Getuid()); err != nil {
		t.Fatalf("allow twin refused: %v", err)
	}
}
