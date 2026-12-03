// Tests for the docker fence's forwarder (FD1). They guard that the token reaches fwd on stdin only,
// that fwd is up before the fence starts and gone when it ends, that the fence never joins the doors
// network, and that a doors network somebody else made (with a route out) is not used.

package backend

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const fwdSecrets = `{"token":"eyJTOKEN.secret.sig","key":"c2VlZHNlZWRzZWVkc2VlZHNlZWRzZWVkc2VlZHNlZWQ="}`

func fwdOf() *Fwd {
	return &Fwd{Image: "ghcr.io/landovsky/ccsbx@sha256:" + strings.Repeat("a", 64), Doors: []string{"model=http://172.31.250.1:8443", "egress=http://172.31.250.1:8081"},
		DoorsNet: "ccsbx-doors", DoorsSubnet: "172.31.250.0/24", Web: true, Secrets: []byte(fwdSecrets), Ready: 5 * time.Second}
}

// fakeDocker plays docker for a whole run: the doors network (doorsNet is what inspect says about it,
// "" = missing), the generation's subnet, fwd's start (stdin saved, then "serving" or startLine), and
// its address. Every argv is logged one per line.
func fakeDocker(t *testing.T, d, doorsNet, startLine string) (docker, log, stdin string) {
	log, stdin = filepath.Join(d, "log"), filepath.Join(d, "stdin")
	docker = filepath.Join(d, "docker")
	script := `#!/bin/sh
printf '%s\n' "$*" >> ` + log + `
case "$1 $2" in
"network inspect")
  for a; do last=$a; done
  case "$last" in
  ccsbx-doors) if [ -z "` + doorsNet + `" ]; then [ -f ` + d + `/made ] && echo "true 172.31.250.0/24 " && exit 0; echo "Error: No such network: ccsbx-doors" >&2; exit 1; fi; echo "` + doorsNet + `";;
  *) echo "172.18.0.0/16 ";;
  esac;;
"network create") case "$*" in *ccsbx-doors*) touch ` + d + `/made;; esac;;
"start -a") cat > ` + stdin + `; echo "` + startLine + `" >&2; [ "` + startLine + `" = "fwd: serving 172.18.0.2:8080" ] && sleep 30;;
"inspect --type") case "$*" in *IPAddress*) echo 172.18.0.2;; *) echo true;; esac;;
esac
exit 0
`
	if err := os.WriteFile(docker, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return
}

func runWithFwd(t *testing.T, doorsNet, startLine string) (log string, err error, s Spec) {
	d := vt(t)
	docker, log, stdin := fakeDocker(t, d, doorsNet, startLine)
	s = spec(t)
	s.NotEvid, s.OutGid, s.ServiceUID = false, 4243, 4242
	s.Chown = func(string, int, int) error { return nil }
	s.Fwd = fwdOf()
	var errb bytes.Buffer
	_, err = (&Runner{Docker: docker, Stderr: &errb}).Run(s)
	b, _ := os.ReadFile(log)
	if in, _ := os.ReadFile(stdin); err == nil && string(in) != fwdSecrets {
		t.Errorf("fwd's stdin got %q, want the secrets exactly", in)
	}
	return string(b), err, s
}

// context "the fence's model and web calls must leave through a forwarder that holds the token outside
// the fence (Q8)": fwd is created, joined to the fence's network, started with the secrets on stdin and
// serving before the fence starts; the fence finds it as "fwd"; at the end fwd goes before the network.
func TestRunStartsTheForwarderBeforeTheFenceAndRemovesItAfter(t *testing.T) {
	log, err, s := runWithFwd(t, "true 172.31.250.0/24 ", "fwd: serving 172.18.0.2:8080")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(log), "\n")
	idx := func(prefix string) int {
		for i, l := range lines {
			if strings.HasPrefix(l, prefix) {
				return i
			}
		}
		t.Fatalf("docker was never asked %q:\n%s", prefix, log)
		return -1
	}
	order := []int{idx("network create --internal -o com.docker.network.bridge.inhibit_ipv4=true"), idx("create -i --name " + s.FwdContainer()),
		idx("network connect " + s.Network() + " " + s.FwdContainer()), idx("start -a -i " + s.FwdContainer()),
		idx("run --rm"), idx("rm -f " + s.FwdContainer()), idx("network rm " + s.Network())}
	for i := 1; i < len(order); i++ {
		if order[i] <= order[i-1] {
			t.Fatalf("out of order at step %d:\n%s", i, log)
		}
	}
	run := lines[idx("run --rm")]
	if !strings.Contains(run, "--add-host fwd:172.18.0.2") {
		t.Errorf("the fence cannot find fwd: %s", run)
	}
	if strings.Contains(log, "ccsbx-doors") && strings.Contains(run, "ccsbx-doors") {
		t.Error("the fence was put on the doors network")
	}
	for _, l := range lines {
		if strings.Contains(l, "network connect ccsbx-doors") {
			t.Errorf("something was connected to the doors network after start: %s", l)
		}
	}
	if strings.Contains(log, "eyJTOKEN") || strings.Contains(log, "c2VlZHNl") {
		t.Fatal("the token or key was on a docker argv")
	}
}

// context "fwd's argv is the contract the fence's way out rests on": its own uid, no capabilities, a
// read-only root, only the doors network at create, listening only on the fence-net address.
func TestForwarderArgvIsHardenedAndCarriesNoSecret(t *testing.T) {
	s := spec(t)
	s.Fwd = fwdOf()
	s.Seccomp = "/etc/ccsbx/seccomp.json"
	a := s.FwdCreateArgs("172.18.0.0/16")
	for _, want := range [][]string{
		{"--user", "10002:10002"}, {"--read-only"}, {"--cap-drop", "ALL"}, {"--security-opt", "no-new-privileges"},
		{"--network", "ccsbx-doors"}, {"--listen", ":8080", "--listen-subnet", "172.18.0.0/16"}, {"--connect-listen", ":8081"},
		{"--door", "model=http://172.31.250.1:8443"}, {"--security-opt", "seccomp=/etc/ccsbx/seccomp.json"},
		{"--label", "ccsbx.sid=" + s.Sid},
		{"--sysctl", "net.ipv4.ip_forward=0"}, {"--sysctl", "net.ipv6.conf.all.disable_ipv6=1"},
	} {
		if !has(a, want...) {
			t.Errorf("fwd argv lacks %v: %v", want, a)
		}
	}
	j := strings.Join(a, " ")
	for _, bad := range []string{"--privileged", "-e ", "--env", "eyJTOKEN", "--network " + s.Network(), "-p ", "--publish"} {
		if strings.Contains(j, bad) {
			t.Errorf("fwd argv has %q: %s", bad, j)
		}
	}
	s.Fwd.Web = false
	if has(s.FwdCreateArgs("172.18.0.0/16"), "--connect-listen") {
		t.Error("the web route was started without being asked for")
	}
}

// context "a doors network someone made by hand could route out, and would then carry the token": a
// non-internal network, or one with another subnet, is refused rather than used.
func TestRunRefusesADoorsNetworkThatIsNotInternal(t *testing.T) {
	for _, said := range []string{"false 172.31.250.0/24 ", "true 10.0.0.0/24 "} {
		log, err, s := runWithFwd(t, said, "fwd: serving 172.18.0.2:8080")
		if err == nil || !strings.Contains(err.Error(), "--internal") {
			t.Errorf("%q: run went on: %v", said, err)
		}
		if strings.Contains(log, "run --rm") || strings.Contains(log, "create -i") {
			t.Errorf("%q: something started:\n%s", said, log)
		}
		if strings.Contains(log, "network create --internal -o") || s.Network() == "" {
			t.Errorf("%q: the fence network was made before the doors network was checked", said)
		}
	}
}

// context "first run on a fresh host": the doors network is made, internal, with the configured subnet.
func TestRunMakesTheDoorsNetworkWhenMissing(t *testing.T) {
	log, err, _ := runWithFwd(t, "", "fwd: serving 172.18.0.2:8080")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log, "network create --internal --subnet 172.31.250.0/24 --label ccsbx.doors=1 ccsbx-doors") {
		t.Errorf("doors network not made as configured:\n%s", log)
	}
}

// context "a fence with no working way out is not a session": fwd that does not serve stops the run
// before the fence starts, says why, and leaves no container behind.
func TestRunStopsWhenTheForwarderDoesNotServe(t *testing.T) {
	log, err, s := runWithFwd(t, "true 172.31.250.0/24 ", "fwd: door egress: cannot resolve x")
	if err == nil || !strings.Contains(err.Error(), "cannot resolve") {
		t.Fatalf("err %v", err)
	}
	if strings.Contains(log, "run --rm") {
		t.Error("the fence started without its forwarder")
	}
	if !strings.Contains(log, "rm -f "+s.FwdContainer()) {
		t.Error("the failed forwarder was left behind")
	}
}

func TestForwarderConfigIsChecked(t *testing.T) {
	for why, mod := range map[string]func(*Fwd){
		"a tag, not a digest":           func(f *Fwd) { f.Image = "ghcr.io/landovsky/ccsbx:latest" },
		"no doors":                      func(f *Fwd) { f.Doors = nil },
		"a door that is not a URL":      func(f *Fwd) { f.Doors = []string{"model=fwd"} },
		"web route with no egress door": func(f *Fwd) { f.Doors = f.Doors[:1] },
		"a doors subnet that is wrong":  func(f *Fwd) { f.DoorsSubnet = "172.31.250.1/24" },
		"a doors net name with flags":   func(f *Fwd) { f.DoorsNet = "--driver=host" },
		"no secrets":                    func(f *Fwd) { f.Secrets = nil },
	} {
		f := fwdOf()
		mod(f)
		if err := f.Check(); err == nil {
			t.Errorf("%s was accepted", why)
		}
	}
	if err := fwdOf().Check(); err != nil {
		t.Fatal(err)
	}
}

// context "gc after a crash": the forwarder of a dead run is found by its own derived name.
func TestGcFindsAnOrphanedForwarder(t *testing.T) {
	d := vt(t)
	state := filepath.Join(d, "state")
	os.MkdirAll(filepath.Join(state, "sessions"), 0o700)
	os.WriteFile(filepath.Join(state, "sessions", "s0abcdefgh.json"), []byte("{}"), 0o600)
	fake := filepath.Join(d, "docker")
	os.WriteFile(fake, []byte("#!/bin/sh\nif [ \"$1\" = ps ]; then printf 'ccsbx-fwd-s0abcdefgh-g1\\ts0abcdefgh\\t1\\nccsbx-fwd-s0abcdefgh-g2\\ts0abcdefgh\\t1\\n'; fi\n"), 0o755)
	o, err := (&Runner{Docker: fake}).Orphans(state)
	if err != nil {
		t.Fatal(err)
	}
	if len(o) != 1 || o[0].Name != "ccsbx-fwd-s0abcdefgh-g1" {
		t.Fatalf("%+v", o)
	}
}
