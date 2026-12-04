// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

//go:build realhost

package realhost

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	bouncer = "/usr/bin/labgrid-bouncer"
	config  = "/etc/labgrid-bouncer/config.toml"
)

// Helpers installed on the laptop: "as USER CMD..." runs a command as
// that user with the stock client on PATH; the two scripts use the
// stock client library (RemotePlace and SerialDriver) for the console.
const asScript = `#!/bin/sh
u=$1
shift
cd /tmp
exec runuser -u "$u" -- env HOME=/home/$u LG_COORDINATOR=laptop:20408 PATH=/opt/labgrid/bin:/usr/bin:/bin "$@"
`

const consolePy = `# One round trip through the stock console: argv place, token.
import sys, tempfile
from labgrid import Environment
from labgrid.protocol import ConsoleProtocol
place, token = sys.argv[1], sys.argv[2]
env = tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False)
env.write("targets:\n  main:\n    resources:\n      RemotePlace:\n        name: %s\n"
          "    drivers:\n      SerialDriver: {}\n" % place)
env.close()
t = Environment(env.name).get_target("main")
c = t.get_driver(ConsoleProtocol, activate=False)
t.activate(c)
c.write(token.encode() + b"\n")
c.expect(place + " says: " + token, timeout=10)
print("console round trip ok")
t.deactivate(c)
`

const holdConsolePy = `# Holds the stock console open, one round trip every 300 ms; exits 1
# on the first failure. argv: place, stamp file for the count.
import sys, tempfile, time
from labgrid import Environment
from labgrid.protocol import ConsoleProtocol
place, stamp = sys.argv[1], sys.argv[2]
env = tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False)
env.write("targets:\n  main:\n    resources:\n      RemotePlace:\n        name: %s\n"
          "    drivers:\n      SerialDriver: {}\n" % place)
env.close()
t = Environment(env.name).get_target("main")
c = t.get_driver(ConsoleProtocol, activate=False)
t.activate(c)
n = 0
try:
    while True:
        c.write(b"tick-%d\n" % n)
        c.expect(place + " says: tick-%d" % n, timeout=5)
        n += 1
        with open(stamp, "w") as f:
            f.write(str(n))
        time.sleep(0.3)
except Exception as e:
    print("console ended after %d round trips: %r" % (n, e))
    sys.exit(1)
`

// trial carries what the steps share.
type trial struct {
	*rig
	t      *testing.T
	oldDeb string
	newDeb string
}

func TestTrial(t *testing.T) {
	r := newRig(t)
	tr := &trial{rig: r, t: t}
	tr.oldDeb, tr.newDeb = tr.build()
	if os.Getenv("LB_REALHOST_KEEP") == "1" {
		r.rigCmd(30*time.Minute, "up")
	} else {
		r.rigCmd(45*time.Minute, "reset")
	}
	tr.prepare()
	full := r.arch == "amd64"
	steps := []struct {
		name string
		full bool // amd64 only; the arm64 run is reduced
		f    func(*testing.T)
	}{
		{"baseline", true, tr.baseline},
		{"setup observe", false, tr.setupObserve},
		{"observe work", false, tr.observeWork},
		{"observe report", false, tr.observeReport},
		{"enforce", false, tr.enforce},
		{"enforce work", false, tr.enforceWork},
		{"release ends console forward write", false, tr.releaseEnds},
		{"session record not written", true, tr.notRecorded},
		{"metrics file", true, tr.metricsFile},
		{"leftovers", true, tr.leftovers},
		{"reboot with place held", false, tr.reboot},
		{"KillUserProcesses", true, tr.killUserProcesses},
		{"lingering user", true, tr.linger},
		{"serial console login", true, tr.serialConsoleLogin},
		{"coordinator down and back", true, tr.coordinator},
		{"exporter restart", true, tr.exporterRestart},
		{"daemon crash", true, tr.daemonCrash},
		{"hidepid by hand", true, tr.hidepid},
		{"upgrade", false, tr.upgrade},
		{"package removal and purge", false, tr.removePackage},
	}
	only := os.Getenv("LB_REALHOST_STEPS")
	for _, s := range steps {
		if s.full && !full {
			continue
		}
		if only != "" && !strings.Contains(","+only+",", ","+s.name+",") {
			continue
		}
		t0 := time.Now()
		ok := t.Run(strings.ReplaceAll(s.name, " ", "_"), func(t *testing.T) {
			tr.t = t
			tr.rig.t = t
			tr.releaseAll()
			s.f(t)
		})
		tr.t, tr.rig.t = t, t
		t.Logf("STEP %s: %v in %v", s.name, map[bool]string{true: "pass", false: "FAIL"}[ok],
			time.Since(t0).Round(time.Second))
		if !ok {
			tr.dumpLogs()
		}
	}
}

// build makes two debs of this tree for rack-01's architecture with
// the project's own packaging: "old" is installed first, "new" is the
// upgrade. They differ in their version only.
func (tr *trial) build() (string, string) {
	tr.t.Helper()
	dir := tr.t.TempDir()
	debArch := map[string]string{"amd64": "amd64", "arm64": "arm64", "armhf": "armhf"}[tr.arch]
	goarch := map[string]string{"amd64": "amd64", "arm64": "arm64", "armhf": "arm"}[tr.arch]
	var debs []string
	for _, v := range []string{"trial1", "trial2"} {
		bin := filepath.Join(dir, "labgrid-bouncer-"+v)
		cmd := exec.Command("go", "build", "-trimpath", "-ldflags", "-X main.version=0~"+v, "-o", bin, "./cmd/labgrid-bouncer")
		cmd.Dir = "../.."
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+goarch, "GOARM=7")
		if b, err := cmd.CombinedOutput(); err != nil {
			tr.t.Fatalf("go build: %v\n%s", err, b)
		}
		cmd = exec.Command("sh", "packaging/deb/build.sh", bin, debArch, "0~"+v+"-1", dir)
		cmd.Dir = "../.."
		cmd.Env = append(os.Environ(), "SOURCE_DATE_EPOCH=0",
			"DEB_MAINTAINER=labgrid-bouncer maintainers <maintainers@example.invalid>")
		if b, err := cmd.CombinedOutput(); err != nil {
			tr.t.Fatalf("deb build: %v\n%s", err, b)
		}
		// The file name has "-" where the version has "~".
		debs = append(debs, filepath.Join(dir, "labgrid-bouncer_0-"+v+"-1_"+debArch+".deb"))
	}
	return debs[0], debs[1]
}

// prepare installs the helpers, attaches the boards, creates the places
// and logs what runs where.
func (tr *trial) prepare() {
	r := tr.rig
	r.push("laptop", "/usr/local/bin/as", "0755", asScript)
	r.push("laptop", "/opt/trial/console.py", "0644", consolePy)
	r.push("laptop", "/opt/trial/holdconsole.py", "0644", holdConsolePy)
	r.must("laptop", "install -d -m 1777 /var/tmp/trial")
	r.attachBoard("board-01")
	r.attachBoard("board-02")
	if _, ok := eventually(2*time.Minute, time.Second, func() bool {
		out, code := r.lg("admin", "resources")
		return code == 0 && strings.Contains(out, "rack-01/board-01/NetworkUSBMassStorage") &&
			strings.Contains(out, "rack-01/board-02/NetworkSerialPort")
	}); !ok {
		tr.t.Fatal("the exporter did not publish board-01 and board-02")
	}
	for _, p := range []string{"board-01", "board-02"} {
		out := r.mustLg("admin", "places")
		if !strings.Contains(out, p) {
			r.mustLg("admin", "-p "+p+" create")
			r.mustLg("admin", "-p "+p+" add-match 'rack-01/"+p+"/*'")
		}
	}
	for _, c := range []struct{ host, what, cmd string }{
		{"rack-01", "os", ". /etc/os-release && echo $PRETTY_NAME"},
		{"rack-01", "kernel", "uname -rm"},
		{"rack-01", "sshd", "sshd -V 2>&1"},
		{"rack-01", "systemd", "systemctl --version | head -1"},
		{"rack-01", "ser2net", "ser2net -v"},
		{"laptop", "labgrid", "/opt/labgrid/bin/python3 -c 'import importlib.metadata as m; print(m.version(\"labgrid\"))'"},
		{"laptop", "python", "python3 --version"},
	} {
		out, _ := r.sh(c.host, time.Minute, c.cmd)
		tr.t.Logf("VERSION %s %s: %s", c.host, c.what, strings.TrimSpace(out))
	}
}

// releaseAll frees both places, whoever holds them.
func (tr *trial) releaseAll() {
	for _, p := range []string{"board-01", "board-02"} {
		tr.lg("admin", "-p "+p+" release -k")
	}
}

func (tr *trial) dumpLogs() {
	for _, c := range []struct{ host, cmd string }{
		{"rack-01", "journalctl -u labgrid-bouncer -n 60 --no-pager"},
		{"rack-01", "journalctl -t labgrid-bouncer -n 30 --no-pager"},
		{"rack-01", "journalctl -u ssh -n 30 --no-pager"},
		{"rack-01", "journalctl -u labgrid-exporter -n 20 --no-pager"},
		{"laptop", "journalctl -u labgrid-coordinator -n 20 --no-pager"},
		{"laptop", "for f in /var/tmp/trial/*.log; do echo \"== $f\"; tail -n 5 \"$f\"; done"},
	} {
		out, _ := tr.sh(c.host, time.Minute, c.cmd)
		tr.t.Logf("==== %s: %s\n%s", c.host, c.cmd, out)
	}
}

// loginTimes logs in n times as u and returns each login's duration,
// measured on the laptop.
func (tr *trial) loginTimes(u string, n int) []time.Duration {
	tr.t.Helper()
	out, code := tr.as(u, 5*time.Minute, fmt.Sprintf(`for i in $(seq %d); do
s=$(date +%%s%%N); ssh -o BatchMode=yes rack-01 true || exit 1; e=$(date +%%s%%N)
echo $(( (e - s) / 1000 )); done`, n))
	if code != 0 {
		tr.t.Fatalf("timed logins as %s: exit %d\n%s", u, code, out)
	}
	var ds []time.Duration
	for _, f := range strings.Fields(out) {
		us, err := strconv.Atoi(f)
		if err != nil {
			tr.t.Fatalf("timed logins: %q", out)
		}
		ds = append(ds, time.Duration(us)*time.Microsecond)
	}
	return ds
}

// logLoginTimes measures logins as u with another session of the
// account open, so that systemd's per-user manager does not start and
// stop with each login: that alone costs about 0.4 s and varies.
func (tr *trial) logLoginTimes(what, u string) {
	tr.t.Helper()
	hold := tr.bg(u, "timing-hold", "ssh -o BatchMode=yes rack-01 sleep 599")
	time.Sleep(3 * time.Second)
	ds := tr.loginTimes(u, 20)
	hold.stop()
	tr.sh("rack-01", 30*time.Second, "pkill -u labgrid -x -f 'sleep 599'; true")
	m, p := stats(ds)
	tr.t.Logf("TIMING login %s: median %v, p90 %v over %d logins", what, m.Round(time.Millisecond),
		p.Round(time.Millisecond), len(ds))
}

// wantLogin asserts that u's login is admitted (ok) or refused.
func (tr *trial) wantLogin(u string, ok bool, why string) {
	tr.t.Helper()
	out, code := tr.login(u, "echo in-as-$(id -un)")
	switch {
	case ok && (code != 0 || !strings.Contains(out, "in-as-labgrid")):
		tr.t.Fatalf("%s (%s): login refused, want admitted: exit %d\n%s", u, why, code, out)
	case !ok && code == 0:
		tr.t.Fatalf("%s (%s): login admitted, want refused\n%s", u, why, out)
	case !ok && !strings.Contains(out, "Permission denied"):
		tr.t.Fatalf("%s (%s): login failed for another reason: exit %d\n%s", u, why, code, out)
	}
}

func (tr *trial) wantRoot(ok bool, why string) {
	tr.t.Helper()
	out, code := tr.as("admin", time.Minute, "ssh -o BatchMode=yes root@rack-01 id -un")
	if (code == 0) != ok {
		tr.t.Fatalf("admin as root (%s): exit %d, want admitted=%v\n%s", why, code, ok, out)
	}
}

func (tr *trial) acquire(u, place string) {
	tr.t.Helper()
	tr.mustLg(u, "-p "+place+" acquire")
}

func (tr *trial) release(u, place string) {
	tr.t.Helper()
	tr.mustLg(u, "-p "+place+" release")
}

// consoleAfterRestart waits up to a minute for the console of a place
// held across an exporter restart: labgrid publishes the serial port's
// ser2net port only once the exporter has started it again.
func (tr *trial) consoleAfterRestart(u string, t0 time.Time, what string) {
	tr.t.Helper()
	var out string
	if _, ok := eventually(time.Minute, 2*time.Second, func() bool {
		var code int
		out, code = tr.as(u, 2*time.Minute, "/opt/labgrid/bin/python3 /opt/trial/console.py board-01 "+u+"-after-"+strings.ReplaceAll(what, " ", "-"))
		return code == 0
	}); !ok {
		tr.t.Fatalf("%s: console of a place held across the %s does not work:\n%s", u, what, lastLine(out))
	}
	timing(tr.t, what+" to a working console of the held place", time.Since(t0))
}

// consoleRoundTrip sends a fresh token through the stock console and
// checks that the board received it and the user got the answer.
func (tr *trial) consoleRoundTrip(u, place string) {
	tr.t.Helper()
	token := fmt.Sprintf("%s-%d", u, time.Now().UnixNano())
	out, code := tr.as(u, 2*time.Minute, "/opt/labgrid/bin/python3 /opt/trial/console.py "+place+" "+token)
	if code != 0 || !strings.Contains(out, "console round trip ok") {
		tr.t.Fatalf("%s: console on %s: exit %d\n%s", u, place, code, out)
	}
	if !tr.boards[place].received(token) {
		tr.t.Fatalf("%s: board %s did not receive %s", u, place, token)
	}
}

// work is what a holder of board-01 does: the console both ways, an
// image written to the USB stick with the stock driver and read back,
// a file copied to the board and a command run there, a file copied to
// the host.
func (tr *trial) work(u string) {
	tr.t.Helper()
	tr.consoleRoundTrip(u, "board-01")

	img := "/var/tmp/trial/" + u + ".img"
	sum := strings.Fields(tr.must("laptop", "as "+u+" sh -c "+shq("head -c 8M /dev/urandom >"+img)+" && sha256sum "+img))[0]
	t0 := time.Now()
	if out, code := tr.lg(u, "-p board-01 write-image "+img); code != 0 {
		tr.t.Fatalf("%s: write-image: exit %d\n%s", u, code, out)
	}
	timing(tr.t, "write-image 8 MiB", time.Since(t0))
	out, code := tr.login(u, "dd if=/dev/sda bs=1M count=8 status=none | sha256sum")
	if code != 0 || !strings.Contains(out, sum) {
		tr.t.Fatalf("%s: the stick does not hold the image: exit %d, want %s\n%s", u, code, sum, out)
	}

	f := "/var/tmp/trial/" + u + ".txt"
	tr.must("laptop", "as "+u+" sh -c "+shq("echo payload-"+u+" >"+f))
	if out, code := tr.lg(u, "-p board-01 scp "+f+" :/tmp/"+u+".txt"); code != 0 {
		tr.t.Fatalf("%s: scp to the board: exit %d\n%s", u, code, out)
	}
	out, code = tr.lg(u, "-p board-01 ssh 'cat /tmp/"+u+".txt; id -un'")
	if code != 0 || !strings.Contains(out, "payload-"+u) || !strings.Contains(out, "board") {
		tr.t.Fatalf("%s: command on the board: exit %d\n%s", u, code, out)
	}
	out, code = tr.as(u, time.Minute, "scp -q "+f+" rack-01:"+u+".txt && ssh rack-01 cat "+u+".txt")
	if code != 0 || !strings.Contains(out, "payload-"+u) {
		tr.t.Fatalf("%s: scp to rack-01: exit %d\n%s", u, code, out)
	}
}

// --- steps ---

func (tr *trial) baseline(t *testing.T) {
	tr.wantLogin("alice", true, "principals file")
	tr.wantLogin("carol", true, "principals file")
	tr.wantRoot(true, "principals file")
	tr.logLoginTimes("without the bouncer", "alice")
}

func (tr *trial) setupObserve(t *testing.T) {
	tr.copyFile("rack-01", tr.oldDeb, "/root/labgrid-bouncer-old.deb", "0644")
	out := tr.must("rack-01", "dpkg -i /root/labgrid-bouncer-old.deb 2>&1")
	t.Logf("dpkg -i:\n%s", out)
	if _, code := tr.sh("rack-01", time.Minute, "test -e /etc/ssh/sshd_config.d/00-labgrid-bouncer.conf || systemctl cat labgrid-bouncer.service"); code == 0 {
		t.Fatal("installing the package set something up")
	}
	tr.wantLogin("carol", true, "package installed, not set up")
	out = tr.must("rack-01", bouncer+" setup --coordinator laptop:20408 --accounts labgrid 2>&1")
	t.Logf("setup:\n%s", out)
	for _, want := range []string{"set up in observe mode", "previous rule: answers with /etc/ssh/auth_principals/%u", "sshd: reloaded ssh.service"} {
		if !strings.Contains(out, want) {
			t.Errorf("setup output lacks %q", want)
		}
	}
	cfg := tr.must("rack-01", "cat "+config)
	if !strings.Contains(cfg, `previous_principals_file = "/etc/ssh/auth_principals/%u"`) {
		t.Fatalf("config does not keep the previous principals file:\n%s", cfg)
	}
	tr.must("rack-01", `printf 'bypass_principals = ["admin"]\nexempt_accounts = ["root"]\n' >>`+config+
		` && systemctl restart labgrid-bouncer.service`)
	tr.waitConnected()
	tr.hostNameTime("setup")
	tr.wantRoot(true, "observe")
}

// waitConnected waits for the daemon's picture of the coordinator.
// hostNameTime logs how long the daemon's last start took to know the
// host's name (it refuses logins it decides until then), and whether
// it had to wait for DNS.
func (tr *trial) hostNameTime(what string) {
	tr.t.Helper()
	out, _ := tr.sh("rack-01", 30*time.Second, "journalctl -u labgrid-bouncer -b -o short-unix --no-pager | "+
		"grep -E 'Started labgrid-bouncer|host name known|full name is not known yet|DNS gave no answer' | tail -n 20")
	var started, known float64
	waited := false
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) == 0 {
			continue
		}
		ts, err := strconv.ParseFloat(f[0], 64)
		if err != nil {
			continue
		}
		switch {
		case strings.Contains(l, "Started labgrid-bouncer"):
			started, known, waited = ts, 0, false
		case strings.Contains(l, "host name known"):
			known = ts
		default:
			waited = true
		}
	}
	if started == 0 || known == 0 {
		tr.t.Logf("LOG host name after %s: not seen in the journal (configured host?)\n%s", what, out)
		return
	}
	timing(tr.t, "daemon start to host name known after "+what, time.Duration((known-started)*float64(time.Second)))
	tr.t.Logf("LOG host name after %s: waited for DNS: %v", what, waited)
}

func (tr *trial) waitConnected() time.Duration {
	tr.t.Helper()
	d, ok := eventually(3*time.Minute, time.Second, func() bool {
		out, _ := tr.sh("rack-01", 30*time.Second, bouncer+" status")
		return strings.Contains(out, "coordinator: connected")
	})
	if !ok {
		tr.t.Fatal("daemon: no picture of the coordinator")
	}
	return d
}

func (tr *trial) observeWork(t *testing.T) {
	tr.acquire("alice", "board-01")
	tr.acquire("bob", "board-02")
	tr.work("alice")
	tr.consoleRoundTrip("bob", "board-02")
	tr.wantLogin("carol", true, "observe mode, no place")
	s := tr.bg("alice", "observe-session", "ssh -o BatchMode=yes rack-01 sleep 600")
	tr.waitSessions("alice", 1)
	tr.release("alice", "board-01")
	tr.wantLogin("alice", true, "observe mode, released")
	time.Sleep(3 * time.Second)
	if done, _ := s.done(); done {
		t.Fatalf("observe mode ended alice's session: %s", s.log())
	}
	tr.release("bob", "board-02")
}

// waitSessions waits until status lists n sessions whose line names u.
func (tr *trial) waitSessions(u string, n int) {
	tr.t.Helper()
	var out string
	if _, ok := eventually(30*time.Second, time.Second, func() bool {
		out, _ = tr.sh("rack-01", 30*time.Second, bouncer+" status")
		return strings.Count(out, "\n  "+u+" (labgrid) pid") >= n
	}); !ok {
		tr.t.Fatalf("status does not list %d sessions of %s:\n%s", n, u, out)
	}
}

func (tr *trial) observeReport(t *testing.T) {
	rep := tr.must("rack-01", bouncer+" report")
	t.Logf("report:\n%s", rep)
	for _, re := range []string{`would be refused: [1-9]`, `would be ended: [1-9]`, `(?m)^\s+\*?\s*carol\*?\s+0\s+[1-9]`} {
		if !regexp.MustCompile(re).MatchString(rep) {
			t.Errorf("report does not match %s", re)
		}
	}
	cs, code := tr.sh("rack-01", 5*time.Minute, bouncer+" check-setup")
	t.Logf("check-setup (exit %d):\n%s", code, cs)
	if code != 0 || !strings.Contains(cs, "0 error") {
		t.Errorf("check-setup: exit %d", code)
	}
	st := tr.must("rack-01", bouncer+" status; "+bouncer+" status --user carol")
	t.Logf("status:\n%s", st)
	if !strings.Contains(st, "mode: observe") || !strings.Contains(st, "carol: would be refused in enforce mode") {
		t.Errorf("status lacks the mode or carol's answer")
	}
	m := tr.must("rack-01", bouncer+" metrics")
	for _, re := range []string{`labgrid_bouncer_mode\{mode="observe"\} 1`, `labgrid_bouncer_coordinator_connected 1`,
		`labgrid_bouncer_checks_total\{outcome="would_deny",reason="no_place"\} [1-9]`,
		`labgrid_bouncer_sessions_ended_total\{reason="no_place"\} [1-9]`} {
		if !regexp.MustCompile(re).MatchString(m) {
			t.Errorf("metrics do not match %s:\n%s", re, m)
		}
	}
	tr.logLoginTimes("observe mode", "alice")
}

func (tr *trial) enforce(t *testing.T) {
	tr.must("rack-01", `sed -i 's/^mode = "observe"/mode = "enforce"/' `+config+` && systemctl restart labgrid-bouncer.service`)
	tr.waitConnected()
	cs, code := tr.sh("rack-01", 5*time.Minute, bouncer+" check-setup --strict")
	t.Logf("check-setup --strict (exit %d):\n%s", code, cs)
	if code != 0 || !regexp.MustCompile(`(?m)^ok\s+mode: enforce`).MatchString(cs) {
		t.Fatalf("check-setup --strict: exit %d", code)
	}
}

func (tr *trial) enforceWork(t *testing.T) {
	tr.wantLogin("alice", false, "holds nothing")
	tr.wantRoot(true, "exempt principal")
	t0 := time.Now()
	tr.acquire("alice", "board-01")
	tr.wantLogin("alice", true, "holds board-01")
	timing(t, "acquire to first admitted login", time.Since(t0))
	tr.work("alice")
	tr.acquire("bob", "board-02")
	tr.consoleRoundTrip("bob", "board-02")
	tr.wantLogin("bob", true, "holds board-02")
	tr.wantLogin("carol", false, "holds nothing")
	tr.logLoginTimes("enforce mode", "alice")
	st := tr.must("rack-01", bouncer+" status --user carol")
	if !strings.Contains(st, "carol: refused: holds no place on this host") {
		t.Errorf("status --user carol:\n%s", st)
	}
	tr.release("alice", "board-01")
	tr.wantLogin("alice", false, "released")
	tr.wantLogin("bob", true, "still holds board-02")
	tr.release("bob", "board-02")
	j := tr.must("rack-01", "journalctl -t labgrid-bouncer --since -10min --no-pager | grep 'query=principals.*decision=deny' | tail -n 3")
	t.Logf("refusals in the system log:\n%s", j)
	if !strings.Contains(j, `why="daemon denied: holds no place on this host"`) {
		t.Errorf("no refusal with its reason in the system log")
	}
}

// releaseEnds: a console held open, a session to the board through
// the forward, and an image write in progress all end on release.
func (tr *trial) releaseEnds(t *testing.T) {
	// A command session without a terminal outlives its ssh client;
	// those of earlier steps would be counted here.
	tr.sh("rack-01", 30*time.Second, "pkill -u labgrid -x sleep; pkill -u board; true")
	big := "/var/tmp/trial/big.img"
	tr.must("laptop", "[ -f "+big+" ] || as alice sh -c "+shq("head -c 256M /dev/urandom >"+big))
	tr.acquire("alice", "board-01")
	con := tr.bg("alice", "hold-console", "/opt/labgrid/bin/python3 /opt/trial/holdconsole.py board-01 /var/tmp/trial/hold-console.count")
	fwd := tr.bg("alice", "board-session", "labgrid-client -p board-01 ssh 'sleep 600'")
	wr := tr.bg("alice", "write", "labgrid-client -p board-01 write-image "+big)
	if _, ok := eventually(2*time.Minute, 500*time.Millisecond, func() bool {
		out, _ := tr.sh("rack-01", 30*time.Second, "pgrep -u labgrid -x dd >/dev/null && pgrep -u board -x sleep >/dev/null && echo yes")
		n, _ := tr.sh("laptop", 30*time.Second, "cat /var/tmp/trial/hold-console.count")
		return strings.Contains(out, "yes") && strings.TrimSpace(n) != ""
	}); !ok {
		t.Fatalf("the console, board session and write did not all start:\nconsole: %s\nboard: %s\nwrite: %s",
			con.log(), fwd.log(), wr.log())
	}
	tr.release("alice", "board-01")
	for _, p := range []*bgProc{con, fwd, wr} {
		d, ok := eventually(30*time.Second, 200*time.Millisecond, func() bool { done, _ := p.done(); return done })
		_, status := p.done()
		if !ok || status == "0" {
			t.Errorf("%s: not ended by the release (exit %q)\n%s", p.name, status, p.log())
			continue
		}
		timing(t, "release to end of "+p.name, d)
		t.Logf("LOG %s ended with exit %s: %s", p.name, status, lastLine(p.log()))
	}
	d, ok := eventually(30*time.Second, 200*time.Millisecond, func() bool {
		_, code := tr.sh("rack-01", 30*time.Second, "pgrep -u labgrid -x dd || pgrep -u labgrid -x sshd || pgrep -u labgrid -x sleep")
		return code == 1
	})
	if !ok {
		out, _ := tr.sh("rack-01", 30*time.Second, "ps -o pid,user,args -u labgrid,board")
		t.Fatalf("processes left on rack-01 after the release:\n%s", out)
	}
	timing(t, "release to no ssh process of the holder on rack-01", d)
	// The board's own ssh service is not rack-01's sshd: what was
	// started there through the forward is the board's to end.
	out, _ := tr.sh("rack-01", 30*time.Second, "pgrep -u board -a sleep")
	t.Logf("LOG on the board after the release (its own ssh service): %q", strings.TrimSpace(out))
	tr.sh("rack-01", 30*time.Second, "pkill -u board; true")
}

// sleeping reports whether the shared account runs "sleep N" (also
// as /usr/bin/sleep, as systemd-run starts it).
func (tr *trial) sleeping(n int) bool {
	_, code := tr.sh("rack-01", 30*time.Second, fmt.Sprintf("pgrep -u labgrid -f '^(/usr/bin/)?sleep %d$'", n))
	return code == 0
}

func lastLine(s string) string {
	l := strings.Split(strings.TrimSpace(s), "\n")
	return l[len(l)-1]
}

// leftovers: what an ended login left in its session scope (tmux,
// nohup, setsid) ends with the release; another holder's stays.
func (tr *trial) leftovers(t *testing.T) {
	tr.acquire("alice", "board-01")
	tr.acquire("bob", "board-02")
	leave := func(u, sock string, base int) {
		out, code := tr.login(u, fmt.Sprintf(`tmux -L %s new-session -d 'sleep %d'
nohup sleep %d >/dev/null 2>&1 &
setsid -f sleep %d </dev/null >/dev/null 2>&1
true`, sock, base+1, base+2, base+3))
		if code != 0 {
			t.Fatalf("%s: leaving processes: exit %d\n%s", u, code, out)
		}
	}
	leave("alice", "alice", 1000)
	leave("bob", "bob", 2000)
	// bob opens a window in alice's tmux server: it belongs to alice's
	// session scope (a documented limit).
	if out, code := tr.login("bob", "tmux -L alice new-window -d 'sleep 2004'"); code != 0 {
		t.Fatalf("bob: window in alice's tmux: %d\n%s", code, out)
	}
	alive := tr.sleeping
	for _, n := range []int{1001, 1002, 1003, 2001, 2002, 2003, 2004} {
		if !alive(n) {
			t.Fatalf("sleep %d is not running before the release", n)
		}
	}
	t0 := time.Now()
	tr.release("alice", "board-01")
	d, ok := eventually(30*time.Second, 500*time.Millisecond, func() bool {
		return !alive(1001) && !alive(1002) && !alive(1003)
	})
	if !ok {
		out, _ := tr.sh("rack-01", 30*time.Second, "ps -o pid,args -u labgrid; loginctl list-sessions")
		t.Fatalf("alice's leftovers still run 30 s after her release:\n%s", out)
	}
	timing(t, "release to end of tmux, nohup and setsid leftovers", d)
	time.Sleep(5 * time.Second)
	for _, n := range []int{2001, 2002, 2003} {
		if !alive(n) {
			t.Errorf("bob's sleep %d ended with alice's release", n)
		}
	}
	t.Logf("LOG bob's window in alice's tmux after alice's release: running=%v", alive(2004))
	_ = t0
	tr.release("bob", "board-02")
	if _, ok := eventually(30*time.Second, 500*time.Millisecond, func() bool {
		return !alive(2001) && !alive(2002) && !alive(2003)
	}); !ok {
		t.Errorf("bob's leftovers still run 30 s after his release")
	}
}

// reboot: places held across a reboot of rack-01.
func (tr *trial) reboot(t *testing.T) {
	tr.acquire("alice", "board-01")
	tr.wantLogin("alice", true, "holds board-01")
	s := tr.bg("alice", "pre-reboot", "ssh -o BatchMode=yes rack-01 sleep 3000")
	tr.waitSessions("alice", 1)
	before := tr.must("rack-01", "cat /var/lib/labgrid-bouncer/sessions.json; echo; cat /proc/sys/kernel/random/boot_id")
	t.Logf("before the reboot:\n%s", before)
	t0 := time.Now()
	tr.sh("rack-01", 30*time.Second, "systemctl reboot")
	time.Sleep(5 * time.Second)
	timeout := 3 * time.Minute
	if tr.arch != "amd64" {
		timeout = 20 * time.Minute
	}
	if _, ok := eventually(timeout, 2*time.Second, func() bool {
		_, code := tr.sh("rack-01", 30*time.Second, "systemctl is-system-running --wait >/dev/null; true")
		return code == 0
	}); !ok {
		t.Fatal("rack-01 did not come back")
	}
	timing(t, "reboot to ssh", time.Since(t0))
	tr.waitConnected()
	timing(t, "reboot to the daemon's picture of the coordinator", time.Since(t0))
	tr.hostNameTime("the reboot")
	if done, _ := s.done(); !done {
		t.Errorf("the session from before the reboot is still running on the laptop")
	}
	st := tr.must("rack-01", bouncer+" status")
	t.Logf("status after the reboot:\n%s", st)
	if strings.Contains(st, "(labgrid) pid") {
		t.Errorf("status lists a session after the reboot before anyone logged in")
	}
	j := tr.must("rack-01", "journalctl -b -u labgrid-bouncer --no-pager | head -n 30")
	t.Logf("daemon log after the reboot:\n%s", j)
	if !strings.Contains(tr.must("laptop", "as alice labgrid-client -p board-01 show"), "acquired: laptop/alice") {
		t.Fatal("alice's place was lost")
	}
	// The exporter starts with the host; until it is connected again
	// its places count for coordinator_grace only (then they are
	// forgotten and their holders refused), so the holder's login waits
	// for it. On a slow host that can take longer than the grace.
	if _, ok := eventually(3*time.Minute, time.Second, func() bool {
		out, _ := tr.sh("rack-01", 30*time.Second, bouncer+" status")
		return strings.Contains(out, "coordinator: connected") && !strings.Contains(out, "not connected")
	}); !ok {
		t.Fatal("the exporter did not connect again after the reboot")
	}
	timing(t, "reboot to the exporter connected again", time.Since(t0))
	if f, _ := tr.sh("rack-01", 30*time.Second, "journalctl -b -u labgrid-bouncer --no-pager | grep -c 'forgotten: its places no longer count'"); strings.TrimSpace(f) != "0" {
		t.Logf("LOG the exporter took longer than coordinator_grace after the reboot: its places were forgotten until it connected")
	}
	tr.wantLogin("alice", true, "holds board-01 after the reboot")
	tr.wantLogin("carol", false, "holds nothing after the reboot")
	tr.wantRoot(true, "exempt after the reboot")
	tr.consoleAfterRestart("alice", t0, "reboot")
	s2 := tr.bg("alice", "post-reboot", "ssh -o BatchMode=yes rack-01 sleep 3001")
	tr.waitSessions("alice", 1)
	tr.release("alice", "board-01")
	if _, ok := eventually(30*time.Second, 500*time.Millisecond, func() bool { d, _ := s2.done(); return d }); !ok {
		t.Errorf("alice's session after the reboot did not end on release")
	}
}

func (tr *trial) killUserProcesses(t *testing.T) {
	start := time.Now()
	tr.must("rack-01", "mkdir -p /etc/systemd/logind.conf.d && printf '[Login]\\nKillUserProcesses=yes\\n' >/etc/systemd/logind.conf.d/50-trial.conf")
	defer func() {
		tr.must("rack-01", "rm -f /etc/systemd/logind.conf.d/50-trial.conf")
		tr.rebootAndWait()
	}()
	tr.rebootAndWait()
	tr.acquire("alice", "board-01")
	if out, code := tr.login("alice", "nohup sleep 1102 >/dev/null 2>&1 & tmux -L kup new-session -d 'sleep 1103'; true"); code != 0 {
		t.Fatalf("alice: %d\n%s", code, out)
	}
	d, ok := eventually(30*time.Second, 500*time.Millisecond, func() bool {
		_, code := tr.sh("rack-01", 30*time.Second, "pgrep -u labgrid -f 'sleep 110[23]'")
		return code == 1
	})
	t.Logf("LOG KillUserProcesses=yes: leftovers ended by logind at logout: %v (after %v)", ok, d.Round(time.Millisecond))
	s := tr.bg("alice", "kup-session", "ssh -o BatchMode=yes rack-01 sleep 600")
	tr.waitSessions("alice", 1)
	tr.release("alice", "board-01")
	if _, ok := eventually(30*time.Second, 500*time.Millisecond, func() bool { d, _ := s.done(); return d }); !ok {
		t.Errorf("session not ended on release with KillUserProcesses=yes")
	}
	tr.noDaemonErrors("KillUserProcesses=yes", start)
}

// rebootAndWait reboots rack-01 and waits for the daemon's picture.
func (tr *trial) rebootAndWait() {
	tr.t.Helper()
	tr.sh("rack-01", 30*time.Second, "systemctl reboot")
	time.Sleep(5 * time.Second)
	timeout := 3 * time.Minute
	if tr.arch != "amd64" {
		timeout = 20 * time.Minute
	}
	if _, ok := eventually(timeout, 2*time.Second, func() bool {
		_, code := tr.sh("rack-01", 30*time.Second, "systemctl is-system-running --wait >/dev/null; true")
		return code == 0
	}); !ok {
		tr.t.Fatal("rack-01 did not come back")
	}
	tr.waitConnected()
}

// noDaemonErrors fails on errors in the daemon's log of the last
// minutes and logs its warnings.
func (tr *trial) noDaemonErrors(what string, since time.Time) {
	tr.t.Helper()
	out, _ := tr.sh("rack-01", 30*time.Second, fmt.Sprintf("journalctl -u labgrid-bouncer --since @%d --no-pager | grep -E 'level=(WARN|ERROR)'", since.Unix()))
	if strings.Contains(out, "level=ERROR") {
		tr.t.Errorf("%s: errors in the daemon's log:\n%s", what, out)
	} else if strings.TrimSpace(out) != "" {
		tr.t.Logf("LOG %s: daemon warnings:\n%s", what, out)
	}
}

func (tr *trial) linger(t *testing.T) {
	start := time.Now()
	tr.must("rack-01", "loginctl enable-linger labgrid")
	defer tr.must("rack-01", "loginctl disable-linger labgrid")
	tr.acquire("alice", "board-01")
	if out, code := tr.login("alice", "nohup sleep 1201 >/dev/null 2>&1 & systemd-run --user -q --unit=trial-1202 sleep 1202; true"); code != 0 {
		t.Fatalf("alice: %d\n%s", code, out)
	}
	alive := tr.sleeping
	if !alive(1201) || !alive(1202) {
		t.Fatal("leftovers did not start")
	}
	tr.release("alice", "board-01")
	if _, ok := eventually(30*time.Second, 500*time.Millisecond, func() bool { return !alive(1201) }); !ok {
		t.Errorf("lingering account: alice's nohup leftover not ended on release")
	}
	t.Logf("LOG lingering account: systemd-run --user process after the release: running=%v (documented: outside the session scope)", alive(1202))
	tr.sh("rack-01", 30*time.Second, "systemctl --user -M labgrid@ stop trial-1202 2>/dev/null; pkill -u labgrid -x -f 'sleep 1202'; true")
	tr.noDaemonErrors("lingering account", start)
}

func (tr *trial) serialConsoleLogin(t *testing.T) {
	c := tr.serialConsole("rack-01")
	c.send("")
	if seen, ok := c.expect(`login: $`, time.Minute); !ok {
		t.Fatalf("no login prompt on the serial console:\n%q", tail(seen))
	}
	c.send("admin")
	if _, ok := c.expect(`Password: ?$`, 30*time.Second); !ok {
		t.Fatal("no password prompt")
	}
	c.send("console-only")
	if seen, ok := c.expect(`admin@rack-01:~\$ `, time.Minute); !ok {
		t.Fatalf("no shell prompt after the console login:\n%q", tail(seen))
	}
	c.send("echo CONSOLE-$((6*7))")
	if seen, ok := c.expect(`CONSOLE-42`, time.Minute); !ok {
		t.Fatalf("serial console login failed:\n%q", tail(seen))
	}
	tr.acquire("alice", "board-01")
	s := tr.bg("alice", "console-test-session", "ssh -o BatchMode=yes rack-01 sleep 600")
	tr.waitSessions("alice", 1)
	tr.release("alice", "board-01")
	if _, ok := eventually(30*time.Second, 500*time.Millisecond, func() bool { d, _ := s.done(); return d }); !ok {
		t.Errorf("alice's session not ended")
	}
	c.send("echo STILL-$((6*8))")
	if seen, ok := c.expect(`STILL-48`, 30*time.Second); !ok {
		t.Fatalf("serial console login was affected by the release:\n%q", tail(seen))
	}
	st := tr.must("rack-01", bouncer+" status")
	if strings.Contains(st, "admin") {
		t.Errorf("status lists the console login:\n%s", st)
	}
	c.send("exit")
}

func tail(s string) string {
	if len(s) > 600 {
		return s[len(s)-600:]
	}
	return s
}

// coordinatorCut makes the coordinator unreachable from rack-01 (its
// exporter included): a refused connection (reject) or silence (drop).
func (tr *trial) coordinatorCut(how string) {
	tr.t.Helper()
	verdict := "reject with tcp reset"
	if how == "drop" {
		verdict = "drop"
	}
	tr.must("rack-01", "nft add table inet trial && nft 'add chain inet trial output { type filter hook output priority -10; }' && "+
		"nft add rule inet trial output ip daddr 192.168.77.1 tcp dport 20408 "+verdict)
	tr.t.Cleanup(tr.coordinatorBack)
}

func (tr *trial) coordinatorBack() {
	tr.sh("rack-01", 30*time.Second, "nft delete table inet trial 2>/dev/null; true")
}

func (tr *trial) coordinator(t *testing.T) {
	tr.acquire("alice", "board-01")
	s := tr.bg("alice", "coord-session", "ssh -o BatchMode=yes rack-01 sleep 600")
	tr.waitSessions("alice", 1)
	lost := func() bool {
		out, _ := tr.sh("rack-01", 30*time.Second, bouncer+" status")
		return strings.Contains(out, "coordinator: lost")
	}

	// Unreachable (connections refused) for 6 s, back within the grace.
	t0 := time.Now()
	tr.coordinatorCut("reject")
	d, ok := eventually(30*time.Second, 500*time.Millisecond, lost)
	if !ok {
		t.Fatal("status does not show the coordinator lost")
	}
	timing(t, "coordinator refusing connections to status lost", d)
	out, code := tr.login("alice", "true")
	t.Logf("LOG holder login with the coordinator unreachable: exit %d %s", code, lastLine(out))
	if code == 0 {
		t.Errorf("a login was admitted without a picture of the coordinator")
	}
	tr.wantLogin("carol", false, "coordinator unreachable")
	tr.wantRoot(true, "coordinator unreachable")
	time.Sleep(time.Until(t0.Add(6 * time.Second)))
	tr.coordinatorBack()
	d = tr.waitConnected()
	timing(t, "coordinator reachable again to the daemon's picture", d)
	time.Sleep(20 * time.Second)
	if done, _ := s.done(); done {
		t.Fatalf("session ended although the coordinator was back within the grace: %s", s.log())
	}
	tr.wantLogin("alice", true, "coordinator reachable again")

	// Silent (packets dropped): how long the daemon takes to notice.
	tr.coordinatorCut("drop")
	t1 := time.Now()
	if d, ok := eventually(90*time.Second, time.Second, lost); ok {
		timing(t, "coordinator silent to status lost", d)
	} else {
		t.Errorf("a silent coordinator was not noticed within 90 s")
	}
	tr.coordinatorBack()
	tr.waitConnected()
	done, _ := s.done()
	t.Logf("LOG session after %v of a silent coordinator: ended=%v", time.Since(t1).Round(time.Second), done)

	// Unreachable longer than the grace: the session ends.
	if done {
		s = tr.bg("alice", "coord-session2", "ssh -o BatchMode=yes rack-01 sleep 601")
		tr.waitSessions("alice", 1)
	}
	tr.coordinatorCut("reject")
	if dd, ok := eventually(60*time.Second, 500*time.Millisecond, func() bool { d, _ := s.done(); return d }); !ok {
		t.Errorf("session not ended with the coordinator unreachable for 60 s")
	} else {
		timing(t, "coordinator unreachable to end of the holder's session", dd)
	}
	tr.coordinatorBack()
	tr.waitConnected()
	tr.wantLogin("alice", true, "coordinator back, place still held")

	// A restart of the stock coordinator releases every place: it does
	// not keep acquisitions in places.yaml.
	s = tr.bg("alice", "coord-session3", "ssh -o BatchMode=yes rack-01 sleep 602")
	tr.waitSessions("alice", 1)
	t2 := time.Now()
	tr.must("laptop", "systemctl restart labgrid-coordinator")
	if dd, ok := eventually(60*time.Second, 500*time.Millisecond, func() bool { d, _ := s.done(); return d }); ok {
		timing(t, "coordinator restart to end of the holder's session", dd)
	} else {
		t.Errorf("session kept over a coordinator restart for 60 s")
	}
	tr.waitConnected()
	show, _ := tr.lg("alice", "-p board-01 show")
	t.Logf("LOG place after the coordinator restart (%v): %s", time.Since(t2).Round(time.Second), grepLines(show, "acquired"))
	tr.wantLogin("alice", false, "place released by the coordinator restart")
	tr.acquire("alice", "board-01")
	tr.wantLogin("alice", true, "acquired again")
	tr.release("alice", "board-01")
}

func (tr *trial) exporterRestart(t *testing.T) {
	tr.acquire("alice", "board-01")
	s := tr.bg("alice", "exp-session", "ssh -o BatchMode=yes rack-01 sleep 600")
	tr.waitSessions("alice", 1)
	t0 := time.Now()
	tr.must("rack-01", "systemctl restart labgrid-exporter")
	st := tr.must("rack-01", bouncer+" status")
	t.Logf("status right after the exporter restart:\n%s", st)
	time.Sleep(20 * time.Second)
	if done, _ := s.done(); done {
		t.Fatalf("session ended by an exporter restart: %s", s.log())
	}
	tr.wantLogin("alice", true, "after the exporter restart")
	tr.consoleAfterRestart("alice", t0, "exporter restart")
	tr.release("alice", "board-01")
	if _, ok := eventually(30*time.Second, 500*time.Millisecond, func() bool { d, _ := s.done(); return d }); !ok {
		t.Errorf("session not ended on release after an exporter restart")
	}
}

func (tr *trial) daemonCrash(t *testing.T) {
	tr.acquire("alice", "board-01")
	s := tr.bg("alice", "crash-session", "ssh -o BatchMode=yes rack-01 sleep 600")
	tr.waitSessions("alice", 1)
	tr.must("rack-01", "systemctl kill -s KILL labgrid-bouncer.service")
	out, code := tr.login("alice", "true")
	t.Logf("LOG holder login while the daemon is down: exit %d %s", code, lastLine(out))
	if code == 0 {
		t.Errorf("enforce mode admitted a login while the daemon was down")
	}
	tr.wantRoot(true, "exempt, daemon down")
	d := tr.waitConnected()
	timing(t, "daemon kill to its picture after the restart", d)
	tr.hostNameTime("the crash")
	if done, _ := s.done(); done {
		t.Fatalf("the crash ended the session: %s", s.log())
	}
	tr.waitSessions("alice", 1)
	tr.release("alice", "board-01")
	if _, ok := eventually(30*time.Second, 500*time.Millisecond, func() bool { d, _ := s.done(); return d }); !ok {
		t.Errorf("session from before the crash not ended on release")
	}
}

// hidepid: the daemon started by hand, outside the unit, on a host
// whose /proc is mounted hidepid=2 with a gid= group.
func (tr *trial) hidepid(t *testing.T) {
	handStart := func(prefix string) {
		tr.must("rack-01", "install -d -m 0755 /run/labgrid-bouncer && setsid "+prefix+bouncer+
			" serve </dev/null >>/var/log/serve-by-hand.log 2>&1 & sleep 1")
		if prefix == "" {
			tr.waitConnected()
			return
		}
		// Such a daemon cannot read root's own processes either, so
		// status is refused too; its log shows the picture.
		if _, ok := eventually(time.Minute, time.Second, func() bool {
			_, code := tr.sh("rack-01", 30*time.Second, "tail -n 50 /var/log/serve-by-hand.log | grep -q 'snapshot complete\\|coordinator connected'")
			return code == 0
		}); !ok {
			tr.t.Fatal("the daemon started by hand did not connect")
		}
		time.Sleep(3 * time.Second)
	}
	handStop := func() {
		tr.sh("rack-01", 30*time.Second, "pkill -f '^"+bouncer+" serve'; sleep 1")
	}
	tr.must("rack-01", "systemctl stop labgrid-bouncer.service && mount -o remount,hidepid=2,gid=$(getent group adm | cut -d: -f3) /proc && findmnt -no OPTIONS /proc")
	defer func() {
		handStop()
		tr.must("rack-01", "mount -o remount,hidepid=0 /proc && systemctl start labgrid-bouncer.service")
		tr.waitConnected()
	}()
	handStart("")
	tr.acquire("alice", "board-01")
	tr.wantLogin("alice", true, "daemon by hand as root, hidepid=2,gid=adm")
	tr.wantLogin("carol", false, "daemon by hand as root, hidepid=2,gid=adm")
	cs, code := tr.sh("rack-01", 5*time.Minute, bouncer+" check-setup")
	t.Logf("check-setup, daemon by hand with all capabilities (exit %d):\n%s", code, grepLines(cs, "daemon|probe|summary"))
	if code != 0 {
		t.Errorf("check-setup with the daemon by hand as full root: exit %d", code)
	}
	handStop()

	handStart("setpriv --bounding-set=-sys_ptrace --inh-caps=-sys_ptrace ")
	tr.wantLogin("alice", false, "daemon without CAP_SYS_PTRACE, hidepid=2,gid=adm: fails closed")
	out, code := tr.sh("rack-01", time.Minute, bouncer+" status")
	t.Logf("LOG status from a root shell, daemon without CAP_SYS_PTRACE: exit %d: %s", code, lastLine(out))
	cs, code = tr.sh("rack-01", 5*time.Minute, bouncer+" check-setup")
	t.Logf("check-setup, daemon by hand without CAP_SYS_PTRACE (exit %d):\n%s", code, grepLines(cs, "daemon|probe|summary"))
	if code == 0 || !strings.Contains(cs, "refuses check-setup's own request as root") {
		t.Errorf("check-setup does not report the daemon that cannot read the check's process: exit %d", code)
	}
	j := tr.must("rack-01", "journalctl -t labgrid-bouncer --since -2min --no-pager | grep decision= | tail -n 2")
	t.Logf("check's log:\n%s", j)
	tr.release("alice", "board-01")
}

func grepLines(s, re string) string {
	rx := regexp.MustCompile(re)
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if rx.MatchString(l) {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

// upgrade: the package upgraded in enforce mode with a session open.
func (tr *trial) upgrade(t *testing.T) {
	tr.acquire("alice", "board-01")
	s := tr.bg("alice", "upgrade-session", "ssh -o BatchMode=yes rack-01 sleep 600")
	tr.waitSessions("alice", 1)
	tr.copyFile("rack-01", tr.newDeb, "/root/labgrid-bouncer-new.deb", "0644")
	t0 := time.Now()
	out := tr.must("rack-01", "dpkg -i /root/labgrid-bouncer-new.deb 2>&1")
	timing(t, "dpkg -i of the upgrade", time.Since(t0))
	t.Logf("upgrade:\n%s", out)
	if !strings.Contains(out, "restarting labgrid-bouncer.service") {
		t.Errorf("the upgrade did not restart the daemon")
	}
	tr.waitConnected()
	tr.hostNameTime("the upgrade")
	m := tr.must("rack-01", bouncer+" metrics | grep build_info")
	if !strings.Contains(m, `version="0~trial2"`) {
		t.Errorf("the daemon does not run the new version: %s", m)
	}
	if done, _ := s.done(); done {
		t.Fatalf("the upgrade ended an open session: %s", s.log())
	}
	tr.waitSessions("alice", 1)
	tr.wantLogin("alice", true, "after the upgrade")
	tr.wantLogin("carol", false, "after the upgrade")
	tr.release("alice", "board-01")
	if _, ok := eventually(30*time.Second, 500*time.Millisecond, func() bool { d, _ := s.done(); return d }); !ok {
		t.Errorf("a session from before the upgrade was not ended on release")
	}
}

// removePackage: removal with a session open in enforce mode undoes
// the setup first; purge deletes what setup created.
func (tr *trial) removePackage(t *testing.T) {
	tr.acquire("alice", "board-01")
	s := tr.bg("alice", "remove-session", "ssh -o BatchMode=yes rack-01 sleep 600")
	tr.waitSessions("alice", 1)
	out := tr.must("rack-01", "DEBIAN_FRONTEND=noninteractive apt-get remove -y labgrid-bouncer 2>&1")
	t.Logf("apt-get remove:\n%s", out)
	time.Sleep(3 * time.Second)
	if done, _ := s.done(); done {
		t.Errorf("the removal ended an open session: %s", s.log())
	}
	tr.wantLogin("carol", true, "principals file again after the removal")
	tr.wantRoot(true, "principals file again after the removal")
	left := tr.must("rack-01", "ls /etc/ssh/sshd_config.d/; ls -A /etc/labgrid-bouncer /var/lib/labgrid-bouncer 2>&1; getent passwd labgrid-bouncer; systemctl cat labgrid-bouncer.service 2>&1 | head -1; true")
	t.Logf("left after the removal:\n%s", left)
	if strings.Contains(left, "00-labgrid-bouncer.conf") || strings.Contains(left, "labgrid-bouncer:x:") {
		t.Errorf("the removal left the drop-in or the user")
	}
	out = tr.must("rack-01", "dpkg --purge labgrid-bouncer 2>&1; ls -A /etc/labgrid-bouncer /var/lib/labgrid-bouncer 2>&1; true")
	t.Logf("purge:\n%s", out)
	if strings.Count(out, "No such file or directory") != 2 {
		t.Errorf("purge left configuration or state")
	}
	tr.release("alice", "board-01")
}

// notRecorded: the state directory made immutable, so that the daemon
// cannot write a login's session record. (A read-only bind mount made
// after the unit started does not reach the unit's mount namespace.)
func (tr *trial) notRecorded(t *testing.T) {
	tr.acquire("alice", "board-01")
	tr.wantLogin("alice", true, "holds board-01")
	tr.must("rack-01", "chattr +i /var/lib/labgrid-bouncer")
	undo := func() { tr.sh("rack-01", 30*time.Second, "chattr -i /var/lib/labgrid-bouncer") }
	defer undo()
	out, code := tr.login("alice", "true")
	t.Logf("LOG holder login with the state directory unwritable: exit %d %s", code, lastLine(out))
	if code == 0 {
		t.Errorf("enforce mode admitted a login whose session record could not be written")
	}
	st := tr.must("rack-01", bouncer+" status; "+bouncer+" status --user alice")
	t.Logf("status with the state directory unwritable:\n%s", st)
	j := tr.must("rack-01", "journalctl -t labgrid-bouncer --since -1min --no-pager | grep decision= | tail -n 2; journalctl -u labgrid-bouncer --since -1min --no-pager | grep -iE 'record|write' | tail -n 4")
	t.Logf("logs:\n%s", j)
	m := tr.must("rack-01", bouncer+" metrics | grep -E 'not_recorded|state_write'")
	t.Logf("metrics:\n%s", m)
	if !regexp.MustCompile(`reason="not_recorded"\} [1-9]`).MatchString(m) {
		t.Errorf("metrics do not count the refusal as not_recorded")
	}
	undo()
	t0 := time.Now()
	tr.wantLogin("alice", true, "state directory writable again")
	timing(t, "login after the state directory is writable again", time.Since(t0))
	tr.release("alice", "board-01")
}

// metricsFile: metrics_file in the textfile directory of Debian's
// prometheus-node-exporter, read through node_exporter itself.
func (tr *trial) metricsFile(t *testing.T) {
	tr.must("rack-01", "DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends prometheus-node-exporter curl >/dev/null 2>&1; systemctl is-active prometheus-node-exporter")
	dir := tr.must("rack-01", "ls -ld /var/lib/prometheus/node-exporter; systemctl cat prometheus-node-exporter | grep -i textfile; cat /etc/default/prometheus-node-exporter | grep -v '^#' | grep -i textfile; true")
	t.Logf("textfile directory:\n%s", dir)
	f := "/var/lib/prometheus/node-exporter/labgrid-bouncer.prom"
	tr.must("rack-01", `printf 'metrics_file = "`+f+`"\n' >>`+config+` && systemctl restart labgrid-bouncer.service`)
	defer func() {
		tr.must("rack-01", `sed -i '/^metrics_file/d' `+config+` && systemctl restart labgrid-bouncer.service`)
		tr.waitConnected()
	}()
	tr.waitConnected()
	var out string
	if _, ok := eventually(40*time.Second, 2*time.Second, func() bool {
		out, _ = tr.sh("rack-01", 30*time.Second, "curl -s localhost:9100/metrics | grep -E '^labgrid_bouncer_(mode|coordinator_connected|places_held)'")
		return strings.Contains(out, "labgrid_bouncer_coordinator_connected 1")
	}); !ok {
		ls, _ := tr.sh("rack-01", 30*time.Second, "ls -l "+f+"; journalctl -u labgrid-bouncer -n 10 --no-pager; curl -s localhost:9100/metrics | grep -i textfile")
		t.Fatalf("node_exporter does not serve the metrics file:\n%s\n%s", out, ls)
	}
	t.Logf("node_exporter serves:\n%s", out)
	tr.acquire("alice", "board-01")
	d, ok := eventually(30*time.Second, time.Second, func() bool {
		out, _ = tr.sh("rack-01", 30*time.Second, "curl -s localhost:9100/metrics | grep '^labgrid_bouncer_places_held'")
		return strings.Contains(out, "labgrid_bouncer_places_held 1")
	})
	if !ok {
		t.Errorf("places_held did not follow the acquire: %s", out)
	} else {
		timing(t, "acquire to places_held 1 through node_exporter", d)
	}
	tr.release("alice", "board-01")
}
