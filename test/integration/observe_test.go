// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package integration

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

// obsRig is TestObserve's topology: newRig's coordinator and laptop
// containers and rack-01 from the host image on Debian 13 with labgrid,
// installed with "labgrid-bouncer setup" in observe mode. Logins come
// from rack-01 itself with the identities in /keys; places are taken
// and given back from the laptop.
type obsRig struct {
	*rig
	parent *testing.T
	// before is the stock matrix on rack-01 before setup, the fastest
	// of a few runs per row.
	before []loginResult
}

// obsConfig is the configuration of TestObserve with mode and extra
// lines appended.
func obsConfig(mode, extra string) string {
	return fmt.Sprintf(`mode = %q
coordinator = %q
host = "rack-01"
socket_group = "labgrid-bouncer"
bypass_principals = ["admin"]
release_grace = "0s"
coordinator_grace = "15s"
%s`, mode, coordAddr, extra)
}

func newObsRig(t *testing.T) *obsRig {
	needSandbox(t)
	o := &obsRig{rig: &rig{dir: t.TempDir(), mode: perUserAccount}, parent: t}
	if err := os.Chmod(o.dir, 0o755); err != nil {
		t.Fatal(err)
	}
	bin := buildBinary(t, t.TempDir())
	must(t)(run(20*time.Minute, "", "docker", "build", "-q", "-t", image, "."))
	// The labgrid image is Debian 13 with the distribution's sshd and
	// labgrid; host.Dockerfile adds the identities and accounts.
	buildHostImage(t, image)

	removeAll := func() {
		_, _ = docker("rm", "-f", coordC, rackC, laptopC)
		_, _ = docker("network", "rm", netName)
	}
	removeAll()
	t.Cleanup(removeAll)
	t.Cleanup(func() {
		if t.Failed() {
			o.h(t).dumpLogs()
			if out, err := on(coordC, "tail", "-n", "60", coordLog); err == nil {
				t.Logf("==== coordinator\n%s", out)
			}
		}
	})
	for name, body := range map[string]string{
		"coord-loop.sh":  coordLoop,
		"obs-laptop.sh":  obsLaptopSetup,
		"obs-rack.sh":    obsRackSetup,
		"obs-request.py": obsRequestPy,
	} {
		if err := os.WriteFile(filepath.Join(o.dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	must(t)(docker("network", "create", netName))
	must(t)(docker("run", "-d", "--init", "--name", coordC, "--hostname", "coord",
		"--network", netName, "--network-alias", "coord", "-v", o.dir+":/shared",
		image, "sleep", "infinity"))
	must(t)(docker("run", "-d", "--init", "--name", laptopC, "--hostname", "laptop",
		"--network", netName, "--network-alias", "laptop", "-v", o.dir+":/shared",
		image, "sleep", "infinity"))
	must(t)(docker("run", "-d", "--init", "--name", rackC, "--hostname", "rack-01",
		"--network", netName, "--network-alias", "rack-01", "-v", o.dir+":/shared",
		hostImage(image)))
	must(t)(docker("exec", "-d", coordC, "sh", "/shared/coord-loop.sh"))
	must(t)(on(laptopC, "sh", "/shared/obs-laptop.sh"))

	h := o.h(t)
	must(t)(docker("cp", bin, rackC+":"+hostBin))
	h.must("chown root:root " + hostBin + " && chmod 0755 " + hostBin)
	h.must(hostStart)
	h.must("sh /shared/obs-rack.sh")
	t.Logf("rack-01: %s", strings.TrimSpace(h.must("ssh -V 2>&1")))

	h.write(killWrapper, "/usr/local/sbin/kill", "0755")
	h.settleSSHD()
	o.before = h.fastest(stockM, 3)
	wantRows(t, "before setup", stockM, o.before)

	h.write(obsConfig("observe", ""), hostConfig, "0644")
	t.Logf("setup:\n%s", h.setupOK())
	h.settleSSHD()
	h.wantBlock()
	o.startServe(t)
	// No logind runs in the container. loginctl may still be installed
	// (Debian's openssh-server pulls it in): one line about scopes at
	// start, and sessions end as without scopes (checked at the end).
	scopes := regexp.MustCompile(`.*serve: session scopes.*`).FindAllString(h.must("cat "+hostServeLog), -1)
	if len(scopes) != 1 {
		t.Errorf("serve logged %d lines about session scopes at start, want 1: %q", len(scopes), scopes)
	} else {
		t.Logf("LOG %s", scopes[0])
	}
	o.waitResources(t)
	o.ensurePlaces(t)
	return o
}

// h is rack-01 for test t.
func (o *obsRig) h(t *testing.T) *host {
	return &host{t: t, name: rackC, base: image}
}

// startServe starts the daemon and waits for its first complete
// picture of the coordinator.
func (o *obsRig) startServe(t *testing.T) {
	t.Helper()
	mark := lineCount(rackC, hostServeLog)
	o.h(t).startServe()
	if !waitLog(rackC, hostServeLog, mark, snapshotMsg, 45*time.Second) {
		t.Fatal("daemon did not reach a complete snapshot")
	}
}

func (o *obsRig) restartServe(t *testing.T) {
	t.Helper()
	o.h(t).stopServe()
	o.startServe(t)
}

// setConfig writes the configuration; restart restarts the daemon.
func (o *obsRig) setConfig(t *testing.T, body string, restart bool) {
	t.Helper()
	o.h(t).write(body, hostConfig, "0644")
	if restart {
		o.restartServe(t)
	}
}

// bouncer runs a labgrid-bouncer command as root on rack-01.
func (o *obsRig) bouncer(t *testing.T, args ...string) (string, int) {
	t.Helper()
	return o.h(t).cmd(nil, args...)
}

var reportCount = regexp.MustCompile(`(?m)^(login attempts|would be admitted|would be refused|would be ended): (\d+)$`)

// report returns report's four totals and its whole output.
func (o *obsRig) report(t *testing.T) (map[string]int, string) {
	t.Helper()
	out, code := o.bouncer(t, "report")
	if code != 0 {
		t.Fatalf("report: exit %d\n%s", code, out)
	}
	m := map[string]int{}
	for _, g := range reportCount.FindAllStringSubmatch(out, -1) {
		m[g[1]], _ = strconv.Atoi(g[2])
	}
	return m, out
}

// journalSettle bounds how long after the check answers the daemon
// journals an observe-mode login; a count that must NOT grow is read
// only after it.
const journalSettle = time.Second

// reportWhen polls report for up to 2 s until cond holds, fails t
// otherwise, and then reads report once more after journalSettle so
// that an exact count also sees any entry still on its way.
func (o *obsRig) reportWhen(t *testing.T, what string, cond func(map[string]int) bool) (map[string]int, string) {
	t.Helper()
	var m map[string]int
	var out string
	if !poll(2*time.Second, func() bool {
		m, out = o.report(t)
		return cond(m)
	}) {
		t.Fatalf("%s: report did not get there within 2 s:\n%s", what, out)
	}
	time.Sleep(journalSettle)
	return o.report(t)
}

// sessions returns status's session lines.
func (o *obsRig) sessions(t *testing.T) []string {
	t.Helper()
	out, code := o.bouncer(t, "status")
	if code != 0 {
		t.Fatalf("status: exit %d\n%s", code, out)
	}
	var s []string
	in := false
	for _, l := range strings.Split(out, "\n") {
		switch {
		case l == "sessions:":
			in = true
		case in && strings.HasPrefix(l, "  "):
			s = append(s, strings.TrimSpace(l))
		case in:
			in = false
		}
	}
	return s
}

// sessionOf returns the status line of name's session into login, or
// "".
func (o *obsRig) sessionOf(t *testing.T, name, login string) string {
	t.Helper()
	for _, l := range o.sessions(t) {
		if strings.HasPrefix(l, name+" ("+login+") ") {
			return l
		}
	}
	return ""
}

var pidField = regexp.MustCompile(` pid (\d+) `)

// sshArgs is an ssh command line on rack-01 with only identity key.
func sshArgs(key, account string, extra ...string) []string {
	a := []string{"ssh", "-n", "-F", "/dev/null", "-i", "/keys/" + key,
		"-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
		"-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR", "-l", account}
	return append(a, extra...)
}

// login runs one login on rack-01 and reports how it ended and how
// long it took.
func (o *obsRig) login(key, account string, extra ...string) loginResult {
	args := append([]string{"exec", rackC, "timeout", "20"}, sshArgs(key, account, extra...)...)
	args = append(args, "127.0.0.1", "id", "-un")
	t0 := time.Now()
	out, errOut, code := runCode(time.Minute, "docker", args...)
	return sshOutcome(out, errOut, code, account, time.Since(t0))
}

func (o *obsRig) wantIn(t *testing.T, what, key, account string) {
	t.Helper()
	if res := o.login(key, account); !res.ok {
		t.Errorf("%s: cert %s as %s: want admitted, got %v", what, key, account, res)
	}
}

func (o *obsRig) wantOut(t *testing.T, what, key, account string) {
	t.Helper()
	if res := o.login(key, account); !res.denied {
		t.Errorf("%s: %s as %s: want Permission denied, got %v", what, key, account, res)
	}
}

// open starts "ssh -l account 127.0.0.1 sleep n" with key on rack-01
// and waits until the remote command runs.
func (o *obsRig) open(t *testing.T, key, account string, n int) *session {
	t.Helper()
	s := &session{name: fmt.Sprintf("%s as %s (sleep %d)", key, account, n), done: make(chan struct{})}
	args := append([]string{"exec", rackC}, sshArgs(key, account)...)
	args = append(args, "127.0.0.1", "sleep "+strconv.Itoa(n))
	cmd := exec.Command("docker", args...)
	cmd.Stdout, cmd.Stderr = s, s
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() {
		s.err = cmd.Wait()
		s.end = time.Now()
		close(s.done)
	}()
	o.parent.Cleanup(func() {
		if s.alive() {
			_, _ = on(rackC, "pkill", "-KILL", "-f", "^sleep "+strconv.Itoa(n)+"$")
			if !s.endedBy(time.Now().Add(10 * time.Second)) {
				_ = cmd.Process.Kill()
			}
		}
	})
	if !poll(20*time.Second, func() bool { return !s.alive() || remoteAlive(n) }) || !s.alive() {
		t.Fatalf("session did not start: %v", s)
	}
	return s
}

// releaseEnds releases user's place and fails t unless s, alive right
// before the release, ends after the release started and within d.
func (o *obsRig) releaseEnds(t *testing.T, what string, s *session, user, place string, d time.Duration) {
	t.Helper()
	if !s.alive() {
		t.Fatalf("%s: %v ended before the release", what, s)
	}
	t1 := time.Now()
	o.release(t, user, place)
	switch {
	case !s.endedBy(t1.Add(d)):
		t.Errorf("%s: %v not ended within %v of the release", what, s, d)
	case !s.end.After(t1):
		t.Errorf("%s: %v ended at %v, before the release at %v", what, s, s.end, t1)
	default:
		t.Logf("TIMING %s: release to session end: %v", what, s.end.Sub(t1).Round(time.Millisecond))
	}
}

// stillOpen fails t for every session in ss that has ended.
func stillOpen(t *testing.T, what string, ss ...*session) {
	t.Helper()
	for _, s := range ss {
		if !s.alive() {
			t.Errorf("%s: %v ended, want it open", what, s)
		}
	}
}

// syslogSince returns the system log lines after line mark.
func syslogSince(mark int) string {
	out, _ := on(rackC, "tail", "-n", "+"+strconv.Itoa(mark+1), hostSyslog)
	return out
}

// TestObserve runs observe mode, the switch to enforce and back, the
// socket's caller rule and privileged accounts against real sshd and
// stock labgrid. The cases build on each other and run in order.
func TestObserve(t *testing.T) {
	o := newObsRig(t)
	st := &obsState{}
	for _, c := range []struct {
		name string
		f    func(*testing.T, *obsRig, *obsState)
	}{
		{"01_would_deny", obsWouldDeny},
		{"02_would_end", obsWouldEnd},
		{"03_plain_keys", obsPlainKeys},
		{"04_switch_to_enforce", obsSwitchToEnforce},
		{"05a_file_observe_daemon_enforce", obsFileObserveDaemonEnforce},
		{"06_switch_back_to_observe", obsSwitchBack},
		{"05b_file_enforce_daemon_observe", obsFileEnforceDaemonObserve},
		{"07_daemon_stopped", obsDaemonStopped},
		{"08_config_broken", obsConfigBroken},
		{"09_caller_rule", obsCallerRule},
		{"10_privileged_accounts", obsPrivileged},
		{"11_status_and_check_setup", obsStatusAndCheckSetup},
		{"12_shared_account", obsSharedAccount},
	} {
		ok := t.Run(c.name, func(t *testing.T) {
			t0 := time.Now()
			c.f(t, o, st)
			t.Logf("TIMING %s: %v", c.name, time.Since(t0).Round(time.Millisecond))
		})
		if !ok {
			t.Fatalf("%s failed; the later cases build on it", c.name)
		}
	}
	trouble := regexp.MustCompile(`(?m)^.*level=(WARN|ERROR).*scope.*$`).FindAllString(
		o.h(t).must("cat "+hostServeLog), -1)
	if len(trouble) > 0 {
		t.Errorf("the daemon had trouble with session scopes:\n%s", strings.Join(trouble, "\n"))
	}
}

// obsState carries what one case leaves open for a later one.
type obsState struct {
	aliceReleased *session // alice's session from case 2, released in observe mode
	bob           *session
	aliceHolder   *session
	admin         *session
}

// Case 1: alice holds nothing; observe mode admits her, the journal
// has one would-deny for the login although sshd calls the check twice.
func obsWouldDeny(t *testing.T, o *obsRig, _ *obsState) {
	before, _ := o.report(t)
	mark := lineCount(rackC, hostSyslog)
	o.wantIn(t, "observe mode, alice holds nothing", "alice", "alice")
	calls := strings.Count(syslogSince(mark), "query=principals login=alice")
	if calls < 2 {
		t.Errorf("sshd called the principals check %d times for one admitted login, want 2", calls)
	}
	after, out := o.reportWhen(t, "one would-deny login", func(m map[string]int) bool {
		return m["login attempts"] > before["login attempts"] && m["would be refused"] > before["would be refused"]
	})
	if d := after["login attempts"] - before["login attempts"]; d != 1 {
		t.Errorf("report: login attempts grew by %d for one login, want 1\n%s", d, out)
	}
	if d := after["would be refused"] - before["would be refused"]; d != 1 {
		t.Errorf("report: would be refused grew by %d, want 1\n%s", d, out)
	}
	// A refusal matches no place, so report names alice by her
	// certificate's key id and marks the line.
	sec := section(out, "refused, by user and reason:")
	if !hasRow(sec, "* id-alice 1 holds no place on this host") {
		t.Errorf("report: no would-deny line for alice (key id id-alice, marked) with the reason \"holds no place on this host\":\n%s", out)
	}
	t.Logf("report:\n%s", out)
	if l := o.sessionOf(t, "alice", "alice"); l != "" {
		t.Errorf("status lists a session for alice, who holds nothing: %s", l)
	}
}

// section returns the indented lines under title in report's output.
func section(out, title string) string {
	_, rest, ok := strings.Cut(out, title+"\n")
	if !ok {
		return ""
	}
	var b strings.Builder
	for _, l := range strings.Split(rest, "\n") {
		if !strings.HasPrefix(l, "  ") {
			break
		}
		b.WriteString(l + "\n")
	}
	return b.String()
}

// hasRow reports whether a line of sec, its columns joined by single
// spaces (report aligns them), starts with row.
func hasRow(sec, row string) bool {
	for _, l := range strings.Split(sec, "\n") {
		if strings.HasPrefix(strings.Join(strings.Fields(l), " ")+" ", row) {
			return true
		}
	}
	return false
}

// Case 2: a session of a holder is recorded; when she releases, observe
// mode journals the end, drops the record and leaves the session open.
func obsWouldEnd(t *testing.T, o *obsRig, st *obsState) {
	o.acquire(t, "alice", "board-01")
	s := o.open(t, "alice", "alice", 6201)
	if l := o.sessionOf(t, "alice", "alice"); l == "" {
		t.Fatalf("status does not list alice's session: %q", o.sessions(t))
	}
	before, _ := o.report(t)
	o.release(t, "alice", "board-01")
	var after map[string]int
	var out string
	if !poll(10*time.Second, func() bool {
		after, out = o.report(t)
		return after["would be ended"] > before["would be ended"]
	}) {
		t.Fatalf("report shows no ended session after the release:\n%s", out)
	}
	time.Sleep(3 * time.Second)
	after, out = o.report(t)
	if d := after["would be ended"] - before["would be ended"]; d != 1 {
		t.Errorf("report: would be ended grew by %d, want 1\n%s", d, out)
	}
	if !hasRow(section(out, "ended, by user and reason:"), "alice 1 ") {
		t.Errorf("report: no ended line for alice:\n%s", out)
	}
	stillOpen(t, "observe mode after the release", s)
	if l := o.sessionOf(t, "alice", "alice"); l != "" {
		t.Errorf("status still lists alice's session after the release: %s", l)
	}
	st.aliceReleased = s
}

// Case 3: plain keys are not observed: an unknown key before alice's
// certificate, and twenty unknown keys that fail.
func obsPlainKeys(t *testing.T, o *obsRig, _ *obsState) {
	h := o.h(t)
	h.must(`cd /keys && for i in $(seq 1 20); do [ -f u$i ] || ssh-keygen -q -t ed25519 -N '' -C u$i -f u$i; done`)
	before, _ := o.report(t)
	n0 := len(o.sessions(t))
	if res := o.login("unknown", "alice", "-i", "/keys/alice"); !res.ok {
		t.Errorf("unknown key, then alice's certificate: want admitted, got %v", res)
	}
	mid, out := o.reportWhen(t, "unknown key, then a certificate", func(m map[string]int) bool {
		return m["login attempts"] > before["login attempts"]
	})
	if d := mid["login attempts"] - before["login attempts"]; d != 1 {
		t.Errorf("unknown key, then a certificate: login attempts grew by %d, want 1 (the certificate)\n%s", d, out)
	}
	var extra []string
	for i := 1; i <= 20; i++ {
		extra = append(extra, "-i", "/keys/u"+strconv.Itoa(i))
	}
	// sshd tries MaxAuthTries of the keys and then disconnects; each key
	// it tried must have reached the bouncer's keys check.
	maxTries, _ := strconv.Atoi(h.effective()["maxauthtries"])
	slog, sshdMark := lineCount(rackC, hostSyslog), lineCount(rackC, hostSSHDLog)
	if res := o.login("unknown", "alice", extra...); res.code != 255 ||
		!strings.Contains(res.detail, "Too many authentication failures") && !res.denied {
		t.Errorf("twenty unknown keys: want refused by sshd, got %v", res)
	}
	sshdOut, _ := on(rackC, "tail", "-n", "+"+strconv.Itoa(sshdMark+1), hostSSHDLog)
	tried := strings.Count(sshdOut, "Failed publickey for alice ")
	queried := strings.Count(syslogSince(slog), "query=keys login=alice ")
	t.Logf("twenty unknown keys: sshd tried %d (MaxAuthTries %d), keys check ran %d times", tried, maxTries, queried)
	if tried != maxTries || queried != tried {
		t.Errorf("twenty unknown keys: sshd tried %d keys, want MaxAuthTries %d; the keys check ran %d times, want %d",
			tried, maxTries, queried, tried)
	}
	time.Sleep(journalSettle)
	after, out := o.report(t)
	if after["login attempts"] != mid["login attempts"] {
		t.Errorf("twenty unknown keys: login attempts %d -> %d, want no entry\n%s",
			mid["login attempts"], after["login attempts"], out)
	}
	if n := len(o.sessions(t)); n != n0 {
		t.Errorf("status lists %d sessions after plain-key logins, had %d: %q", n, n0, o.sessions(t))
	}
}

// Case 4: the switch to enforce ends nobody; afterwards a new login of
// bob is refused, and alice's recorded session ends when she releases.
func obsSwitchToEnforce(t *testing.T, o *obsRig, st *obsState) {
	h := o.h(t)
	h.must(`cd /keys && [ -f bob-cert.pub ] || { ssh-keygen -q -t ed25519 -N '' -C bob -f bob && ssh-keygen -q -s ca -I id-bob -n bob -V -5m:+52w bob.pub; }`)
	st.bob = o.open(t, "bob", "bob", 6301)
	o.acquire(t, "alice", "board-01")
	st.aliceHolder = o.open(t, "alice", "alice", 6302)
	st.admin = o.open(t, "admin", "admin", 6303)
	if l := o.sessionOf(t, "alice", "alice"); l == "" {
		t.Fatalf("status does not list alice's second session: %q", o.sessions(t))
	}
	all := []*session{st.bob, st.aliceReleased, st.aliceHolder, st.admin}
	stillOpen(t, "before the switch", all...)

	o.setConfig(t, obsConfig("enforce", ""), true)
	t0 := time.Now()
	for _, s := range all {
		if s.endedBy(t0.Add(15 * time.Second)) {
			t.Errorf("the switch to enforce ended %v", s)
		}
	}
	t.Logf("TIMING switch to enforce: no session ended within %v", time.Since(t0).Round(time.Millisecond))
	o.wantOut(t, "enforce mode, bob holds nothing", "bob", "bob")

	o.releaseEnds(t, "enforce mode, alice's recorded session", st.aliceHolder, "alice", "board-01", 10*time.Second)
	time.Sleep(2 * time.Second)
	stillOpen(t, "enforce mode after alice's release", st.aliceReleased, st.bob, st.admin)
}

// wantMismatch runs check-setup, which must exit 1 and name the
// daemon's mode and the file's.
func (o *obsRig) wantMismatch(t *testing.T, daemon, file string) {
	t.Helper()
	out, code := o.bouncer(t, "check-setup")
	if code != 1 {
		t.Errorf("check-setup with the daemon in %s and the file in %s: exit %d, want 1\n%s", daemon, file, code, out)
	}
	if f := flat(out); !strings.Contains(f, "runs in "+daemon) || !strings.Contains(f, "says "+file) {
		t.Errorf("check-setup does not name the mismatch (daemon %s, file %s):\n%s", daemon, file, out)
	}
}

// Case 5, first way: the file says observe, the daemon still runs in
// enforce. Logins follow the file; ending sessions follows the daemon.
func obsFileObserveDaemonEnforce(t *testing.T, o *obsRig, st *obsState) {
	mark := lineCount(rackC, hostServeLog)
	o.setConfig(t, obsConfig("observe", ""), false)
	o.wantIn(t, "file observe, daemon enforce: bob holds nothing", "bob", "bob")
	if !waitLog(rackC, hostServeLog, mark, "mode mismatch", 5*time.Second) {
		t.Errorf("the daemon did not log the mode mismatch")
	}
	o.acquire(t, "alice", "board-01")
	s := o.open(t, "alice", "alice", 6501)
	o.releaseEnds(t, "file observe, daemon enforce: alice's session", s, "alice", "board-01", 10*time.Second)
	o.wantMismatch(t, "enforce", "observe")
	stillOpen(t, "file observe, daemon enforce", st.aliceReleased, st.bob, st.admin)
}

// Case 6: back to observe. Nobody is ended, bob is admitted again.
func obsSwitchBack(t *testing.T, o *obsRig, st *obsState) {
	o.restartServe(t)
	all := []*session{st.aliceReleased, st.bob, st.admin}
	t0 := time.Now()
	for _, s := range all {
		if s.endedBy(t0.Add(10 * time.Second)) {
			t.Errorf("the switch back to observe ended %v", s)
		}
	}
	o.wantIn(t, "observe mode again: bob holds nothing", "bob", "bob")
	if out, code := o.bouncer(t, "check-setup"); strings.Contains(flat(out), "says enforce") || strings.Contains(flat(out), "says observe") {
		t.Errorf("check-setup still reports a mode mismatch (exit %d):\n%s", code, out)
	}
}

// Case 5, second way: the file says enforce, the daemon still runs in
// observe. Logins follow the file; an observe-mode daemon ends nobody.
func obsFileEnforceDaemonObserve(t *testing.T, o *obsRig, st *obsState) {
	o.setConfig(t, obsConfig("enforce", ""), false)
	o.wantOut(t, "file enforce, daemon observe: bob holds nothing", "bob", "bob")
	o.acquire(t, "alice", "board-01")
	s := o.open(t, "alice", "alice", 6502)
	before, _ := o.report(t)
	o.release(t, "alice", "board-01")
	if s.endedBy(time.Now().Add(8 * time.Second)) {
		t.Errorf("an observe-mode daemon ended alice's session: %v", s)
	}
	after, out := o.report(t)
	if after["would be ended"] != before["would be ended"]+1 {
		t.Errorf("report: would be ended %d -> %d, want one more\n%s",
			before["would be ended"], after["would be ended"], out)
	}
	o.wantMismatch(t, "observe", "enforce")
	stillOpen(t, "file enforce, daemon observe", st.aliceReleased, st.bob, st.admin)
	o.setConfig(t, obsConfig("observe", ""), false)
	_, _ = on(rackC, "pkill", "-KILL", "-f", "^sleep 6502$")
}

// fastest runs the matrix n times and keeps each row's fastest run;
// every run must give the same answers.
func (h *host) fastest(rows []mrow, n int) []loginResult {
	h.t.Helper()
	best := h.matrix(rows)
	for range n - 1 {
		for i, r := range h.matrix(rows) {
			if r.ok != best[i].ok || r.denied != best[i].denied {
				h.t.Errorf("%v: %v, earlier %v", rows[i], r, best[i])
			}
			if r.took < best[i].took {
				best[i] = r
			}
		}
	}
	return best
}

// observeSlack is how much slower than before setup an observe-mode
// login may be.
const observeSlack = 300 * time.Millisecond

// Case 7: with the daemon stopped, observe mode still answers by the
// previous rule, without a noticeable delay, and says so in the log.
func obsDaemonStopped(t *testing.T, o *obsRig, _ *obsState) {
	h := o.h(t)
	h.settleSSHD()
	up := h.fastest(stockM, 3)
	wantRows(t, "observe mode, daemon running", stockM, up)
	for i, r := range stockM {
		d := up[i].took - o.before[i].took
		t.Logf("TIMING observe mode: %v: %v (before setup: %v, %+v)", r,
			up[i].took.Round(time.Millisecond), o.before[i].took.Round(time.Millisecond), d.Round(time.Millisecond))
		if d >= observeSlack {
			t.Errorf("%v takes %v longer in observe mode than before setup, want less than %v", r, d, observeSlack)
		}
	}
	h.stopServe()
	mark := lineCount(rackC, hostSyslog)
	down := h.matrix(stockM)
	wantRows(t, "observe mode, daemon stopped", stockM, down)
	for i, r := range stockM {
		d := down[i].took - up[i].took
		t.Logf("TIMING daemon stopped: %v: %v (running: %v, %+v)", r,
			down[i].took.Round(time.Millisecond), up[i].took.Round(time.Millisecond), d.Round(time.Millisecond))
		if d >= 2*time.Second {
			t.Errorf("%v takes %v longer with the daemon stopped, want less than 2 s", r, d)
		}
	}
	if !strings.Contains(syslogSince(mark), "observation lost") {
		t.Errorf("system log has no \"observation lost\" with the daemon stopped")
	}
	o.startServe(t)
}

// certsRefused is stockM with every certificate refused: only carol's
// key in authorized_keys still gets in.
var certsRefused = []mrow{
	{"alice", "alice", false},
	{"alice", "bob", false},
	{"alicebob", "bob", false},
	{"nopr", "alice", false},
	{"alice", "root", false},
	{"root", "root", false},
	{"admin", "admin", false},
	{"carol", "alice", true},
	{"unknown", "alice", false},
}

// Case 8: a broken configuration. In observe mode the previous rule is
// still answered whenever it is positively known; when the previous
// file setting itself cannot be read, certificates are refused. In
// enforce mode every certificate is refused and check-setup names the
// line.
func obsConfigBroken(t *testing.T, o *obsRig, _ *obsState) {
	h := o.h(t)
	good := obsConfig("observe", "")
	badDuration := strings.Replace(good, `release_grace = "0s"`, `release_grace = "5x"`, 1)
	unclosed := good + "users = \"/etc/labgrid-bouncer/users\n"
	// Principals files that give exactly sshd's default rule.
	h.must(`install -d -m 0755 /etc/ssh/auth_principals && for u in alice bob root admin labgrid; do echo $u >/etc/ssh/auth_principals/$u; chmod 0644 /etc/ssh/auth_principals/$u; done`)
	const prev = "previous_principals_file = \"/etc/ssh/auth_principals/%u\"\n"
	goodPrev := obsConfig("observe", prev)
	unclosedPrev := goodPrev + "users = \"/etc/labgrid-bouncer/users\n"

	for _, c := range []struct{ what, body string }{
		{"previous file, file intact", goodPrev},
		{"bad duration", badDuration},
		{"unclosed quote on the last line", unclosed},
		{"bad duration, previous file", strings.Replace(goodPrev, `release_grace = "0s"`, `release_grace = "5x"`, 1)},
		{"unclosed quote on the last line, previous file", unclosedPrev},
	} {
		o.setConfig(t, c.body, false)
		h.wantM("observe mode, "+c.what, stockM)
	}

	// sshd reads a principals file as the login account; observe mode
	// answers only what that account could read, not the service user.
	o.setConfig(t, goodPrev, false)
	h.must("chown root:labgrid-bouncer /etc/ssh/auth_principals/alice && chmod 0640 /etc/ssh/auth_principals/alice")
	h.wantM("observe mode, alice's principals file unreadable to her", with(stockM[1:], mrow{"alice", "alice", false}))
	h.must("chown root:root /etc/ssh/auth_principals/alice && chmod 0644 /etc/ssh/auth_principals/alice")

	mark := lineCount(rackC, hostSyslog)
	o.setConfig(t, good+"previous_principals_file = \"/etc/ssh/auth_principals/%u\n", false)
	h.wantM("observe mode, previous file setting unreadable", certsRefused)
	if !strings.Contains(syslogSince(mark), "previous rule unknown") {
		t.Errorf("system log has no \"previous rule unknown\" for an unreadable previous file setting")
	}

	o.acquire(t, "alice", "board-01")
	defer o.release(t, "alice", "board-01")
	enfGood := obsConfig("enforce", "")
	for _, c := range []struct{ what, body, want string }{
		{"bad duration", strings.Replace(enfGood, `release_grace = "0s"`, `release_grace = "5x"`, 1), "line 6"},
		{"unclosed quote on the last line", enfGood + "users = \"/etc/labgrid-bouncer/users\n", "line 8"},
	} {
		o.setConfig(t, c.body, false)
		h.wantM("enforce mode, "+c.what+", alice holds board-01", certsRefused)
		out, code := o.bouncer(t, "check-setup")
		wantFinding(t, out, "error", "configuration: ", c.want, "exempt ones included")
		if code != 1 || !strings.Contains(flat(out), c.want) {
			t.Errorf("check-setup with %s in enforce mode: exit %d, want 1 naming %q:\n%s", c.what, code, c.want, out)
		} else {
			t.Logf("check-setup with %s in enforce mode:\n%s", c.what, firstLines(out, 6))
		}
	}
	o.setConfig(t, good, false)
	h.wantM("observe mode, configuration repaired", stockM)
}

// firstLines returns the first n lines of s.
func firstLines(s string, n int) string {
	l := strings.SplitN(s, "\n", n+1)
	if len(l) > n {
		l = l[:n]
	}
	return strings.Join(l, "\n")
}

// finding is one entry of check-setup's output: its level and its
// text with the wrapped lines joined.
type finding struct{ level, text string }

var findingStart = regexp.MustCompile(`^(ok|info|warn|open|error)\s+(.*)$`)

func findings(out string) []finding {
	var fs []finding
	for _, l := range strings.Split(out, "\n") {
		if g := findingStart.FindStringSubmatch(l); g != nil {
			fs = append(fs, finding{g[1], g[2]})
			continue
		}
		if len(fs) > 0 && strings.HasPrefix(l, " ") {
			fs[len(fs)-1].text += " " + strings.TrimSpace(l)
		}
	}
	return fs
}

// wantFinding fails t unless a finding of level contains every one of
// subs.
func wantFinding(t *testing.T, out, level string, subs ...string) {
	t.Helper()
	for _, f := range findings(out) {
		ok := f.level == level
		for _, s := range subs {
			ok = ok && strings.Contains(f.text, s)
		}
		if ok {
			return
		}
	}
	t.Errorf("check-setup has no %s finding with %q:\n%s", level, subs, out)
}

// errorsOf returns the texts of check-setup's error findings.
func errorsOf(out string) []string {
	var e []string
	for _, f := range findings(out) {
		if f.level == "error" {
			e = append(e, f.text)
		}
	}
	return e
}

// request sends one raw request line to the daemon as the process
// that spawn starts (a runuser or setpriv prefix) and returns the reply.
func (o *obsRig) request(t *testing.T, spawn, req string) string {
	t.Helper()
	out, errOut, code := o.h(t).sh(spawn + " python3 /shared/obs-request.py " + shellQuote(req))
	if code != 0 {
		t.Fatalf("%s: request %s: exit %d: %s%s", spawn, req, code, out, errOut)
	}
	return strings.TrimSpace(out)
}

// Case 9: the socket answers a check request only to the check sshd
// started for the process the request names, and status only to root.
func obsCallerRule(t *testing.T, o *obsRig, _ *obsState) {
	h := o.h(t)
	o.acquire(t, "alice", "board-01")
	defer o.release(t, "alice", "board-01")
	o.acquire(t, "bob", "board-02")
	defer o.release(t, "bob", "board-02")
	s := o.open(t, "alice", "alice", 6901)
	defer func() { _, _ = on(rackC, "pkill", "-KILL", "-f", "^sleep 6901$") }()
	line := o.sessionOf(t, "alice", "alice")
	g := pidField.FindStringSubmatch(line)
	if g == nil {
		t.Fatalf("status lists no pid for alice's session: %q", o.sessions(t))
	}
	pid := g[1]
	start := strings.TrimSpace(h.must("sed 's/^.*) //' /proc/" + pid + "/stat | cut -d' ' -f20"))
	forged := fmt.Sprintf(`{"names":["bob"],"fingerprint":"SHA256:forged","pid":%s,"start":%s,"login":"alice"}`, pid, start)
	mark := lineCount(rackC, hostServeLog)

	asService := "runuser -u labgrid-bouncer --"
	r1 := o.request(t, asService, forged)
	t.Logf("service user naming alice's session %s under bob's name: %s", pid, r1)
	if !strings.Contains(r1, `"allow":false`) {
		t.Errorf("service user forging a request for pid %s: %s, want refused", pid, r1)
	}
	ss := o.sessions(t)
	if len(ss) != 1 || !strings.HasPrefix(ss[0], "alice (alice) pid "+pid+" ") {
		t.Errorf("after the forged request the table holds %q, want only alice's session (pid %s)", ss, pid)
	}

	h.must("gpasswd -a carol labgrid-bouncer >/dev/null")
	defer h.must("gpasswd -d carol labgrid-bouncer >/dev/null")
	r2 := o.request(t, "runuser -u carol --", forged)
	r3 := o.request(t, "setpriv --reuid carol --regid labgrid-bouncer --init-groups", forged)
	t.Logf("carol, member by hand: %s; with the group as primary: %s", r2, r3)
	for _, r := range []string{r2, r3} {
		if r != r1 {
			t.Errorf("carol in the socket group: reply %s, want the same refusal as %s", r, r1)
		}
	}
	out, code := o.bouncer(t, "check-setup")
	if code != 1 {
		t.Errorf("check-setup with carol in the socket group: exit %d, want 1", code)
	}
	wantFinding(t, out, "error", "carol", "labgrid-bouncer")

	r4 := o.request(t, asService, `{"op":"status"}`)
	if r4 != r1 {
		t.Errorf("status request from the service user: %s, want the same refusal as %s", r4, r1)
	}
	if ss := o.sessions(t); len(ss) != 1 {
		t.Errorf("the table holds %q after the refused callers, want only alice's session", ss)
	}
	if n := strings.Count(func() string { o2, _ := on(rackC, "tail", "-n", "+"+strconv.Itoa(mark+1), hostServeLog); return o2 }(), "socket caller refused"); n < 4 {
		t.Errorf("the daemon logged %d refused callers, want 4", n)
	}
	stillOpen(t, "after the refused callers", s)
}

// Case 10: privileged accounts in enforce mode.
func obsPrivileged(t *testing.T, o *obsRig, _ *obsState) {
	o.setConfig(t, obsConfig("enforce", ""), true)
	o.acquire(t, "alice", "board-01")
	defer o.release(t, "alice", "board-01")
	o.wantOut(t, "root in no list", "root", "root")
	o.wantOut(t, "root in no list, exempt certificate", "admin", "root")
	o.wantOut(t, "root in no list, holder", "alice", "root")

	o.setConfig(t, obsConfig("enforce", `exempt_accounts = ["root"]`+"\n"), true)
	o.wantIn(t, "exempt_accounts = [root], exempt certificate", "admin", "root")
	o.wantOut(t, "exempt_accounts = [root], holder", "alice", "root")
	o.wantOut(t, "exempt_accounts = [root], cert[root]", "root", "root")

	o.setConfig(t, obsConfig("enforce", `accounts = ["root"]`+"\n"), true)
	o.wantIn(t, "accounts = [root], exempt certificate", "admin", "root")
	o.wantIn(t, "accounts = [root], holder", "alice", "root")

	o.setConfig(t, obsConfig("enforce", ""), true)
	// sshd passes the uid it resolved as %U (wantBlock): an ordinary
	// account, so the holder gets in.
	o.wantIn(t, "enforce, holder into her own account", "alice", "alice")
}

// Case 11: status explains a name; check-setup names the ways in the
// bouncer does not see.
func obsStatusAndCheckSetup(t *testing.T, o *obsRig, _ *obsState) {
	h := o.h(t)
	out, code := o.bouncer(t, "status", "--user", "alice")
	if code != 0 || !strings.Contains(out, "alice: refused: ") {
		t.Errorf("status --user alice, holding nothing: exit %d:\n%s", code, out)
	}
	o.acquire(t, "alice", "board-01")
	out, code = o.bouncer(t, "status", "--user", "alice")
	if code != 0 || !strings.Contains(out, "alice: admitted: ") {
		t.Errorf("status --user alice, holding board-01: exit %d:\n%s", code, out)
	}
	// labgrid gives a free place no resources: only held ones are listed.
	if !strings.Contains(out, "places held on this host:\n  board-01  held by laptop/alice\n\n") {
		t.Errorf("status does not list board-01 alone as held on this host:\n%s", out)
	}
	t.Logf("status --user alice, holding board-01:\n%s", out)
	o.release(t, "alice", "board-01")
	out, _ = o.bouncer(t, "status", "--user", "admin")
	if !strings.Contains(out, "admin: exempt principal") {
		t.Errorf("status --user admin:\n%s", out)
	}

	h.must(`install -d -m 700 -o bob -g bob /home/bob/.ssh && echo "cert-authority $(cat /etc/ssh/user_ca.pub)" >/home/bob/.ssh/authorized_keys && chown bob:bob /home/bob/.ssh/authorized_keys && chmod 600 /home/bob/.ssh/authorized_keys`)
	defer h.must("rm -f /home/bob/.ssh/authorized_keys")
	out, code = o.bouncer(t, "check-setup")
	t.Logf("check-setup, exporter not isolated: exit %d\n%s", code, out)
	wantFinding(t, out, "open", "alice", "/home/alice/.ssh/authorized_keys")
	wantFinding(t, out, "open", "signed by the CA", "/home/bob/.ssh/authorized_keys line 1", "as bob")
	for _, b := range places {
		wantFinding(t, out, "error", "rack-01/"+b+"/", "without ssh")
	}
	// An unproxied resource is an error, the authorized_keys files are
	// not: those are the only errors.
	if errs := errorsOf(out); len(errs) != len(places) || code != 1 {
		t.Errorf("check-setup: exit %d with errors %q, want 1 with only the unproxied resources", code, errs)
	}
}

// Case 12: the shared account in enforce mode, then the drop-in's
// "AuthorizedPrincipalsFile none" removed by someone else.
func obsSharedAccount(t *testing.T, o *obsRig, _ *obsState) {
	h := o.h(t)
	h.write("PasswordAuthentication no\nKbdInteractiveAuthentication no\n", "/etc/ssh/sshd_config.d/40-hardening.conf", "0644")
	h.write("AuthorizedPrincipalsFile /etc/ssh/auth_principals/%u\n", "/etc/ssh/sshd_config.d/55-principals.conf", "0644")
	h.write("admin\nlab\n", "/etc/ssh/auth_principals/labgrid", "0644")
	h.reloadSSHD()
	o.setConfig(t, obsConfig("enforce", `accounts = ["labgrid"]
require_principals = ["lab"]
previous_principals_file = "/etc/ssh/auth_principals/%u"
`), true)
	o.acquire(t, "alice", "board-01")
	alice := o.open(t, "alicelab", "labgrid", 7201)
	o.wantOut(t, "shared account, bob holds nothing", "boblab", "labgrid")
	admin := o.open(t, "admin", "labgrid", 7202)
	o.wantOut(t, "shared account, alice without lab", "alice", "labgrid")
	o.releaseEnds(t, "shared account, alice's session into labgrid", alice, "alice", "board-01", 10*time.Second)
	time.Sleep(2 * time.Second)
	stillOpen(t, "shared account after alice's release", admin)

	h.must(`sed -i '/^AuthorizedPrincipalsFile none$/d' ` + hostDropIn)
	if d := h.must("cat " + hostDropIn); strings.Contains(d, "AuthorizedPrincipalsFile") ||
		strings.Count(d, "\nAuthorized") != 4 {
		t.Fatalf("drop-in after deleting AuthorizedPrincipalsFile none:\n%s", d)
	}
	h.reloadSSHD()
	if got := h.effective()["authorizedprincipalsfile"]; got == "none" {
		t.Fatalf("sshd -T still says authorizedprincipalsfile none after the reload")
	}
	out, code := o.bouncer(t, "check-setup")
	t.Logf("check-setup without AuthorizedPrincipalsFile none: exit %d\n%s", code, out)
	if code != 1 {
		t.Errorf("check-setup without AuthorizedPrincipalsFile none: exit %d, want 1", code)
	}
	wantFinding(t, out, "error", "authorizedprincipalsfile")
	if res := o.login("boblab", "labgrid"); res.ok {
		t.Logf("LOG without AuthorizedPrincipalsFile none bob gets into labgrid by the principals file")
	}
}

// The scripts below run inside the containers.

const obsLaptopSetup = `#!/bin/sh
set -e
for u in alice bob carol admin; do id "$u" >/dev/null 2>&1 || useradd -m -s /bin/sh "$u"; done
`

// obsRackSetup adds carol, two simulated boards behind ser2net on
// loopback and the stock exporter WITHOUT --isolated, so its serial
// resources do not require the proxy.
const obsRackSetup = `#!/bin/sh
set -e
exec >>/var/log/rack-setup.log 2>&1
id carol >/dev/null 2>&1 || { useradd -m -s /bin/sh carol; usermod -p '*' carol; }
for b in 1 2; do
  setsid socat PTY,link=/tmp/ttyB$b,raw,echo=0 EXEC:"/bin/sh -i",pty,setsid,ctty,stderr </dev/null >/var/log/socat-$b.log 2>&1 &
  n=0; while [ ! -e /tmp/ttyB$b ] && [ $n -lt 100 ]; do sleep 0.1; n=$((n+1)); done
  cat >/etc/ser2net-$b.yaml <<Y
connection: &con$b
  accepter: telnet(rfc2217),tcp,127.0.0.1,400$((b - 1))
  connector: serialdev,/tmp/ttyB$b,115200n81,local
Y
  setsid ser2net -n -d -c /etc/ser2net-$b.yaml </dev/null >/var/log/ser2net-$b.log 2>&1 &
done
mkdir -p /etc/labgrid
cat >/etc/labgrid/exporter.yaml <<'Y'
board-01:
  NetworkSerialPort:
    host: 127.0.0.1
    port: 4000
    speed: 115200
board-02:
  NetworkSerialPort:
    host: 127.0.0.1
    port: 4001
    speed: 115200
Y
cat >/usr/local/sbin/exporter-loop <<'L'
#!/bin/sh
while :; do
  labgrid-exporter -c ` + coordAddr + ` /etc/labgrid/exporter.yaml
  sleep 1
done
L
chmod 755 /usr/local/sbin/exporter-loop
setsid /usr/local/sbin/exporter-loop </dev/null >>` + exporterLog + ` 2>&1 &
echo SETUP-DONE
`

// obsRequestPy sends one request line to the daemon's socket and
// prints the reply. argv: JSON request.
const obsRequestPy = `import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(5)
s.connect("` + hostSocket + `")
s.sendall(sys.argv[1].encode() + b"\n")
print(s.makefile().readline().strip())
`
