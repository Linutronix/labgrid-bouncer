// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

//go:build integration && systemd

// TestSystemd starts a PRIVILEGED container with systemd as init. Such
// a container sees the devices of the machine it runs on: its login
// prompt can take over that machine's console and its device services
// can disturb the display. A nested-Docker sandbox does not prevent
// this. Run it only inside a disposable virtual machine:
//   LB_VM=1 make integration-systemd
// It refuses to run without LB_VM=1, runs one systemd container at a
// time and removes every container it starts, unless go test kills it
// at its -timeout; the next run then removes them before it starts.

package integration

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	unitFile = "/etc/systemd/system/labgrid-bouncer.service"
	svc      = "labgrid-bouncer.service"
)

var (
	scopeFound  = regexp.MustCompile(`session scope found" pid=(\d+) scope=(\S+)`)
	leaderWarn  = regexp.MustCompile(`session leader is not the login's process.*pid=(\d+) leader=(\d+)`)
	snapshotLog = regexp.MustCompile(regexp.QuoteMeta(snapshotMsg))
)

// TestSystemd runs the unit, setup and remove driving systemctl,
// socket-activated sshd and the ending of logind session scopes under
// systemd as init.
func TestSystemd(t *testing.T) {
	needVM(t)
	bin := buildBinary(t, t.TempDir())
	type sdCase struct {
		name string
		f    func(s *sdRig, t *testing.T)
	}
	for _, d := range []struct {
		base  string
		cases []sdCase
	}{
		{"debian:13", []sdCase{
			{"01_unit_lifecycle", (*sdRig).unitLifecycle},
			{"02_remove_unit_file_gone", (*sdRig).removeUnitGone},
			{"03_remove_service_stopped", (*sdRig).removeStopped},
			{"04_enforce_previous_command", (*sdRig).enforcePreviousCommand},
			{"05_session_scopes", (*sdRig).sessionScopes},
			{"06_scopes_more", (*sdRig).scopesMore},
			{"07_scopes_off", (*sdRig).scopesOff},
			{"08_sessions_after_sigkill", (*sdRig).sessionsAfterKill},
			{"09_hidepid", (*sdRig).hidepid},
			{"10_hidepid_group", (*sdRig).hidepidGroup},
			{"11_sshd_options_from_unit", (*sdRig).startOptionsUnit},
			{"12_package", (*sdRig).pkgLifecycle},
			{"13_package_purge", (*sdRig).pkgPurgeLikeRemove},
			{"14_package_beside_hand_install", (*sdRig).pkgBesideHandInstall},
			{"15_package_binary_missing", (*sdRig).pkgBinaryMissing},
			{"16_package_abort_remove", (*sdRig).pkgAbortRemove},
			{"17_package_restart_refused", (*sdRig).pkgRestartRefused},
			{"18_package_observe_restart_refused", (*sdRig).pkgObserveRestartRefused},
			{"19_package_stale_failed_unit", (*sdRig).pkgStaleFailedUnit},
			{"20_package_first_install_over_setup", (*sdRig).pkgFirstInstallOverSetup},
		}},
		{"ubuntu:24.04", []sdCase{
			{"00_before_first_connection", (*sdRig).beforeFirstConnection},
			{"01_socket_activation", (*sdRig).socketActivation},
			{"02_unit", (*sdRig).unitOnly},
			{"03_remove_unit_file_gone", (*sdRig).removeUnitGone},
			{"04_remove_service_stopped", (*sdRig).removeStopped},
			{"05_session_scopes", (*sdRig).sessionScopes},
			{"06_scopes_off", (*sdRig).scopesOff},
			{"07_package", (*sdRig).pkgLifecycle},
		}},
		{"debian:12", []sdCase{
			{"01_unit", (*sdRig).unitOnly},
			{"02_session_scopes", (*sdRig).sessionScopes},
			{"03_scopes_off", (*sdRig).scopesOff},
			{"04_package", (*sdRig).pkgLifecycle},
		}},
	} {
		t.Run(strings.NewReplacer(":", "-", ".", "-").Replace(d.base), func(t *testing.T) {
			t0 := time.Now()
			s := newSDRig(t, d.base, bin)
			t.Logf("TIMING rig on %s: %v", d.base, time.Since(t0).Round(time.Millisecond))
			for _, c := range d.cases {
				t.Run(c.name, func(t *testing.T) {
					s.fresh(t)
					t0 := time.Now()
					c.f(s, t)
					t.Logf("TIMING %s on %s: %v", c.name, d.base, time.Since(t0).Round(time.Millisecond))
				})
			}
		})
	}
}

// sdSetup writes the configuration and runs setup with args; it waits
// until sshd has acted on the drop-in.
func (s *sdRig) sdSetup(t *testing.T, cfg string, args ...string) string {
	t.Helper()
	h := s.h(t)
	h.write(cfg, hostConfig, "0644")
	c := h.cursor()
	out := h.setupOK(append(args, "--coordinator", coordAddr)...)
	s.sshdActed(t, c, out)
	return out
}

// sdRemove runs remove (with args) and waits until sshd has acted.
func (s *sdRig) sdRemove(t *testing.T, args ...string) string {
	t.Helper()
	h := s.h(t)
	c := h.cursor()
	out, code := h.cmd(nil, append([]string{"remove"}, args...)...)
	if code != 0 {
		t.Fatalf("remove %v: exit %d\n%s", args, code, out)
	}
	s.sshdActed(t, c, out)
	return out
}

// sshdActed waits for the reload setup or remove reported in out.
func (s *sdRig) sshdActed(t *testing.T, cursor, out string) {
	t.Helper()
	switch {
	case strings.Contains(out, "sshd: reloaded "), strings.Contains(out, "sshd: restarted "),
		strings.Contains(out, "sshd: started "):
		s.h(t).sshdUp(cursor)
	case strings.Contains(out, "the next connection reads the new configuration"):
	default:
		t.Fatalf("no sshd action in the output:\n%s", out)
	}
}

// wantUnitActive fails t unless the unit is active and enabled and the
// socket answers the service user.
func (s *sdRig) wantUnitActive(t *testing.T) {
	t.Helper()
	h := s.h(t)
	if st := flat(h.must("systemctl is-active " + svc + "; systemctl is-enabled " + svc)); st != "active enabled" {
		t.Errorf("unit: %q, want active enabled", st)
	}
	s.wantSocket(t)
}

// wantSocket waits for the socket and fails t unless the service user
// can connect to it and alice cannot.
func (s *sdRig) wantSocket(t *testing.T) {
	t.Helper()
	h := s.h(t)
	// Bidirectional with a wait: the daemon must read the caller's
	// process before it exits, or it logs a refused caller.
	conn := "socat -t 2 OPEN:/dev/null UNIX-CONNECT:" + hostSocket
	var errOut string
	var code int
	if !poll(15*time.Second, func() bool {
		_, errOut, code = h.sh("runuser -u labgrid-bouncer -- " + conn)
		return code == 0
	}) {
		t.Fatalf("the service user cannot connect to %s: exit %d %s", hostSocket, code, errOut)
	}
	_, errOut, code = h.sh("runuser -u alice -- " + conn)
	if code == 0 || !strings.Contains(errOut, "Permission denied") {
		t.Errorf("alice and the socket: exit %d %q, want Permission denied", code, errOut)
	}
}

// waitSnapshot waits for the daemon's complete picture after cursor.
func (s *sdRig) waitSnapshot(t *testing.T, cursor string) {
	t.Helper()
	if s.h(t).waitJournal(cursor, snapshotLog, 45*time.Second, "-u", svc) == nil {
		t.Fatal("the daemon did not reach a complete snapshot")
	}
}

// restartDaemon restarts the unit and waits for its socket and picture.
func (s *sdRig) restartDaemon(t *testing.T) {
	t.Helper()
	h := s.h(t)
	c := h.cursor()
	h.must("systemctl restart " + svc)
	s.wantSocket(t)
	s.waitSnapshot(t, c)
}

// unitGone fails t unless nothing of the unit or the service user is
// left and no daemon runs.
func (s *sdRig) unitGone(t *testing.T) {
	t.Helper()
	h := s.h(t)
	if out := strings.TrimSpace(h.must("find /etc/systemd/system -name 'labgrid-bouncer*'")); out != "" {
		t.Errorf("left in /etc/systemd/system:\n%s", out)
	}
	if out := strings.TrimSpace(h.must("systemctl list-unit-files --no-legend " + svc + " || true")); out != "" {
		t.Errorf("systemctl still knows the unit file: %q", out)
	}
	if out, _, _ := h.sh("systemctl is-active " + svc); strings.TrimSpace(out) == "active" {
		t.Error("the unit is still active")
	}
	if h.alive(hostBin + " serve") {
		t.Error("the daemon still runs")
	}
	if !h.accountGone() {
		t.Error("the service user or group is still there")
	}
	if _, _, code := h.sh("test -e " + hostDropIn); code == 0 {
		t.Error("the drop-in is still there")
	}
}

// Case 1 (Debian 13): setup installs and starts the unit; the unit
// loads cleanly and the daemon serves; restart, a crash and a broken
// configuration behave as the unit says; remove leaves nothing.
func (s *sdRig) unitLifecycle(t *testing.T) {
	h := s.h(t)
	before := h.matrix(stockM)
	wantRows(t, "before setup", stockM, before)
	c := h.cursor()
	out := h.setupOK("--coordinator", coordAddr)
	t.Logf("setup:\n%s", out)
	for _, w := range []string{"sshd: reloaded ssh.service", "set up in observe mode", "check-setup:", ", 0 error"} {
		if !strings.Contains(flat(out), w) {
			t.Errorf("setup output lacks %q", w)
		}
	}
	h.sshdUp(c)
	h.wantBlock()
	s.wantUnitActive(t)
	h.unitClean()

	c = h.cursor()
	wantRows(t, "observe mode", stockM, h.matrix(stockM))
	if !poll(3*time.Second, func() bool { return h.checks(c) > 0 }) {
		t.Error("no check ran for the certificate logins")
	}
	if n := h.observed(); n == 0 {
		t.Error("observe mode recorded no login attempt")
	}
	s.checkSetupFindings(t, "ssh.service")

	// An open session through restart, crash and a broken configuration.
	const hold = "sleep 6100"
	h.bg(sshLine("alice", "alice", "exec "+hold))
	if !poll(10*time.Second, func() bool { return h.alive(hold) }) {
		t.Fatal("alice's session did not start")
	}
	pid0 := h.show(svc, "MainPID")["MainPID"]
	s.restartDaemon(t)
	if pid := h.show(svc, "MainPID")["MainPID"]; pid == pid0 || pid == "0" {
		t.Errorf("MainPID %s after restart, was %s", pid, pid0)
	}
	if !h.alive(hold) {
		t.Error("restarting the unit ended an open session")
	}

	m := h.show(svc, "MainPID", "NRestarts")
	h.must("kill -KILL " + m["MainPID"])
	n0, _ := strconv.Atoi(m["NRestarts"])
	var now map[string]string
	if !poll(20*time.Second, func() bool {
		now = h.show(svc, "MainPID", "NRestarts", "ActiveState")
		n, _ := strconv.Atoi(now["NRestarts"])
		return now["ActiveState"] == "active" && n == n0+1 && now["MainPID"] != m["MainPID"] && now["MainPID"] != "0"
	}) {
		t.Errorf("after SIGKILL: %v, was %v", now, m)
	}
	s.wantSocket(t)

	cfg := h.must("cat " + hostConfig)
	h.write(cfg+"\nthis is [not toml\n", hostConfig, "0644")
	h.sh("systemctl restart " + svc)
	if !poll(15*time.Second, func() bool { return h.show(svc, "ActiveState")["ActiveState"] == "failed" }) {
		t.Fatalf("broken configuration: %v", h.show(svc, "ActiveState", "SubState"))
	}
	bad := h.show(svc, "Result", "ExecMainStatus", "NRestarts", "ActiveState")
	if bad["ExecMainStatus"] != "78" || bad["Result"] != "exit-code" {
		t.Errorf("broken configuration: %v, want ExecMainStatus=78 Result=exit-code", bad)
	}
	// RestartSec is 5 s: a restart would have happened in this window.
	time.Sleep(8 * time.Second)
	if later := h.show(svc, "NRestarts", "ActiveState"); later["NRestarts"] != bad["NRestarts"] || later["ActiveState"] != "failed" {
		t.Errorf("broken configuration restarted: %v, then %v", bad, later)
	}
	t.Logf("LOG broken configuration: %v", bad)
	h.write(cfg, hostConfig, "0644")
	h.must("systemctl reset-failed " + svc + " && systemctl start " + svc)
	s.wantUnitActive(t)
	if !h.alive(hold) {
		t.Error("the broken configuration ended an open session")
	}

	out = s.sdRemove(t)
	t.Logf("remove:\n%s", out)
	s.unitGone(t)
	wantRows(t, "after remove", stockM, h.matrix(stockM))
	if !h.alive(hold) {
		t.Error("remove ended an open session")
	}
	h.sh("pkill -x -f " + shellQuote(hold))
}

// checkSetupFindings runs check-setup on the healthy installation and
// with a drop-in written after sshd's last reload; reload is the unit
// whose reload the stale-configuration warning must name, "" for none.
func (s *sdRig) checkSetupFindings(t *testing.T, reload string) {
	t.Helper()
	h := s.h(t)
	out, code := h.cmd(nil, "check-setup")
	t.Logf("check-setup:\n%s", out)
	if code != 0 || !strings.Contains(flat(out), ", 0 error") {
		t.Errorf("check-setup on a healthy host: exit %d", code)
	}
	if strings.Contains(flat(out), "files changed after sshd last loaded") {
		t.Error("check-setup warns of a stale configuration right after setup")
	}
	h.write("# edited after the last reload\n", "/etc/ssh/sshd_config.d/60-edited.conf", "0644")
	defer h.sh("rm -f /etc/ssh/sshd_config.d/60-edited.conf")
	out, code = h.cmd(nil, "check-setup")
	f := flat(out)
	stale := strings.Contains(f, "files changed after sshd last loaded its configuration: /etc/ssh/sshd_config.d/60-edited.conf")
	switch {
	case reload == "" && stale:
		t.Errorf("check-setup warns of a stale configuration with no sshd running:\n%s", out)
	case reload != "" && !stale:
		t.Errorf("check-setup: no stale-configuration warning after a drop-in edit:\n%s", out)
	case reload != "" && !strings.Contains(f, "fix: sshd -t && systemctl reload "+reload):
		t.Errorf("check-setup: the warning does not say to reload %s:\n%s", reload, out)
	}
	if code != 0 {
		t.Errorf("check-setup with a stale configuration: exit %d", code)
	}
}

// Remove after the unit file was deleted by hand while the daemon
// runs: the daemon must still go. The systemctl wordings are logged.
func (s *sdRig) removeUnitGone(t *testing.T) {
	h := s.h(t)
	s.sdSetup(t, sdConfig("observe", ""))
	s.wantUnitActive(t)
	h.must("rm " + unitFile)
	_, e, code := h.sh("systemctl disable " + svc)
	t.Logf("LOG %s: systemctl disable, unit file deleted, unit running: exit %d %q", s.base, code, strings.TrimSpace(e))
	out := s.sdRemove(t)
	t.Logf("remove:\n%s", out)
	s.unitGone(t)
	_, e, code = h.sh("systemctl stop " + svc)
	t.Logf("LOG %s: systemctl stop, unit gone: exit %d %q", s.base, code, strings.TrimSpace(e))
	_, e, code = h.sh("systemctl disable --now " + svc)
	t.Logf("LOG %s: systemctl disable --now, unit gone: exit %d %q", s.base, code, strings.TrimSpace(e))
	wantRows(t, "after remove", stockM, h.matrix(stockM))
}

// Remove when the service was already stopped.
func (s *sdRig) removeStopped(t *testing.T) {
	h := s.h(t)
	s.sdSetup(t, sdConfig("observe", ""))
	s.wantUnitActive(t)
	h.must("systemctl stop " + svc)
	out := s.sdRemove(t)
	t.Logf("remove:\n%s", out)
	s.unitGone(t)
	wantRows(t, "after remove", stockM, h.matrix(stockM))
}

// unitOnly: setup installs a unit that loads cleanly and serves;
// sshd applies the drop-in (on Debian 12 the principals command is
// written first: OpenSSH 9.0 to 9.3 drop it when the keys command
// comes first);
// certificate logins reach the check; remove.
func (s *sdRig) unitOnly(t *testing.T) {
	h := s.h(t)
	before := h.matrix(stockM)
	wantRows(t, "before setup", stockM, before)
	out := s.sdSetup(t, sdConfig("observe", ""))
	t.Logf("setup:\n%s", out)
	if !strings.Contains(flat(out), ", 0 error") {
		t.Error("setup's check-setup reports an error")
	}
	h.wantBlock()
	s.wantUnitActive(t)
	h.unitClean()
	c := h.cursor()
	wantRows(t, "observe mode", stockM, h.matrix(stockM))
	if !poll(3*time.Second, func() bool { return h.checks(c) > 0 }) {
		t.Error("no check ran for the certificate logins")
	}
	s.sdRemove(t)
	s.unitGone(t)
	wantRows(t, "after remove", stockM, h.matrix(stockM))
}

// enforceM is the matrix in enforce mode while nobody holds a place:
// only the exempt principal and the authorized_keys file get in.
var enforceM = []mrow{
	{"alice", "alice", false},
	{"alicebob", "bob", false},
	{"root", "root", false},
	{"admin", "admin", true},
	{"carol", "alice", true},
	{"ops", "alice", false},
}

// Case 3, second half: on a host with a previous principals command
// plain setup stops; setup --enforce replaces the command; remove
// brings it back.
func (s *sdRig) enforcePreviousCommand(t *testing.T) {
	h := s.h(t)
	h.write("#!/bin/sh\necho \"$1\" >>/tmp/prev-principals.log\necho \"$1\"\necho ops\n",
		"/usr/local/libexec/prev-principals", "0755")
	h.must("touch /tmp/prev-principals.log && chmod 0666 /tmp/prev-principals.log")
	h.write("AuthorizedPrincipalsCommand /usr/local/libexec/prev-principals %u\nAuthorizedPrincipalsCommandUser nobody\n",
		"/etc/ssh/sshd_config.d/50-prevcmd.conf", "0644")
	defer h.sh("rm -f /etc/ssh/sshd_config.d/50-prevcmd.conf && systemctl reload ssh.service")
	c := h.cursor()
	h.must("systemctl reload ssh.service")
	h.sshdUp(c)
	rows := with(stockM, opsAsAlice...)
	wantRows(t, "before setup", rows, h.matrix(rows))
	prev := func() int { return lines(h.must("cat /tmp/prev-principals.log")) }
	if prev() == 0 {
		t.Fatal("the previous principals command did not run")
	}

	h.must("rm -rf /etc/labgrid-bouncer")
	snap := func() string {
		return h.must("find /etc /var/lib/labgrid-bouncer -xdev -printf '%p %y %m %U %G %l %s\\n' 2>/dev/null | grep -v -e '^/etc/passwd- ' -e '^/etc/group- ' -e '^/etc/shadow- ' -e '^/etc/gshadow- ' | LC_ALL=C sort")
	}
	snap0 := snap()
	h.wantStop(1, []string{"AuthorizedPrincipalsCommand (/usr/local/libexec/prev-principals %u, run as nobody)",
		"observe mode cannot reproduce this"}, "setup", "--coordinator", coordAddr)
	h.sameTree("after the refused setup", snap0, snap())

	out := s.sdSetup(t, sdConfig("enforce", ""), "--enforce")
	t.Logf("setup --enforce:\n%s", out)
	if !strings.Contains(flat(out), "no longer consulted: sshd has an AuthorizedPrincipalsCommand") {
		t.Error("setup --enforce does not say that the previous command is no longer consulted")
	}
	h.wantBlock()
	n := prev()
	wantRows(t, "enforce mode, no place held", enforceM, h.matrix(enforceM))
	s.acquire(t, "alice", "board-01")
	wantRows(t, "enforce mode, alice holds board-01", []mrow{{"alice", "alice", true}}, h.matrix([]mrow{{"alice", "alice", true}}))
	s.release(t, "alice", "board-01")
	if m := prev(); m != n {
		t.Errorf("the previous principals command ran %d times in enforce mode", m-n)
	}

	out = s.sdRemove(t, "--purge")
	t.Logf("remove:\n%s", out)
	s.unitGone(t)
	wantRows(t, "after remove", rows, h.matrix(rows))
	if prev() == n {
		t.Error("the previous principals command does not run after remove")
	}
}

// login is one open login of key into account. Its remote command
// leaves `leave` behind detached and then runs `exec sleep <hold>`.
type login struct {
	hold, leave string
	pid         int
	scope       string
}

// openLogin starts the login and, unless exempt, waits until the
// daemon has found its session scope.
func (s *sdRig) openLogin(t *testing.T, key, account, leave string, hold int, exempt bool) *login {
	t.Helper()
	h := s.h(t)
	l := &login{hold: fmt.Sprintf("sleep %d", hold), leave: leave}
	c := h.cursor()
	h.bg(sshLine(key, account, leave+" </dev/null >/dev/null 2>&1; exec "+l.hold))
	if !poll(15*time.Second, func() bool { return h.alive(l.hold) }) {
		t.Fatalf("%s's login (%s) did not start", key, l.hold)
	}
	if exempt {
		return l
	}
	both := regexp.MustCompile(scopeFound.String() + "|" + leaderWarn.String())
	m := h.waitJournal(c, both, 15*time.Second, "-u", svc)
	switch {
	case m == nil:
		t.Fatalf("%s's login: the daemon logged neither a scope nor a leader warning:\n%s", key, h.journal(c, "-u", svc))
	case m[1] == "":
		t.Fatalf("%s's login: session leader %s is not the recorded process %s", key, m[4], m[3])
	}
	l.pid, _ = strconv.Atoi(m[1])
	l.scope = m[2]
	return l
}

// logout ends the login's own command, which closes the session.
func (s *sdRig) logout(t *testing.T, l *login) {
	t.Helper()
	h := s.h(t)
	h.must("pkill -x -f " + shellQuote(l.hold))
	if l.pid == 0 {
		return
	}
	tree := func() string {
		out, _, _ := h.sh("ps -eo pid,ppid,user,stat,args --forest | grep -v ' \\[' ; loginctl list-sessions --no-legend")
		return out
	}
	if !poll(15*time.Second, func() bool {
		_, _, code := h.sh(fmt.Sprintf("kill -0 %d", l.pid))
		return code != 0
	}) {
		t.Fatalf("the login's process %d is still there 15 s after its command ended:\n%s", l.pid, tree())
	}
	var out string
	if !poll(5*time.Second, func() bool {
		out, _ = h.cmd(nil, "status")
		return strings.Contains(out, "logged out, processes left")
	}) {
		t.Fatalf("status does not list what login %d left in scope %s:\n%s\n%s", l.pid, l.scope, out, tree())
	}
}

// goneWithin waits until none of cmds runs; it reports how long that
// took and fails t after d.
func (s *sdRig) goneWithin(t *testing.T, what string, d time.Duration, cmds ...string) {
	t.Helper()
	h := s.h(t)
	t0 := time.Now()
	if !poll(d, func() bool {
		for _, c := range cmds {
			if h.alive(c) {
				return false
			}
		}
		return true
	}) {
		var left []string
		for _, c := range cmds {
			if h.alive(c) {
				left = append(left, c)
			}
		}
		t.Errorf("%s: still running after %v: %q", what, d, left)
		return
	}
	t.Logf("TIMING %s: %v", what, time.Since(t0).Round(time.Millisecond))
}

func (s *sdRig) wantAlive(t *testing.T, what string, cmds ...string) {
	t.Helper()
	for _, c := range cmds {
		if !s.h(t).alive(c) {
			t.Errorf("%s: %q is gone", what, c)
		}
	}
}

// leader logs the table row of this login: the pid sshd named in the
// check, logind's leader of the session and the per-connection
// process, and fails t unless they agree.
func (s *sdRig) leader(t *testing.T, l *login) {
	t.Helper()
	h := s.h(t)
	ld := strings.TrimSpace(h.must("loginctl show-session " + l.scope + " -p Leader --value"))
	comm := strings.TrimSpace(h.must(fmt.Sprintf("ps -o args= -p %d", l.pid)))
	tree := h.must(fmt.Sprintf("ps -o pid=,ppid=,user=,args= --forest -g $(ps -o sid= -p %d) 2>/dev/null; pstree -p %d", l.pid, l.pid))
	t.Logf("LEADER %s: check pid %d (%s), logind session %s leader %s, cgroup %s\n%s",
		s.base, l.pid, comm, l.scope, ld, h.cgroupOf(l.pid), tree)
	if ld != strconv.Itoa(l.pid) {
		t.Errorf("logind's leader %s is not the pid %d sshd named in the check", ld, l.pid)
	}
}

// sdConfig is TestObserve's configuration plus the exporter's name:
// the exporter runs beside the coordinator, so the resources' proxy
// is not rack-01.
func sdConfig(mode, extra string) string {
	return obsConfig(mode, "exporters = [\"rack-01\"]\n"+extra)
}

// scopeConfig is enforce mode with session scopes on or off.
func scopeConfig(on bool) string {
	return sdConfig("enforce", fmt.Sprintf("end_session_scope = %t\n", on))
}

// cleanScopes releases both places and kills every test process left.
func (s *sdRig) cleanScopes(t *testing.T) {
	h := s.h(t)
	for _, p := range places {
		_, _ = s.lg("admin", "admin", "-p", p, "release", "--kick")
	}
	h.sh("pkill -f '^(/usr/bin/)?sleep 6[0-9][0-9][0-9]$'; pkill -u alice tmux; pkill -u alice -f 'systemd-run'")
}

// Case 3: what alice left in her session scope is gone within 15 s of
// her release; bob's (still holding) and the exempt admin's are not.
func (s *sdRig) sessionScopes(t *testing.T) {
	s.sdSetup(t, scopeConfig(true), "--enforce")
	t.Cleanup(func() {
		s.cleanScopes(t)
		s.sdRemove(t, "--purge")
	})
	s.acquire(t, "alice", "board-01")
	s.acquire(t, "bob", "board-02")
	a := s.openLogin(t, "alice", "alice", "setsid -f sleep 6201", 6200, false)
	s.leader(t, a)
	b := s.openLogin(t, "boblab", "bob", "setsid -f sleep 6211", 6210, false)
	adm := s.openLogin(t, "admin", "admin", "setsid -f sleep 6221", 6220, true)
	if a.scope == b.scope {
		t.Fatalf("alice and bob share scope %s", a.scope)
	}
	s.logout(t, a)
	s.logout(t, b)
	s.logout(t, adm)
	s.wantAlive(t, "after logout", "sleep 6201", "sleep 6211", "sleep 6221")
	s.release(t, "alice", "board-01")
	s.goneWithin(t, "alice's setsid process after her release", 15*time.Second, "sleep 6201")
	// bob's and admin's would go in the same pass; give it time.
	time.Sleep(3 * time.Second)
	s.wantAlive(t, "after alice's release", "sleep 6211", "sleep 6221")
	s.release(t, "bob", "board-02")
	s.goneWithin(t, "bob's setsid process after his release", 15*time.Second, "sleep 6211")
	s.wantAlive(t, "after bob's release", "sleep 6221")
}

// More of case 3 (Debian 13): two logins of alice at once, one place
// released of two held, nohup and tmux, systemd-run --user --scope,
// and a daemon restart in between.
func (s *sdRig) scopesMore(t *testing.T) {
	h := s.h(t)
	s.sdSetup(t, scopeConfig(true), "--enforce")
	t.Cleanup(func() {
		s.cleanScopes(t)
		s.sdRemove(t, "--purge")
	})

	t.Run("two_logins", func(t *testing.T) {
		s.cleanScopes(t)
		s.acquire(t, "alice", "board-01")
		l1 := s.openLogin(t, "alice", "alice", "setsid -f sleep 6231", 6230, false)
		l2 := s.openLogin(t, "alice", "alice", "setsid -f sleep 6233", 6232, false)
		if l1.scope == l2.scope {
			t.Errorf("two logins of alice share scope %s", l1.scope)
		}
		s.release(t, "alice", "board-01")
		s.goneWithin(t, "two open logins and their setsid processes after the release", 15*time.Second,
			"sleep 6230", "sleep 6231", "sleep 6232", "sleep 6233")
	})

	t.Run("one_place_of_two", func(t *testing.T) {
		s.cleanScopes(t)
		s.acquire(t, "alice", "board-01")
		s.acquire(t, "alice", "board-02")
		l := s.openLogin(t, "alice", "alice", "setsid -f sleep 6241", 6240, false)
		s.release(t, "alice", "board-01")
		time.Sleep(4 * time.Second)
		s.wantAlive(t, "alice still holds board-02", l.hold, "sleep 6241")
		s.release(t, "alice", "board-02")
		s.goneWithin(t, "login and setsid process after the last release", 15*time.Second, l.hold, "sleep 6241")
	})

	t.Run("nohup_and_tmux", func(t *testing.T) {
		s.cleanScopes(t)
		s.acquire(t, "alice", "board-01")
		l := s.openLogin(t, "alice", "alice", "nohup sleep 6251 >/dev/null 2>&1 & tmux new -d 'sleep 6252'", 6250, false)
		s.wantAlive(t, "started", "sleep 6251", "sleep 6252")
		s.logout(t, l)
		s.release(t, "alice", "board-01")
		s.goneWithin(t, "nohup and tmux after the release", 15*time.Second, "sleep 6251", "sleep 6252")
		if _, _, code := h.sh("pgrep -u alice -x tmux"); code == 0 {
			t.Error("alice's tmux server survived")
		}
	})

	t.Run("systemd_run_user_scope", func(t *testing.T) {
		s.cleanScopes(t)
		// systemd-run starts the command by its full path.
		const runCmd = "/usr/bin/sleep 6262"
		s.acquire(t, "alice", "board-01")
		l := s.openLogin(t, "alice", "alice",
			"setsid -f systemd-run --user --scope sleep 6262 </dev/null >/tmp/systemd-run.log 2>&1; setsid -f sleep 6261", 6260, false)
		if !poll(10*time.Second, func() bool { return h.alive(runCmd) }) {
			out, _, _ := h.sh("cat /tmp/systemd-run.log; ps -u alice -o pid,stat,cgroup:70,args")
			t.Fatalf("systemd-run --user --scope did not start its command: %s", out)
		}
		cg := h.cgroupOf(h.pidOf(runCmd))
		t.Logf("LOG systemd-run --user --scope: cgroup %s", cg)
		if !strings.Contains(cg, "/user@") || strings.Contains(cg, "/session-") {
			t.Errorf("systemd-run --user --scope runs in %s, not under the user manager", cg)
		}
		s.logout(t, l)
		s.release(t, "alice", "board-01")
		s.goneWithin(t, "the setsid process after the release", 15*time.Second, "sleep 6261")
		s.wantAlive(t, "outside the session scope, at the moment the scope was ended", runCmd)
		gone := poll(30*time.Second, func() bool { return !h.alive(runCmd) })
		t.Logf("LOG systemd-run --user --scope process gone within 30 s of the release (the user manager stops after the account's last session): %t", gone)
	})

	t.Run("daemon_restart", func(t *testing.T) {
		s.cleanScopes(t)
		s.acquire(t, "alice", "board-01")
		l := s.openLogin(t, "alice", "alice", "setsid -f sleep 6281", 6280, false)
		s.restartDaemon(t)
		out, code := h.cmd(nil, "status")
		if code != 0 || !strings.Contains(out, fmt.Sprintf("pid %d ", l.pid)) {
			t.Errorf("status after a restart does not list alice's session (pid %d): exit %d\n%s", l.pid, code, out)
		}
		s.release(t, "alice", "board-01")
		s.goneWithin(t, "login and setsid process after a restart and the release", 15*time.Second, l.hold, "sleep 6281")
	})
}

// With end_session_scope = false what a login left behind survives
// its release.
func (s *sdRig) scopesOff(t *testing.T) {
	h := s.h(t)
	s.sdSetup(t, scopeConfig(false), "--enforce")
	t.Cleanup(func() {
		s.cleanScopes(t)
		s.sdRemove(t, "--purge")
	})
	c := h.cursor()
	s.acquire(t, "alice", "board-01")
	l := s.openLogin(t, "alice", "alice", "setsid -f sleep 6271", 6270, true)
	time.Sleep(3 * time.Second)
	s.logout(t, l)
	s.release(t, "alice", "board-01")
	// The window in which the scope would have been ended.
	time.Sleep(15 * time.Second)
	s.wantAlive(t, "end_session_scope = false", "sleep 6271")
	if j := h.journal(c, "-u", svc); strings.Contains(j, "session scope found") || strings.Contains(j, "ending session scope") {
		t.Errorf("the daemon used a scope with end_session_scope = false:\n%s", j)
	}
}

// Case 2 (Ubuntu 24.04 as shipped): ssh.socket starts ssh.service at
// the first connection. setup and remove, each with the service not
// yet started and with it running, leave the next login judged as
// they should; ssh.socket never fails.
func (s *sdRig) socketActivation(t *testing.T) {
	h := s.h(t)
	units := func() string {
		return flat(h.must("for u in ssh.socket ssh.service; do echo $u $(systemctl is-enabled $u) $(systemctl is-active $u); done"))
	}
	socketOK := func(when string) {
		t.Helper()
		if st := h.show("ssh.socket", "ActiveState")["ActiveState"]; st != "active" {
			t.Errorf("%s: ssh.socket is %s", when, st)
		}
	}
	serviceIs := func(when, want string) {
		t.Helper()
		out, _, _ := h.sh("systemctl is-active ssh.service")
		if got := strings.TrimSpace(out); got != want {
			t.Errorf("%s: ssh.service is %s, want %s", when, got, want)
		}
	}
	// judged logs in and reports whether the bouncer's check ran.
	judged := func(when string, want bool) {
		t.Helper()
		c := h.cursor()
		wantRows(t, when, stockM[:1], h.matrix(stockM[:1]))
		got := poll(3*time.Second, func() bool { return h.checks(c) > 0 })
		if got != want {
			t.Errorf("%s: the bouncer's check ran: %t, want %t", when, got, want)
		}
	}
	t.Logf("LOG as shipped: %s", units())
	if u := units(); u != "ssh.socket enabled active ssh.service disabled inactive" {
		t.Fatalf("not the shipped socket activation: %s", u)
	}

	out := s.sdSetup(t, sdConfig("observe", ""))
	t.Logf("setup, service not started:\n%s", out)
	if !strings.Contains(out, "ssh.socket is active and its service is not") {
		t.Error("setup did not see the socket-only state")
	}
	socketOK("after setup")
	serviceIs("after setup", "inactive")
	judged("first login after setup", true)
	serviceIs("after the first login", "active")
	s.checkSetupFindings(t, "ssh.service")

	out = s.sdRemove(t)
	t.Logf("remove, service running:\n%s", out)
	socketOK("after remove")
	judged("login after remove", false)

	out = s.sdSetup(t, sdConfig("observe", ""))
	t.Logf("setup, service running:\n%s", out)
	if !strings.Contains(out, "sshd: reloaded ssh.service") && !strings.Contains(out, "sshd: restarted ssh.service") {
		t.Error("setup did not reload the running ssh.service")
	}
	socketOK("after setup")
	judged("login after setup", true)

	h.must("systemctl stop ssh.service")
	serviceIs("stopped by hand", "inactive")
	socketOK("service stopped by hand")
	s.checkSetupFindings(t, "")
	out = s.sdRemove(t)
	t.Logf("remove, service stopped:\n%s", out)
	socketOK("after remove")
	serviceIs("after remove", "inactive")
	judged("login after remove", false)
	s.unitGone(t)
	socketOK("at the end")
	if r := h.show("ssh.socket", "Result")["Result"]; r != "success" {
		t.Errorf("at the end: ssh.socket Result=%s, want success", r)
	}
	if out, _, _ := h.sh("journalctl -b -q --no-pager -o cat | grep -F 'ssh.socket: Failed'"); strings.TrimSpace(out) != "" {
		t.Errorf("the journal reports ssh.socket failing:\n%s", out)
	}
}

// Ubuntu 24.04 as shipped, before the first ssh connection: ssh.socket
// listens and ssh.service has not run, so /run/sshd, which
// ssh.service makes at start, is missing. setup --dry-run and
// check-setup create it for sshd -T, say so, and change nothing else.
func (s *sdRig) beforeFirstConnection(t *testing.T) {
	h := s.h(t)
	const privsep = "/run/sshd"
	created := "created " + privsep + " (sshd's privilege separation directory; ssh.service normally makes it at start)"
	missing := func(when string) {
		t.Helper()
		if _, _, code := h.sh("test -e " + privsep); code == 0 {
			t.Fatalf("%s: %s exists", when, privsep)
		}
	}
	shipped := func(when string) {
		t.Helper()
		if st := h.show("ssh.service", "ActiveState")["ActiveState"]; st != "inactive" {
			t.Fatalf("%s: ssh.service is %s, want inactive (no connection yet)", when, st)
		}
		if st := h.show("ssh.socket", "ActiveState", "Result"); st["ActiveState"] != "active" || st["Result"] != "success" {
			t.Errorf("%s: ssh.socket %v", when, st)
		}
	}
	// /etc byte for byte and whatever setup would make elsewhere; the
	// rest of /var/lib and /run changes under systemd by itself.
	snap := func() string {
		return h.must(`find /etc /var/lib/labgrid-bouncer /run/labgrid-bouncer -xdev \
  ! -path /etc/passwd- ! -path /etc/group- ! -path /etc/shadow- ! -path /etc/gshadow- \
  -printf '%p %y %m %U %G %l\n' 2>/dev/null | LC_ALL=C sort
find /etc -xdev -type f ! -path /etc/passwd- ! -path /etc/group- ! -path /etc/shadow- ! -path /etc/gshadow- \
  -print0 | LC_ALL=C sort -z | xargs -0 sha256sum`)
	}
	shipped("before")
	missing("before")
	snap0 := snap()

	out := h.wantStop(0, []string{created, "dry run: nothing was changed except " + privsep},
		"setup", "--dry-run", "--coordinator", coordAddr)
	t.Logf("setup --dry-run:\n%s", out)
	if _, _, code := h.sh("test -d " + privsep); code != 0 {
		t.Errorf("setup --dry-run says it created %s, which is not there", privsep)
	}
	h.sameTree("after setup --dry-run", snap0, snap())
	if !h.accountGone() {
		t.Error("setup --dry-run created the service user or group")
	}
	shipped("after setup --dry-run")

	h.must("rmdir " + privsep)
	out, _ = h.checkSetup("before the first connection")
	if !strings.Contains(flat(out), created) {
		t.Errorf("check-setup does not say it created %s", privsep)
	}
	if strings.Contains(flat(out), "Missing privilege separation directory") {
		t.Error("check-setup could not run sshd -T")
	}
	h.sameTree("after check-setup", snap0, snap())
	shipped("after check-setup")
	// Leave the host as shipped for the next case.
	h.must("rmdir " + privsep)
}

// An open session survives an unclean end of the daemon: it is killed
// with SIGKILL and systemd restarts it. The holder's session ends as
// usual once the place is released; an exempt administrator's stays.
func (s *sdRig) sessionsAfterKill(t *testing.T) {
	h := s.h(t)
	s.sdSetup(t, scopeConfig(true), "--enforce")
	t.Cleanup(func() {
		s.cleanScopes(t)
		s.sdRemove(t, "--purge")
	})
	s.acquire(t, "alice", "board-01")
	a := s.openLogin(t, "alice", "alice", "setsid -f sleep 6291", 6290, false)
	adm := s.openLogin(t, "admin", "admin", "setsid -f sleep 6296", 6295, true)

	m := h.show(svc, "MainPID", "NRestarts")
	c := h.cursor()
	h.must("kill -KILL " + m["MainPID"])
	n0, _ := strconv.Atoi(m["NRestarts"])
	var now map[string]string
	if !poll(20*time.Second, func() bool {
		now = h.show(svc, "MainPID", "NRestarts", "ActiveState")
		n, _ := strconv.Atoi(now["NRestarts"])
		return now["ActiveState"] == "active" && n == n0+1 && now["MainPID"] != m["MainPID"] && now["MainPID"] != "0"
	}) {
		t.Fatalf("after SIGKILL: %v, was %v", now, m)
	}
	s.wantSocket(t)
	s.waitSnapshot(t, c)
	out, code := h.cmd(nil, "status")
	if code != 0 || !strings.Contains(out, fmt.Sprintf("pid %d ", a.pid)) {
		t.Errorf("status after SIGKILL and restart does not list alice's session (pid %d): exit %d\n%s", a.pid, code, out)
	}
	s.wantAlive(t, "after SIGKILL and restart", a.hold, "sleep 6291", adm.hold, "sleep 6296")

	s.release(t, "alice", "board-01")
	s.goneWithin(t, "alice's login and setsid process after SIGKILL, restart and her release", 15*time.Second,
		a.hold, "sleep 6291")
	time.Sleep(3 * time.Second)
	s.wantAlive(t, "the exempt administrator after alice's release", adm.hold, "sleep 6296")
}

// With /proc mounted hidepid=2 the daemon, root under the unit, must
// still read the check's and sshd's processes: setup --enforce works,
// a holder gets in, others do not.
func (s *sdRig) hidepid(t *testing.T) {
	h := s.h(t)
	if _, e, code := h.sh("mount -o remount,hidepid=2 /proc"); code != 0 {
		t.Fatalf("cannot remount /proc with hidepid=2 in the container: exit %d %s", code, e)
	}
	t.Cleanup(func() {
		s.cleanScopes(t)
		s.sdRemove(t, "--purge")
		h.sh("mount -o remount,hidepid=0 /proc")
	})
	opts := strings.TrimSpace(h.must("findmnt -n -o OPTIONS /proc"))
	t.Logf("LOG /proc options: %s", opts)
	if !strings.Contains(opts, "hidepid=2") && !strings.Contains(opts, "hidepid=invisible") {
		t.Fatalf("/proc is not mounted hidepid=2: %s", opts)
	}
	if n := strings.TrimSpace(h.must("runuser -u alice -- sh -c 'ls -d /proc/[0-9]* | wc -l'")); n == "0" || h.must("runuser -u alice -- sh -c 'test -e /proc/1/stat && echo seen || echo hidden'") != "hidden\n" {
		t.Fatalf("alice still sees other users' processes (%s visible)", n)
	}
	out := s.sdSetup(t, sdConfig("enforce", ""), "--enforce")
	t.Logf("setup --enforce under hidepid=2:\n%s", out)
	s.wantUnitActive(t)
	rows := []mrow{{"alice", "alice", false}, {"boblab", "bob", false}, {"admin", "admin", true}}
	wantRows(t, "hidepid=2, nobody holds", rows, h.matrix(rows))
	s.acquire(t, "alice", "board-01")
	rows[0].ok = true
	wantRows(t, "hidepid=2, alice holds board-01", rows, h.matrix(rows))
	s.release(t, "alice", "board-01")
}
