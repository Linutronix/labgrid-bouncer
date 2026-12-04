// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

//go:build integration && systemd

package integration

import (
	"regexp"
	"strings"
	"testing"
	"time"
)

// remountHidepidGroup mounts /proc with hidepid=2,gid=adm until t
// ends. Without gid= the kernel lets group root see every process, so
// a daemon running as root reads /proc with or without CAP_SYS_PTRACE;
// with another group it needs the capability.
func (s *sdRig) remountHidepidGroup(t *testing.T) {
	t.Helper()
	h := s.h(t)
	if _, e, code := h.sh("mount -o remount,hidepid=2,gid=$(getent group adm | cut -d: -f3) /proc"); code != 0 {
		t.Fatalf("cannot remount /proc with hidepid=2,gid=adm in the container: exit %d %s", code, e)
	}
	t.Cleanup(func() { h.sh("mount -o remount,hidepid=0,gid=0 /proc") })
	t.Logf("LOG /proc options: %s", strings.TrimSpace(h.must("findmnt -n -o OPTIONS /proc")))
	if h.must("runuser -u alice -- sh -c 'test -e /proc/1/stat && echo seen || echo hidden'") != "hidden\n" {
		t.Fatal("alice still sees other users' processes")
	}
}

// With the host's /proc mounted hidepid=2,gid=adm, the shipped unit,
// which has no CAP_SYS_PTRACE, still reads every process it needs:
// ProtectKernelTunables= and ProtectControlGroups= give it a /proc of
// its own without hidepid. setup --enforce works, the probes of setup
// and check-setup are logged at info, a request the service user
// forges is logged as a refused caller, and logins are decided.
func (s *sdRig) hidepidGroup(t *testing.T) {
	h := s.h(t)
	t.Cleanup(func() { s.cleanScopes(t) })
	s.remountHidepidGroup(t)
	c := h.cursor()
	out := s.sdSetup(t, sdConfig("enforce", ""), "--enforce")
	t.Logf("setup --enforce, hidepid=2,gid=adm:\n%s", out)
	t.Cleanup(func() { s.sdRemove(t, "--purge") })
	s.wantUnitActive(t)
	if bs := h.show(svc, "CapabilityBoundingSet")["CapabilityBoundingSet"]; strings.Contains(bs, "cap_sys_ptrace") {
		t.Errorf("the unit keeps CAP_SYS_PTRACE: %s", bs)
	}
	opts := strings.TrimSpace(h.must("nsenter -t $(systemctl show -p MainPID --value " + svc + ") -m findmnt -n -o OPTIONS /proc"))
	t.Logf("LOG /proc in the daemon's mount namespace: %s", opts)
	if strings.Contains(opts, "hidepid") {
		t.Errorf("the daemon's /proc has the host's hidepid: %s", opts)
	}
	if _, code := h.checkSetup("hidepid=2,gid=adm"); code != 0 {
		t.Errorf("check-setup under hidepid=2,gid=adm: exit %d", code)
	}
	log := h.journal(c, "-u", svc)
	if n := strings.Count(log, "socket probe from setup or check-setup refused as expected"); n < 2 || strings.Contains(log, "socket caller refused") {
		t.Errorf("the daemon's log after setup and check-setup: want two probe info lines and no refused-caller warning:\n%s", log)
	}
	// The service user sends a probe claim of its own: its parent is
	// runuser, not setup or check-setup.
	c = h.cursor()
	h.must(`runuser -u labgrid-bouncer -- sh -c 'echo "{\"probe\":true}" | socat -t 2 - UNIX-CONNECT:` + hostSocket + `' >/dev/null`)
	if h.waitJournal(c, regexp.MustCompile(`level=WARN msg="socket caller refused"`), 5*time.Second, "-u", svc) == nil ||
		strings.Contains(h.journal(c, "-u", svc), "refused as expected") {
		t.Errorf("a forged probe from the service user: want the refused-caller warning only:\n%s", h.journal(c, "-u", svc))
	}
	rows := []mrow{{"alice", "alice", false}, {"boblab", "bob", false}, {"admin", "admin", true}}
	wantRows(t, "hidepid=2,gid=adm, nobody holds", rows, h.matrix(rows))
	s.acquire(t, "alice", "board-01")
	rows[0].ok = true
	wantRows(t, "hidepid=2,gid=adm, alice holds board-01", rows, h.matrix(rows))
	s.release(t, "alice", "board-01")
}

// sshd started with -o PasswordAuthentication=yes from SSHD_OPTS in
// /etc/default/ssh over a drop-in that turns password logins off:
// setup tests with the option, and check-setup judges sshd by it and
// names where it comes from.
func (s *sdRig) startOptionsUnit(t *testing.T) {
	h := s.h(t)
	const nopw = "/etc/ssh/sshd_config.d/30-nopw.conf"
	orig := h.must("cat /etc/default/ssh")
	t.Cleanup(func() {
		h.write(orig, "/etc/default/ssh", "0644")
		h.sh("rm -f " + nopw + "; usermod -p '*' alice")
		c := h.cursor()
		h.must("systemctl restart ssh.service")
		h.sshdUp(c)
	})
	h.write("PasswordAuthentication no\n", nopw, "0644")
	h.must(alicePassword)
	h.must(`sed -i 's/^#\?SSHD_OPTS=.*/SSHD_OPTS="-o PasswordAuthentication=yes"/' /etc/default/ssh && grep -qx 'SSHD_OPTS="-o PasswordAuthentication=yes"' /etc/default/ssh`)
	c := h.cursor()
	h.must("systemctl restart ssh.service")
	h.sshdUp(c)
	t.Logf("LOG sshd's command line: %s", h.must("ps -o args= -C sshd | head -3"))

	out := s.sdSetup(t, sdConfig("observe", ""))
	t.Logf("setup:\n%s", out)
	if !strings.Contains(flat(out), "-o PasswordAuthentication=yes; setup tests and verifies with them") {
		t.Error("setup does not say it tests and verifies with sshd's -o PasswordAuthentication=yes")
	}
	h.wantBlock()
	cs, code := h.checkSetup("with SSHD_OPTS")
	f := flat(cs)
	for _, w := range []string{
		"info sshd: ssh.service (with /etc/default/ssh) starts sshd with -o PasswordAuthentication=yes: every sshd -t and -T check-setup ran used them",
		"open password logins are not seen by the bouncer: alice has a password",
	} {
		if !strings.Contains(f, w) {
			t.Errorf("check-setup with SSHD_OPTS does not report %q", w)
		}
	}
	if code != 0 {
		t.Errorf("check-setup with SSHD_OPTS: exit %d, want 0", code)
	}
	s.sdRemove(t)
}
