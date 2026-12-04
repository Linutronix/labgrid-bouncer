// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

//go:build integration && systemd

package integration

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// The deb under systemd: install, setup, upgrade with a session open,
// a removal whose remove fails, a removal that resumes an unfinished
// remove, purge, and a host set up from a copy installed by hand.

const (
	pkgBin  = "/usr/bin/labgrid-bouncer"
	pkgDebA = "/root/lb-a.deb"
	pkgDebB = "/root/lb-b.deb"
	pkgVerA = "v0.9.0"
	pkgVerB = "v0.9.1"
)

var (
	debsOnce sync.Once
	debsDir  string
	debsErr  error
)

// pkgDebs builds two debs of this tree for the machine's architecture
// as make release does, without the teststop tag: versions A and B.
func pkgDebs(t *testing.T) (a, b string) {
	t.Helper()
	debsOnce.Do(func() {
		debsDir, debsErr = os.MkdirTemp("", "lb-debs-")
		if debsErr != nil {
			return
		}
		root, err := filepath.Abs("../..")
		if err != nil {
			debsErr = err
			return
		}
		for _, v := range []string{pkgVerA, pkgVerB} {
			bin := filepath.Join(debsDir, "labgrid-bouncer-"+v)
			build := exec.Command("go", "build", "-trimpath", "-buildvcs=false",
				"-ldflags", "-s -w -buildid= -X main.version="+v, "-o", bin, "./cmd/labgrid-bouncer")
			build.Dir = root
			build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOFLAGS=")
			if out, err := build.CombinedOutput(); err != nil {
				debsErr = fmt.Errorf("go build: %v\n%s", err, out)
				return
			}
			ver, err := exec.Command("sh", filepath.Join(root, "packaging/deb/version.sh"), v, "1").Output()
			if err != nil {
				debsErr = err
				return
			}
			deb := exec.Command("sh", filepath.Join(root, "packaging/deb/build.sh"), bin, runtime.GOARCH,
				strings.TrimSpace(string(ver)), filepath.Join(debsDir, v))
			deb.Env = append(os.Environ(), "SOURCE_DATE_EPOCH=1700000000", "DEB_MAINTAINER=labgrid-bouncer maintainers <maintainers@example.invalid>")
			if out, err := deb.CombinedOutput(); err != nil {
				debsErr = fmt.Errorf("build.sh: %v\n%s", err, out)
				return
			}
		}
	})
	if debsErr != nil {
		t.Fatal(debsErr)
	}
	find := func(v string) string {
		m, _ := filepath.Glob(filepath.Join(debsDir, v, "*.deb"))
		if len(m) != 1 {
			t.Fatalf("debs of %s: %v", v, m)
		}
		return m[0]
	}
	return find(pkgVerA), find(pkgVerB)
}

// pkgReady copies both debs to rack-01 and, when t ends, takes away
// whatever of the package and its setup is left.
func (s *sdRig) pkgReady(t *testing.T) *host {
	t.Helper()
	a, b := pkgDebs(t)
	must(t)(docker("cp", a, rackC+":"+pkgDebA))
	must(t)(docker("cp", b, rackC+":"+pkgDebB))
	h := s.h(t)
	// The distributions' container images ship a policy-rc.d that
	// forbids every restart; a host does not.
	h.sh("test -e /usr/sbin/policy-rc.d && mv /usr/sbin/policy-rc.d /root/policy-rc.d.image")
	t.Cleanup(func() {
		h.sh("test -e /root/policy-rc.d.image && mv /root/policy-rc.d.image /usr/sbin/policy-rc.d")
		s.cleanScopes(t)
		h.sh("rm -rf /root/fakebin")
		if _, _, code := h.sh("dpkg -P labgrid-bouncer"); code != 0 {
			h.sh(pkgBin + " remove --purge; dpkg -P labgrid-bouncer")
		}
		h.sh("rm -f " + pkgDebA + " " + pkgDebB)
	})
	return h
}

// dpkg runs dpkg with args and returns its output and exit status.
func (h *host) dpkg(args string) (string, int) {
	out, errOut, code := h.sh("dpkg " + args)
	h.t.Logf("dpkg %s: exit %d\n%s%s", args, code, out, errOut)
	return out + errOut, code
}

func (h *host) pkgStatus() string {
	out, _, _ := h.sh("dpkg-query -W -f '${db:Status-Status}' labgrid-bouncer 2>/dev/null")
	return strings.TrimSpace(out)
}

// pkgCmd runs the package's program with args.
func (h *host) pkgCmd(args string) (string, int) {
	out, errOut, code := h.sh(pkgBin + " " + args)
	return out + errOut, code
}

// wantPkgBlock fails t unless sshd calls the package's program.
func (h *host) wantPkgBlock() {
	h.t.Helper()
	m := h.effective()
	for _, k := range []string{"authorizedprincipalscommand", "authorizedkeyscommand"} {
		if !strings.HasPrefix(m[k], pkgBin+" check ") {
			h.t.Errorf("sshd -T: %s is %q, want the package's program", k, m[k])
		}
	}
}

// noSetup fails t unless nothing of a setup is on rack-01: no
// drop-in, unit, daemon or service user, and sshd's stock answers.
func (s *sdRig) noSetup(t *testing.T, what string) {
	t.Helper()
	h := s.h(t)
	if out := strings.TrimSpace(h.must("find /etc/systemd/system -name 'labgrid-bouncer*'")); out != "" {
		t.Errorf("%s: left in /etc/systemd/system:\n%s", what, out)
	}
	if out, _, _ := h.sh("systemctl is-active " + svc); strings.TrimSpace(out) == "active" {
		t.Errorf("%s: the unit is active", what)
	}
	if _, _, code := h.sh("pgrep -f '^/[^ ]*/labgrid-bouncer serve'"); code == 0 {
		t.Errorf("%s: a daemon runs", what)
	}
	if !h.accountGone() {
		t.Errorf("%s: the service user or group is there", what)
	}
	if _, _, code := h.sh("test -e " + hostDropIn); code == 0 {
		t.Errorf("%s: the drop-in is there", what)
	}
	wantRows(t, what, stockM, h.matrix(stockM))
}

// pkgSetupEnforce writes the rig's configuration and runs setup
// --enforce from the package's program.
func (s *sdRig) pkgSetupEnforce(t *testing.T) {
	t.Helper()
	s.pkgSetup(t, "enforce")
}

// pkgSetup writes the rig's configuration in mode and runs setup
// from the package's program.
func (s *sdRig) pkgSetup(t *testing.T, mode string) {
	t.Helper()
	h := s.h(t)
	h.write(sdConfig(mode, ""), hostConfig, "0644")
	flag := ""
	if mode == "enforce" {
		flag = "--enforce "
	}
	c := h.cursor()
	out, code := h.pkgCmd("setup " + flag + "--coordinator " + coordAddr)
	if code != 0 {
		t.Fatalf("setup from the package: exit %d\n%s", code, out)
	}
	s.sshdActed(t, c, out)
	if mode == "enforce" {
		h.wantPkgBlock()
	}
	s.wantUnitActive(t)
}

// pkgEnforceRows: alice holds board-01, bob holds nothing, admin is
// exempt.
var pkgEnforceRows = []mrow{{"alice", "alice", true}, {"boblab", "bob", false}, {"admin", "admin", true}}

// Install, setup --enforce with the package's program, an upgrade
// with alice's session open, a removal whose remove fails, a removal
// that finishes a remove which failed half way, and purge.
func (s *sdRig) pkgLifecycle(t *testing.T) {
	h := s.pkgReady(t)
	handSum := h.must("sha256sum " + hostBin)

	// Installing changes nothing about logins; the copy the rig keeps
	// in /usr/local/bin is named as shadowing the package's program.
	out, code := h.dpkg("-i " + pkgDebA)
	if code != 0 {
		t.Fatalf("dpkg -i A: exit %d\n%s", code, out)
	}
	if !strings.Contains(out, hostBin+" is another copy of the program and comes before "+pkgBin) {
		t.Errorf("dpkg -i: no note that %s shadows %s", hostBin, pkgBin)
	}
	if v, _ := h.pkgCmd("version"); !strings.HasPrefix(v, "labgrid-bouncer "+pkgVerA+" ") {
		t.Errorf("version after install: %q", v)
	}
	s.noSetup(t, "after dpkg -i")

	s.pkgSetupEnforce(t)
	s.acquire(t, "alice", "board-01")
	l := s.openLogin(t, "alice", "alice", "true", 6301, false)

	// Upgrade with alice's session open.
	pid0 := h.show(svc, "MainPID")["MainPID"]
	c := h.cursor()
	out, code = h.dpkg("-i " + pkgDebB)
	if code != 0 {
		t.Fatalf("dpkg -i B (upgrade): exit %d\n%s", code, out)
	}
	if !strings.Contains(out, "restarting "+svc) {
		t.Errorf("the upgrade did not say it restarts the daemon:\n%s", out)
	}
	pid := h.show(svc, "MainPID")["MainPID"]
	if pid == pid0 || pid == "0" {
		t.Errorf("MainPID %s after the upgrade, was %s: the daemon was not restarted", pid, pid0)
	}
	if exe := strings.TrimSpace(h.must("readlink /proc/" + pid + "/exe")); exe != pkgBin {
		t.Errorf("the daemon runs %q, want the new %s", exe, pkgBin)
	}
	if v, _ := h.pkgCmd("version"); !strings.HasPrefix(v, "labgrid-bouncer "+pkgVerB+" ") {
		t.Errorf("version after the upgrade: %q", v)
	}
	s.waitSnapshot(t, c)
	if !h.alive(l.hold) {
		t.Error("the upgrade ended alice's open session")
	}
	if st, code := h.pkgCmd("status"); code != 0 || !strings.Contains(st, fmt.Sprintf("pid %d ", l.pid)) {
		t.Errorf("status after the upgrade does not list alice's session (pid %d): exit %d\n%s", l.pid, code, st)
	}
	wantRows(t, "after the upgrade", pkgEnforceRows, h.matrix(pkgEnforceRows))
	s.release(t, "alice", "board-01")
	s.goneWithin(t, "alice's session after her release, after the upgrade", 15*time.Second, l.hold)

	// A removal whose remove fails keeps the package and sshd as they are.
	dropIn := h.must("cat " + hostDropIn)
	h.write(dropIn+"PermitTTY yes\n", hostDropIn, "0644")
	eff0 := h.effective()
	out, code = h.dpkg("-r labgrid-bouncer")
	if code == 0 {
		t.Fatal("dpkg -r succeeded although remove must fail on a drop-in edited by hand")
	}
	for _, w := range []string{"was changed by hand", "the package stays installed"} {
		if !strings.Contains(out, w) {
			t.Errorf("dpkg -r with a failing remove: output lacks %q", w)
		}
	}
	if st := h.pkgStatus(); st != "installed" {
		t.Errorf("package status after the failed removal: %q", st)
	}
	if _, _, code := h.sh("test -x " + pkgBin); code != 0 {
		t.Errorf("%s is gone after the failed removal", pkgBin)
	}
	if eff := h.effective(); fmt.Sprint(eff) != fmt.Sprint(eff0) {
		t.Errorf("sshd's settings changed in the failed removal")
	}
	s.wantUnitActive(t)
	rows := []mrow{{"alice", "alice", false}, {"boblab", "bob", false}, {"admin", "admin", true}}
	wantRows(t, "after the failed removal", rows, h.matrix(rows))
	h.write(dropIn, hostDropIn, "0644")

	// remove fails half way (systemctl refuses to disable the unit):
	// the drop-in is gone, the unit runs the package's program.
	h.write("#!/bin/sh\n[ \"$1\" = disable ] && { echo refused >&2; exit 1; }\nexec /usr/bin/systemctl \"$@\"\n",
		"/root/fakebin/systemctl", "0755")
	c = h.cursor()
	out, errOut, code := h.sh("PATH=/root/fakebin:$PATH " + pkgBin + " remove")
	h.must("rm -rf /root/fakebin")
	if code == 0 {
		t.Fatalf("remove with a failing systemctl disable succeeded:\n%s%s", out, errOut)
	}
	s.sshdActed(t, c, out)
	if st := h.must("cat " + hostRecord); !strings.Contains(st, `"Status": "removing"`) {
		t.Fatalf("the record after a remove that failed half way:\n%s", st)
	}
	if !strings.Contains(flat(h.must("systemctl is-active "+svc+" || true")), "active") {
		t.Fatal("the unit is no longer active after the half-done remove")
	}
	out, code = h.dpkg("-r labgrid-bouncer")
	if code != 0 {
		t.Fatalf("dpkg -r after a half-done remove: exit %d\n%s", code, out)
	}
	if !strings.Contains(out, `"apt purge labgrid-bouncer" deletes it`) || strings.Contains(out, "remove --purge\" would") {
		t.Errorf("dpkg -r: remove's advice does not name the package's purge")
	}
	if st := h.pkgStatus(); st != "config-files" {
		t.Errorf("package status after removal: %q", st)
	}
	if _, _, code := h.sh("test -e " + pkgBin); code == 0 {
		t.Errorf("%s is still there after the removal", pkgBin)
	}
	s.noSetup(t, "after dpkg -r")
	if _, _, code := h.sh("test -e " + hostRecord); code == 0 {
		t.Error("the setup record is still there after dpkg -r")
	}
	h.must("test -e /var/lib/labgrid-bouncer/removed.json && test -e " + hostConfig)

	// Purge deletes the state directory setup created and keeps the
	// configuration setup did not write, as remove --purge does.
	if out, code := h.dpkg("-P labgrid-bouncer"); code != 0 {
		t.Fatalf("dpkg -P: exit %d\n%s", code, out)
	}
	if st := h.pkgStatus(); st != "" && st != "not-installed" {
		t.Errorf("package status after purge: %q", st)
	}
	if _, _, code := h.sh("test -e /var/lib/labgrid-bouncer"); code == 0 {
		t.Error("/var/lib/labgrid-bouncer is still there after purge")
	}
	if _, _, code := h.sh("test -e " + hostConfig); code != 0 {
		t.Error("purge deleted the configuration setup did not write")
	}
	if now := h.must("sha256sum " + hostBin); now != handSum {
		t.Errorf("the package changed %s", hostBin)
	}
}

// Purge after setup leaves the host as remove --purge does: the same
// trees, setup writing the configuration itself.
func (s *sdRig) pkgPurgeLikeRemove(t *testing.T) {
	h := s.pkgReady(t)
	snap := func() string {
		return h.must("find /etc /var/lib/labgrid-bouncer -xdev -printf '%p %y %m %U %G %l\\n' 2>/dev/null | grep -v -e '^/etc/passwd- ' -e '^/etc/group- ' -e '^/etc/shadow- ' -e '^/etc/gshadow- ' -e '^/etc/ld.so.cache ' | LC_ALL=C sort")
	}
	setupObserve := func() {
		h.sh("rm -rf /etc/labgrid-bouncer")
		c := h.cursor()
		out, code := h.pkgCmd("setup --coordinator " + coordAddr)
		if code != 0 {
			t.Fatalf("setup: exit %d\n%s", code, out)
		}
		s.sshdActed(t, c, out)
		// A refused login gives the daemon's journal an entry.
		h.matrix([]mrow{{"alice", "bob", false}})
	}
	if out, code := h.dpkg("-i " + pkgDebA); code != 0 {
		t.Fatalf("dpkg -i: exit %d\n%s", code, out)
	}
	setupObserve()
	c := h.cursor()
	out, code := h.pkgCmd("remove --purge")
	if code != 0 {
		t.Fatalf("remove --purge: exit %d\n%s", code, out)
	}
	s.sshdActed(t, c, out)
	want := snap()

	setupObserve()
	c = h.cursor()
	out, code = h.dpkg("-P labgrid-bouncer")
	if code != 0 {
		t.Fatalf("dpkg -P: exit %d\n%s", code, out)
	}
	s.sshdActed(t, c, out)
	s.noSetup(t, "after dpkg -P")
	if got := snap(); got != want {
		t.Errorf("/etc and the state directory after dpkg -P differ from after remove --purge:\n--- remove --purge\n%s\n--- dpkg -P\n%s", want, got)
	}
}

// A host set up from a copy installed by hand: the package neither
// restarts that daemon on upgrade nor undoes that setup on removal,
// and purge keeps its state.
func (s *sdRig) pkgBesideHandInstall(t *testing.T) {
	h := s.pkgReady(t)
	s.sdSetup(t, sdConfig("enforce", ""), "--enforce")
	t.Cleanup(func() { s.sdRemove(t, "--purge") })
	s.wantUnitActive(t)
	out, code := h.dpkg("-i " + pkgDebA)
	if code != 0 || !strings.Contains(out, "runs "+hostBin+", not "+pkgBin) {
		t.Errorf("dpkg -i beside a setup by hand: exit %d, want a note naming %s", code, hostBin)
	}
	pid0 := h.show(svc, "MainPID")["MainPID"]
	out, code = h.dpkg("-i " + pkgDebB)
	if code != 0 || strings.Contains(out, "restarting") {
		t.Errorf("upgrade beside a setup by hand: exit %d, restarted: %t", code, strings.Contains(out, "restarting"))
	}
	if pid := h.show(svc, "MainPID")["MainPID"]; pid != pid0 {
		t.Errorf("the upgrade restarted a daemon of %s: MainPID %s, was %s", hostBin, pid, pid0)
	}
	out, code = h.dpkg("-P labgrid-bouncer")
	if code != 0 {
		t.Fatalf("dpkg -P beside a setup by hand: exit %d\n%s", code, out)
	}
	if !strings.Contains(out, "it was left in place") {
		t.Errorf("dpkg -P: no note that the setup was left in place")
	}
	h.wantBlock()
	s.wantUnitActive(t)
	h.must("test -e " + hostRecord)
	rows := []mrow{{"alice", "alice", false}, {"admin", "admin", true}}
	wantRows(t, "after the package is purged", rows, h.matrix(rows))
}

// A copy installed by hand as /usr/bin/labgrid-bouncer and set up from
// there: a first install of the package replaces it, says so and
// restarts that setup's daemon as an upgrade does, so the daemon runs
// the package's program. Removing the package then removes the setup.
func (s *sdRig) pkgFirstInstallOverSetup(t *testing.T) {
	h := s.pkgReady(t)
	h.must("install -m 0755 " + hostBin + " " + pkgBin)
	s.pkgSetupEnforce(t)
	pid0 := h.show(svc, "MainPID")["MainPID"]
	out, code := h.dpkg("-i " + pkgDebA)
	if code != 0 {
		t.Fatalf("dpkg -i over the setup's program: exit %d\n%s", code, out)
	}
	for _, w := range []string{"handled as an upgrade of that setup", "restarting " + svc} {
		if !strings.Contains(out, w) {
			t.Errorf("dpkg -i over the setup's program: no %q", w)
		}
	}
	pid := h.show(svc, "MainPID")["MainPID"]
	if pid == pid0 || pid == "0" {
		t.Errorf("MainPID %s after the install, was %s: the daemon was not restarted", pid, pid0)
	}
	if v, _ := h.pkgCmd("version"); !strings.HasPrefix(v, "labgrid-bouncer "+pkgVerA+" ") {
		t.Errorf("version after the install: %q", v)
	}
	s.wantUnitActive(t)
	h.wantPkgBlock()
	if out, code := h.dpkg("-P labgrid-bouncer"); code != 0 {
		t.Fatalf("dpkg -P: exit %d\n%s", code, out)
	}
	s.noSetup(t, "after dpkg -P")
}

// The package's program is missing at removal (deleted by hand): the
// setup still names its path, so the removal fails, sshd is untouched
// and the message says to reinstall first.
func (s *sdRig) pkgBinaryMissing(t *testing.T) {
	h := s.pkgReady(t)
	if out, code := h.dpkg("-i " + pkgDebA); code != 0 {
		t.Fatalf("dpkg -i: exit %d\n%s", code, out)
	}
	s.pkgSetupEnforce(t)
	dropIn := h.must("cat " + hostDropIn)
	eff0 := h.effective()
	h.must("mv " + pkgBin + " /root/lb-moved")
	t.Cleanup(func() { h.sh("test -e /root/lb-moved && mv /root/lb-moved " + pkgBin) })
	out, code := h.dpkg("-r labgrid-bouncer")
	if code == 0 {
		t.Fatal("dpkg -r succeeded with the setup's program missing")
	}
	if !strings.Contains(out, "apt install --reinstall labgrid-bouncer") || strings.Contains(out, "it was left in place") {
		t.Errorf("dpkg -r with the program missing: wrong message")
	}
	if st := h.pkgStatus(); st != "installed" {
		t.Errorf("package status: %q, want installed", st)
	}
	if now := h.must("cat " + hostDropIn); now != dropIn {
		t.Error("the drop-in changed")
	}
	if eff := h.effective(); fmt.Sprint(eff) != fmt.Sprint(eff0) {
		t.Error("sshd's settings changed")
	}
	h.must("mv /root/lb-moved " + pkgBin)
}

// A conflicting package whose preinst fails: dpkg runs prerm, which
// undoes the setup, then aborts the removal. postinst abort-remove
// says that the bouncer is gone from sshd and how to set it up again;
// that command works.
func (s *sdRig) pkgAbortRemove(t *testing.T) {
	h := s.pkgReady(t)
	t.Cleanup(func() { h.sh("rm -rf /root/lbx /root/lbx.deb; dpkg -P lbx") })
	if out, code := h.dpkg("-i " + pkgDebA); code != 0 {
		t.Fatalf("dpkg -i: exit %d\n%s", code, out)
	}
	s.pkgSetupEnforce(t)
	// The record names the configuration setup used; the default path
	// is made to say otherwise.
	enforceCfg := h.must("cat " + hostConfig)
	h.write(enforceCfg, "/root/lb-used.toml", "0644")
	h.must(`sed -i 's|^  "ConfigPath": ".*",$|  "ConfigPath": "/root/lb-used.toml",|' ` + hostRecord)
	h.write(sdConfig("observe", ""), hostConfig, "0644")
	t.Cleanup(func() { h.sh("rm -f /root/lb-used.toml") })
	h.write("Package: lbx\nVersion: 1\nArchitecture: all\nMaintainer: test <test@example.invalid>\n"+
		"Conflicts: labgrid-bouncer\nReplaces: labgrid-bouncer\nDescription: conflicts and fails\n",
		"/root/lbx/DEBIAN/control", "0644")
	h.write("#!/bin/sh\nexit 1\n", "/root/lbx/DEBIAN/preinst", "0755")
	h.must("dpkg-deb --root-owner-group --build /root/lbx /root/lbx.deb")
	c := h.cursor()
	out, code := h.dpkg("-i /root/lbx.deb")
	if code == 0 {
		t.Fatal("installing the failing conflicting package succeeded")
	}
	s.sshdActed(t, c, out)
	const again = pkgBin + " setup --enforce"
	for _, w := range []string{"the removal was aborted", "no longer installed in sshd", "To set it up again (enforce mode): " + again} {
		if !strings.Contains(flat(out), w) {
			t.Errorf("abort-remove: output lacks %q", w)
		}
	}
	if st := h.pkgStatus(); st != "installed" {
		t.Errorf("package status: %q, want installed", st)
	}
	s.noSetup(t, "after the aborted removal")
	h.write(enforceCfg, hostConfig, "0644")
	c = h.cursor()
	so, se, code := h.sh(again)
	out = so + se
	if code != 0 {
		t.Fatalf("%s: exit %d\n%s", again, code, out)
	}
	s.sshdActed(t, c, out)
	h.wantPkgBlock()
	s.wantUnitActive(t)

	// A mode the scripts cannot read for certain names both commands.
	h.write(strings.Replace(enforceCfg, `mode = "enforce"`, `mode = 'enforce'`, 1), hostConfig, "0644")
	c = h.cursor()
	out, code = h.dpkg("-i /root/lbx.deb")
	if code == 0 {
		t.Fatal("installing the failing conflicting package succeeded")
	}
	s.sshdActed(t, c, out)
	for _, w := range []string{"could not be told", "in observe mode: " + pkgBin + " setup;", "in enforce mode: " + again} {
		if !strings.Contains(flat(out), w) {
			t.Errorf("abort-remove with an unreadable mode: output lacks %q", w)
		}
	}
}

// policy-rc.d forbidding restarts keeps the old daemon and says so; a
// new version that refuses the configuration fails postinst at once,
// with the reason, and dpkg --configure -a after the fix recovers.
func (s *sdRig) pkgRestartRefused(t *testing.T) {
	h := s.pkgReady(t)
	t.Cleanup(func() { h.sh("rm -f /usr/sbin/policy-rc.d") })
	if out, code := h.dpkg("-i " + pkgDebA); code != 0 {
		t.Fatalf("dpkg -i: exit %d\n%s", code, out)
	}
	s.pkgSetupEnforce(t)
	// A tight start limit, added after setup (which refuses unit
	// drop-ins): retries must not run into it.
	h.write("[Unit]\nStartLimitIntervalSec=600\nStartLimitBurst=3\n", "/run/systemd/system/"+svc+".d/50-limit.conf", "0644")
	h.must("systemctl daemon-reload")
	t.Cleanup(func() { h.sh("rm -rf /run/systemd/system/" + svc + ".d; systemctl daemon-reload") })

	h.write("#!/bin/sh\nexit 101\n", "/usr/sbin/policy-rc.d", "0755")
	pid0 := h.show(svc, "MainPID")["MainPID"]
	out, code := h.dpkg("-i " + pkgDebB)
	if code != 0 || !strings.Contains(out, "was not restarted") {
		t.Errorf("upgrade under policy-rc.d 101: exit %d, want 0 and the note", code)
	}
	if pid := h.show(svc, "MainPID")["MainPID"]; pid != pid0 {
		t.Errorf("policy-rc.d 101: the daemon was restarted (MainPID %s, was %s)", pid, pid0)
	}
	h.must("rm -f /usr/sbin/policy-rc.d")

	cfg := h.must("cat " + hostConfig)
	h.write(cfg+"no_such_key = 1\n", hostConfig, "0644")
	t0 := time.Now()
	out, code = h.dpkg("-i " + pkgDebA)
	took := time.Since(t0)
	if code == 0 {
		t.Error("an upgrade whose daemon refuses the configuration succeeded")
	}
	for _, w := range []string{"refused the configuration (exit status 78)", "labgrid-bouncer check-setup", "dpkg --configure -a",
		"the logins it gates are refused until it runs; exempt principals and keys still get in"} {
		if !strings.Contains(flat(out), w) {
			t.Errorf("failed restart: output lacks %q", w)
		}
	}
	t.Logf("TIMING dpkg -i with a refused configuration: %v", took.Round(time.Millisecond))
	if took > 10*time.Second {
		t.Errorf("the failed restart was reported after %v", took)
	}
	if st := h.pkgStatus(); st != "half-configured" {
		t.Errorf("package status after the failed restart: %q", st)
	}
	// Retries before the fix fail for the same reason each time.
	for i := 0; i < 3; i++ {
		out, code := h.dpkg("--configure -a")
		if code == 0 || !strings.Contains(flat(out), "exit status 78") {
			t.Errorf("retry %d before the fix: exit %d, want the refused configuration again\n%s", i, code, out)
		}
	}
	h.write(cfg, hostConfig, "0644")
	if out, code := h.dpkg("--configure -a"); code != 0 {
		t.Fatalf("dpkg --configure -a after the fix: exit %d\n%s", code, out)
	}
	if st := h.pkgStatus(); st != "installed" {
		t.Errorf("package status after dpkg --configure -a: %q", st)
	}
	s.wantUnitActive(t)
}

// On a host in observe mode, the failed restart says what is true
// there: logins are decided as before setup.
func (s *sdRig) pkgObserveRestartRefused(t *testing.T) {
	h := s.pkgReady(t)
	if out, code := h.dpkg("-i " + pkgDebA); code != 0 {
		t.Fatalf("dpkg -i: exit %d\n%s", code, out)
	}
	s.pkgSetup(t, "observe")
	cfg := h.must("cat " + hostConfig)
	h.write(cfg+"no_such_key = 1\n", hostConfig, "0644")
	out, code := h.dpkg("-i " + pkgDebB)
	if code == 0 {
		t.Error("an upgrade whose daemon refuses the configuration succeeded")
	}
	if w := "this host is in observe mode: logins are decided as before setup, and nothing is recorded until the daemon runs"; !strings.Contains(flat(out), w) {
		t.Errorf("failed restart in observe mode: output lacks %q", w)
	}
	if strings.Contains(flat(out), "refused until it runs") {
		t.Error("failed restart in observe mode says logins are refused")
	}
	h.write(cfg, hostConfig, "0644")
	if out, code := h.dpkg("--configure -a"); code != 0 {
		t.Fatalf("dpkg --configure -a after the fix: exit %d\n%s", code, out)
	}
	s.wantUnitActive(t)
}

// A failed unit left over from a unit file that is gone, on a host
// with no setup: the upgrade says nothing about it.
func (s *sdRig) pkgStaleFailedUnit(t *testing.T) {
	h := s.pkgReady(t)
	unit := "/run/systemd/system/" + svc
	t.Cleanup(func() { h.sh("rm -f " + unit + "; systemctl daemon-reload; systemctl reset-failed " + svc) })
	h.write("[Service]\nExecStart=/bin/false\n", unit, "0644")
	h.must("systemctl daemon-reload")
	h.sh("systemctl start " + svc)
	h.must("for i in 1 2 3 4 5 6 7 8 9 10; do systemctl is-failed --quiet " + svc + " && break; sleep 0.5; done; systemctl is-failed --quiet " + svc)
	h.must("rm -f " + unit + " && systemctl daemon-reload")
	if _, _, code := h.sh("systemctl is-failed --quiet " + svc); code != 0 {
		t.Fatal("the stale unit is no longer failed")
	}
	if out, code := h.dpkg("-i " + pkgDebA); code != 0 {
		t.Fatalf("dpkg -i A: exit %d\n%s", code, out)
	}
	out, code := h.dpkg("-i " + pkgDebB)
	if code != 0 {
		t.Fatalf("dpkg -i B: exit %d\n%s", code, out)
	}
	if strings.Contains(out, "not restarted") || strings.Contains(out, "restarting") {
		t.Errorf("the upgrade acted on the stale failed unit:\n%s", out)
	}
	s.noSetup(t, "after the upgrade")
}
