// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Linutronix/labgrid-bouncer/internal/sshdconf"
)

// Debian's defaults: PermitRootLogin prohibit-password (printed as
// without-password) with PasswordAuthentication yes. A root password
// is no way in over ssh.
func TestVerifyRootPasswordProhibited(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.prev["passwordauthentication"] = "yes"
	c.prev["permitrootlogin"] = "without-password"
	c.put("/etc/shadow", "root:$y$abc:19000::::::\nlabgrid:!:19000::::::\n", 0o640)
	c.check()
	if strings.Contains(c.console, "root has a password") {
		t.Errorf("root's password reported:\n%s", c.console)
	}
	if strings.Contains(c.console, "passwd -l root") {
		t.Errorf("passwd -l root suggested:\n%s", c.console)
	}
}

// With PermitRootLogin yes the password is a way in, and the fix is
// sshd's setting: locking root's password ends the console login.
func TestVerifyRootPasswordPermitted(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.prev["passwordauthentication"] = "yes"
	c.prev["permitrootlogin"] = "yes"
	c.put("/etc/shadow", "root:$y$abc:19000::::::\nlabgrid:!:19000::::::\n", 0o640)
	c.check()
	c.want(t, "open", "password logins are not seen by the bouncer for accounts it does not gate: root has a password")
	b := c.block(t, "password logins are not seen by the bouncer for accounts it does not gate")
	if strings.Contains(b, "passwd -l") || !strings.Contains(b, "PermitRootLogin prohibit-password") {
		t.Errorf("fix %q", b)
	}
}

func TestVerifyRootKeysPermitRootLoginNo(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.prev["permitrootlogin"] = "no"
	c.prev["gssapiauthentication"] = "yes"
	c.put("/root/.ssh/authorized_keys", edKey+"\n", 0o600)
	c.check()
	c.want(t, "info", "root has keys in /root/.ssh/authorized_keys, which sshd does not accept now", "PermitRootLogin")
	if strings.Contains(c.console, "GSSAPI logins are not seen by the bouncer for accounts it does not gate: root") {
		t.Errorf("root's GSSAPI reported:\n%s", c.console)
	}
}

// forced-commands-only: only keys with a command option log in.
func TestVerifyRootForcedCommandsOnly(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.prev["permitrootlogin"] = "forced-commands-only"
	c.put("/root/.ssh/authorized_keys", edKey+"\n", 0o600)
	c.check()
	c.want(t, "info", "root has keys in /root/.ssh/authorized_keys, which sshd does not accept now")
	c.put("/root/.ssh/authorized_keys", edKey+"\n"+`command="/usr/bin/backup",no-pty `+edKey+"\n", 0o600)
	c.check()
	c.want(t, "info", "root can log in with the keys in /root/.ssh/authorized_keys (1 key)", "with a forced command")
}

// A file removed from an included directory after the last reload
// shows only in the directory's time.
func TestVerifySSHDFileRemoved(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.sshdRunning(time.Now().Add(-time.Hour))
	old := time.Now().Add(-2 * time.Hour)
	for _, p := range []string{"/etc/ssh/sshd_config", dropInPath, "/etc/ssh", sshdconf.DropInDir} {
		if err := os.Chtimes(c.Root+p, old, old); err != nil {
			t.Fatal(err)
		}
	}
	c.check()
	c.want(t, "info", "sshd: its files and the directories they are read from are not newer than its last reload",
		"as far as modification times show")
	if b := c.block(t, "sshd: its files and the directories"); !strings.Contains(b, "systemctl reload ssh.service") {
		t.Errorf("block %q", b)
	}
	c.put("/etc/ssh/sshd_config.d/50-cloud-init.conf", "PasswordAuthentication yes\n", 0o644)
	if err := os.Remove(c.Root + "/etc/ssh/sshd_config.d/50-cloud-init.conf"); err != nil {
		t.Fatal(err)
	}
	c.check()
	c.want(t, "warn", "sshd: files changed after sshd last loaded its configuration", "/etc/ssh/sshd_config.d")
}

// The running sshd's -f and -o decide what it applies: every sshd -T
// check-setup runs uses them.
func TestVerifySSHDCommandLine(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.put("/etc/shadow", "labgrid:$y$abc:19000::::::\n", 0o640)
	c.put("/etc/ssh/lab_config", "Include /etc/ssh/sshd_config.d/*.conf\nPort 22\n", 0o644)
	c.sshdProc(100, 1, "sshd", "/usr/sbin/sshd", "-D", "-f", "/etc/ssh/lab_config", "-o", "PasswordAuthentication=yes")
	c.check()
	c.want(t, "info", "sshd: the running sshd (pid 100) was started with -f /etc/ssh/lab_config -o PasswordAuthentication=yes")
	c.want(t, "open", "password logins are not seen by the bouncer: labgrid has a password")
	if len(c.sshdRuns) == 0 {
		t.Fatal("sshd not run")
	}
	for _, l := range c.sshdRuns {
		if !strings.HasPrefix(l, "/usr/sbin/sshd -f /etc/ssh/lab_config -o PasswordAuthentication=yes ") {
			t.Errorf("sshd run without the master's options: %q", l)
		}
	}

	// An option check-setup does not know may change what sshd
	// applies: a way past what it examined.
	c = newInstalled(t, "--enforce")
	c.sshdProc(100, 1, "sshd", "/usr/sbin/sshd", "-D", "-x")
	if _, code := c.check("--strict"); code != 1 {
		t.Errorf("--strict: code %d", code)
	}
	c.want(t, "open", "sshd: the running sshd (pid 100) was started with options check-setup did not apply: -x")

	// Options that change nothing sshd applies to a login are left out.
	c = newInstalled(t, "--enforce")
	c.sshdProc(100, 1, "sshd", "/usr/sbin/sshd", "-D", "-e", "-E", "/var/log/sshd.log", "-r")
	if _, code := c.check("--strict"); code != 0 {
		t.Errorf("--strict: code %d\n%s", code, c.console)
	}
	if strings.Contains(c.console, "did not apply") {
		t.Errorf("harmless options reported:\n%s", c.console)
	}
}

// A relative -f was opened from the directory sshd was started in,
// which a running sshd does not show: its options are unknown, and
// remove still works.
func TestSSHDRelativeConfig(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.put("/etc/shadow", "labgrid:$y$abc:19000::::::\n", 0o640)
	c.put("/etc/ssh/lab_config", "Include /etc/ssh/sshd_config.d/*.conf\nPort 22\n", 0o644)
	c.sshdProc(100, 1, "sshd", "/usr/sbin/sshd", "-D", "-f", "lab_config", "-o", "PasswordAuthentication=yes")
	if err := os.Symlink("/etc/ssh", c.Root+"/proc/100/cwd"); err != nil {
		t.Fatal(err)
	}
	if _, code := c.check("--strict"); code != 1 {
		t.Errorf("--strict: code %d", code)
	}
	c.want(t, "open", "sshd: the options sshd is started with could not be determined", "the relative path lab_config")
	out, errb, code := c.remove()
	if code != 0 || strings.Contains(errb, "fails with them") {
		t.Errorf("remove: code %d\n%s\n%s", code, out, errb)
	}
}

// With no exporter of this host known there is no resource to look
// at: that is no proof that every resource goes through ssh.
func TestVerifyResourcesNoExporter(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.status.Exporters = nil
	c.check()
	c.want(t, "warn", "resources: no exporter of this host is known")
	if strings.Contains(c.console, "reach every resource through ssh") {
		t.Errorf("vacuous ok:\n%s", c.console)
	}
}

// Without a running master (socket activation, or before the first
// connection) sshd's options come from its unit and the environment
// file the unit reads.
func TestVerifySSHDOptionsFromUnit(t *testing.T) {
	for _, active := range []string{"ssh.service", "ssh.socket"} {
		c := newInstalled(t, "--enforce")
		c.active = map[string]bool{active: true}
		c.put("/etc/shadow", "labgrid:$y$abc:19000::::::\n", 0o640)
		c.put("/etc/default/ssh", "# Options to pass to sshd\nSSHD_OPTS=\"-o PasswordAuthentication=yes\"\n", 0o644)
		c.check()
		c.want(t, "info", "sshd: ssh.service (with /etc/default/ssh) starts sshd with -o PasswordAuthentication=yes")
		c.want(t, "open", "password logins are not seen by the bouncer: labgrid has a password")
	}
}

// A listener whose title cannot be split back into its arguments,
// on a host without a service manager: the options are unknown, and
// check-setup says so instead of assuming there are none.
func TestVerifySSHDOptionsUnknown(t *testing.T) {
	c := newInstalled(t, "--enforce")
	withoutSystemd(t, c.fakeSetup)
	c.sshdProc(100, 1, "sshd", "sshd: /usr/sbin/sshd -D -o PasswordAuthentication yes [listener] 0 of 10-100 startups")
	if _, code := c.check("--strict"); code != 1 {
		t.Errorf("--strict: code %d", code)
	}
	c.want(t, "open", "sshd: the options sshd is started with could not be determined", "pid 100", "cannot be split back")
	if len(c.masterRuns) != 0 {
		t.Errorf("options applied: %q", c.masterRuns)
	}
}

// Options that make sshd -T fail: check-setup examines the host as
// its files say and reports them as open; setup and remove refuse,
// since a reload re-executes sshd with them and it would not come back.
func TestSSHDOptionsFailing(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.sshdProc(100, 1, "sshd", "/usr/sbin/sshd", "-D", "-o", "Banner")
	c.optsFail = "exit status 255: command-line line 0: no argument after keyword \"banner\""
	_, code := c.check()
	c.want(t, "open", "sshd: the running sshd (pid 100) was started with -o Banner, and sshd -T fails with them", "no argument after keyword")
	if code != 0 {
		t.Errorf("code %d\n%s", code, c.console)
	}
	if _, code := c.check("--strict"); code != 1 {
		t.Errorf("--strict: code %d", code)
	}
	c.noLevel(t, "error")

	for _, installed := range []bool{false, true} {
		h := newSetupHost(t)
		if installed {
			if out, errb, code := h.setup(coord, "--accounts=labgrid"); code != 0 {
				t.Fatalf("setup: code %d\n%s\n%s", code, out, errb)
			}
			h.calls = nil
		}
		h.put("/proc/100/comm", "sshd\n", 0o644)
		h.put("/proc/100/stat", "100 (sshd) S 1 100 100 0 -1\n", 0o644)
		h.put("/proc/100/cmdline", "/usr/sbin/sshd\x00-D\x00-o\x00Banner\x00", 0o644)
		h.optsFail = c.optsFail
		var out, errb string
		var code int
		if installed {
			out, errb, code = h.remove()
		} else {
			out, errb, code = h.setup(coord, "--accounts=labgrid")
		}
		if code != 1 || !strings.Contains(errb, "sshd -T fails with them") || !strings.Contains(errb, "reloading it now would stop it") ||
			!strings.Contains(errb, "nothing was changed") || len(h.changed()) != 0 {
			t.Errorf("installed %v: code %d\n%s\n%s\n%q", installed, code, out, errb, h.calls)
		}
	}
}
