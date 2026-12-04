// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"strings"
	"testing"

	"github.com/Linutronix/labgrid-bouncer/internal/install"
)

func withoutSystemd(t *testing.T, h *fakeSetup) {
	t.Helper()
	if err := os.RemoveAll(h.Root + "/run/systemd"); err != nil {
		t.Fatal(err)
	}
}

// Without systemd and without any sshd to reload, setup stops before
// any change and says what it looked for.
func TestSetupNoReloadRouteStops(t *testing.T) {
	h := newSetupHost(t)
	withoutSystemd(t, h)
	msg := h.refused(t, coord)
	for _, want := range []string{"no running sshd", "pid file", "listening", "inetd", "nothing was changed"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message lacks %q:\n%s", want, msg)
		}
	}
}

// sshd run by inetd per connection needs no reload.
func TestSetupPerConnectionSSHD(t *testing.T) {
	h := newSetupHost(t)
	withoutSystemd(t, h)
	h.put("/etc/inetd.conf", "ssh stream tcp nowait root /usr/sbin/sshd sshd -i\n", 0o644)
	out, errb, code := h.setup(coord)
	if code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	if !strings.Contains(out, "per connection") || strings.Contains(strings.Join(h.calls, "\n"), "kill") {
		t.Errorf("stdout:\n%s\ncalls %q", out, h.calls)
	}
	// remove decides the same way.
	h.calls = nil
	if out, errb, code := h.remove("--purge"); code != 0 || !strings.Contains(out, "per connection") {
		t.Errorf("remove: code %d\n%s\n%s", code, out, errb)
	}
}

// A record whose sshd has stopped since (no route, no sshd at all) is
// cleared: removing the drop-in is safe.
func TestRemoveWhenSSHDNotRunning(t *testing.T) {
	h := newSetupHost(t)
	withoutSystemd(t, h)
	h.put("/run/sshd.pid", "4242\n", 0o644)
	h.put("/proc/4242/comm", "sshd\n", 0o644)
	h.vars["LABGRID_BOUNCER_TEST_STOP"] = "5"
	h.setup(coord)
	delete(h.vars, "LABGRID_BOUNCER_TEST_STOP")
	if err := os.RemoveAll(h.Root + "/proc"); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(h.Root + "/run/sshd.pid"); err != nil {
		t.Fatal(err)
	}
	out, errb, code := h.remove()
	if code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	if !strings.Contains(out, "not running") || h.exists(dropInPath) || h.exists(install.RecordPath) {
		t.Errorf("stdout:\n%s", out)
	}
}

// A HUP that fails reached no sshd: the undo removes everything and
// does not claim that sshd may have loaded the drop-in.
func TestSetupFailedHUPUndoesAll(t *testing.T) {
	h := newSetupHost(t)
	withoutSystemd(t, h)
	h.put("/run/sshd.pid", "4242\n", 0o644)
	h.put("/proc/4242/comm", "sshd\n", 0o644)
	before := h.tree()
	out, errb, code := h.setupWith(h.failing("kill -HUP 4242"), coord)
	h.rolledBack(t, before, out, errb, code)
	if strings.Contains(errb, "may have loaded") {
		t.Errorf("untrue message:\n%s", errb)
	}
}

// Socket activation: a connection while the drop-in was in place may
// have started sshd with it, so a failing undo reload keeps the rest.
func TestSetupSocketWindowKeepsRest(t *testing.T) {
	h := newSetupHost(t)
	h.active = map[string]bool{"ssh.socket": true}
	// sshd -t fails with the drop-in; meanwhile a connection started
	// ssh.service, whose reload and restart then fail.
	h.tFails = func(in bool) bool {
		if in {
			h.active["ssh.service"] = true
		}
		return in
	}
	h.reloadFails, h.restartFails, h.restartKeepsActive = true, true, true
	out, errb, code := h.setup(coord)
	if code != 1 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	if !strings.Contains(errb, "a connection may have started sshd") || !h.exists(install.RecordPath) {
		t.Errorf("stderr:\n%s", errb)
	}
	if !strings.Contains(h.read("/etc/passwd"), svcLine) {
		t.Error("service user removed while sshd may use the drop-in")
	}
}

// listenTwo makes 4242 and 4343 listening sshd masters started with
// the given command lines ("" leaves the command line unreadable).
func listenTwo(t *testing.T, h *fakeSetup, argv4242, argv4343 string) {
	t.Helper()
	h.put("/proc/net/tcp", "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"+
		"   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 77 1\n"+
		"   1: 00000000:0017 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 78 1\n", 0o644)
	for pid, v := range map[string][2]string{"4242": {"77", argv4242}, "4343": {"78", argv4343}} {
		h.put("/proc/"+pid+"/comm", "sshd\n", 0o644)
		h.put("/proc/"+pid+"/stat", pid+" (sshd) S 1 1 1\n", 0o644)
		if v[1] != "" {
			h.put("/proc/"+pid+"/cmdline", strings.ReplaceAll(v[1], " ", "\x00")+"\x00", 0o644)
		}
		h.mkdir("/proc/" + pid + "/fd")
		if err := os.Symlink("socket:["+v[0]+"]", h.Root+"/proc/"+pid+"/fd/3"); err != nil {
			t.Fatal(err)
		}
	}
}

// installedTwoMasters installs with sshd's pid file, then removes the
// pid file and makes two masters listen.
func installedTwoMasters(t *testing.T, h *fakeSetup, argv4242, argv4343 string) {
	t.Helper()
	withoutSystemd(t, h)
	h.put("/run/sshd.pid", "4242\n", 0o644)
	h.put("/proc/4242/comm", "sshd\n", 0o644)
	h.installed(t)
	if err := os.Remove(h.Root + "/run/sshd.pid"); err != nil {
		t.Fatal(err)
	}
	listenTwo(t, h, argv4242, argv4343)
}

// Two listening sshd masters and no pid file, and which of them reads
// the drop-in cannot be told: remove stops before any change, names
// both and gives the steps that finish by hand; after them, remove
// completes without a reload.
func TestRemoveNoRouteStops(t *testing.T) {
	h := newSetupHost(t)
	installedTwoMasters(t, h, "/usr/sbin/sshd -D", "/usr/sbin/sshd -D -f /etc/ssh/rescue_config -p 2222")
	before := h.tree()
	_, errb, code := h.remove()
	if code != 1 {
		t.Fatalf("code %d\n%s", code, errb)
	}
	for _, want := range []string{"nothing was changed", "2 sshd processes listen", "remove cannot tell",
		"pid 4242: /usr/sbin/sshd -D (reads the drop-in)",
		"pid 4343: /usr/sbin/sshd -D -f /etc/ssh/rescue_config -p 2222 (unknown",
		"delete " + dropInPath, "kill -HUP", `run "labgrid-bouncer remove" again`} {
		if !strings.Contains(errb, want) {
			t.Errorf("stderr lacks %q:\n%s", want, errb)
		}
	}
	if strings.Contains(errb, "setup cannot") {
		t.Errorf("message written for setup:\n%s", errb)
	}
	sameTree(t, before, h.tree())

	// The steps the message gives.
	if err := os.Remove(h.Root + dropInPath); err != nil {
		t.Fatal(err)
	}
	h.calls = nil
	out, errb, code := h.remove()
	if code != 0 || h.exists(install.RecordPath) || !h.userGone() {
		t.Fatalf("again: code %d\n%s\n%s", code, out, errb)
	}
	if h.index("kill", false) >= 0 {
		t.Errorf("reloaded a master it cannot tell: %q", h.calls)
	}
	if !strings.Contains(out, "kill -HUP") {
		t.Errorf("stdout does not repeat the reload step:\n%s", out)
	}
}

// The rescue master reads its own configuration, which does not
// include the drop-in: the master started from sshd_config is the one
// remove reloads.
func TestRemoveReloadsTheMasterReadingTheDropIn(t *testing.T) {
	h := newSetupHost(t)
	installedTwoMasters(t, h, "/usr/sbin/sshd -D", "/usr/sbin/sshd -D -f /etc/ssh/rescue_config -p 2222")
	h.put("/etc/ssh/rescue_config", "Port 2222\n", 0o644)
	out, errb, code := h.remove()
	if code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	if h.index("kill -HUP 4242", false) < 0 || h.index("kill -HUP 4343", false) >= 0 {
		t.Errorf("calls %q", h.calls)
	}
}

// setup with two masters it cannot tell apart stops with steps that
// fit setup.
func TestSetupNoRouteNamesMasters(t *testing.T) {
	h := newSetupHost(t)
	withoutSystemd(t, h)
	listenTwo(t, h, "/usr/sbin/sshd -D", "")
	msg := h.refused(t, coord)
	for _, want := range []string{"setup cannot tell", "pid 4242: /usr/sbin/sshd -D (reads the drop-in)",
		"pid 4343: (command line unknown)", "PidFile", "run setup again", "nothing was changed"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message lacks %q:\n%s", want, msg)
		}
	}
	if strings.Contains(msg, "remove cannot") {
		t.Errorf("message written for remove:\n%s", msg)
	}
}
