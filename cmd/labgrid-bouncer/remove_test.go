// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/Linutronix/labgrid-bouncer/internal/config"
	"github.com/Linutronix/labgrid-bouncer/internal/install"
	"github.com/Linutronix/labgrid-bouncer/internal/observe"
	"github.com/Linutronix/labgrid-bouncer/internal/sshdconf"
)

func (h *fakeSetup) removeWith(e setupEnv, args ...string) (stdout, stderr string, code int) {
	var out, errb bytes.Buffer
	code = remove(context.Background(), e, args, &out, &errb)
	return out.String(), errb.String(), code
}

func (h *fakeSetup) remove(args ...string) (stdout, stderr string, code int) {
	return h.removeWith(h.env(), args...)
}

// installed runs a complete setup and forgets its commands.
func (h *fakeSetup) installed(t *testing.T, args ...string) {
	t.Helper()
	if out, errb, code := h.setup(append([]string{coord}, args...)...); code != 0 {
		t.Fatalf("setup: code %d\n%s\n%s", code, out, errb)
	}
	h.calls, h.withIn = nil, nil
}

// failing wraps the fake's commands so that the given command line
// fails.
func (h *fakeSetup) failing(line string) setupEnv {
	e := h.env()
	run := e.Sys.Run
	e.Sys.Run = func(ctx context.Context, name string, arg ...string) ([]byte, error) {
		if strings.Join(append([]string{name}, arg...), " ") == line {
			h.mu.Lock()
			h.calls = append(h.calls, "FAILED "+line)
			h.withIn = append(h.withIn, h.exists(dropInPath))
			h.mu.Unlock()
			return nil, errExit
		}
		return run(ctx, name, arg...)
	}
	return e
}

func (h *fakeSetup) noRecord() bool {
	_, found, err := install.LoadRecord(sshdconf.Sys{Root: h.Root})
	return err == nil && !found
}

func (h *fakeSetup) userGone() bool {
	return !strings.Contains(h.read("/etc/passwd"), svcLine) && !strings.Contains(h.read("/etc/group"), svcGroup)
}

func (h *fakeSetup) noSshdCommand(t *testing.T) {
	t.Helper()
	for _, c := range h.calls {
		if strings.HasPrefix(c, "/usr/sbin/sshd") || strings.HasPrefix(c, "systemctl reload") ||
			strings.HasPrefix(c, "systemctl restart") || strings.HasPrefix(c, "kill") {
			t.Errorf("sshd command %q", c)
		}
	}
}

func TestRemoveAfterSetup(t *testing.T) {
	h := newSetupHost(t)
	h.installed(t)
	out, errb, code := h.remove()
	if code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	if h.exists(dropInPath) || h.exists(install.UnitPath) || h.enabled || !h.userGone() || !h.noRecord() {
		t.Errorf("left: drop-in %v unit %v enabled %v user gone %v record gone %v",
			h.exists(dropInPath), h.exists(install.UnitPath), h.enabled, h.userGone(), h.noRecord())
	}
	test := h.index("/usr/sbin/sshd -t", false)
	reload := h.index("systemctl reload ssh.service", false)
	stop := h.index("systemctl disable --now labgrid-bouncer.service", false)
	userdel := h.index(h.Root+"/usr/sbin/userdel", false)
	if test < 0 || reload < test || stop < reload || userdel < stop {
		t.Errorf("order: sshd -t %d reload %d disable %d userdel %d: %q", test, reload, stop, userdel, h.calls)
	}
	if h.index("/usr/sbin/sshd -t", true) >= 0 || h.index("systemctl reload", true) >= 0 || h.index("systemctl restart", true) >= 0 {
		t.Errorf("sshd tested or reloaded with the drop-in in place: %q", h.calls)
	}
	if h.index("systemctl daemon-reload", false) < stop {
		t.Errorf("no daemon-reload after the unit: %q", h.calls)
	}
	if !strings.Contains(out, "sshd: reloaded ssh.service") {
		t.Errorf("stdout:\n%s", out)
	}
}

func TestRemoveSshdTestFailsPutsFileBack(t *testing.T) {
	h := newSetupHost(t)
	h.installed(t)
	h.tFails = func(in bool) bool { return !in }
	before := h.tree()
	out, errb, code := h.remove()
	if code != 1 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	sameTree(t, before, h.tree())
	if h.index("systemctl reload", false) >= 0 || h.index("systemctl disable", false) >= 0 {
		t.Errorf("went on: %q", h.calls)
	}
	if h.index("/usr/sbin/sshd -t", false) < 0 {
		t.Errorf("no sshd -t without the drop-in: %q", h.calls)
	}
	for _, want := range []string{"sshd -t", "put back", "was not reloaded", "run \"labgrid-bouncer remove\" again"} {
		if !strings.Contains(errb, want) {
			t.Errorf("stderr lacks %q:\n%s", want, errb)
		}
	}
}

func TestRemoveModifiedFileStops(t *testing.T) {
	h := newSetupHost(t)
	h.installed(t)
	h.editLines(dropInPath, func(s string) string { return s + "# local\n" })
	before := h.tree()
	out, errb, code := h.remove("--purge")
	if code != 1 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	sameTree(t, before, h.tree())
	if c := h.changed(); len(c) != 0 {
		t.Errorf("ran %q", c)
	}
	h.noSshdCommand(t)
	if want := dropInPath + " was changed by hand; delete it yourself, then run remove again"; !strings.Contains(errb, want) {
		t.Errorf("stderr lacks %q:\n%s", want, errb)
	}
}

func TestRemoveKeepsForeignUser(t *testing.T) {
	h := newSetupHost(t)
	h.editLines("/etc/passwd", func(s string) string { return s + svcLine })
	h.editLines("/etc/group", func(s string) string { return s + svcGroup })
	h.installed(t)
	if out, errb, code := h.remove(); code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	if !strings.Contains(h.read("/etc/passwd"), svcLine) || !strings.Contains(h.read("/etc/group"), svcGroup) {
		t.Error("existing user or group removed")
	}
	if h.index(h.Root+"/usr/sbin/userdel", false) >= 0 || h.index(h.Root+"/usr/sbin/groupdel", false) >= 0 {
		t.Errorf("ran %q", h.calls)
	}
}

func TestRemoveKeepsConfigWithoutPurge(t *testing.T) {
	h := newSetupHost(t)
	h.installed(t)
	h.put(install.StateDir+"/journal", "observed\n", 0o600)
	cfg := h.read(config.DefaultPath)
	out, errb, code := h.remove()
	if code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	if h.read(config.DefaultPath) != cfg || !h.exists(install.StateDir+"/journal") || !h.noRecord() {
		t.Error("configuration or state not kept, or record left")
	}
	for _, want := range []string{"kept " + config.DefaultPath, "kept " + install.StateDir, "--purge"} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout lacks %q:\n%s", want, out)
		}
	}
}

// Without anything in it, the state directory setup made goes.
func TestRemoveDropsEmptyStateDir(t *testing.T) {
	h := newSetupHost(t)
	h.installed(t)
	if _, errb, code := h.remove(); code != 0 {
		t.Fatalf("code %d: %s", code, errb)
	}
	if h.exists(install.StateDir) {
		t.Error("empty state directory left")
	}
}

func TestRemovePurge(t *testing.T) {
	h := newSetupHost(t)
	h.installed(t)
	h.put(install.StateDir+"/journal", "observed\n", 0o600)
	out, errb, code := h.remove("--purge")
	if code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	for _, p := range []string{config.DefaultPath, install.ConfigDir, install.StateDir} {
		if h.exists(p) {
			t.Errorf("%s left", p)
		}
	}
}

func TestRemovePurgeKeepsForeignFiles(t *testing.T) {
	h := newSetupHost(t)
	h.put(config.DefaultPath, goodConfig, 0o644)
	h.installed(t)
	if out, errb, code := h.remove("--purge"); code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	} else if !strings.Contains(out, "kept "+config.DefaultPath) {
		t.Errorf("stdout:\n%s", out)
	}
	if h.read(config.DefaultPath) != goodConfig {
		t.Error("configuration setup did not write was removed")
	}

	h2 := newSetupHost(t)
	h2.installed(t)
	h2.put(install.ConfigDir+"/users.toml", "", 0o644)
	out, errb, code := h2.remove("--purge")
	if code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	if h2.exists(config.DefaultPath) || !h2.exists(install.ConfigDir+"/users.toml") ||
		!strings.Contains(out, "kept "+install.ConfigDir) {
		t.Errorf("stdout:\n%s", out)
	}
}

func TestRemovePendingRecord(t *testing.T) {
	h := newSetupHost(t)
	before := h.tree()
	h.vars["LABGRID_BOUNCER_TEST_STOP"] = "3"
	h.setup(coord)
	if h.stopped != "3" || !h.exists(config.DefaultPath) {
		t.Fatalf("stopped %q", h.stopped)
	}
	h.calls, h.withIn = nil, nil
	out, errb, code := h.remove()
	if code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	sameTree(t, before, h.tree())
	h.noSshdCommand(t)
	if h.index(h.Root+"/usr/sbin/userdel", false) < 0 {
		t.Errorf("user not removed: %q", h.calls)
	}
}

func TestRemovePendingRecordDropInNotFlagged(t *testing.T) {
	h := newSetupHost(t)
	before := h.tree()
	h.vars["LABGRID_BOUNCER_TEST_STOP"] = "3"
	h.setup(coord)
	if _, err := sshdconf.Install(sshdconf.Sys{Root: h.Root}, h.record().Block); err != nil {
		t.Fatal(err)
	}
	if h.record().DropIn {
		t.Fatal("flag set")
	}
	h.calls, h.withIn = nil, nil
	out, errb, code := h.remove()
	if code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	sameTree(t, before, h.tree())
	reload := h.index("systemctl reload ssh.service", false)
	userdel := h.index(h.Root+"/usr/sbin/userdel", false)
	if reload < 0 || userdel < reload {
		t.Errorf("reload %d userdel %d: %q", reload, userdel, h.calls)
	}
}

func TestRemoveAfterSetupStoppedAtEachStep(t *testing.T) {
	for _, n := range []string{"1", "2", "3", "4", "5a", "5", "6"} {
		t.Run(n, func(t *testing.T) {
			h := newSetupHost(t)
			before := h.tree()
			h.vars["LABGRID_BOUNCER_TEST_STOP"] = n
			h.setup(coord)
			if h.stopped != n {
				t.Fatalf("stopped %q", h.stopped)
			}
			h.calls, h.withIn = nil, nil
			args := []string{}
			if n == "6" { // complete: plain remove keeps the configuration
				args = append(args, "--purge")
			}
			out, errb, code := h.remove(args...)
			if code != 0 {
				t.Fatalf("code %d\n%s\n%s", code, out, errb)
			}
			sameTree(t, before, h.tree())
			if h.enabled {
				t.Error("unit enabled")
			}
			if strings.HasPrefix(n, "5") || n == "6" {
				reload := h.index("systemctl reload ssh.service", false)
				stop := h.index("systemctl disable --now labgrid-bouncer.service", false)
				if reload < 0 || stop < reload {
					t.Errorf("reload %d disable %d: %q", reload, stop, h.calls)
				}
			} else {
				h.noSshdCommand(t)
			}
			// setup runs again on the clean host.
			delete(h.vars, "LABGRID_BOUNCER_TEST_STOP")
			if out, errb, code := h.setup(coord); code != 0 {
				t.Errorf("setup again: code %d\n%s\n%s", code, out, errb)
			}
		})
	}
}

func TestRemoveReloadFailsStopsBeforeDaemon(t *testing.T) {
	h := newSetupHost(t)
	h.installed(t)
	h.put(install.StateDir+"/"+observe.FileName, "observed\n", 0o600)
	cfg := h.read(config.DefaultPath)
	h.reloadFails, h.restartFails, h.restartKeepsActive = true, true, true
	out, errb, code := h.remove("--purge")
	if code != 1 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	if h.exists(dropInPath) {
		t.Error("drop-in still there")
	}
	if !h.enabled || h.index("systemctl disable", false) >= 0 || !h.exists(install.UnitPath) ||
		h.userGone() || !h.exists(config.DefaultPath) {
		t.Errorf("went on after the failed reload: %q", h.calls)
	}
	if r := h.record(); r.Status != "removing" || r.SetupStatus != "complete" || !r.DropIn || !r.WroteUnit || !r.CreatedUser {
		t.Errorf("record %+v", r)
	}
	for _, want := range []string{"still active", "may still be using", "systemctl restart ssh.service", "status removing", "run \"labgrid-bouncer remove\" again"} {
		if !strings.Contains(errb, want) {
			t.Errorf("stderr lacks %q:\n%s", want, errb)
		}
	}
	// setup refuses the half-removed host.
	if _, errb, code := h.setup(coord); code != 1 || !strings.Contains(errb, unfinishedRemove) {
		t.Errorf("setup: code %d %s", code, errb)
	}

	// Once sshd reloads, the file being gone already, a plain remove
	// finishes and keeps what a plain remove after setup keeps.
	h.reloadFails, h.restartFails = false, false
	h.calls, h.withIn = nil, nil
	out, errb, code = h.remove()
	if code != 0 {
		t.Fatalf("again: code %d\n%s\n%s", code, out, errb)
	}
	reload := h.index("systemctl reload ssh.service", false)
	stop := h.index("systemctl disable --now labgrid-bouncer.service", false)
	if reload < 0 || stop < reload || !h.userGone() || !h.noRecord() {
		t.Errorf("reload %d disable %d: %q", reload, stop, h.calls)
	}
	if h.read(config.DefaultPath) != cfg || !h.exists(install.StateDir+"/"+observe.FileName) {
		t.Error("configuration or journal deleted without --purge")
	}
}

func TestRemoveSshdDownIsStartedAgain(t *testing.T) {
	h := newSetupHost(t)
	h.installed(t)
	h.reloadFails, h.restartFails = true, true
	h.startFails = 1 // the start inside sshdconf.Reload
	out, errb, code := h.remove()
	if code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	if !h.active["ssh.service"] || !strings.Contains(out, "started ssh.service again") {
		t.Errorf("active %v\n%s", h.active, out)
	}
}

func TestRemoveContinuesAfterFailedUnitStop(t *testing.T) {
	h := newSetupHost(t)
	h.installed(t)
	out, errb, code := h.removeWith(h.failing("systemctl disable --now labgrid-bouncer.service"))
	if code != 1 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	if !h.userGone() {
		t.Error("user not removed after the failed stop")
	}
	if !h.exists(install.UnitPath) {
		t.Error("unit file of a unit that may still run removed")
	}
	r := h.record()
	if r.Status != "removing" || r.SetupStatus != "complete" || !r.WroteUnit || r.CreatedUser || r.CreatedGroup || r.DropIn {
		t.Errorf("record %+v", r)
	}
	for _, want := range []string{"systemctl disable --now labgrid-bouncer.service", "kept", "run \"labgrid-bouncer remove\" again"} {
		if !strings.Contains(errb, want) {
			t.Errorf("stderr lacks %q:\n%s", want, errb)
		}
	}
	h.calls, h.withIn = nil, nil
	if out, errb, code := h.remove(); code != 0 {
		t.Fatalf("again: code %d\n%s\n%s", code, out, errb)
	}
	h.noSshdCommand(t)
	if h.exists(install.UnitPath) || h.enabled || !h.noRecord() {
		t.Errorf("not finished: %q", h.calls)
	}
	if !h.exists(config.DefaultPath) {
		t.Error("configuration deleted without --purge")
	}
}

func TestRemoveGroupLost(t *testing.T) {
	h := newSetupHost(t)
	h.editLines("/etc/group", func(s string) string { return s + svcGroup })
	h.installed(t)
	e := h.failing(h.Root + "/usr/sbin/groupadd --system --gid 998 labgrid-bouncer")
	run := e.Sys.Run
	e.Sys.Run = func(ctx context.Context, name string, arg ...string) ([]byte, error) {
		out, err := run(ctx, name, arg...)
		if name == h.Root+"/usr/sbin/userdel" { // USERGROUPS_ENAB
			h.editLines("/etc/group", func(s string) string { return strings.Replace(s, svcGroup, "", 1) })
		}
		return out, err
	}
	out, errb, code := h.removeWith(e)
	if code != 1 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	if !strings.Contains(errb, "WARNING") || !strings.Contains(errb, "gid 998") || !strings.Contains(errb, "run \"labgrid-bouncer remove\" again") {
		t.Errorf("stderr:\n%s", errb)
	}
	if h.exists(install.UnitPath) || h.exists(dropInPath) {
		t.Error("steps skipped")
	}
	if r := h.record(); r.GroupGID != "998" {
		t.Errorf("record %+v", r)
	}
	h.calls, h.withIn = nil, nil
	if out, errb, code := h.remove(); code != 0 {
		t.Fatalf("again: code %d\n%s\n%s", code, out, errb)
	}
	if h.index(h.Root+"/usr/sbin/groupadd --system --gid 998 labgrid-bouncer", false) < 0 ||
		!strings.Contains(h.read("/etc/group"), svcGroup) || !h.noRecord() {
		t.Errorf("group not restored: %q", h.calls)
	}
}

// A pre-existing group is in the record before userdel runs, so a
// remove killed between userdel and the re-add can restore it.
func TestRemoveGroupGIDSavedBeforeUserdel(t *testing.T) {
	h := newSetupHost(t)
	h.editLines("/etc/group", func(s string) string { return s + svcGroup })
	h.installed(t)
	e := h.env()
	run := e.Sys.Run
	e.Sys.Run = func(ctx context.Context, name string, arg ...string) ([]byte, error) {
		if name == h.Root+"/usr/sbin/userdel" {
			if r := h.record(); r.GroupGID != "998" {
				t.Errorf("record at userdel %+v", r)
			}
		}
		return run(ctx, name, arg...)
	}
	if out, errb, code := h.removeWith(e); code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
}

func TestRemoveGroupRestoredIsANote(t *testing.T) {
	h := newSetupHost(t)
	h.editLines("/etc/group", func(s string) string { return s + svcGroup })
	h.installed(t)
	e := h.env()
	run := e.Sys.Run
	e.Sys.Run = func(ctx context.Context, name string, arg ...string) ([]byte, error) {
		out, err := run(ctx, name, arg...)
		if name == h.Root+"/usr/sbin/userdel" {
			h.editLines("/etc/group", func(s string) string { return strings.Replace(s, svcGroup, "", 1) })
		}
		return out, err
	}
	out, errb, code := h.removeWith(e)
	if code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	if !strings.Contains(out+errb, "recreated") || !h.noRecord() {
		t.Errorf("output:\n%s%s", out, errb)
	}
}

func TestRemoveTwice(t *testing.T) {
	h := newSetupHost(t)
	h.installed(t)
	if _, errb, code := h.remove("--purge"); code != 0 {
		t.Fatalf("first: code %d %s", code, errb)
	}
	h.calls, h.withIn = nil, nil
	before := h.tree()
	out, errb, code := h.remove("--purge")
	if code != 0 || !strings.Contains(out, "not set up") {
		t.Errorf("code %d\n%s%s", code, out, errb)
	}
	if c := h.changed(); len(c) != 0 {
		t.Errorf("ran %q", c)
	}
	sameTree(t, before, h.tree())
}

func TestRemoveWithoutRecordDeletesOwnDropIn(t *testing.T) {
	h := newSetupHost(t)
	h.vars["LABGRID_BOUNCER_TEST_STOP"] = "5"
	h.setup(coord)
	if err := os.Remove(h.Root + install.RecordPath); err != nil {
		t.Fatal(err)
	}
	h.calls, h.withIn = nil, nil
	out, errb, code := h.remove("--purge")
	if code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	if h.exists(dropInPath) || h.index("systemctl reload ssh.service", false) < 0 {
		t.Errorf("drop-in not removed or sshd not reloaded: %q", h.calls)
	}
	if h.index("systemctl disable", false) >= 0 || h.userGone() || !h.exists(config.DefaultPath) {
		t.Error("touched more than the drop-in")
	}
	for _, want := range []string{"nothing else was touched", install.ServiceUser, install.UnitPath, config.DefaultPath} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout lacks %q:\n%s", want, out)
		}
	}
}

// A drop-in deployed by hand or by configuration management is the
// bouncer's when its settings are the bouncer's block: comments,
// blank lines and the spelling of the lines do not matter.
func TestRemoveWithoutRecordDeployedDropIn(t *testing.T) {
	five := "# managed by configuration management\n\n" +
		"AuthorizedPrincipalsCommand " + testBin + " check principals %u %t %k %U\n" +
		"authorizedprincipalscommanduser=labgrid-bouncer # service user\n" +
		"AuthorizedKeysCommand \"" + testBin + "\" check keys %u %t %k %U\n" +
		"AuthorizedKeysCommandUser labgrid-bouncer\n" +
		"AuthorizedPrincipalsFile none\n"
	four := strings.ReplaceAll(five, " %U", "")
	for name, text := range map[string]string{"five arguments": five, "four arguments": four} {
		t.Run(name, func(t *testing.T) {
			h := newSetupHost(t)
			h.put(dropInPath, text, 0o644)
			out, errb, code := h.remove()
			if code != 0 || h.exists(dropInPath) || h.index("systemctl reload ssh.service", false) < 0 {
				t.Fatalf("code %d, drop-in left %v, calls %q\n%s\n%s", code, h.exists(dropInPath), h.calls, out, errb)
			}
		})
	}
	// sshd -t failing without it: the file comes back as it was.
	h := newSetupHost(t)
	h.put(dropInPath, five, 0o644)
	h.tFails = func(in bool) bool { return !in }
	if _, errb, code := h.remove(); code != 1 || h.read(dropInPath) != five {
		t.Errorf("code %d, drop-in %q\n%s", code, h.read(dropInPath), errb)
	}
}

// Anything more or less than the block is not the bouncer's file.
func TestRemoveWithoutRecordOtherSettingsLeft(t *testing.T) {
	base := sshdconf.Block{Binary: testBin, User: install.ServiceUser}.Lines()
	for name, text := range map[string]string{
		"extra setting":   strings.Join(base, "\n") + "\nPasswordAuthentication no\n",
		"missing setting": strings.Join(base[:len(base)-1], "\n") + "\n",
		"other user":      strings.ReplaceAll(strings.Join(base, "\n"), "User labgrid-bouncer", "User nobody") + "\n",
		"mixed forms":     strings.Replace(strings.Join(base, "\n"), " %U", "", 1) + "\n",
		"other binary":    strings.ReplaceAll(strings.Join(base, "\n"), testBin, "/opt/x/labgrid-bouncer") + "\n",
		"keys first":      strings.Join([]string{base[3], base[4], base[1], base[2], base[5]}, "\n") + "\n",
		"in a Match":      "Match User bob\n" + strings.Join(base, "\n") + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			h := newSetupHost(t)
			h.put(dropInPath, text, 0o644)
			before := h.tree()
			_, errb, code := h.remove()
			if code != 1 || !strings.Contains(errb, "not set up") {
				t.Errorf("code %d\n%s", code, errb)
			}
			sameTree(t, before, h.tree())
		})
	}
}

func TestRemoveWithoutRecordForeignDropInLeft(t *testing.T) {
	h := newSetupHost(t)
	h.put(dropInPath, "AuthorizedPrincipalsFile none\n", 0o644)
	before := h.tree()
	out, errb, code := h.remove()
	if code != 1 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	sameTree(t, before, h.tree())
	if c := h.changed(); len(c) != 0 {
		t.Errorf("ran %q", c)
	}
	if !strings.Contains(errb, "not set up") || !strings.Contains(errb, dropInPath) {
		t.Errorf("stderr:\n%s", errb)
	}
}

func TestRemoveNothingInstalled(t *testing.T) {
	h := newSetupHost(t)
	before := h.tree()
	out, errb, code := h.remove()
	if code != 0 || !strings.Contains(out, "not set up") {
		t.Errorf("code %d\n%s%s", code, out, errb)
	}
	if c := h.changed(); len(c) != 0 {
		t.Errorf("ran %q", c)
	}
	sameTree(t, before, h.tree())
}

func TestRemoveDryRun(t *testing.T) {
	h := newSetupHost(t)
	h.installed(t)
	before := h.tree()
	out, errb, code := h.remove("--dry-run", "--purge")
	if code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	sameTree(t, before, h.tree())
	if c := h.changed(); len(c) != 0 {
		t.Errorf("ran %q", c)
	}
	for _, want := range []string{"would: remove " + dropInPath, "sshd -t", "would: compare",
		"would: disable and stop labgrid-bouncer.service", "would: remove the user and group " + install.ServiceUser,
		"would: delete " + config.DefaultPath, "would: delete " + install.StateDir, "dry run: nothing was changed"} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout lacks %q:\n%s", want, out)
		}
	}

	h2 := newSetupHost(t)
	h2.vars["LABGRID_BOUNCER_TEST_STOP"] = "5"
	h2.setup(coord)
	if err := os.Remove(h2.Root + install.RecordPath); err != nil {
		t.Fatal(err)
	}
	h2.calls, h2.withIn = nil, nil
	before = h2.tree()
	out, _, code = h2.remove("--dry-run")
	if code != 0 || !strings.Contains(out, "would: remove "+dropInPath) || len(h2.changed()) != 0 {
		t.Errorf("code %d calls %q\n%s", code, h2.changed(), out)
	}
	sameTree(t, before, h2.tree())
}

func TestRemovePreviousChangedWarns(t *testing.T) {
	h := newSetupHost(t)
	h.installed(t)
	h.previousFile("/etc/ssh/principals/%u")
	out, errb, code := h.remove()
	if code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	if !strings.Contains(errb, "warning") || !strings.Contains(errb, "/etc/ssh/principals/%u") ||
		!strings.Contains(errb, "AuthorizedPrincipalsFile") {
		t.Errorf("stderr:\n%s", errb)
	}
}

func TestSetupThenRemovePurgeLeavesTreeEqual(t *testing.T) {
	h := newSetupHost(t)
	h.principalsFiles()
	before := h.tree()
	h.installed(t, "--accounts=labgrid")
	if out, errb, code := h.remove("--purge"); code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	sameTree(t, before, h.tree())
	if h.enabled {
		t.Error("unit enabled")
	}
}

func TestRemoveWithoutSystemd(t *testing.T) {
	h := newSetupHost(t)
	if err := os.RemoveAll(h.Root + "/run/systemd"); err != nil {
		t.Fatal(err)
	}
	h.put("/run/sshd.pid", "4242\n", 0o644)
	h.put("/proc/4242/comm", "sshd\n", 0o644)
	before := h.tree()
	h.installed(t)
	out, errb, code := h.remove("--purge")
	if code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	sameTree(t, before, h.tree())
	if h.index("kill -HUP 4242", false) < 0 || h.index("systemctl", false) >= 0 {
		t.Errorf("calls %q", h.calls)
	}
	if !strings.Contains(out, `stop "labgrid-bouncer serve"`) {
		t.Errorf("stdout:\n%s", out)
	}
}

func TestRemoveNotRootAndUsage(t *testing.T) {
	h := newSetupHost(t)
	h.installed(t)
	before := h.tree()
	h.euid = 1000
	if _, errb, code := h.remove(); code != 1 || !strings.Contains(errb, "root") {
		t.Errorf("code %d %s", code, errb)
	}
	h.euid = 0
	for _, args := range [][]string{{"--bogus"}, {"extra"}} {
		if _, _, code := h.remove(args...); code != 2 {
			t.Errorf("%v: code %d", args, code)
		}
	}
	if c := h.changed(); len(c) != 0 {
		t.Errorf("ran %q", c)
	}
	sameTree(t, before, h.tree())
}

func TestRemoveUnreadableRecordStops(t *testing.T) {
	h := newSetupHost(t)
	h.installed(t)
	h.put(install.RecordPath, "{", 0o600)
	before := h.tree()
	_, errb, code := h.remove()
	if code != 1 || !strings.Contains(errb, install.RecordPath) {
		t.Errorf("code %d %s", code, errb)
	}
	if c := h.changed(); len(c) != 0 {
		t.Errorf("ran %q", c)
	}
	sameTree(t, before, h.tree())
}

// A remove that stopped half way is not an unfinished setup: the next
// plain remove keeps the configuration and the journal, --purge
// deletes them.
func TestRemoveStoppedThenAgainKeepsOrPurges(t *testing.T) {
	type first struct {
		env func(h *fakeSetup, cancel func()) setupEnv
		fix func(t *testing.T, h *fakeSetup)
	}
	cases := map[string]first{
		"disable fails": {
			env: func(h *fakeSetup, _ func()) setupEnv {
				return h.failing("systemctl disable --now labgrid-bouncer.service")
			},
		},
		"reload fails": {
			env: func(h *fakeSetup, _ func()) setupEnv {
				h.reloadFails, h.restartFails, h.restartKeepsActive = true, true, true
				return h.env()
			},
			fix: func(_ *testing.T, h *fakeSetup) { h.reloadFails, h.restartFails = false, false },
		},
		"uninstall cannot delete": {
			env: func(h *fakeSetup, _ func()) setupEnv {
				if err := os.Chmod(h.Root+sshdconf.DropInDir, 0o555); err != nil {
					h.t.Fatal(err)
				}
				h.t.Cleanup(func() { os.Chmod(h.Root+sshdconf.DropInDir, 0o755) })
				return h.env()
			},
			fix: func(t *testing.T, h *fakeSetup) {
				if err := os.Chmod(h.Root+sshdconf.DropInDir, 0o755); err != nil {
					t.Fatal(err)
				}
			},
		},
		"drop-in edited after the check": {
			env: func(h *fakeSetup, _ func()) setupEnv {
				e := h.env()
				save := e.Save
				e.Save = func(r install.Record) error {
					if h.exists(dropInPath) {
						h.editLines(dropInPath, func(s string) string { return s + "# local\n" })
					}
					return save(r)
				}
				return e
			},
			fix: func(t *testing.T, h *fakeSetup) {
				if err := os.Remove(h.Root + dropInPath); err != nil {
					t.Fatal(err)
				}
			},
		},
		"interrupted after the first save": {
			env: func(h *fakeSetup, cancel func()) setupEnv {
				e := h.env()
				save := e.Save
				e.Save = func(r install.Record) error {
					err := save(r)
					cancel()
					return err
				}
				return e
			},
		},
	}
	if os.Geteuid() == 0 {
		delete(cases, "uninstall cannot delete")
	}
	for name, c := range cases {
		for _, purge := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s purge %v", name, purge), func(t *testing.T) {
				h := newSetupHost(t)
				h.installed(t)
				journal := install.StateDir + "/" + observe.FileName
				h.put(journal, "observed\n", 0o600)
				cfg := h.read(config.DefaultPath)
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				var out, errb bytes.Buffer
				if code := remove(ctx, c.env(h, cancel), nil, &out, &errb); code != 1 {
					t.Fatalf("first: code %d\n%s\n%s", code, out.String(), errb.String())
				}
				if !h.exists(config.DefaultPath) || !h.exists(journal) {
					t.Fatal("first run deleted configuration or journal")
				}
				if c.fix != nil {
					c.fix(t, h)
				}
				args := []string{}
				if purge {
					args = append(args, "--purge")
				}
				o, e, code := h.remove(args...)
				if code != 0 {
					t.Fatalf("second: code %d\n%s\n%s", code, o, e)
				}
				if h.exists(dropInPath) || !h.userGone() || h.exists(install.UnitPath) || h.running {
					t.Errorf("not removed: %q", h.calls)
				}
				if purge {
					if h.exists(config.DefaultPath) || h.exists(install.StateDir) {
						t.Error("--purge left configuration or state")
					}
				} else if h.read(config.DefaultPath) != cfg || !h.exists(journal) || !h.noRecord() {
					t.Error("plain remove deleted configuration or journal, or left the record")
				}
			})
		}
	}
}

func TestRemoveStopMessagesTellTheTruth(t *testing.T) {
	h := newSetupHost(t)
	h.installed(t)
	e := h.env()
	save := e.Save
	e.Save = func(r install.Record) error {
		if h.exists(dropInPath) {
			h.editLines(dropInPath, func(s string) string { return s + "# local\n" })
		}
		return save(r)
	}
	before := h.tree()
	out, errb, code := h.removeWith(e)
	if code != 1 || !strings.Contains(errb, "Nothing was changed") {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	after := h.tree()
	delete(before, dropInPath)
	delete(after, dropInPath)
	sameTree(t, before, after)
}

func TestRemoveUnitFileGoneServiceRunning(t *testing.T) {
	h := newSetupHost(t)
	h.installed(t)
	link := "/etc/systemd/system/multi-user.target.wants/labgrid-bouncer.service"
	h.mkdir("/etc/systemd/system/multi-user.target.wants")
	if err := os.Symlink(install.UnitPath, h.Root+link); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(h.Root + install.UnitPath); err != nil {
		t.Fatal(err)
	}
	out, errb, code := h.remove()
	if code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	if h.running || h.index("systemctl stop labgrid-bouncer.service", false) < 0 {
		t.Errorf("daemon not stopped: %q", h.calls)
	}
	if h.exists(link) {
		t.Error("enablement link left")
	}

	// Nothing running and no unit file: tolerated.
	h2 := newSetupHost(t)
	h2.installed(t)
	if err := os.Remove(h2.Root + install.UnitPath); err != nil {
		t.Fatal(err)
	}
	h2.running = false
	if out, errb, code := h2.remove(); code != 0 {
		t.Fatalf("not loaded: code %d\n%s\n%s", code, out, errb)
	}
}

func TestRemoveReloadFailureHints(t *testing.T) {
	failReload := func(h *fakeSetup) {
		h.reloadFails, h.restartFails, h.restartKeepsActive = true, true, true
	}
	// A socket-activated sshd: the record names the socket.
	h := newSetupHost(t)
	h.active = map[string]bool{"ssh.socket": true}
	h.installed(t)
	if r := h.record(); r.SSHDUnit != "ssh.socket" {
		t.Fatalf("record %+v", r)
	}
	// The socket failed and does not start again.
	h.active["ssh.socket"] = false
	h.startFails = 1
	_, errb, code := h.remove()
	if code != 1 || !strings.Contains(errb, "systemctl reset-failed ssh.socket ssh.service; systemctl start ssh.socket") {
		t.Errorf("socket: code %d\n%s", code, errb)
	}

	// No unit in the record: the active one is named.
	h = newSetupHost(t)
	h.installed(t)
	r := h.record()
	r.SSHDUnit = ""
	if err := r.Save(sshdconf.Sys{Root: h.Root}); err != nil {
		t.Fatal(err)
	}
	h.active = map[string]bool{"sshd.service": true}
	failReload(h)
	if _, errb, code := h.remove(); code != 1 || !strings.Contains(errb, "systemctl restart sshd.service") {
		t.Errorf("service: code %d\n%s", code, errb)
	}

	// Without a record: no record is mentioned.
	h = newSetupHost(t)
	h.vars["LABGRID_BOUNCER_TEST_STOP"] = "5"
	h.setup(coord)
	if err := os.Remove(h.Root + install.RecordPath); err != nil {
		t.Fatal(err)
	}
	failReload(h)
	_, errb, code = h.remove()
	if code != 1 || strings.Contains(errb, "record "+install.RecordPath) || strings.Contains(errb, "were kept") ||
		!strings.Contains(errb, "systemctl restart ssh.service") {
		t.Errorf("no record: code %d\n%s", code, errb)
	}

	// Without systemd: the HUP hint.
	h = newSetupHost(t)
	if err := os.RemoveAll(h.Root + "/run/systemd"); err != nil {
		t.Fatal(err)
	}
	h.put("/run/sshd.pid", "4242\n", 0o644)
	h.put("/proc/4242/comm", "sshd\n", 0o644)
	h.installed(t)
	_, errb, code = h.removeWith(h.failing("kill -HUP 4242"))
	if code != 1 || !strings.Contains(errb, "kill -HUP") {
		t.Errorf("no systemd: code %d\n%s", code, errb)
	}
}

func TestRemoveMissingConfigDirSaysNothing(t *testing.T) {
	h := newSetupHost(t)
	h.installed(t)
	if err := os.RemoveAll(h.Root + install.ConfigDir); err != nil {
		t.Fatal(err)
	}
	out, errb, code := h.remove("--purge")
	if code != 0 || strings.Contains(out+errb, "kept "+install.ConfigDir) {
		t.Errorf("code %d\n%s%s", code, out, errb)
	}
}

func TestRemovePurgePreexistingStateDir(t *testing.T) {
	h := newSetupHost(t)
	h.mkdir(install.StateDir)
	h.put(install.StateDir+"/other", "kept\n", 0o600)
	h.installed(t)
	if h.record().CreatedStateDir {
		t.Fatal("state directory counted as created")
	}
	for _, n := range []string{"sessions.json", observe.FileName, observe.FileName + ".1"} {
		h.put(install.StateDir+"/"+n, "x\n", 0o600)
	}
	if out, errb, code := h.remove("--purge"); code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	ents, err := os.ReadDir(h.Root + install.StateDir)
	if err != nil || len(ents) != 1 || ents[0].Name() != "other" {
		t.Errorf("state directory %v %v", ents, err)
	}

	// Empty afterwards: the directory goes too.
	h2 := newSetupHost(t)
	h2.mkdir(install.StateDir)
	h2.installed(t)
	h2.put(install.StateDir+"/"+observe.FileName, "x\n", 0o600)
	if out, errb, code := h2.remove("--purge"); code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	if h2.exists(install.StateDir) {
		t.Error("empty state directory left")
	}
}

func TestRemoveWithoutRecordRemovesEmptyDirs(t *testing.T) {
	h := newSetupHost(t)
	h.mkdir(install.StateDir)
	h.mkdir(install.ConfigDir)
	out, errb, code := h.remove("--dry-run")
	if code != 0 || !h.exists(install.StateDir) || !strings.Contains(out, "would: delete the empty directory "+install.StateDir) {
		t.Errorf("dry: code %d\n%s%s", code, out, errb)
	}
	out, errb, code = h.remove()
	if code != 0 || h.exists(install.StateDir) || h.exists(install.ConfigDir) {
		t.Errorf("code %d\n%s%s", code, out, errb)
	}
	h2 := newSetupHost(t)
	h2.put(install.StateDir+"/other", "", 0o600)
	if _, _, code := h2.remove(); code != 0 || !h2.exists(install.StateDir+"/other") {
		t.Errorf("non-empty directory touched: code %d", code)
	}
}

func TestRemoveSaysItCreatedThePrivsepDir(t *testing.T) {
	h := newSetupHost(t)
	h.installed(t)
	h.needPrivsep()
	out, errb, code := h.remove()
	if code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	if strings.Count(out, privsepNote+"\n") != 1 {
		t.Errorf("no note:\n%s", out)
	}
}

func TestRemoveStopNamesCreatedPrivsepDir(t *testing.T) {
	h := newSetupHost(t)
	h.put(dropInPath, strings.Join(sshdconf.Block{Binary: testBin, User: install.ServiceUser}.Lines(), "\n")+"\n", 0o644)
	h.needPrivsep()
	h.tFails = func(in bool) bool { return !in }
	_, errb, code := h.remove()
	if code != 1 || !strings.Contains(errb, "nothing else was changed except /run/sshd (created for sshd to run)") {
		t.Errorf("code %d\n%s", code, errb)
	}
}
