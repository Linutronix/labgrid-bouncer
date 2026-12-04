// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/Linutronix/labgrid-bouncer/internal/config"
	"github.com/Linutronix/labgrid-bouncer/internal/install"
	"github.com/Linutronix/labgrid-bouncer/internal/sshdconf"
)

// setup's undo, like remove, puts a pre-existing group's gid in the
// record before userdel, so that a lost group is restored by remove.
func TestSetupUndoGroupLostKeepsGID(t *testing.T) {
	h := newSetupHost(t)
	h.editLines("/etc/group", func(s string) string { return s + svcGroup })
	h.silent = true // the daemon never answers: setup fails at step 4
	e := h.failing(h.Root + "/usr/sbin/groupadd --system --gid 998 labgrid-bouncer")
	run := e.Sys.Run
	e.Sys.Run = func(ctx context.Context, name string, arg ...string) ([]byte, error) {
		out, err := run(ctx, name, arg...)
		if name == h.Root+"/usr/sbin/userdel" { // USERGROUPS_ENAB
			h.editLines("/etc/group", func(s string) string { return strings.Replace(s, svcGroup, "", 1) })
		}
		return out, err
	}
	out, errb, code := h.setupWith(e, coord)
	if code != 1 || !strings.Contains(errb, "gid 998") {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	if r := h.record(); r.GroupGID != "998" {
		t.Fatalf("record %+v", r)
	}
	h.silent = false
	if out, errb, code := h.remove(); code != 0 {
		t.Fatalf("remove: code %d\n%s\n%s", code, out, errb)
	}
	if !strings.Contains(h.read("/etc/group"), svcGroup) {
		t.Error("group not restored")
	}
}

// A fresh sshd started after a failed restart read the files without
// the drop-in: remove goes on.
func TestRemoveStartedAgainCompletes(t *testing.T) {
	h := newSetupHost(t)
	h.installed(t)
	h.reloadFails, h.restartFails = true, true
	out, errb, code := h.remove()
	if code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	if !strings.Contains(out, "does not use the drop-in") || !h.noRecord() {
		t.Errorf("stdout:\n%s", out)
	}
}

// A failed undo whose fresh sshd no longer uses the drop-in removes
// the older steps too.
func TestSetupUndoStartedAgainRemovesAll(t *testing.T) {
	h := newSetupHost(t)
	h.broken = true // the verification fails after the drop-in is written
	h.reloadFails, h.restartFails = true, true
	before := h.tree()
	out, errb, code := h.setup(coord)
	h.rolledBack(t, before, out, errb, code)
}

// A drop-in without a record was deployed by hand, or its record was
// deleted: setup says so, and how to take it away.
func TestSetupDropInWithoutRecordWording(t *testing.T) {
	h := newSetupHost(t)
	h.put(dropInPath, "AuthorizedPrincipalsFile none\n", 0o644)
	msg := h.refused(t, coord)
	for _, want := range []string{"exists without a setup record", "by hand or by configuration management, or its setup record was deleted", "labgrid-bouncer remove"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message lacks %q:\n%s", want, msg)
		}
	}
	if strings.Contains(msg, "a previous setup did not finish") {
		t.Errorf("message claims an unfinished setup:\n%s", msg)
	}
}

// A drop-in override of the unit changes what setup's unit runs.
func TestSetupUnitOverrideStops(t *testing.T) {
	h := newSetupHost(t)
	h.put("/etc/systemd/system/labgrid-bouncer.service.d/override.conf", "[Service]\nUser=nobody\n", 0o644)
	msg := h.refused(t, coord)
	if !strings.Contains(msg, "/etc/systemd/system/labgrid-bouncer.service.d") || !strings.Contains(msg, "never delete it") {
		t.Errorf("message:\n%s", msg)
	}
	if !h.exists("/etc/systemd/system/labgrid-bouncer.service.d/override.conf") {
		t.Error("override deleted")
	}
}

// systemd reads the unit's drop-ins from /run and the vendor
// directories as well: systemctl edit --runtime writes to /run.
func TestSetupRuntimeUnitOverrideStops(t *testing.T) {
	for _, d := range []string{"/run/systemd/system", "/run/systemd/system.control", "/etc/systemd/system.control", "/usr/lib/systemd/system"} {
		h := newSetupHost(t)
		h.put(d+"/labgrid-bouncer.service.d/override.conf", "[Service]\nUser=nobody\n", 0o644)
		if msg := h.refused(t, coord); !strings.Contains(msg, d+"/labgrid-bouncer.service.d exists") {
			t.Errorf("%s: message:\n%s", d, msg)
		}
		out, _, code := h.remove()
		if code != 0 || !strings.Contains(out, d+"/labgrid-bouncer.service.d (overrides") {
			t.Errorf("%s: remove code %d\n%s", d, code, out)
		}
	}
}

// Drop-ins for every service and for a dash prefix of the name apply
// to the unit as well.
func TestSetupWideUnitOverrideStops(t *testing.T) {
	if got := unitDropInNames(); !slices.Equal(got, []string{"labgrid-bouncer.service.d", "labgrid-.service.d", "service.d"}) {
		t.Errorf("names %q", got)
	}
	for _, d := range []string{"/etc/systemd/system/service.d", "/run/systemd/system/labgrid-.service.d"} {
		h := newSetupHost(t)
		h.put(d+"/override.conf", "[Service]\nUser=nobody\n", 0o644)
		if msg := h.refused(t, coord); !strings.Contains(msg, d+" exists") {
			t.Errorf("%s: message:\n%s", d, msg)
		}
	}
	// A distribution's drop-in for every service is not refused.
	h := newSetupHost(t)
	h.put("/usr/lib/systemd/system/service.d/10-timeout-abort.conf", "[Service]\nTimeoutStopFailureMode=abort\n", 0o644)
	if out, errb, code := h.setup(coord); code != 0 {
		t.Errorf("vendor service.d: code %d\n%s\n%s", code, out, errb)
	}
}

// /lib as a link to /usr/lib reaches the same directory: named once.
func TestUnitOverridesSameDirOnce(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(root+"/usr/lib/systemd/system/labgrid-bouncer.service.d", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("usr/lib", root+"/lib"); err != nil {
		t.Fatal(err)
	}
	if got := unitOverrides(root); !slices.Equal(got, []string{"/usr/lib/systemd/system/labgrid-bouncer.service.d"}) {
		t.Errorf("%q", got)
	}
}

// remove without a record lists a unit override among the leftovers.
func TestRemoveListsUnitOverride(t *testing.T) {
	h := newSetupHost(t)
	h.put("/etc/systemd/system/labgrid-bouncer.service.d/override.conf", "[Service]\n", 0o644)
	out, errb, code := h.remove()
	if code != 0 || !strings.Contains(out, "labgrid-bouncer.service.d") {
		t.Errorf("code %d\n%s\n%s", code, out, errb)
	}
}

// sshd -T fails on a Match LocalPort block: setup says why.
func TestSetupMatchLocalPortExplained(t *testing.T) {
	h := newSetupHost(t)
	e := h.env()
	run := e.Sys.Run
	e.Sys.Run = func(ctx context.Context, name string, arg ...string) ([]byte, error) {
		if name == "/usr/sbin/sshd" && len(arg) == 1 && arg[0] == "-T" {
			return nil, errors.New("exit status 255: 'Match LocalPort' in configuration but 'lport' not in connection test specification.")
		}
		return run(ctx, name, arg...)
	}
	_, errb, code := h.setupWith(e, coord)
	if code != 1 || !strings.Contains(errb, "Match LocalPort") || !strings.Contains(errb, "not supported") {
		t.Errorf("code %d\n%s", code, errb)
	}
}

// After remove warned that sshd's settings differ from before setup,
// its summary does not claim they are as before.
func TestRemoveSummaryAfterDifference(t *testing.T) {
	h := newSetupHost(t)
	h.installed(t)
	h.previousFile("/etc/ssh/principals/%u")
	out, errb, code := h.remove()
	if code != 0 || !strings.Contains(errb, "was changed since setup") {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	if strings.Contains(out, "as it did before setup") {
		t.Errorf("summary:\n%s", out)
	}
}

// A drop-in whose lines differ from what this version writes, as
// another version that ran setup wrote them, is known from the record:
// remove takes it away. A drop-in edited by hand is still refused.
func TestRemoveDropInOfAnotherVersion(t *testing.T) {
	h := newSetupHost(t)
	h.installed(t)
	r := h.record()
	old := strings.Replace(r.DropInText, "# Written by", "# Installed by", 1)
	if old == r.DropInText {
		t.Fatalf("record text %q", r.DropInText)
	}
	r.DropInText = old
	if err := r.Save(sshdconf.Sys{Root: h.Root}); err != nil {
		t.Fatal(err)
	}
	h.put(dropInPath, old, 0o644)
	out, errb, code := h.remove()
	if code != 0 || h.exists(dropInPath) || !h.noRecord() {
		t.Errorf("code %d\n%s\n%s", code, out, errb)
	}
}

// linked installs the binary under /opt and invokes it through a
// symbolic link in /usr/local/bin.
func linked(t *testing.T, h *fakeSetup) setupEnv {
	t.Helper()
	h.put("/opt/lb/labgrid-bouncer-2", "binary", 0o755)
	if err := os.Symlink(h.Root+"/opt/lb/labgrid-bouncer-2", h.Root+"/usr/local/bin/lb"); err != nil {
		t.Fatal(err)
	}
	e := h.env()
	e.Binary, e.Invoked = "/opt/lb/labgrid-bouncer-2", "/usr/local/bin/lb"
	return e
}

// The path the administrator invoked is what sshd and the unit run,
// so that switching the link later switches the bouncer.
func TestSetupUsesInvokedPath(t *testing.T) {
	h := newSetupHost(t)
	out, errb, code := h.setupWith(linked(t, h), coord)
	if code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	if !strings.Contains(h.read(dropInPath), "AuthorizedPrincipalsCommand /usr/local/bin/lb check") ||
		!strings.Contains(h.read(install.UnitPath), "ExecStart=/usr/local/bin/lb serve") {
		t.Errorf("drop-in:\n%s\nunit:\n%s", h.read(dropInPath), h.read(install.UnitPath))
	}
	if !strings.Contains(out, "/usr/local/bin/lb as invoked") {
		t.Errorf("stdout:\n%s", out)
	}
}

// An invoked path sshd would not run falls back to the resolved file.
func TestSetupUnsafeInvokedPathFallsBack(t *testing.T) {
	h := newSetupHost(t)
	e := linked(t, h)
	h.owner["/usr/local/bin"] = 1000
	out, errb, code := h.setupWith(e, coord)
	if code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	if !strings.Contains(h.read(dropInPath), "AuthorizedPrincipalsCommand /opt/lb/labgrid-bouncer-2 check") {
		t.Errorf("drop-in:\n%s", h.read(dropInPath))
	}
	if !strings.Contains(out, "using /opt/lb/labgrid-bouncer-2") || !strings.Contains(out, "uid 1000") {
		t.Errorf("stdout:\n%s", out)
	}
}

// Without a record, remove knows a drop-in naming the invoked path.
func TestRemoveWithoutRecordInvokedPath(t *testing.T) {
	h := newSetupHost(t)
	e := linked(t, h)
	if out, errb, code := h.setupWith(e, coord); code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	if err := os.Remove(h.Root + install.RecordPath); err != nil {
		t.Fatal(err)
	}
	out, errb, code := h.removeWith(e)
	if code != 0 || h.exists(dropInPath) {
		t.Errorf("code %d\n%s\n%s", code, out, errb)
	}
}

// remove, then remove --purge: the second run purges what the first
// kept, by what the first left in removed.json.
func TestRemoveThenPurge(t *testing.T) {
	h := newSetupHost(t)
	before := h.tree()
	h.installed(t)
	h.put(install.StateDir+"/observations.jsonl", "{}\n", 0o600)
	if out, errb, code := h.remove(); code != 0 || !h.exists(config.DefaultPath) {
		t.Fatalf("remove: code %d\n%s\n%s", code, out, errb)
	}
	out, errb, code := h.remove()
	if code != 0 || !strings.Contains(out, "remove --purge") {
		t.Errorf("remove again: code %d\n%s\n%s", code, out, errb)
	}
	if out, errb, code := h.remove("--purge"); code != 0 {
		t.Fatalf("purge: code %d\n%s\n%s", code, out, errb)
	}
	sameTree(t, before, h.tree())
}

// An invoked path that leads to another file than the running program
// (a later copy, or a PATH lookup that found another version) is not
// what the checks ran: the running program's path is used, and said.
func TestSetupInvokedPathOtherFile(t *testing.T) {
	h := newSetupHost(t)
	h.put("/opt/lb/labgrid-bouncer-2", "binary", 0o755)
	h.put("/usr/local/bin/lb", "another version", 0o755)
	e := h.env()
	e.Binary, e.Invoked = "/opt/lb/labgrid-bouncer-2", "/usr/local/bin/lb"
	out, errb, code := h.setupWith(e, coord)
	if code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	if !strings.Contains(h.read(dropInPath), "AuthorizedPrincipalsCommand /opt/lb/labgrid-bouncer-2 check") {
		t.Errorf("drop-in:\n%s", h.read(dropInPath))
	}
	if !strings.Contains(out, "using /opt/lb/labgrid-bouncer-2, the running program: /usr/local/bin/lb is another file") {
		t.Errorf("stdout:\n%s", out)
	}
}
