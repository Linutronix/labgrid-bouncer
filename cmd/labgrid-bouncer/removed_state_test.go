// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"strings"
	"testing"

	"github.com/Linutronix/labgrid-bouncer/internal/config"
	"github.com/Linutronix/labgrid-bouncer/internal/install"
	"github.com/Linutronix/labgrid-bouncer/internal/observe"
	"github.com/Linutronix/labgrid-bouncer/internal/sshdconf"
)

const editedConfig = "# edited by the administrator\n"

// installedWithJournal is a complete setup whose daemon has written
// its journal, so that a plain remove keeps the state directory.
func installedWithJournal(t *testing.T, h *fakeSetup) {
	t.Helper()
	h.installed(t)
	h.put(install.StateDir+"/"+observe.FileName, "{}\n", 0o600)
}

// setupRemoveEdit installs, removes without --purge and edits the
// configuration the first setup wrote.
func setupRemoveEdit(t *testing.T, h *fakeSetup) {
	t.Helper()
	installedWithJournal(t, h)
	if out, errb, code := h.remove(); code != 0 {
		t.Fatalf("remove: code %d\n%s\n%s", code, out, errb)
	}
	h.put(config.DefaultPath, editedConfig+h.read(config.DefaultPath), 0o644)
}

func keptEdited(t *testing.T, h *fakeSetup) {
	t.Helper()
	if !h.exists(config.DefaultPath) || !strings.HasPrefix(h.read(config.DefaultPath), editedConfig) {
		t.Errorf("the configuration the latest setup kept was deleted")
	}
}

// setup, remove, edit, setup (keeps the file), remove, remove --purge:
// the purge acts on what the latest setup wrote.
func TestRemovedStateFollowsLatestSetup(t *testing.T) {
	h := newSetupHost(t)
	setupRemoveEdit(t, h)
	h.installed(t)
	if h.record().WroteConfig {
		t.Fatal("second setup claims to have written the configuration")
	}
	out, errb, code := h.remove()
	if code != 0 || !strings.Contains(out, "setup did not write it") {
		t.Fatalf("remove: code %d\n%s\n%s", code, out, errb)
	}
	out, errb, code = h.remove("--purge")
	if code != 0 {
		t.Fatalf("purge: code %d\n%s\n%s", code, out, errb)
	}
	keptEdited(t, h)
	if strings.Contains(out, "delete "+config.DefaultPath) {
		t.Errorf("purge planned to delete the configuration:\n%s", out)
	}
}

// setup, remove, edit, setup, remove --purge directly.
func TestRemovedStatePurgeAfterSecondSetup(t *testing.T) {
	h := newSetupHost(t)
	setupRemoveEdit(t, h)
	h.installed(t)
	if out, errb, code := h.remove("--purge"); code != 0 {
		t.Fatalf("purge: code %d\n%s\n%s", code, out, errb)
	}
	keptEdited(t, h)
	if h.exists(install.RemovedPath) {
		t.Error("removed.json left after --purge")
	}
}

// A setup that stops in its checks changes nothing, so the earlier
// remove's state still holds and a purge still deletes what the first
// setup wrote.
func TestRemovedStateSurvivesRefusedSetup(t *testing.T) {
	h := newSetupHost(t)
	installedWithJournal(t, h)
	if out, errb, code := h.remove(); code != 0 {
		t.Fatalf("remove: code %d\n%s\n%s", code, out, errb)
	}
	// The kept file is in observe mode: --enforce does not fit it.
	h.calls, h.withIn = nil, nil
	h.refused(t, coord, "--enforce")
	if !h.exists(install.RemovedPath) {
		t.Fatal("a refused setup deleted removed.json")
	}
	if out, errb, code := h.remove("--purge"); code != 0 || h.exists(config.DefaultPath) {
		t.Errorf("purge: code %d\n%s\n%s", code, out, errb)
	}
}

// A setup that fails and undoes every change leaves the host, the
// removed state included, as it found it.
func TestRemovedStateRestoredBySetupUndo(t *testing.T) {
	h := newSetupHost(t)
	installedWithJournal(t, h)
	if out, errb, code := h.remove(); code != 0 {
		t.Fatalf("remove: code %d\n%s\n%s", code, out, errb)
	}
	before := h.tree()
	out, errb, code := h.setupWith(h.failing("systemctl enable --now labgrid-bouncer.service"), coord)
	h.rolledBack(t, before, out, errb, code)
}

// A plain remove with nothing of setup's kept still records that, so
// that no older state is left to act on.
func TestRemovedStateRewrittenEveryRemove(t *testing.T) {
	h := newSetupHost(t)
	setupRemoveEdit(t, h)
	h.installed(t)
	if out, errb, code := h.remove(); code != 0 {
		t.Fatalf("remove: code %d\n%s\n%s", code, out, errb)
	}
	rm, found, err := install.LoadRemoved(sshdconf.Sys{Root: h.Root})
	if err != nil || !found {
		t.Fatalf("removed.json: found %v err %v", found, err)
	}
	if rm.WroteConfig || rm.CreatedConfigDir || rm.CreatedStateDir {
		t.Errorf("removed.json describes an older setup: %+v", rm)
	}
}
