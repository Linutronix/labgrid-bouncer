// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"strings"
	"testing"

	"github.com/Linutronix/labgrid-bouncer/internal/config"
	"github.com/Linutronix/labgrid-bouncer/internal/install"
)

const safeConfig = "mode = \"observe\"\ncoordinator = \"coordinator.example:20408\"\nsocket_group = \"labgrid-bouncer\"\naccounts = []\n"

// An existing configuration someone other than root can change stops
// setup before any change, naming the file, owner, mode and the fix.
func TestSetupUnsafeConfigStops(t *testing.T) {
	for _, tc := range []struct {
		name  string
		prep  func(h *fakeSetup)
		parts []string
	}{
		{"group-writable file", func(h *fakeSetup) {
			h.put(config.DefaultPath, safeConfig, 0o664)
		}, []string{config.DefaultPath, "mode 0664", "chmod go-w " + config.DefaultPath}},
		{"foreign owner", func(h *fakeSetup) {
			h.put(config.DefaultPath, safeConfig, 0o644)
			h.owner[config.DefaultPath] = 1000
		}, []string{config.DefaultPath, "uid 1000", "chown root " + config.DefaultPath}},
		{"writable directory, no file", func(h *fakeSetup) {
			h.mkdir(install.ConfigDir)
			h.owner[install.ConfigDir] = 1000
		}, []string{install.ConfigDir, "uid 1000", "chown root " + install.ConfigDir}},
		{"users file", func(h *fakeSetup) {
			h.put(config.DefaultPath, safeConfig+"users = \"/etc/labgrid-bouncer/users.toml\"\n", 0o644)
			h.put("/etc/labgrid-bouncer/users.toml", "", 0o666)
		}, []string{"/etc/labgrid-bouncer/users.toml", "mode 0666", "chmod go-w /etc/labgrid-bouncer/users.toml"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newSetupHost(t)
			tc.prep(h)
			msg := h.refused(t, coord)
			for _, p := range append(tc.parts, "nothing was changed") {
				if !strings.Contains(msg, p) {
					t.Errorf("message lacks %q:\n%s", p, msg)
				}
			}
			if strings.Contains(msg, h.Root) {
				t.Errorf("message names the test root:\n%s", msg)
			}
		})
	}
}

// A state directory someone else can change stops setup and remove
// before they read or delete anything in it.
func TestStateDirUnsafeStops(t *testing.T) {
	h := newSetupHost(t)
	h.installed(t)
	if err := os.Chmod(h.Root+install.StateDir, 0o777); err != nil {
		t.Fatal(err)
	}
	before := h.tree()
	_, errb, code := h.remove("--purge")
	if code != 1 || !strings.Contains(errb, install.StateDir+" is writable by group or others") || !strings.Contains(errb, "nothing was changed") {
		t.Errorf("remove: code %d\n%s", code, errb)
	}
	sameTree(t, before, h.tree())
	msg := h.refused(t, coord)
	if !strings.Contains(msg, "chmod 0700 "+install.StateDir) {
		t.Errorf("setup:\n%s", msg)
	}
}
