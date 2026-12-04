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
	"github.com/Linutronix/labgrid-bouncer/internal/sshdconf"
)

func TestCheckSetupSaysSetupInProgress(t *testing.T) {
	c := newInstalled(t)
	c.mkdir("/run")
	unlock, err := install.Lock(sshdconf.Sys{Root: c.Root}, "remove")
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	// LockHolder names this test's pid, which the check takes for its
	// own run inside setup: a holder line from another pid is written.
	if err := os.WriteFile(c.Root+install.LockPath, []byte("labgrid-bouncer remove (pid 1)\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c.check()
	c.want(t, lvWarn, "labgrid-bouncer remove (pid 1) is in progress")
}

func TestCheckSetupNoLockNoFinding(t *testing.T) {
	c := newInstalled(t)
	c.check()
	for _, f := range c.findings() {
		if strings.Contains(f.text, "in progress") {
			t.Errorf("finding without a lock: %q", f.text)
		}
	}
}

func TestCheckSetupUnsafeConfigFile(t *testing.T) {
	c := newInstalled(t)
	c.owner[config.DefaultPath] = 1000
	_, code := c.check()
	if code != 1 {
		t.Errorf("code %d", code)
	}
	c.want(t, lvError, "configuration files: "+config.DefaultPath+" is owned by uid 1000")
	if b := c.block(t, "configuration files"); !strings.Contains(b, "chown root "+config.DefaultPath) {
		t.Errorf("fix: %s", b)
	}
}

func TestCheckSetupUnsafeUsersFile(t *testing.T) {
	c := newInstalled(t)
	c.put("/etc/labgrid-bouncer/users.toml", "", 0o666)
	c.addConfig(`users = "/etc/labgrid-bouncer/users.toml"`)
	c.check()
	c.want(t, lvError, "configuration files: /etc/labgrid-bouncer/users.toml is writable by group or others")
}

func TestCheckSetupStateDir(t *testing.T) {
	c := newInstalled(t)
	if err := os.Chmod(c.Root+install.StateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	c.check()
	c.want(t, lvWarn, "state directory: "+install.StateDir+" is readable by group or others")
	if err := os.Chmod(c.Root+install.StateDir, 0o777); err != nil {
		t.Fatal(err)
	}
	c.check()
	c.want(t, lvError, "state directory: "+install.StateDir+" is writable by group or others")
}

func TestCheckSetupMissingUsersFile(t *testing.T) {
	c := newInstalled(t)
	c.addConfig(`users = "/etc/labgrid-bouncer/users.toml"`)
	c.check()
	c.want(t, lvError, "configuration files: /etc/labgrid-bouncer/users.toml is missing")
}
