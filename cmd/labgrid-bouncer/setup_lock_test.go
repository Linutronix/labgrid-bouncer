// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Linutronix/labgrid-bouncer/internal/install"
)

// heldBy makes the env's lock refuse as a run holding it would.
func heldBy(e setupEnv, holder string) setupEnv {
	e.Lock = func(string) (func(), error) {
		return nil, errors.New(holder + " is running")
	}
	return e
}

func TestSetupStopsWhileLocked(t *testing.T) {
	h := newSetupHost(t)
	before := h.tree()
	out, errb, code := h.setupWith(heldBy(h.env(), "labgrid-bouncer remove (pid 4242)"), coord)
	if code != 1 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	if !strings.Contains(errb, "remove (pid 4242)") {
		t.Errorf("message does not name the holder: %q", errb)
	}
	sameTree(t, before, h.tree())
	if len(h.calls) != 0 {
		t.Errorf("ran %q", h.calls)
	}
}

func TestRemoveStopsWhileLocked(t *testing.T) {
	h := newSetupHost(t)
	h.installed(t)
	before := h.tree()
	out, errb, code := h.removeWith(heldBy(h.env(), "labgrid-bouncer setup (pid 4242)"))
	if code != 1 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	if !strings.Contains(errb, "setup (pid 4242)") {
		t.Errorf("message does not name the holder: %q", errb)
	}
	sameTree(t, before, h.tree())
	if len(h.calls) != 0 {
		t.Errorf("ran %q", h.calls)
	}
}

func TestSetupHoldsLockToTheEnd(t *testing.T) {
	h := newSetupHost(t)
	e := h.env()
	held, released := false, false
	e.Lock = func(what string) (func(), error) {
		if what != "setup" {
			t.Errorf("lock for %q", what)
		}
		held = true
		return func() { released = true }, nil
	}
	if out, errb, code := h.setupWith(e, coord); code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	if !held || !released {
		t.Errorf("held %v released %v", held, released)
	}
}

// A command user deleted while setup runs (by anything the lock does
// not cover) must stop setup before sshd loads a drop-in naming it.
func TestSetupUserGoneBeforeReloadRollsBack(t *testing.T) {
	h := newSetupHost(t)
	e := h.env()
	run := e.Sys.Run
	e.Sys.Run = func(ctx context.Context, name string, arg ...string) ([]byte, error) {
		out, err := run(ctx, name, arg...)
		if name == "/usr/sbin/sshd" && len(arg) == 1 && arg[0] == "-t" && h.exists(dropInPath) {
			h.editLines("/etc/passwd", func(s string) string { return strings.Replace(s, svcLine, "", 1) })
		}
		return out, err
	}
	out, errb, code := h.setupWith(e, coord)
	if code != 1 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	if strings.Contains(out, "set up in") {
		t.Errorf("reported success:\n%s", out)
	}
	if !strings.Contains(errb, install.ServiceUser) || !strings.Contains(errb, "does not exist") {
		t.Errorf("message %q", errb)
	}
	if h.exists(dropInPath) {
		t.Error("drop-in left in place")
	}
	if h.index("systemctl reload ssh.service", true) >= 0 {
		t.Errorf("sshd reloaded with the drop-in: %q", h.calls)
	}
}

// hanging makes the given systemctl call wait until its context ends,
// as a hung service manager would.
func hanging(h *fakeSetup, line string) setupEnv {
	e := h.env()
	run := e.Sys.Run
	e.Sys.Run = func(ctx context.Context, name string, arg ...string) ([]byte, error) {
		if strings.Join(append([]string{name}, arg...), " ") == line {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return run(ctx, name, arg...)
	}
	return e
}

func shortSystemctlTimeout(t *testing.T) {
	old := systemctlTimeout
	systemctlTimeout = 20 * time.Millisecond
	t.Cleanup(func() { systemctlTimeout = old })
}

// A hung systemctl cannot hold setup, and so the lock, for ever: the
// step fails after the timeout and setup undoes its changes.
func TestSetupSystemctlTimeout(t *testing.T) {
	shortSystemctlTimeout(t)
	h := newSetupHost(t)
	before := h.tree()
	out, errb, code := h.setupWith(hanging(h, "systemctl enable --now labgrid-bouncer.service"), coord)
	h.rolledBack(t, before, out, errb, code)
	if !strings.Contains(errb, "did not finish within") {
		t.Errorf("stderr:\n%s", errb)
	}
}

func TestRemoveSystemctlTimeout(t *testing.T) {
	shortSystemctlTimeout(t)
	h := newSetupHost(t)
	h.installed(t)
	out, errb, code := h.removeWith(hanging(h, "systemctl disable --now labgrid-bouncer.service"))
	if code != 1 || !strings.Contains(errb, "did not finish within") || !h.exists(install.RecordPath) {
		t.Errorf("code %d\n%s\n%s", code, out, errb)
	}
}
