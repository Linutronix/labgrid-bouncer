// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Linutronix/labgrid-bouncer/internal/daemon"
)

const hiddenParent = "the caller's parent (pid 7) could not be read in /proc"

func unidentified(missing string) func(string) (daemon.StatusProbe, bool) {
	return func(n string) (daemon.StatusProbe, bool) {
		return daemon.StatusProbe{Nonce: n, Missing: missing}, true
	}
}

// setup's probe carries a nonce, and setup asks the daemon about that
// nonce.
func TestSetupProbeAsksByNonce(t *testing.T) {
	h := newSetupHost(t)
	if out, errb, code := h.setup(coord); code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	// setup's own probe, then check-setup's at the end: each with its
	// own nonce.
	if len(h.probeNonces) != 2 || len(h.probeNonces[0]) < 16 || h.probeNonces[0] == h.probeNonces[1] {
		t.Fatalf("asked %q", h.probeNonces)
	}
	for _, n := range h.probeNonces {
		if !strings.Contains(strings.Join(h.calls, "\n"), " check --probe --nonce "+n) {
			t.Errorf("no probe with nonce %s: %q", n, h.calls)
		}
	}
}

// A probe the daemon could not identify stops setup, which undoes
// everything and names what the daemon could not read and why.
func TestSetupProbeNotIdentifiedRollsBack(t *testing.T) {
	for _, c := range []struct {
		name   string
		result func(string) (daemon.StatusProbe, bool)
		want   []string
	}{
		{"parent hidden", unidentified(hiddenParent), []string{"could not identify", "pid 7", "hidepid", "gid=", "root"}},
		{"group", unidentified("the caller's primary group (gid 7) is not the socket group (gid 998)"), []string{"could not identify", "gid 7", "socket_group"}},
		{"no result", func(string) (daemon.StatusProbe, bool) { return daemon.StatusProbe{}, false }, []string{"no result for the probe"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newSetupHost(t)
			h.probeResult = c.result
			before := h.tree()
			out, errb, code := h.setup(coord)
			h.rolledBack(t, before, out, errb, code)
			for _, w := range c.want {
				if !strings.Contains(errb, w) {
					t.Errorf("stderr lacks %q:\n%s", w, errb)
				}
			}
		})
	}
}

// check-setup reports a probe the daemon could not identify as an
// error.
func TestCheckSetupProbeNotIdentified(t *testing.T) {
	c := newInstalled(t)
	c.probeResult = unidentified(hiddenParent)
	if _, code := c.check(); code == 0 {
		t.Errorf("exit 0:\n%s", c.console)
	}
	c.want(t, "error", "check as labgrid-bouncer: the daemon could not identify", "pid 7", "gid=")
	if !strings.Contains(strings.Join(c.calls, "\n"), "check --probe --nonce ") {
		t.Errorf("probe without a nonce: %q", c.calls)
	}
}

// Without the socket, check-setup does not ask about the probe.
func TestCheckSetupProbeNoSocketNotAsked(t *testing.T) {
	c := newInstalled(t)
	c.down = errors.New("connect: no such file or directory")
	c.probeNonces = nil
	c.check()
	if len(c.probeNonces) != 0 {
		t.Errorf("asked %q", c.probeNonces)
	}
}

// --nonce goes into the probe's request; a malformed nonce is a usage
// error.
func TestProbeSendsNonce(t *testing.T) {
	sock, seen := cannedDaemon(t, `{"allow":false,"reason":"caller is not the check started by the named process"}`)
	if _, errb, code := probeRun("--probe", "--config", socketCfg(t, sock), "--nonce", "0123abcd"); code != 0 {
		t.Fatalf("code %d: %s", code, errb)
	}
	var req daemon.Request
	if got := <-seen; json.Unmarshal([]byte(got), &req) != nil || !req.Probe || req.Nonce != "0123abcd" {
		t.Errorf("request %q", got)
	}
	for _, bad := range []string{"", "x y", strings.Repeat("a", 65)} {
		if _, _, code := probeRun("--probe", "--no-socket", "--config", socketCfg(t, sock), "--nonce", bad); code != 2 {
			t.Errorf("nonce %q: code %d", bad, code)
		}
	}
}
