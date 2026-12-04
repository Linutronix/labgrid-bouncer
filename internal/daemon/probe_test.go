// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package daemon

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func probeReq(probe bool) string {
	b, _ := json.Marshal(Request{Probe: probe})
	return string(b) + "\n"
}

// A probe whose parent is a root process running the daemon's own
// executable is refused like any caller, but logged at info as what
// it is.
func TestProbeFromSetupRefusedAtInfo(t *testing.T) {
	d, fp, _ := newDaemon(t)
	lb := logTo(d)
	fp.parents[testPeerPID] = 1001
	d.RootNamedSelf = func(pid int) bool { return pid == 1001 }
	sock := startServe(t, d)
	denyNotCheck(t, d, ask(t, sock, probeReq(true)))
	log := lb.String()
	if strings.Contains(log, "level=WARN") {
		t.Errorf("probe logged a warning:\n%s", log)
	}
	if !strings.Contains(log, "level=INFO") || !strings.Contains(log, "probe from setup or check-setup") {
		t.Errorf("probe not logged at info as a probe:\n%s", log)
	}
}

// Whatever a request claims, the warning stays unless the daemon can
// verify that the caller's parent is setup or check-setup.
func TestProbeClaimNotVerifiedWarns(t *testing.T) {
	for _, c := range []struct {
		name   string
		parent int
		uid    int
		own    bool
		probe  bool
	}{
		{"no probe claim", 1001, 0, true, false},
		{"parent not root", 1001, 1500, true, true},
		{"parent runs another program", 1001, 0, false, true},
		{"parent is the daemon", os.Getpid(), 0, true, true},
		{"parent unknown", 1002, -1, true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			d, fp, _ := newDaemon(t)
			lb := logTo(d)
			fp.parents[testPeerPID] = c.parent
			if c.uid >= 0 {
				fp.uids[c.parent] = c.uid
			} else {
				delete(fp.uids, c.parent)
			}
			fp.starts[c.parent] = 9
			d.RootNamedSelf = func(int) bool { return c.own }
			sock := startServe(t, d)
			denyNotCheck(t, d, ask(t, sock, probeReq(c.probe)))
			if log := lb.String(); !strings.Contains(log, `level=WARN msg="socket caller refused"`) || strings.Contains(log, "probe from") {
				t.Errorf("want the caller warning only:\n%s", log)
			}
		})
	}
}
