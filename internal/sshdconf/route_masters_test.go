// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package sshdconf

import (
	"strings"
	"testing"
)

// twoMasters is a host without systemd and without a usable pid file
// where a second sshd, started with its own configuration, listens
// beside the one started from sshd_config.
func twoMasters(t *testing.T, rescueConf string) *fakeHost {
	t.Helper()
	h := noSystemdHost(t)
	h.write(t, "/proc/net/tcp", tcpHeader+
		"   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 777 1 0 100 0 0 10 0\n"+
		"   1: 00000000:08AE 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 778 1 0 100 0 0 10 0\n")
	h.proc(t, 300, 1, "sshd", "777")
	h.cmdline(t, 300, "/usr/sbin/sshd", "-D")
	h.proc(t, 400, 1, "sshd", "778")
	h.cmdline(t, 400, "/usr/sbin/sshd", "-D", "-f", "/etc/ssh/rescue_config", "-p", "2222")
	h.write(t, "/etc/ssh/rescue_config", rescueConf)
	return h
}

// Only the master started from sshd_config reads the drop-in: it is
// the one to reload.
func TestRouteMasterThatReadsTheDropIn(t *testing.T) {
	h := twoMasters(t, "Port 2222\n")
	r := FindRoute(t.Context(), h.Sys)
	if r.Kind != RoutePID || r.PID != 300 {
		t.Fatalf("%+v", r)
	}
}

// Both masters read the drop-in: no single one can be chosen, and the
// route names both with their command lines and what each reads.
func TestRouteMastersBothReadTheDropIn(t *testing.T) {
	h := twoMasters(t, stdConf)
	r := FindRoute(t.Context(), h.Sys)
	if r.Kind != RouteNone || len(r.Masters) != 2 {
		t.Fatalf("%+v", r)
	}
	for i, pid := range []int{300, 400} {
		m := r.Masters[i]
		if m.PID != pid || !m.Known || !m.ReadsDropIn {
			t.Errorf("master %d: %+v", i, m)
		}
	}
	if !strings.Contains(strings.Join(r.Masters[1].Argv, " "), "rescue_config") {
		t.Errorf("command line: %+v", r.Masters[1])
	}
}

// The only master that reads the drop-in is not the one whose
// configuration setup tests: it cannot be chosen.
func TestRouteMasterReadingDropInWithOtherConfig(t *testing.T) {
	h := twoMasters(t, stdConf)
	h.write(t, "/etc/ssh/sshd_config", "Port 22\n")
	r := FindRoute(t.Context(), h.Sys)
	if r.Kind != RouteNone {
		t.Fatalf("%+v", r)
	}
	if r.Masters[0].ReadsDropIn || !r.Masters[1].ReadsDropIn {
		t.Errorf("%+v", r.Masters)
	}
}

// A master whose configuration cannot be read is unknown: nothing is
// chosen.
func TestRouteMasterUnreadableConfig(t *testing.T) {
	h := twoMasters(t, "")
	h.cmdline(t, 400, "/usr/sbin/sshd", "-D", "-f", "/etc/ssh/missing_config")
	r := FindRoute(t.Context(), h.Sys)
	if r.Kind != RouteNone || r.Masters[1].Known {
		t.Fatalf("%+v", r)
	}
}
