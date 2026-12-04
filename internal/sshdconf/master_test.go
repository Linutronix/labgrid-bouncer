// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package sshdconf

import (
	"strings"
	"testing"
)

// cmdline sets the process's command line as /proc shows it: NUL
// separated, or one string for a title set by setproctitle.
func (h *fakeHost) cmdline(t *testing.T, pid int, argv ...string) {
	t.Helper()
	h.write(t, "/proc/"+itoa(pid)+"/cmdline", strings.Join(argv, "\x00")+"\x00")
}

// Before OpenSSH 9.8 each session's privileged process is also called
// sshd; after a restart of the master it is a child of pid 1. Only
// listeners are masters.
func TestMastersOnlyListeners(t *testing.T) {
	h := noSystemdHost(t)
	h.listen(t, "777")
	h.proc(t, 300, 1, "sshd", "777")
	h.cmdline(t, 300, "sshd: /usr/sbin/sshd -D -f /etc/ssh/lab_config [listener] 0 of 10-100 startups")
	h.proc(t, 200, 1, "sshd", "555")
	h.cmdline(t, 200, "sshd: alice [priv]")
	h.proc(t, 201, 200, "sshd", "556")
	h.cmdline(t, 201, "sshd: alice@pts/0")
	ms := Masters(h.Sys)
	if len(ms) != 1 || ms[0].PID != 300 {
		t.Fatalf("%+v", ms)
	}
	if got := strings.Join(ms[0].Argv, " "); got != "/usr/sbin/sshd -D -f /etc/ssh/lab_config" {
		t.Errorf("argv %q", got)
	}
}

// Without a readable socket table the title decides: session titles
// are not masters.
func TestMastersByTitle(t *testing.T) {
	h := noSystemdHost(t)
	h.proc(t, 300, 1, "sshd")
	h.cmdline(t, 300, "/usr/sbin/sshd", "-D", "-o", "PasswordAuthentication=yes")
	h.proc(t, 200, 1, "sshd")
	h.cmdline(t, 200, "sshd: alice [priv]")
	h.proc(t, 210, 1, "sshd")
	h.cmdline(t, 210, "/usr/sbin/sshd", "-i")
	h.proc(t, 220, 1, "sshd-session")
	h.cmdline(t, 220, "sshd-session: bob [priv]")
	ms := Masters(h.Sys)
	if len(ms) != 1 || ms[0].PID != 300 || strings.Join(ms[0].Argv, " ") != "/usr/sbin/sshd -D -o PasswordAuthentication=yes" {
		t.Fatalf("%+v", ms)
	}
}

func TestWithCmdline(t *testing.T) {
	h := newHost(t, stdConf)
	s, extra := h.Sys.WithCmdline([]string{"/usr/sbin/sshd", "-D", "-e", "-f", "/etc/ssh/lab_config",
		"-oPasswordAuthentication=yes", "-o", "Port=2222", "-p", "2200", "-4", "-x", "stray"})
	if s.Config != "/etc/ssh/lab_config" {
		t.Errorf("Config %q", s.Config)
	}
	if got := strings.Join(s.Args, " "); got != "-o PasswordAuthentication=yes -o Port=2222 -p 2200 -4" {
		t.Errorf("Args %q", got)
	}
	if got := strings.Join(extra, " "); got != "-x stray" {
		t.Errorf("extra %q", got)
	}
	h.Sys = s
	h.write(t, "/etc/ssh/lab_config", "Port 22\n")
	if _, err := Effective(t.Context(), h.Sys, ""); err != nil {
		t.Fatal(err)
	}
	if err := Test(t.Context(), h.Sys); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		sshdBin + " -f /etc/ssh/lab_config -o PasswordAuthentication=yes -o Port=2222 -p 2200 -4 -T",
		sshdBin + " -f /etc/ssh/lab_config -o PasswordAuthentication=yes -o Port=2222 -p 2200 -4 -t",
	} {
		if h.ran(want) != 1 {
			t.Errorf("not run: %q\n%q", want, h.calls)
		}
	}
	f, err := ReadFiles(h.Sys)
	if err != nil || len(f.Read) != 1 || f.Read[0] != "/etc/ssh/lab_config" {
		t.Errorf("%v %v", f.Read, err)
	}
}
