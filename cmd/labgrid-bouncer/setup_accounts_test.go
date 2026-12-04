// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"slices"
	"strings"
	"testing"
)

// A Match block can take an account that is not in accounts: every
// ordinary account with a login shell is gated as well.
func TestSetupMatchOverrideOnOrdinaryAccount(t *testing.T) {
	h := newSetupHost(t)
	h.put("/etc/passwd", "root:x:0:0:root:/root:/bin/sh\n"+
		"labgrid:x:1000:1000::/home/labgrid:/bin/sh\n"+
		"bob:x:1001:1001::/home/bob:/bin/sh\n"+
		"svc:x:1002:1002::/nonexistent:/usr/sbin/nologin\n", 0o644)
	h.match["bob"] = map[string]string{"authorizedprincipalsfile": "/etc/ssh/bob"}
	h.match["svc"] = map[string]string{"authorizedprincipalsfile": "/etc/ssh/svc"}
	out, errb, code := h.setup(coord)
	if code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	if !strings.Contains(out+errb, "NOT PROTECTED: account bob is decided by a Match block") {
		t.Errorf("bob not reported:\n%s\n%s", out, errb)
	}
	if strings.Contains(out+errb, "account svc") {
		t.Errorf("an account without a login shell was reported:\n%s\n%s", out, errb)
	}
}

// setup tests and verifies the configuration the running sshd uses:
// its -f file and -o options go with every sshd -t and -T.
func TestSetupUsesRunningSSHDOptions(t *testing.T) {
	h := newSetupHost(t)
	h.put("/proc/100/comm", "sshd\n", 0o644)
	h.put("/proc/100/stat", "100 (sshd) S 1 100 100 0 -1\n", 0o644)
	h.put("/proc/100/cmdline", "/usr/sbin/sshd\x00-D\x00-f\x00/etc/ssh/sshd_config\x00-o\x00LogLevel=VERBOSE\x00", 0o644)
	out, errb, code := h.setup(coord, "--accounts=labgrid")
	if code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	if !strings.Contains(out, "the running sshd (pid 100) was started with -f /etc/ssh/sshd_config -o LogLevel=VERBOSE") {
		t.Errorf("output:\n%s", out)
	}
	if len(h.masterRuns) == 0 {
		t.Fatal("sshd never run with the master's options")
	}
	for _, c := range h.calls {
		if strings.HasPrefix(c, "/usr/sbin/sshd") && !slices.Contains(h.masterRuns, "/usr/sbin/sshd -f /etc/ssh/sshd_config -o LogLevel=VERBOSE"+strings.TrimPrefix(c, "/usr/sbin/sshd")) {
			t.Errorf("sshd run without the master's options: %q", c)
		}
	}
}
