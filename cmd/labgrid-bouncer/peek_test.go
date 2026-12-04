// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"strings"
	"testing"
	"time"
)

// A configuration that does not load and also misspells the previous
// file's key: the previous rule is unknown, so observe mode prints
// nothing rather than sshd's default (the login name).
func TestObserveBrokenConfigWithMisspeltPreviousKey(t *testing.T) {
	typ, blob := testCert(t, "alice")
	cfg := writeCfg(t, `mode = "observe"
coordinator = "127.0.0.1:1"
accounts = "labgrid"
previos_principal_file = "/etc/ssh/auth_principals/%u"
`)
	out, errs := runWithin(t, 2*time.Second, "check", "principals", "alice", typ, blob, "1000", "--config", cfg)
	if out != "" || !strings.Contains(errs, "previous rule unknown") {
		t.Fatalf("stdout %q stderr %q", out, errs)
	}
}
