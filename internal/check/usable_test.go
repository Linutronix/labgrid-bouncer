// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package check

import (
	"os"
	"strings"
	"testing"
)

func TestPreviousFileUsable(t *testing.T) {
	e, base, _ := fileEnv(t, nil)
	p := base + "/principals/alice"
	mkfile(t, p, "alice\n")
	if err := PreviousFileUsable(p, "alice", e); err != nil {
		t.Fatalf("0644: %v", err)
	}
	if err := os.Chmod(p, 0o604); err != nil {
		t.Fatal(err)
	}
	if err := PreviousFileUsable(p, "alice", e); err == nil {
		t.Error("0604 accepted for a non-member")
	}
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	e.ACL = func(q string) (bool, error) { return q == p, nil }
	if err := PreviousFileUsable(p, "alice", e); err == nil || !strings.Contains(err.Error(), "ACL") {
		t.Errorf("ACL: %v", err)
	}
	e.ACL = func(string) (bool, error) { return false, nil }
	e.UID = -1
	if err := PreviousFileUsable(p, "alice", e); err == nil {
		t.Error("unknown account accepted")
	}
}
