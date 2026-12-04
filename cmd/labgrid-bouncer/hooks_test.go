// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// atInit is every package-level test hook as the program starts,
// taken during package initialisation, before any test replaces one.
var atInit = struct {
	passwdPath, groupPath, syslogPath string
	callerUID                         int
	checkStat, now, geteuid           bool // non-nil
	lookLoginctl                      bool
}{
	passwdPath: passwdPath, groupPath: groupPath, syslogPath: syslogPath,
	callerUID: callerUID,
	checkStat: checkStat != nil, now: now != nil, geteuid: geteuid != nil,
	lookLoginctl: lookLoginctl != nil,
}

func TestHooksHaveProductionDefaults(t *testing.T) {
	h := atInit
	for name, v := range map[string]string{"passwdPath": h.passwdPath, "groupPath": h.groupPath, "syslogPath": h.syslogPath} {
		if v == "" {
			t.Errorf("%s is empty", name)
		}
	}
	for name, ok := range map[string]bool{"checkStat": h.checkStat, "now": h.now, "geteuid": h.geteuid, "lookLoginctl": h.lookLoginctl} {
		if !ok {
			t.Errorf("%s is nil outside tests", name)
		}
	}
	if h.callerUID != 0 {
		t.Errorf("callerUID = %d, want 0 (sshd's per-connection process is root's)", h.callerUID)
	}
}

func TestDefaultCheckStat(t *testing.T) {
	if checkStat == nil {
		t.Fatal("checkStat is nil")
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "f")
	if err := os.WriteFile(p, []byte("x"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(p, p+".link"); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	st := fi.Sys().(*syscall.Stat_t)
	// Links are followed, as sshd follows them.
	uid, gid, mode, err := checkStat(p + ".link")
	if err != nil || uid != st.Uid || gid != st.Gid || mode != fi.Mode() {
		t.Fatalf("checkStat = %d, %d, %v, %v; os.Stat: %d, %d, %v", uid, gid, mode, err, st.Uid, st.Gid, fi.Mode())
	}
	if _, _, _, err := checkStat(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("no error for a missing file")
	}
}
