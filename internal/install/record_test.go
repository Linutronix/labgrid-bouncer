// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"os"
	"testing"

	"github.com/Linutronix/labgrid-bouncer/internal/sshdconf"
)

func rootSys(t *testing.T) sshdconf.Sys {
	t.Helper()
	return sshdconf.Sys{Root: t.TempDir()}
}

func TestRecordRoundTrip(t *testing.T) {
	s := rootSys(t)
	in := Record{
		Version: "1", Status: "pending", Binary: "/usr/local/bin/labgrid-bouncer",
		CreatedUser: true, WroteUnit: true, DropIn: true, SSHDUnit: "ssh.service",
		Block:    sshdconf.Block{Binary: "/usr/local/bin/labgrid-bouncer", User: "labgrid-bouncer"},
		Previous: sshdconf.Previous{PrincipalsFile: "/etc/ssh/auth_principals/%u"},
	}
	if err := in.Save(s); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(s.Root + RecordPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v", fi.Mode().Perm())
	}
	got, found, err := LoadRecord(s)
	if err != nil || !found {
		t.Fatalf("found %v err %v", found, err)
	}
	if got != in {
		t.Errorf("got %+v, want %+v", got, in)
	}
	in.Status = "complete"
	if err := in.Save(s); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := LoadRecord(s); got.Status != "complete" {
		t.Errorf("status = %q", got.Status)
	}
	if err := DeleteRecord(s); err != nil {
		t.Fatal(err)
	}
	if _, found, _ := LoadRecord(s); found {
		t.Error("record still there")
	}
	if err := DeleteRecord(s); err != nil {
		t.Errorf("second delete: %v", err)
	}
}

func TestRecordMissing(t *testing.T) {
	_, found, err := LoadRecord(rootSys(t))
	if found || err != nil {
		t.Errorf("found %v err %v", found, err)
	}
}

func TestRecordCorrupt(t *testing.T) {
	s := rootSys(t)
	if err := (Record{Status: "pending"}).Save(s); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.Root+RecordPath, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, found, err := LoadRecord(s); err == nil || found {
		t.Errorf("found %v err %v", found, err)
	}
}
