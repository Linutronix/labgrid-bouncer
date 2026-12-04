// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"os"
	"strings"
	"testing"

	"github.com/Linutronix/labgrid-bouncer/internal/sshdconf"
)

func stateRoot(t *testing.T) sshdconf.Sys {
	t.Helper()
	s := sshdconf.Sys{Root: t.TempDir()}
	if err := os.MkdirAll(s.Root+"/var/lib", 0o755); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestStateDirSafe(t *testing.T) {
	s := stateRoot(t)
	if err := StateDirSafe(s); err != nil {
		t.Fatalf("missing directory: %v", err)
	}
	if err := (Record{Status: "pending"}).Save(s); err != nil {
		t.Fatal(err)
	}
	if err := StateDirSafe(s); err != nil {
		t.Fatalf("as Save makes it: %v", err)
	}
	if err := os.Chmod(s.Root+StateDir, 0o777); err != nil {
		t.Fatal(err)
	}
	err := StateDirSafe(s)
	if err == nil || !strings.Contains(err.Error(), StateDir) || !strings.Contains(err.Error(), "0777") {
		t.Fatalf("writable directory: %v", err)
	}
	// Nothing root does in it may then go ahead.
	if _, _, err := LoadRecord(s); err == nil {
		t.Error("LoadRecord trusted it")
	}
	if err := (Record{}).Save(s); err == nil {
		t.Error("Save wrote into it")
	}
	for name, f := range map[string]func(sshdconf.Sys) error{
		"DeleteRecord": DeleteRecord, "RemoveStateDir": RemoveStateDir, "RemoveStateFiles": RemoveStateFiles,
	} {
		if err := f(s); err == nil {
			t.Errorf("%s went ahead", name)
		}
	}
	if _, err := os.Stat(s.Root + RecordPath); err != nil {
		t.Errorf("record gone: %v", err)
	}
}

func TestStateDirSymlinkRefused(t *testing.T) {
	s := stateRoot(t)
	other := s.Root + "/elsewhere"
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, s.Root+StateDir); err != nil {
		t.Fatal(err)
	}
	if err := StateDirSafe(s); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("%v", err)
	}
}

// The record itself is never read through a link.
func TestLoadRecordRefusesSymlink(t *testing.T) {
	s := stateRoot(t)
	if err := (Record{Status: "pending"}).Save(s); err != nil {
		t.Fatal(err)
	}
	target := s.Root + "/secret"
	if err := os.WriteFile(target, []byte(`{"Status":"complete"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(s.Root + RecordPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, s.Root+RecordPath); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadRecord(s); err == nil {
		t.Fatal("record read through a link")
	}
}

// The directories above the state directory follow the configuration
// rule: whoever can write one can replace the state directory.
func TestStateDirParentsChecked(t *testing.T) {
	s := stateRoot(t)
	if err := (Record{Status: "pending"}).Save(s); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(s.Root+"/var/lib", 0o777); err != nil {
		t.Fatal(err)
	}
	err := StateDirSafe(s)
	if err == nil || !strings.Contains(err.Error(), "/var/lib is writable by group or others") || strings.Contains(err.Error(), s.Root) {
		t.Fatalf("writable parent: %v", err)
	}
	if strings.Contains(err.Error(), "chmod go-w /var/lib") {
		t.Errorf("suggests changing a system directory: %v", err)
	}
	if err := os.Chmod(s.Root+"/var/lib", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := StateDirSafe(s); err != nil {
		t.Fatalf("as before: %v", err)
	}
}
