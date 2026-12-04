// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package statefile

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// hookSync replaces the directory sync for one test; calls receive the
// directory once the sync may proceed.
func hookSync(t *testing.T, gate <-chan struct{}) <-chan string {
	t.Helper()
	calls := make(chan string, 16)
	old := syncDir
	syncDir = func(dir string) error {
		if gate != nil {
			<-gate
		}
		calls <- dir
		return nil
	}
	t.Cleanup(func() { syncDir = old })
	return calls
}

// The directory is synced after the rename, so that the rename itself
// survives a power loss, and the write does not wait for it: callers
// waiting for a record must not wait for the disk's journal.
func TestReplacerSyncsDirectoryAfterRename(t *testing.T) {
	gate := make(chan struct{})
	calls := hookSync(t, gate)
	dir := t.TempDir()
	path := filepath.Join(dir, "s.json")
	w := Replacer(".s-*.tmp", nil)
	done := make(chan error, 1)
	go func() { done <- w(path, []byte("one")) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the write waited for the directory sync")
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "one" {
		t.Fatalf("file = %q, %v", b, err)
	}
	close(gate)
	select {
	case got := <-calls:
		if got != dir {
			t.Fatalf("synced %q, want %q", got, dir)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("directory never synced")
	}
}

// Renames while a sync runs are covered by one more sync, not one each.
func TestDirSyncCoalesces(t *testing.T) {
	gate := make(chan struct{})
	calls := hookSync(t, gate)
	s := &DirSyncer{}
	dir := t.TempDir()
	for i := 0; i < 10; i++ {
		s.Request(dir)
	}
	close(gate)
	n := 0
	deadline := time.After(time.Second)
	for waiting := true; waiting; {
		select {
		case <-calls:
			n++
		case <-deadline:
			waiting = false
		}
	}
	if n < 1 || n > 2 {
		t.Fatalf("%d syncs for 10 requests", n)
	}
}
