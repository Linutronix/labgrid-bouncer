// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package sessions

import (
	"encoding/json"
	"log/slog"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// gateWriter blocks every write until released and keeps what it was
// given, in order.
type gateWriter struct {
	mu     sync.Mutex
	gate   chan struct{}
	writes [][]byte
}

func (g *gateWriter) write(_ string, data []byte) error {
	<-g.gate
	g.mu.Lock()
	defer g.mu.Unlock()
	g.writes = append(g.writes, data)
	return nil
}

func (g *gateWriter) all() [][]byte {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([][]byte(nil), g.writes...)
}

func TestAddDoesNotWaitForTheWrite(t *testing.T) {
	g := &gateWriter{gate: make(chan struct{})}
	tb := NewTable(filepath.Join(t.TempDir(), "s.json"), nil, g.write)
	done := make(chan struct{})
	go func() {
		tb.Add(sess(100, 1, "alice"))
		tb.Add(sess(200, 2, "bob"))
		tb.Remove(200)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Add waited for a stalled write")
	}
	if tb.Flush(50 * time.Millisecond) {
		t.Fatal("Flush reported success while the write is stalled")
	}
	close(g.gate)
	if !tb.Flush(2 * time.Second) {
		t.Fatal("Flush timed out after the write was released")
	}
	ws := g.all()
	var last tableFile
	if err := json.Unmarshal(ws[len(ws)-1], &last); err != nil {
		t.Fatal(err)
	}
	if len(last.Sessions) != 1 || last.Sessions[0].PID != 100 {
		t.Fatalf("last write = %+v, want only pid 100", last.Sessions)
	}
}

func TestWritesNeverGoBackwards(t *testing.T) {
	g := &gateWriter{gate: make(chan struct{})}
	close(g.gate)
	tb := NewTable(filepath.Join(t.TempDir(), "s.json"), nil, g.write)
	for i := 0; i < 200; i++ {
		tb.Add(sess(100+i, uint64(i+1), "alice"))
	}
	if !tb.Flush(5 * time.Second) {
		t.Fatal("flush timed out")
	}
	prev := -1
	for _, w := range g.all() {
		var f tableFile
		if err := json.Unmarshal(w, &f); err != nil {
			t.Fatal(err)
		}
		if len(f.Sessions) < prev {
			t.Fatalf("a write with %d records followed one with %d", len(f.Sessions), prev)
		}
		prev = len(f.Sessions)
	}
	if prev != 200 {
		t.Fatalf("last write has %d records, want 200", prev)
	}
}

var testTables sync.Map // *testing.T -> *[]*Table

// openT is Open for tests: tables the test opened before are flushed
// first, so a reopen reads what they wrote, and every table is flushed
// before the test's directories are removed.
func openT(t *testing.T, path string, log *slog.Logger) *Table {
	t.Helper()
	v, _ := testTables.LoadOrStore(t, &[]*Table{})
	list := v.(*[]*Table)
	for _, tb := range *list {
		if !tb.Flush(5 * time.Second) {
			t.Fatal("table flush timed out")
		}
	}
	tb := Open(path, log)
	*list = append(*list, tb)
	t.Cleanup(func() {
		tb.Flush(5 * time.Second)
		testTables.Delete(t)
	})
	return tb
}
