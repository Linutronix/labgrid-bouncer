// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package daemon

import (
	"sync"
	"testing"
)

// A check that cannot read its parent's start time (/proc mounted with
// hidepid) sends 0; the daemon reads it itself.
func TestStartNotSuppliedReadByDaemon(t *testing.T) {
	d, _, _ := newDaemon(t)
	setPlaces(d, board("board-01", "laptop/alice"))
	sock := startServe(t, d)
	if r := ask(t, sock, req([]string{"alice"}, 1000, 0)); !r.Allow {
		t.Fatalf("reply = %+v", r)
	}
	if l := d.Table.List(); len(l) != 1 || l[0].PID != 1000 || l[0].Start != 77 {
		t.Fatalf("table = %+v, want pid 1000 with start 77", l)
	}
}

func TestStartSuppliedMustStillMatch(t *testing.T) {
	d, _, _ := newDaemon(t)
	setPlaces(d, board("board-01", "laptop/alice"))
	sock := startServe(t, d)
	if r := ask(t, sock, req([]string{"alice"}, 1000, 76)); r.Allow {
		t.Fatalf("a wrong start time was admitted: %+v", r)
	}
	if len(d.Table.List()) != 0 {
		t.Fatal("recorded")
	}
}

// namedReplaced reports another start time for pid 1000 from its
// second read on: the named process was replaced while the request was
// checked.
type namedReplaced struct {
	*fakeProcs
	mu    sync.Mutex
	reads int
}

func (r *namedReplaced) Start(pid int) (uint64, bool) {
	s, ok := r.fakeProcs.Start(pid)
	if pid == 1000 {
		r.mu.Lock()
		r.reads++
		if r.reads > 1 {
			s++
		}
		r.mu.Unlock()
	}
	return s, ok
}

func TestNamedProcessReplacedDuringRequestDenied(t *testing.T) {
	d, fp, _ := newDaemon(t)
	d.Procs = &namedReplaced{fakeProcs: fp}
	setPlaces(d, board("board-01", "laptop/alice"))
	sock := startServe(t, d)
	if r := ask(t, sock, req([]string{"alice"}, 1000, 0)); r.Allow {
		t.Fatalf("admitted although the named process changed: %+v", r)
	}
	if len(d.Table.List()) != 0 {
		t.Fatal("recorded")
	}
}
