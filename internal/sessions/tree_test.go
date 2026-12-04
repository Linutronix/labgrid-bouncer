// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package sessions

import (
	"path/filepath"
	"reflect"
	"sync"
	"syscall"
	"testing"
	"time"
)

// stubbornProcs: processes in trap ignore SIGTERM; everything else
// exits on any signal.
type stubbornProcs struct {
	mu     sync.Mutex
	starts map[int]uint64
	trees  map[int][]int
	trap   map[int]bool
	sent   []string
}

func (f *stubbornProcs) Start(pid int) (uint64, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.starts[pid]
	return s, ok
}
func (f *stubbornProcs) Parent(int) (int, bool) { return 0, false }
func (f *stubbornProcs) UID(int) (int, bool)    { return 0, true }
func (f *stubbornProcs) Tree(pid int) []int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]int(nil), f.trees[pid]...)
}
func (f *stubbornProcs) Signal(pid int, sig syscall.Signal) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	name := "TERM"
	if sig == syscall.SIGKILL {
		name = "KILL"
	}
	f.sent = append(f.sent, name+":"+itoa(pid))
	if sig == syscall.SIGKILL || !f.trap[pid] {
		delete(f.starts, pid)
	}
	return nil
}

func (f *stubbornProcs) signals() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.sent...)
}

// Without a session scope, a descendant that ignores TERM gets KILL
// in later passes, as a scope's leftovers do.
func TestEndedTreeGetsKillRounds(t *testing.T) {
	tb := openT(t, filepath.Join(t.TempDir(), "s.json"), nil)
	tb.Add(sess(100, 1, "alice"))
	p := &stubbornProcs{
		starts: map[int]uint64{100: 1, 101: 2},
		trees:  map[int][]int{100: {100, 101}},
		trap:   map[int]bool{101: true},
	}
	now := time.Unix(1700000000, 0)
	r := Reaper{Table: tb, Procs: p, Now: func() time.Time { return now }}
	never := func(Session) bool { return false }
	r.Pass(never, false)
	if got := p.signals(); !reflect.DeepEqual(got, []string{"TERM:101", "TERM:100"}) {
		t.Fatalf("first pass sent %v", got)
	}
	now = now.Add(5 * time.Second)
	r.Pass(never, false)
	if got := p.signals(); len(got) != 2 {
		t.Fatalf("KILL before the step: %v", got)
	}
	now = now.Add(5 * time.Second)
	r.Pass(never, false)
	if got := p.signals(); !reflect.DeepEqual(got[2:], []string{"KILL:101"}) {
		t.Fatalf("after the step sent %v", got)
	}
	now = now.Add(time.Minute)
	r.Pass(never, false)
	if got := p.signals(); len(got) != 3 {
		t.Fatalf("signalled after the tree was gone: %v", got)
	}
}

// A pid reused by another process between rounds is never signalled.
func TestKillRoundSkipsReusedPID(t *testing.T) {
	tb := openT(t, filepath.Join(t.TempDir(), "s.json"), nil)
	tb.Add(sess(100, 1, "alice"))
	p := &stubbornProcs{
		starts: map[int]uint64{100: 1, 101: 2},
		trees:  map[int][]int{100: {100, 101}},
		trap:   map[int]bool{101: true},
	}
	now := time.Unix(1700000000, 0)
	r := Reaper{Table: tb, Procs: p, Now: func() time.Time { return now }}
	never := func(Session) bool { return false }
	r.Pass(never, false)
	p.mu.Lock()
	p.starts[101] = 99 // 101 exited and its pid was reused
	p.mu.Unlock()
	now = now.Add(time.Minute)
	r.Pass(never, false)
	if got := p.signals(); len(got) != 2 {
		t.Fatalf("a reused pid was signalled: %v", got)
	}
}
