// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package statefile

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

// WaitFor names why a change is not written: the write's own error, or
// that the time ran out.
func TestWaitForNamesTheCause(t *testing.T) {
	var mu sync.Mutex
	var log lockedBuffer
	state := "one"
	f := &flaky{fail: true}
	w := newTestWriter(f, &state, &mu, &log)
	w.retryMin, w.retryMax = time.Hour, time.Hour
	gen := w.Changed()
	err := w.WaitFor(gen, time.Second)
	if err == nil || !strings.Contains(err.Error(), "no space left on device") {
		t.Fatalf("failed write: err = %v", err)
	}
	if errors.Is(err, ErrNotYet) {
		t.Fatalf("a failed write reported as slow: %v", err)
	}

	gate := make(chan struct{})
	slow := New("/state.json", func() ([]byte, error) { return nil, nil },
		func(string, []byte) error { <-gate; return nil }, nil)
	defer close(gate)
	if err := slow.WaitFor(slow.Changed(), 20*time.Millisecond); !errors.Is(err, ErrNotYet) {
		t.Fatalf("stalled write: err = %v, want ErrNotYet", err)
	}
}

// A change is written once a later write has been: WaitFor does not
// wait for changes noted after it.
func TestWaitForOwnChangeOnly(t *testing.T) {
	var mu sync.Mutex
	var log lockedBuffer
	state := "one"
	f := &flaky{}
	w := newTestWriter(f, &state, &mu, &log)
	gen := w.Changed()
	if err := w.WaitFor(gen, time.Second); err != nil {
		t.Fatal(err)
	}
	f.set(true)
	w.Changed()
	if err := w.WaitFor(gen, 10*time.Millisecond); err != nil {
		t.Fatalf("a written change waits for a later one: %v", err)
	}
}

func TestLastTook(t *testing.T) {
	w := New("/state.json", func() ([]byte, error) { return nil, nil },
		func(string, []byte) error { time.Sleep(30 * time.Millisecond); return nil }, nil)
	if w.LastTook() != 0 {
		t.Fatal("not zero before a write")
	}
	if err := w.WaitFor(w.Changed(), 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if d := w.LastTook(); d < 30*time.Millisecond {
		t.Fatalf("LastTook = %v", d)
	}
}
