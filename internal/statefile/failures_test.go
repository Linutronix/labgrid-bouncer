// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package statefile

import (
	"sync"
	"testing"
	"time"
)

// Every failed attempt counts, retries included; successes do not.
func TestFailuresCounted(t *testing.T) {
	var mu sync.Mutex
	var log lockedBuffer
	state := "one"
	f := &flaky{fail: true}
	w := newTestWriter(f, &state, &mu, &log)
	w.retryMin, w.retryMax = time.Hour, time.Hour
	if w.Failures() != 0 {
		t.Fatal("not zero at start")
	}
	w.Changed()
	w.Flush(50 * time.Millisecond)
	if n := w.Failures(); n != 1 {
		t.Fatalf("after one failed write: %d", n)
	}
	w.Changed() // retried at once, fails again
	waitFailures(t, w, 2)
	f.set(false)
	w.Changed()
	if !w.Flush(time.Second) {
		t.Fatal("not written")
	}
	if n := w.Failures(); n != 2 {
		t.Fatalf("after a success: %d", n)
	}
}

func waitFailures(t *testing.T, w *Writer, want uint64) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for w.Failures() != want {
		if time.Now().After(deadline) {
			t.Fatalf("failures = %d, want %d", w.Failures(), want)
		}
		time.Sleep(time.Millisecond)
	}
}
