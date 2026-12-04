// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package statefile

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"
)

// flaky is a WriteFunc that fails while fail is set.
type flaky struct {
	mu     sync.Mutex
	fail   bool
	writes [][]byte
	tries  int
}

func (f *flaky) write(_ string, data []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tries++
	if f.fail {
		return errors.New("no space left on device")
	}
	f.writes = append(f.writes, data)
	return nil
}

func (f *flaky) set(fail bool) {
	f.mu.Lock()
	f.fail = fail
	f.mu.Unlock()
}

func (f *flaky) last() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.writes) == 0 {
		return ""
	}
	return string(f.writes[len(f.writes)-1])
}

// lockedBuffer is a log the writer goroutine and the test share.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func newTestWriter(f *flaky, state *string, mu *sync.Mutex, log *lockedBuffer) *Writer {
	w := New("/state.json", func() ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		return []byte(*state), nil
	}, f.write, slog.New(slog.NewTextHandler(log, nil)))
	w.retryMin, w.retryMax = time.Millisecond, 4*time.Millisecond
	return w
}

// A failed write is not saved: Flush says so, the writer reports it,
// and it is retried until it succeeds.
func TestFailedWriteStaysPending(t *testing.T) {
	var mu sync.Mutex
	var log lockedBuffer
	state := "one"
	f := &flaky{fail: true}
	w := newTestWriter(f, &state, &mu, &log)
	w.Changed()
	if w.Flush(50 * time.Millisecond) {
		t.Fatal("Flush reports a failed write as written")
	}
	if _, failing := w.Failing(); !failing {
		t.Fatal("not failing after a failed write")
	}
	f.set(false)
	deadline := time.Now().Add(2 * time.Second)
	for f.last() != "one" {
		if time.Now().After(deadline) {
			t.Fatal("never retried")
		}
		time.Sleep(time.Millisecond)
	}
	if !w.Flush(time.Second) {
		t.Error("Flush after the retry succeeded")
	}
	if _, failing := w.Failing(); failing {
		t.Error("still failing after a write succeeded")
	}
}

// A change made while failing is tried at once, not after the backoff.
func TestFailedWriteRetriedOnChange(t *testing.T) {
	var mu sync.Mutex
	var log lockedBuffer
	state := "one"
	f := &flaky{fail: true}
	w := newTestWriter(f, &state, &mu, &log)
	w.retryMin, w.retryMax = time.Hour, time.Hour
	w.Changed()
	w.Flush(50 * time.Millisecond)
	f.set(false)
	mu.Lock()
	state = "two"
	mu.Unlock()
	w.Changed()
	if !w.Flush(time.Second) || f.last() != "two" {
		t.Fatalf("not written on the next change: %q", f.last())
	}
}

// Repeated failures log once a minute at most.
func TestFailedWriteLogsOnceAMinute(t *testing.T) {
	var mu sync.Mutex
	var log lockedBuffer
	state := "one"
	f := &flaky{fail: true}
	w := newTestWriter(f, &state, &mu, &log)
	w.Changed()
	deadline := time.Now().Add(2 * time.Second)
	for {
		f.mu.Lock()
		n := f.tries
		f.mu.Unlock()
		if n >= 5 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("not retried")
		}
		time.Sleep(time.Millisecond)
	}
	logged := strings.Count(log.String(), "cannot write state file")
	if logged != 1 {
		t.Errorf("logged %d times:\n%s", logged, log.String())
	}
}
