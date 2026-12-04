// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package sessions

import (
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Linutronix/labgrid-bouncer/internal/statefile"
)

// switchWriter stalls or fails writes on demand.
type switchWriter struct {
	mu    sync.Mutex
	stall chan struct{} // non-nil: writes wait for it
	err   error
}

func (s *switchWriter) write(string, []byte) error {
	s.mu.Lock()
	stall, err := s.stall, s.err
	s.mu.Unlock()
	if stall != nil {
		<-stall
	}
	return err
}

func (s *switchWriter) set(stall chan struct{}, err error) {
	s.mu.Lock()
	s.stall, s.err = stall, err
	s.mu.Unlock()
}

// Recorded waits for the record itself: a record already written is
// not held up by a later stalled write, nor by sshd's next call for
// the same login, which changes nothing.
func TestRecordedWaitsForTheRecordOnly(t *testing.T) {
	sw := &switchWriter{}
	tb := NewTable(filepath.Join(t.TempDir(), "s.json"), nil, sw.write)
	tb.Add(sess(100, 1, "alice"))
	if err := tb.Recorded(100, 1, time.Second); err != nil {
		t.Fatalf("written record: %v", err)
	}
	gate := make(chan struct{})
	defer close(gate)
	sw.set(gate, nil)
	tb.Add(sess(200, 2, "bob"))
	tb.Add(sess(100, 1, "alice"))
	if err := tb.Recorded(100, 1, 20*time.Millisecond); err != nil {
		t.Fatalf("unchanged record waits for another one: %v", err)
	}
	if err := tb.Recorded(200, 2, 20*time.Millisecond); !errors.Is(err, statefile.ErrNotYet) {
		t.Fatalf("stalled record: err = %v", err)
	}
	if err := tb.Recorded(100, 9, 20*time.Millisecond); err == nil {
		t.Fatal("a record of another process counts as written")
	}
}

func TestRecordedNamesAFailedWrite(t *testing.T) {
	sw := &switchWriter{err: errors.New("read-only file system")}
	tb := NewTable(filepath.Join(t.TempDir(), "s.json"), nil, sw.write)
	tb.Add(sess(100, 1, "alice"))
	err := tb.Recorded(100, 1, time.Second)
	if err == nil || !strings.Contains(err.Error(), "read-only file system") {
		t.Fatalf("err = %v", err)
	}
	sw.set(nil, nil)
	// The next login retries at once.
	tb.Add(sess(200, 2, "bob"))
	if err := tb.Recorded(200, 2, time.Second); err != nil {
		t.Fatalf("after the disk recovered: %v", err)
	}
}
