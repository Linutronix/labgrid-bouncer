// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package statefile

import (
	"log/slog"
	"os"
	"sync"
	"time"
)

// syncDir makes the entries of dir durable; replaced in tests.
var syncDir = func(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	serr := f.Sync()
	cerr := f.Close()
	if serr != nil {
		return serr
	}
	return cerr
}

// DirSyncer syncs directories after renames in the background. A
// rename is durable only once its directory is synced; nobody waits for
// that, since a sync can take as long as the file system's journal
// commit. Requests made while a sync runs are covered by one more.
type DirSyncer struct {
	Log *slog.Logger // nil discards

	mu      sync.Mutex
	running bool
	want    map[string]bool
	lastLog time.Time
}

// Request makes sure dir is synced after the call.
func (s *DirSyncer) Request(dir string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.want == nil {
		s.want = map[string]bool{}
	}
	s.want[dir] = true
	if !s.running {
		s.running = true
		go s.run()
	}
}

func (s *DirSyncer) run() {
	for {
		s.mu.Lock()
		if len(s.want) == 0 {
			s.running = false
			s.mu.Unlock()
			return
		}
		dirs := s.want
		s.want = nil
		s.mu.Unlock()
		for dir := range dirs {
			if err := syncDir(dir); err != nil {
				s.warn(dir, err)
			}
		}
	}
}

func (s *DirSyncer) warn(dir string, err error) {
	s.mu.Lock()
	now := time.Now()
	if now.Sub(s.lastLog) < logEvery {
		s.mu.Unlock()
		return
	}
	s.lastLog = now
	s.mu.Unlock()
	if s.Log != nil {
		s.Log.Warn("cannot sync state directory", "dir", dir, "err", err)
	}
}
