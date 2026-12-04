// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

// Package statefile writes the daemon's small state files in the
// background, so that no caller waits for the disk.
package statefile

import (
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// WriteFunc replaces the file at path with data.
type WriteFunc func(path string, data []byte) error

// Replacer returns a WriteFunc that replaces a file atomically through
// a temporary file named by pattern (as os.CreateTemp) in the same
// directory, mode 0600. The file's data is not synced: these files only
// help a restarted daemon, and a file torn by a power loss is ignored
// on load. The directory is synced after the rename in the background;
// log receives a sync that fails, at most once a minute.
func Replacer(pattern string, log *slog.Logger) WriteFunc {
	dirs := &DirSyncer{Log: log}
	return func(path string, data []byte) error {
		f, err := os.CreateTemp(filepath.Dir(path), pattern)
		if err != nil {
			return err
		}
		tmp := f.Name()
		_, werr := f.Write(data)
		cerr := f.Close()
		if err := errors.Join(werr, cerr, os.Chmod(tmp, 0o600)); err != nil {
			_ = os.Remove(tmp)
			return err
		}
		if err := os.Rename(tmp, path); err != nil {
			_ = os.Remove(tmp)
			return err
		}
		dirs.Request(filepath.Dir(path))
		return nil
	}
}

// Writer writes the newest state of one file. Changed never waits; one
// background goroutine at a time writes, always taking a fresh
// snapshot, so an older state never replaces a newer one. A failed
// write stays pending: it is retried with backoff, and at once on the
// next change.
type Writer struct {
	path     string
	snapshot func() ([]byte, error)
	write    WriteFunc
	log      *slog.Logger

	retryMin, retryMax time.Duration

	mu         sync.Mutex
	gen, saved uint64 // changes noted; changes written
	failedGen  uint64 // changes a failed write covered, 0 after a success
	failSince  time.Time
	lastErr    error         // of the last failed write
	failures   uint64        // failed attempts since New
	lastTook   time.Duration // the last successful write, snapshot included
	lastLog    time.Time
	writing    bool
	kick       chan struct{} // a change while a failed write waits
	savedCh    chan struct{} // closed and replaced after every attempt
}

// New returns a Writer for path. snapshot is called from the writer
// goroutine and must take whatever lock guards the state itself.
func New(path string, snapshot func() ([]byte, error), write WriteFunc, log *slog.Logger) *Writer {
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Writer{path: path, snapshot: snapshot, write: write, log: log,
		retryMin: time.Second, retryMax: time.Minute,
		kick: make(chan struct{}, 1), savedCh: make(chan struct{})}
}

// Changed notes that the state changed and makes sure it is written.
// It returns the change's number for WaitFor.
func (w *Writer) Changed() uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.gen++
	if !w.writing {
		w.writing = true
		go w.run()
		return w.gen
	}
	select {
	case w.kick <- struct{}{}:
	default:
	}
	return w.gen
}

// logEvery bounds the log lines of a write that keeps failing.
const logEvery = time.Minute

func (w *Writer) run() {
	backoff := w.retryMin
	for {
		w.mu.Lock()
		gen := w.gen
		w.mu.Unlock()
		began := time.Now()
		data, err := w.snapshot()
		if err == nil {
			err = w.write(w.path, data)
		}
		took := time.Since(began)
		w.mu.Lock()
		if err != nil {
			now := time.Now()
			if w.failedGen == 0 {
				w.failSince = now
			}
			w.failedGen = gen
			w.lastErr = err
			w.failures++
			if now.Sub(w.lastLog) >= logEvery {
				w.lastLog = now
				w.log.Error("cannot write state file; retrying", "path", w.path, "err", err, "failing_since", w.failSince)
			}
		} else {
			if w.failedGen != 0 {
				w.log.Info("state file written again", "path", w.path, "failed_since", w.failSince)
			}
			w.saved, w.failedGen, w.failSince, w.lastErr = gen, 0, time.Time{}, nil
			w.lastTook = took
			backoff = w.retryMin
		}
		close(w.savedCh)
		w.savedCh = make(chan struct{})
		if err == nil && w.gen == gen {
			w.writing = false
			w.mu.Unlock()
			return
		}
		w.mu.Unlock()
		if err != nil {
			t := time.NewTimer(backoff)
			select {
			case <-t.C:
			case <-w.kick:
			}
			t.Stop()
			backoff = min(2*backoff, w.retryMax)
		}
	}
}

// Failing reports whether the last write failed, and since when
// writes have been failing.
func (w *Writer) Failing() (since time.Time, failing bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.failSince, w.failedGen != 0
}

// LastTook is how long the last successful write took, 0 before one.
func (w *Writer) LastTook() time.Duration {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.lastTook
}

// Failures is the number of failed write attempts since New.
func (w *Writer) Failures() uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.failures
}

// ErrNotYet is WaitFor's error when no write covering the change
// ended within the time given.
var ErrNotYet = errors.New("not written within the time allowed")

// Flush waits up to timeout until every change noted before the call
// has been written and reports whether it was. A write covering those
// changes that failed ends the wait with false.
func (w *Writer) Flush(timeout time.Duration) bool {
	w.mu.Lock()
	want := w.gen
	w.mu.Unlock()
	return w.WaitFor(want, timeout) == nil
}

// WaitFor waits up to timeout until change gen (from Changed) has been
// written. A write covering it that failed ends the wait with that
// write's error; running out of time gives ErrNotYet.
func (w *Writer) WaitFor(gen uint64, timeout time.Duration) error {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	w.mu.Lock()
	for w.saved < gen {
		if w.failedGen >= gen {
			err := w.lastErr
			w.mu.Unlock()
			return err
		}
		ch := w.savedCh
		w.mu.Unlock()
		select {
		case <-ch:
		case <-deadline.C:
			return ErrNotYet
		}
		w.mu.Lock()
	}
	w.mu.Unlock()
	return nil
}
