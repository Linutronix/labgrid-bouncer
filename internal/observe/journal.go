// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

// Package observe keeps the journal of what observe mode saw.
package observe

import (
	"bufio"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/Linutronix/labgrid-bouncer/internal/statefile"
)

// FileName is the journal's name inside the state directory.
const FileName = "observations.jsonl"

// Entry is one line of the journal.
type Entry struct {
	Time  time.Time `json:"time"`
	Event string    `json:"event"` // "login" or "end"
	Would string    `json:"would"` // "admit", "deny", "end", "unsettled"
	Login string    `json:"login,omitempty"`
	Names []string  `json:"names"`
	// Person is the principal that matched a holder or an allowed
	// entry; "" when none did.
	Person      string   `json:"person,omitempty"`
	KeyID       string   `json:"key_id,omitempty"` // the certificate's key id
	Fingerprint string   `json:"fingerprint,omitempty"`
	PID         int      `json:"pid"`
	Start       uint64   `json:"start,omitempty"` // the process's start time
	Reason      string   `json:"reason"`
	Places      []string `json:"places,omitempty"`
	// Settles marks the outcome of a login journalled before with
	// Would "unsettled" (same PID, Start and Fingerprint): it was taken
	// while a place change could still admit it, and decided after the
	// wait. An unsettled entry without one was never decided.
	Settles bool `json:"settles,omitempty"`
}

// Journal appends entries to a size-limited file. Only one process,
// the daemon, may append: rotation is not safe across processes.
type Journal struct {
	mu       sync.Mutex
	path     string
	maxBytes int64
	log      *slog.Logger
	now      func() time.Time

	failing  bool      // the last append failed
	dropped  int       // entries dropped since the last warning
	lastWarn time.Time // of the last warning
	lost     int       // entries dropped since Open
	lostAt   time.Time // first drop

	dirs    statefile.DirSyncer
	syncDir func(dir string) // nil: dirs.Request; tests replace it
}

// warnEvery bounds how often failures are warned about while they go
// on.
const warnEvery = time.Minute

// Open never fails: a journal that cannot be written drops entries and
// warns at most once a minute with the number dropped.
func Open(path string, maxBytes int64, log *slog.Logger) *Journal {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Journal{path: path, maxBytes: maxBytes, log: log, now: time.Now,
		dirs: statefile.DirSyncer{Log: log}}
}

// Lost reports how many entries were dropped since Open, and when the
// first was.
func (j *Journal) Lost() (int, time.Time) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.lost, j.lostAt
}

// Append writes e as one line. Errors are logged, never returned.
func (j *Journal) Append(e Entry) {
	line, err := json.Marshal(e)
	if err != nil {
		j.warn(err)
		return
	}
	line = append(line, '\n')

	j.mu.Lock()
	defer j.mu.Unlock()
	if st, err := os.Stat(j.path); err == nil && st.Size() > 0 &&
		st.Size()+int64(len(line)) > j.maxBytes {
		if err := os.Rename(j.path, j.path+".1"); err != nil {
			j.warnLocked(err)
			return
		}
		// After the new file is created below, as that is in the
		// directory too.
		defer j.requestSync()
	}
	// O_NONBLOCK keeps a FIFO at the path from hanging the open.
	f, err := os.OpenFile(j.path,
		os.O_WRONLY|os.O_APPEND|os.O_CREATE|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		j.warnLocked(err)
		return
	}
	st, err := f.Stat()
	if err == nil && !st.Mode().IsRegular() {
		err = errors.New("not a regular file")
	}
	if err == nil && st.Mode().Perm() != 0o600 {
		err = f.Chmod(0o600)
	}
	if err != nil {
		f.Close()
		j.warnLocked(err)
		return
	}
	_, werr := f.Write(line)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		j.warnLocked(werr)
		return
	}
	if j.failing {
		j.failing = false
		j.log.Info("observation journal writable again", "path", j.path, "dropped", j.dropped)
		j.dropped = 0
	}
}

func (j *Journal) requestSync() {
	dir := filepath.Dir(j.path)
	if j.syncDir != nil {
		j.syncDir(dir)
		return
	}
	j.dirs.Request(dir)
}

func (j *Journal) warn(err error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.warnLocked(err)
}

func (j *Journal) warnLocked(err error) {
	now := j.now()
	if j.lost == 0 {
		j.lostAt = now
	}
	j.lost++
	j.dropped++
	if j.failing && now.Sub(j.lastWarn) < warnEvery {
		return
	}
	j.failing = true
	j.lastWarn = now
	j.log.Warn("observation journal not writable, dropping entries",
		"path", j.path, "err", err, "dropped", j.dropped)
	j.dropped = 0
}

// ErrRotating is returned with what Read could read when the journal
// rotated under every attempt: entries may be missing.
var ErrRotating = errors.New("observe: the journal kept rotating while it was read; entries may be missing")

// readAttempts bounds Read's retries; betweenOpens is a test hook.
var (
	readAttempts = 5
	betweenOpens = func() {}
)

// Read returns the entries of path+".1" and path, oldest first,
// skipping lines that do not parse.
func Read(path string) ([]Entry, error) {
	// Both files are opened before either is read, current first: a
	// rotation afterwards leaves the old data reachable through the
	// handles. A rotation between the two opens is detected by the
	// path no longer being the file opened first, and retried.
	var cur, old *os.File
	var rerr error
	for attempt := 1; ; attempt++ {
		var err error
		if cur, err = openIfExists(path); err != nil {
			return nil, err
		}
		betweenOpens()
		if old, err = openIfExists(path + ".1"); err != nil {
			closeFile(cur)
			return nil, err
		}
		if cur == nil || sameName(cur, path) {
			break
		}
		if attempt == readAttempts {
			rerr = ErrRotating
			break
		}
		closeFile(cur)
		closeFile(old)
	}
	defer closeFile(cur)
	defer closeFile(old)
	if rerr != nil && old != nil && sameFile(cur, old) {
		old = nil // renamed between the opens: one file, two names
	}
	var all []Entry
	for _, f := range []*os.File{old, cur} {
		if f != nil {
			all = append(all, parse(f)...)
		}
	}
	return all, rerr
}

func closeFile(f *os.File) {
	if f != nil {
		f.Close()
	}
}

func sameFile(a, b *os.File) bool {
	sa, err1 := a.Stat()
	sb, err2 := b.Stat()
	return err1 == nil && err2 == nil && os.SameFile(sa, sb)
}

func sameName(f *os.File, path string) bool {
	sa, err1 := f.Stat()
	sb, err2 := os.Stat(path)
	return err1 == nil && err2 == nil && os.SameFile(sa, sb)
}

func openIfExists(path string) (*os.File, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return f, err
}

func parse(f *os.File) []Entry {
	var out []Entry
	r := bufio.NewReader(f)
	for {
		line, rerr := r.ReadBytes('\n')
		if len(line) > 0 {
			var e Entry
			if json.Unmarshal(line, &e) == nil {
				out = append(out, e)
			}
		}
		if rerr != nil {
			return out
		}
	}
}
