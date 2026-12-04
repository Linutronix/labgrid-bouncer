// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

// Package sessions records admitted ssh logins and ends them. It is
// the only package that signals processes.
package sessions

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Linutronix/labgrid-bouncer/internal/statefile"
)

// Session is one admitted ssh login.
type Session struct {
	Names       []string // identities, as given to rule.Decide
	PID         int      // sshd's per-connection process
	Start       uint64   // its start time, /proc/<pid>/stat field 22
	Fingerprint string
	Login       string // account of the login (%u); empty when unknown
	Person      string `json:",omitempty"` // the name that matched a place
	KeyID       string `json:",omitempty"` // the certificate's key id
	Since       time.Time
	Scope       string // logind session scope (cgroup path), "" unknown
	ScopeID     string // its session id
}

// bootIDPath names the kernel's boot id; replaced in tests.
var bootIDPath = "/proc/sys/kernel/random/boot_id"

// tableFile is the on-disk form. A pid and start time identify a
// process only within one boot, so records carry the boot they were
// made in.
type tableFile struct {
	BootID   string    `json:"boot_id"`
	Sessions []Session `json:"sessions"`
	Left     []Session `json:"left,omitempty"`
}

// currentBootID returns the running kernel's boot id, "" if unknown.
func currentBootID() string {
	b, err := os.ReadFile(bootIDPath)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// WriteFunc replaces the file at path with data.
type WriteFunc = statefile.WriteFunc

// Table is the set of recorded sessions. Each change is written to the
// file in the background, never while a caller waits: the file only
// lets a restarted daemon keep ending sessions of the same boot.
type Table struct {
	mu     sync.Mutex
	path   string
	bootID string
	log    *slog.Logger
	w      *statefile.Writer
	by     map[int]Session
	// gens is the change that last altered each record, by pid; a
	// record loaded from the file has none and is on disk already.
	gens map[int]uint64
	// left holds logins whose process is gone while their session
	// scope still has processes, keyed by scope id. Add never replaces
	// an entry: the pid of a gone login may belong to a new one.
	left map[string]Session
	// ending is the progress of ending a scope, by scope id; it is
	// not saved, so a restart judges the record afresh.
	ending map[string]*endState
	// refused notes records whose scope was refused, to warn once.
	refused map[procKey]bool
	// trees are ended logins without a scope whose processes get KILL
	// rounds; not saved.
	trees map[procKey]*treeEnding
}

// treeEnding is the progress of ending one login's process tree.
type treeEnding struct {
	key     procKey
	names   []string
	order   []int          // deepest first
	members map[int]uint64 // pid -> start time when it got TERM
	last    time.Time      // last signal
	kills   int
}

// alive lists the members still running with their recorded start.
func (te treeEnding) alive(p Procs) []int {
	var out []int
	for _, pid := range te.order {
		if st, ok := p.Start(pid); ok && st == te.members[pid] {
			out = append(out, pid)
		}
	}
	return out
}

func (t *Table) addTreeEnding(s Session, termed []procStart, now time.Time) {
	if len(termed) == 0 {
		return
	}
	te := &treeEnding{key: procKey{s.PID, s.Start}, names: s.Names,
		members: map[int]uint64{}, last: now}
	for _, ps := range termed {
		te.order = append(te.order, ps.pid)
		te.members[ps.pid] = ps.start
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.trees[te.key] = te
}

func (t *Table) treeEndings() []treeEnding {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]treeEnding, 0, len(t.trees))
	for _, te := range t.trees {
		out = append(out, *te)
	}
	return out
}

func (t *Table) dropTreeEnding(k procKey) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.trees, k)
}

func (t *Table) noteTreeKill(k procKey, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if te, ok := t.trees[k]; ok {
		te.kills++
		te.last = now
	}
}

// procKey names a process: a pid with its start time.
type procKey struct {
	pid   int
	start uint64
}

func discard(log *slog.Logger) *slog.Logger {
	if log == nil {
		return slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return log
}

// Open loads the table at path. A missing or unreadable file yields an
// empty table; no file is created until the first change. Records
// from another boot, or of unknown boot while the current one is
// known, are dropped.
func Open(path string, log *slog.Logger) *Table {
	return NewTable(path, log, statefile.Replacer(".sessions-*.tmp", log))
}

// NewTable is Open with the function that writes the file.
func NewTable(path string, log *slog.Logger, write WriteFunc) *Table {
	t := &Table{path: path, bootID: currentBootID(), log: discard(log), by: map[int]Session{}, gens: map[int]uint64{},
		left: map[string]Session{}, ending: map[string]*endState{}, refused: map[procKey]bool{},
		trees: map[procKey]*treeEnding{}}
	t.w = statefile.New(path, t.marshal, write, t.log)
	data, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			t.log.Warn("sessions: cannot read table", "path", path, "err", err)
		}
		return t
	}
	var f tableFile
	if err := json.Unmarshal(data, &f); err != nil {
		// A bare list is the form written before boot ids were kept.
		if json.Unmarshal(data, &f.Sessions) != nil {
			t.log.Warn("sessions: ignoring corrupt table", "path", path, "err", err)
			return t
		}
	}
	if t.bootID != "" && f.BootID != t.bootID {
		t.log.Info("sessions: dropping records from another boot", "path", path,
			"records", len(f.Sessions))
		return t
	}
	for _, s := range f.Sessions {
		if !safePID(s.PID) {
			continue
		}
		if (s.Scope != "" || s.ScopeID != "") && !validScope(s.Scope, s.ScopeID) {
			t.log.Warn("sessions: ignoring invalid session scope", "pid", s.PID, "scope", s.Scope)
			s.Scope, s.ScopeID = "", ""
		}
		t.by[s.PID] = s
	}
	for _, s := range f.Left {
		if !validScope(s.Scope, s.ScopeID) {
			t.log.Warn("sessions: ignoring left-behind record with invalid scope",
				"pid", s.PID, "scope", s.Scope)
			continue
		}
		t.left[s.ScopeID] = s
	}
	return t
}

// safePID rejects pids that must never be recorded or signalled.
func safePID(pid int) bool {
	return pid > 1 && pid != os.Getpid()
}

// Add records s, replacing any record with the same PID; a record of
// the same process keeps its Since and scope. A replaced
// record of another process that has a session scope moves to the
// left-behind list, where the reaper checks the scope; a left-behind
// record is never replaced.
func (t *Table) Add(s Session) {
	if !safePID(s.PID) {
		t.log.Warn("sessions: ignoring record with unsafe pid", "pid", s.PID)
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if old, ok := t.by[s.PID]; ok && old.Start != s.Start {
		delete(t.refused, procKey{old.PID, old.Start})
		if _, held := t.left[old.ScopeID]; old.ScopeID != "" && !held {
			t.left[old.ScopeID] = old
		}
	} else if ok {
		// sshd's next call for the same login: the record's age and
		// scope are the login's, not the call's.
		s.Since = old.Since
		if s.ScopeID == "" {
			s.Scope, s.ScopeID = old.Scope, old.ScopeID
		}
		if reflect.DeepEqual(old, s) {
			return // on disk as it is, or on its way there
		}
	}
	t.by[s.PID] = s
	t.gens[s.PID] = t.saveLocked()
}

// errNoRecord is Recorded's error for a process without a record.
var errNoRecord = errors.New("no record of this process")

// Recorded waits up to timeout until the record of pid with the given
// start time, as it stands, has reached the file, and returns why not
// otherwise: the write's error, statefile.ErrNotYet, or errNoRecord.
// Later changes to other records are not waited for.
func (t *Table) Recorded(pid int, start uint64, timeout time.Duration) error {
	t.mu.Lock()
	s, ok := t.by[pid]
	gen := t.gens[pid]
	t.mu.Unlock()
	if !ok || s.Start != start {
		return errNoRecord
	}
	return t.w.WaitFor(gen, timeout)
}

// Holds reports whether a record of pid with the given start exists.
func (t *Table) Holds(pid int, start uint64) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	s, ok := t.by[pid]
	return ok && s.Start == start
}

// DropLogin drops the record for pid only if it still has the given
// start time and was made for the key with fingerprint fp.
func (t *Table) DropLogin(pid int, start uint64, fp string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if s, ok := t.by[pid]; !ok || s.Start != start || s.Fingerprint != fp {
		return
	}
	t.deleteLocked(pid)
	t.saveLocked()
}

// RemoveIf drops the record for pid only if it still has the given
// start time.
func (t *Table) RemoveIf(pid int, start uint64) { t.removeIf(pid, start) }

// Remove drops the record for pid, if any.
func (t *Table) Remove(pid int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.by[pid]; !ok {
		return
	}
	t.deleteLocked(pid)
	t.saveLocked()
}

// deleteLocked drops the record for pid and what is noted about it.
func (t *Table) deleteLocked(pid int) {
	s := t.by[pid]
	delete(t.by, pid)
	delete(t.gens, pid)
	delete(t.refused, procKey{s.PID, s.Start})
	if _, left := t.left[s.ScopeID]; s.ScopeID != "" && !left {
		delete(t.ending, s.ScopeID)
	}
}

// List returns a copy of the records sorted by PID.
func (t *Table) List() []Session {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.listLocked()
}

func (t *Table) listLocked() []Session {
	return sorted(t.by)
}

func sorted[K comparable](m map[K]Session) []Session {
	out := make([]Session, 0, len(m))
	for _, s := range m {
		s.Names = append([]string(nil), s.Names...)
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].PID != out[j].PID {
			return out[i].PID < out[j].PID
		}
		return out[i].ScopeID < out[j].ScopeID
	})
	return out
}

// SetScope stores the session scope of the record for pid if it still
// has the given start time. A scope that another record, recorded or
// left behind, already holds is refused: ending it would end both.
func (t *Table) SetScope(pid int, start uint64, path, id string) {
	if !validScope(path, id) {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	s, ok := t.by[pid]
	if !ok || s.Start != start || s.ScopeID == id {
		return
	}
	if t.scopeHeldLocked(id) {
		return
	}
	s.Scope, s.ScopeID = path, id
	t.by[pid] = s
	t.gens[pid] = t.saveLocked()
}

func (t *Table) scopeHeldLocked(id string) bool {
	if _, ok := t.left[id]; ok {
		return true
	}
	for _, o := range t.by {
		if o.ScopeID == id {
			return true
		}
	}
	return false
}

// LeaveBehind moves the record for pid, which must have a scope, to
// the left-behind list.
func (t *Table) LeaveBehind(pid int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if s, ok := t.by[pid]; ok {
		t.leaveBehindLocked(s)
	}
}

// leaveBehindIf is LeaveBehind for the record of pid only if it still
// has the given start time.
func (t *Table) leaveBehindIf(pid int, start uint64) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if s, ok := t.by[pid]; ok && s.Start == start {
		return t.leaveBehindLocked(s)
	}
	return false
}

func (t *Table) leaveBehindLocked(s Session) bool {
	if s.ScopeID == "" {
		return false
	}
	delete(t.by, s.PID)
	delete(t.gens, s.PID)
	delete(t.refused, procKey{s.PID, s.Start})
	if _, ok := t.left[s.ScopeID]; !ok {
		t.left[s.ScopeID] = s
	}
	t.saveLocked()
	return true
}

// Left lists the left-behind records.
func (t *Table) Left() []Session {
	t.mu.Lock()
	defer t.mu.Unlock()
	return sorted(t.left)
}

// DropLeft removes the left-behind record of a scope.
func (t *Table) DropLeft(scopeID string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.left[scopeID]; !ok {
		return
	}
	delete(t.left, scopeID)
	delete(t.ending, scopeID)
	t.saveLocked()
}

// saveLocked notes a change; the file is written in the background.
func (t *Table) saveLocked() uint64 { return t.w.Changed() }

func (t *Table) marshal() ([]byte, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return json.Marshal(tableFile{BootID: t.bootID, Sessions: t.listLocked(), Left: sorted(t.left)})
}

// Flush waits up to timeout until every change made before the call
// has been written and reports whether it was; a failed write ends the
// wait with false and stays pending.
func (t *Table) Flush(timeout time.Duration) bool { return t.w.Flush(timeout) }

// WriteFailing reports whether the last write of the file failed, and
// since when writes have been failing.
func (t *Table) WriteFailing() (since time.Time, failing bool) { return t.w.Failing() }

// LastWriteTook is how long the last successful write of the file took.
func (t *Table) LastWriteTook() time.Duration { return t.w.LastTook() }

// WriteFailures is the number of failed attempts to write the file.
func (t *Table) WriteFailures() uint64 { return t.w.Failures() }

// removeIf drops the record for pid only if it still has the given
// start time, so a record replaced by Add in the meantime survives.
func (t *Table) removeIf(pid int, start uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if s, ok := t.by[pid]; !ok || s.Start != start {
		return
	}
	t.deleteLocked(pid)
	t.saveLocked()
}

// get returns the record for pid.
func (t *Table) get(pid int) (Session, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	s, ok := t.by[pid]
	return s, ok
}

// firstRefusal reports whether the scope of the record of s is
// refused for the first time.
func (t *Table) firstRefusal(s Session) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	k := procKey{s.PID, s.Start}
	if t.refused[k] {
		return false
	}
	t.refused[k] = true
	return true
}

// endingOf returns the progress of ending a scope.
func (t *Table) endingOf(scopeID string) (endState, bool) {
	if scopeID == "" {
		return endState{}, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	st, ok := t.ending[scopeID]
	if !ok {
		return endState{}, false
	}
	return *st, true
}

// markEnding notes that the rule ended the login of a scope.
func (t *Table) markEnding(scopeID string, now time.Time) endState {
	t.mu.Lock()
	defer t.mu.Unlock()
	st, ok := t.ending[scopeID]
	if !ok {
		st = &endState{since: now}
		t.ending[scopeID] = st
	}
	return *st
}

// noteSignal notes a signal sent to a scope still being ended.
func (t *Table) noteSignal(scopeID, sig string, at time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	st, ok := t.ending[scopeID]
	if !ok {
		return
	}
	st.last = at
	if sig == "KILL" {
		st.kills++
	} else {
		st.termSent = true
	}
}

// markStuck notes that a stuck process was reported.
func (t *Table) markStuck(scopeID string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if st, ok := t.ending[scopeID]; ok {
		st.stuck = true
	}
}
