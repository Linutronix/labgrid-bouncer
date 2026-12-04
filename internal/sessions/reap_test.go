// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package sessions

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

type fakeProcs struct {
	mu      sync.Mutex
	starts  map[int]uint64
	trees   map[int][]int
	signals []int
}

func (f *fakeProcs) Start(pid int) (uint64, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.starts[pid]
	return s, ok
}

func (f *fakeProcs) Parent(int) (int, bool) { return 0, false }

func (f *fakeProcs) UID(int) (int, bool) { return 0, true }

func (f *fakeProcs) Tree(pid int) []int {
	f.mu.Lock()
	defer f.mu.Unlock()
	if t, ok := f.trees[pid]; ok {
		return t
	}
	return []int{pid}
}

func (f *fakeProcs) Signal(pid int, sig syscall.Signal) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if sig != syscall.SIGTERM {
		panic("only SIGTERM expected")
	}
	f.signals = append(f.signals, pid)
	return nil
}

func sess(pid int, start uint64, name string) Session {
	return Session{Names: []string{name}, PID: pid, Start: start,
		Fingerprint: "fp-" + name, Since: time.Unix(1700000000, 0).UTC()}
}

func pids(ss []Session) []int {
	var out []int
	for _, s := range ss {
		out = append(out, s.PID)
	}
	return out
}

func TestReapEndsOnlyUnkept(t *testing.T) {
	tb := openT(t, filepath.Join(t.TempDir(), "s.json"), nil)
	tb.Add(sess(100, 1, "alice"))
	tb.Add(sess(200, 2, "bob"))
	tb.Add(sess(300, 3, "carol"))
	p := &fakeProcs{
		starts: map[int]uint64{100: 1, 200: 2, 300: 3, 201: 4, 202: 5},
		trees:  map[int][]int{200: {200, 201, 202}},
	}
	keep := func(s Session) bool { return s.PID != 200 }
	ended := Reap(tb, p, keep, false, nil)
	if !reflect.DeepEqual(pids(ended), []int{200}) {
		t.Fatalf("ended = %v", pids(ended))
	}
	if !reflect.DeepEqual(p.signals, []int{201, 202, 200}) &&
		!reflect.DeepEqual(p.signals, []int{202, 201, 200}) {
		t.Fatalf("signals = %v", p.signals)
	}
	if p.signals[2] != 200 {
		t.Fatalf("parent not last: %v", p.signals)
	}
	if !reflect.DeepEqual(pids(tb.List()), []int{100, 300}) {
		t.Fatalf("list = %v", pids(tb.List()))
	}
}

func TestReapSkipsReplacedPid(t *testing.T) {
	tb := openT(t, filepath.Join(t.TempDir(), "s.json"), nil)
	tb.Add(sess(100, 100, "alice"))
	p := &fakeProcs{starts: map[int]uint64{100: 200}}
	ended := Reap(tb, p, func(Session) bool { return false }, false, nil)
	if len(p.signals) != 0 || len(ended) != 0 {
		t.Fatalf("signals %v ended %v", p.signals, ended)
	}
	if len(tb.List()) != 0 {
		t.Fatal("record not dropped")
	}
}

func TestReapDropsDead(t *testing.T) {
	tb := openT(t, filepath.Join(t.TempDir(), "s.json"), nil)
	tb.Add(sess(100, 1, "alice"))
	tb.Add(sess(200, 2, "bob"))
	p := &fakeProcs{starts: map[int]uint64{}}
	ended := Reap(tb, p, func(s Session) bool { return s.PID == 100 }, false, nil)
	if len(p.signals) != 0 || len(ended) != 0 || len(tb.List()) != 0 {
		t.Fatalf("signals %v ended %v list %v", p.signals, ended, tb.List())
	}
}

func TestAddIgnoresUnsafePids(t *testing.T) {
	tb := openT(t, filepath.Join(t.TempDir(), "s.json"), nil)
	for _, pid := range []int{0, 1, -5, os.Getpid()} {
		tb.Add(sess(pid, 1, "alice"))
	}
	if len(tb.List()) != 0 {
		t.Fatalf("list = %v", tb.List())
	}
}

func TestTablePersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.json")
	tb := openT(t, path, nil)
	tb.Add(sess(300, 3, "carol"))
	tb.Add(sess(100, 1, "alice"))
	tb.Add(sess(100, 9, "alice"))
	tb.Add(sess(200, 2, "bob"))
	tb.Remove(200)
	want := []Session{sess(100, 9, "alice"), sess(300, 3, "carol")}
	if !reflect.DeepEqual(tb.List(), want) {
		t.Fatalf("list = %v", tb.List())
	}
	again := openT(t, path, nil)
	if !reflect.DeepEqual(again.List(), want) {
		t.Fatalf("reopened = %v", again.List())
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("stat %v %v", fi, err)
	}
}

func TestOpenCorruptFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.json")
	if err := os.WriteFile(path, []byte("{{{"), 0o600); err != nil {
		t.Fatal(err)
	}
	tb := openT(t, path, nil)
	if len(tb.List()) != 0 {
		t.Fatal("expected empty table")
	}
}

func TestOpenMissingFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "s.json")
	tb := openT(t, path, nil)
	if len(tb.List()) != 0 {
		t.Fatal("expected empty table")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("file created early: %v", err)
	}
}

func TestMissingParentDirKeepsMemory(t *testing.T) {
	tb := openT(t, filepath.Join(t.TempDir(), "nope", "s.json"), nil)
	tb.Add(sess(100, 1, "alice"))
	if len(tb.List()) != 1 {
		t.Fatal("in-memory state lost")
	}
}

// scriptedProcs lets a test change what Start reports after Tree ran.
type scriptedProcs struct {
	fakeProcs
	treeDone bool
	after    map[int]uint64 // start reported once Tree has been taken
	err      error
}

func (s *scriptedProcs) Tree(pid int) []int {
	t := s.fakeProcs.Tree(pid)
	s.mu.Lock()
	s.treeDone = true
	s.mu.Unlock()
	return t
}

func (s *scriptedProcs) Start(pid int) (uint64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.treeDone && len(s.signals) > 0 {
		if v, ok := s.after[pid]; ok {
			return v, true
		}
	}
	v, ok := s.starts[pid]
	return v, ok
}

func (s *scriptedProcs) Signal(pid int, sig syscall.Signal) error {
	s.mu.Lock()
	s.signals = append(s.signals, pid)
	s.mu.Unlock()
	return s.err
}

func TestReapSkipsDescendantReplacedBeforeSignal(t *testing.T) {
	tb := openT(t, filepath.Join(t.TempDir(), "s.json"), nil)
	tb.Add(sess(200, 2, "bob"))
	p := &scriptedProcs{
		fakeProcs: fakeProcs{
			starts: map[int]uint64{200: 2, 201: 5, 202: 6},
			trees:  map[int][]int{200: {200, 201, 202}},
		},
		// 202 is signalled first; 201 changes identity after that.
		after: map[int]uint64{201: 99},
	}
	ended := Reap(tb, p, func(Session) bool { return false }, false, nil)
	if !reflect.DeepEqual(p.signals, []int{202, 200}) {
		t.Fatalf("signals = %v", p.signals)
	}
	if len(ended) != 1 || len(tb.List()) != 0 {
		t.Fatalf("ended %v list %v", ended, tb.List())
	}
}

func TestReapSkipsRootReplacedBeforeItsSignal(t *testing.T) {
	tb := openT(t, filepath.Join(t.TempDir(), "s.json"), nil)
	tb.Add(sess(200, 2, "bob"))
	p := &scriptedProcs{
		fakeProcs: fakeProcs{
			starts: map[int]uint64{200: 2, 201: 5},
			trees:  map[int][]int{200: {200, 201}},
		},
		after: map[int]uint64{200: 99},
	}
	ended := Reap(tb, p, func(Session) bool { return false }, false, nil)
	if !reflect.DeepEqual(p.signals, []int{201}) {
		t.Fatalf("signals = %v", p.signals)
	}
	if len(ended) != 0 || len(tb.List()) != 0 {
		t.Fatalf("ended %v list %v", ended, tb.List())
	}
}

func TestReapNeverSignalsUnsafePidsInTree(t *testing.T) {
	own := os.Getpid()
	tb := openT(t, filepath.Join(t.TempDir(), "s.json"), nil)
	tb.Add(sess(200, 2, "bob"))
	p := &fakeProcs{
		starts: map[int]uint64{200: 2, 201: 5, 1: 1, own: 1},
		trees:  map[int][]int{200: {200, 1, own, 201}},
	}
	Reap(tb, p, func(Session) bool { return false }, false, nil)
	if !reflect.DeepEqual(p.signals, []int{201, 200}) {
		t.Fatalf("signals = %v", p.signals)
	}
}

func TestReapESRCHStillEnded(t *testing.T) {
	tb := openT(t, filepath.Join(t.TempDir(), "s.json"), nil)
	tb.Add(sess(200, 2, "bob"))
	p := &scriptedProcs{
		fakeProcs: fakeProcs{starts: map[int]uint64{200: 2}},
		err:       syscall.ESRCH,
	}
	ended := Reap(tb, p, func(Session) bool { return false }, false, nil)
	if len(ended) != 1 || len(tb.List()) != 0 {
		t.Fatalf("ended %v list %v", ended, tb.List())
	}
}

func TestRemoveIfKeepsReplacedRecord(t *testing.T) {
	tb := openT(t, filepath.Join(t.TempDir(), "s.json"), nil)
	tb.Add(sess(200, 2, "bob"))
	tb.Add(sess(200, 7, "carol")) // replaced after Reap listed start 2
	tb.removeIf(200, 2)
	if got := tb.List(); len(got) != 1 || got[0].Start != 7 {
		t.Fatalf("list = %v", got)
	}
	tb.removeIf(200, 7)
	if len(tb.List()) != 0 {
		t.Fatal("matching record not removed")
	}
}

func logLines(t *testing.T, content []byte) int {
	t.Helper()
	path := filepath.Join(t.TempDir(), "s.json")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	tb := openT(t, path, slog.New(slog.NewTextHandler(&buf, nil)))
	if len(tb.List()) != 0 {
		t.Fatal("expected empty table")
	}
	return strings.Count(buf.String(), "\n")
}

func TestOpenBadFileLogsOneLine(t *testing.T) {
	for name, c := range map[string][]byte{"corrupt": []byte("{{{"), "empty": {}} {
		if n := logLines(t, c); n != 1 {
			t.Fatalf("%s: %d log lines", name, n)
		}
	}
}

// permProcs fails to signal the pids in deny with EPERM.
type permProcs struct {
	fakeProcs
	deny map[int]bool
}

func (p *permProcs) Signal(pid int, sig syscall.Signal) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.signals = append(p.signals, pid)
	if p.deny[pid] {
		return syscall.EPERM
	}
	return nil
}

func TestReapRootNotSignalledKeepsRecord(t *testing.T) {
	tb := openT(t, filepath.Join(t.TempDir(), "s.json"), nil)
	tb.Add(sess(200, 2, "bob"))
	p := &permProcs{
		fakeProcs: fakeProcs{
			starts: map[int]uint64{200: 2, 201: 5},
			trees:  map[int][]int{200: {200, 201}},
		},
		deny: map[int]bool{200: true},
	}
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	ended := Reap(tb, p, func(Session) bool { return false }, false, log)
	if len(ended) != 0 {
		t.Fatalf("ended = %v", pids(ended))
	}
	if !reflect.DeepEqual(pids(tb.List()), []int{200}) {
		t.Fatalf("list = %v", pids(tb.List()))
	}
	if n := strings.Count(buf.String(), "level=ERROR"); n != 1 {
		t.Fatalf("%d error lines in %q", n, buf.String())
	}
}

func TestReapDescendantNotSignalledStillEnded(t *testing.T) {
	tb := openT(t, filepath.Join(t.TempDir(), "s.json"), nil)
	tb.Add(sess(200, 2, "bob"))
	p := &permProcs{
		fakeProcs: fakeProcs{
			starts: map[int]uint64{200: 2, 201: 5},
			trees:  map[int][]int{200: {200, 201}},
		},
		deny: map[int]bool{201: true},
	}
	ended := Reap(tb, p, func(Session) bool { return false }, false, nil)
	if !reflect.DeepEqual(pids(ended), []int{200}) || len(tb.List()) != 0 {
		t.Fatalf("ended %v list %v", pids(ended), tb.List())
	}
}

func withBootID(t *testing.T, id string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "boot_id")
	if id != "" {
		if err := os.WriteFile(p, []byte(id+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	old := bootIDPath
	bootIDPath = p
	t.Cleanup(func() { bootIDPath = old })
	return p
}

func openLogged(t *testing.T, path string) (*Table, *bytes.Buffer) {
	var buf bytes.Buffer
	return openT(t, path, slog.New(slog.NewTextHandler(&buf, nil))), &buf
}

func TestOpenDropsRecordsFromAnotherBoot(t *testing.T) {
	boot := withBootID(t, "boot-a")
	path := filepath.Join(t.TempDir(), "s.json")
	openT(t, path, nil).Add(sess(100, 1, "alice"))
	if tb, _ := openLogged(t, path); len(tb.List()) != 1 {
		t.Fatal("record lost within the same boot")
	}
	if err := os.WriteFile(boot, []byte("boot-b\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	tb, buf := openLogged(t, path)
	if len(tb.List()) != 0 {
		t.Fatalf("records from another boot kept: %v", tb.List())
	}
	if n := strings.Count(buf.String(), "\n"); n != 1 {
		t.Fatalf("%d log lines: %q", n, buf.String())
	}
}

func TestOpenDropsRecordsWithoutBootID(t *testing.T) {
	withBootID(t, "boot-a")
	path := filepath.Join(t.TempDir(), "s.json")
	old := `[{"Names":["alice"],"PID":100,"Start":1}]`
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	tb, buf := openLogged(t, path)
	if len(tb.List()) != 0 {
		t.Fatalf("records without a boot id kept: %v", tb.List())
	}
	if n := strings.Count(buf.String(), "\n"); n != 1 {
		t.Fatalf("%d log lines: %q", n, buf.String())
	}
}

func TestOpenKeepsRecordsWhenBootIDUnreadable(t *testing.T) {
	boot := withBootID(t, "boot-a")
	path := filepath.Join(t.TempDir(), "s.json")
	openT(t, path, nil).Add(sess(100, 1, "alice"))
	if err := os.Remove(boot); err != nil {
		t.Fatal(err)
	}
	if tb, _ := openLogged(t, path); len(tb.List()) != 1 {
		t.Fatal("record dropped although the boot cannot be told")
	}
}

func TestReapDryRunRemovesWithoutSignal(t *testing.T) {
	tb := openT(t, filepath.Join(t.TempDir(), "s.json"), nil)
	tb.Add(sess(100, 1, "alice"))
	tb.Add(sess(200, 2, "bob"))
	p := &fakeProcs{
		starts: map[int]uint64{100: 1, 200: 2, 201: 4},
		trees:  map[int][]int{100: {100, 201}},
	}
	ended := Reap(tb, p, func(s Session) bool { return s.PID == 200 }, true, nil)
	if got := pids(ended); !reflect.DeepEqual(got, []int{100}) {
		t.Fatalf("ended = %v", got)
	}
	if len(p.signals) != 0 {
		t.Fatalf("dry run signalled %v", p.signals)
	}
	if got := pids(tb.List()); !reflect.DeepEqual(got, []int{200}) {
		t.Fatalf("table = %v", got)
	}
}

func TestReapDryRunDropsStale(t *testing.T) {
	tb := openT(t, filepath.Join(t.TempDir(), "s.json"), nil)
	tb.Add(sess(100, 1, "alice"))
	tb.Add(sess(200, 2, "bob"))
	p := &fakeProcs{starts: map[int]uint64{200: 9}} // 100 gone, 200 replaced
	ended := Reap(tb, p, func(Session) bool { return false }, true, nil)
	if len(ended) != 0 {
		t.Fatalf("stale records reported as ended: %v", ended)
	}
	if len(tb.List()) != 0 {
		t.Fatalf("stale records kept: %v", tb.List())
	}
}

func TestStateFileKeepsLogin(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.json")
	s := sess(100, 1, "alice")
	s.Login = "labgrid"
	openT(t, path, nil).Add(s)
	got := openT(t, path, nil).List()
	if len(got) != 1 || got[0].Login != "labgrid" {
		t.Fatalf("table = %+v", got)
	}
}

func TestStateFileMinimalRecordLoads(t *testing.T) {
	boot := currentBootID()
	path := filepath.Join(t.TempDir(), "s.json")
	old := `{"boot_id":"` + boot + `","sessions":[{"Names":["alice"],` +
		`"PID":100,"Start":1,"Fingerprint":"fp","Since":"2026-01-01T00:00:00Z"}]}`
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	got := openT(t, path, nil).List()
	if len(got) != 1 || got[0].PID != 100 || got[0].Login != "" {
		t.Fatalf("table = %+v", got)
	}
}
