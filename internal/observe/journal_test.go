// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package observe

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func quiet() *slog.Logger {
	return slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))
}

func entry(pid int, reason string) Entry {
	return Entry{
		Time:   time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		Event:  "login",
		Would:  "admit",
		Login:  "labgrid",
		Names:  []string{"alice"},
		PID:    pid,
		Reason: reason,
		Places: []string{"board-01"},
	}
}

func TestAppendRead(t *testing.T) {
	p := filepath.Join(t.TempDir(), FileName)
	j := Open(p, 1<<20, quiet())
	j.Append(entry(1, "a"))
	j.Append(entry(2, "b"))
	got, err := Read(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].PID != 1 || got[1].PID != 2 {
		t.Fatalf("got %+v", got)
	}
	if !got[0].Time.Equal(entry(1, "").Time) || got[0].Names[0] != "alice" ||
		got[0].Places[0] != "board-01" || got[0].Reason != "a" {
		t.Fatalf("fields lost: %+v", got[0])
	}
}

func TestRotateAtLimit(t *testing.T) {
	p := filepath.Join(t.TempDir(), FileName)
	line, _ := json.Marshal(entry(1, "x"))
	// Room for about three lines per file, so 6 entries rotate
	// twice at most and still fit in the two files together.
	j := Open(p, int64(len(line)+1)*3+10, quiet())
	for i := 1; i <= 6; i++ {
		j.Append(entry(i, "x"))
	}
	old, err := readFile(p + ".1")
	if err != nil || len(old) == 0 {
		t.Fatalf("rotated file: %v, %v", old, err)
	}
	cur, err := readFile(p)
	if err != nil || len(cur) == 0 {
		t.Fatalf("current file: %v, %v", cur, err)
	}
	got, err := Read(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 6 {
		t.Fatalf("want 6 entries, got %+v", got)
	}
	for i, e := range got {
		if e.PID != i+1 {
			t.Fatalf("lost, duplicated or misordered at %d: %+v", i, got)
		}
	}
	if old[len(old)-1].PID >= cur[0].PID {
		t.Fatalf(".1 not older: %+v vs %+v", old, cur)
	}
}

// A journal that rotates between the two opens of every attempt ends
// the retries: Read returns what it read and ErrRotating.
func TestReadGivesUpOnEndlessRotation(t *testing.T) {
	p := filepath.Join(t.TempDir(), FileName)
	j := Open(p, 1<<20, quiet())
	j.Append(entry(1, "x"))
	n, calls := 1, 0
	betweenOpens = func() {
		calls++
		n++
		if err := os.Rename(p, p+".1"); err != nil {
			t.Error(err)
		}
		j.Append(entry(n, "x"))
	}
	defer func() { betweenOpens = func() {} }()
	got, err := Read(p)
	if !errors.Is(err, ErrRotating) || calls != readAttempts {
		t.Fatalf("err %v after %d attempts", err, calls)
	}
	// The last attempt opened entry 5's file as the current one; it
	// was then renamed to .1 and opened again: read once.
	if len(got) != 1 || got[0].PID != readAttempts {
		t.Errorf("got %+v", got)
	}
}

// Reads racing a journal that rotates every few appends see every
// entry once and in order. A reader descheduled between its two opens
// for longer than readAttempts rotations gets ErrRotating instead, as
// documented; such a read is not checked, but most reads are clean.
func TestReadDuringRotation(t *testing.T) {
	p := filepath.Join(t.TempDir(), FileName)
	line, _ := json.Marshal(entry(1000, "x"))
	j := Open(p, int64(len(line)+1)*4, quiet())
	var done atomic.Int64
	stop := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		for i := 1; i <= 3000; i++ {
			j.Append(entry(i, "x"))
			done.Store(int64(i))
		}
	}()
	go func() { <-finished; close(stop) }()
	for reads, clean := 0, 0; ; reads++ {
		select {
		case <-stop:
			if clean == 0 || clean < reads/2 {
				t.Fatalf("%d clean reads of %d", clean, reads)
			}
			return
		default:
		}
		before := done.Load()
		got, err := Read(p)
		if errors.Is(err, ErrRotating) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		clean++
		if before > 0 && len(got) == 0 {
			t.Fatalf("empty read after %d appends", before)
		}
		for i := 1; i < len(got); i++ {
			if got[i].PID != got[i-1].PID+1 {
				t.Fatalf("gap or duplicate: %d then %d",
					got[i-1].PID, got[i].PID)
			}
		}
		if len(got) > 0 && int64(got[len(got)-1].PID) < before {
			t.Fatalf("stale: last %d, appended before read %d",
				got[len(got)-1].PID, before)
		}
	}
}

func TestConcurrentAppend(t *testing.T) {
	p := filepath.Join(t.TempDir(), FileName)
	j := Open(p, 1<<20, quiet())
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				j.Append(entry(g*100+i, "c"))
			}
		}()
	}
	wg.Wait()
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 400 {
		t.Fatalf("want 400 lines, got %d", len(lines))
	}
	seen := map[int]bool{}
	for _, l := range lines {
		var e Entry
		if err := json.Unmarshal([]byte(l), &e); err != nil {
			t.Fatalf("garbled line %q: %v", l, err)
		}
		seen[e.PID] = true
	}
	if len(seen) != 400 {
		t.Fatalf("want 400 distinct entries, got %d", len(seen))
	}
}

func TestFIFORefused(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	p := filepath.Join(t.TempDir(), FileName)
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Skip(err)
	}
	// A reader makes a non-blocking write open succeed, so the
	// type check is what has to refuse.
	r, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	j := Open(p, 1<<20, log)
	done := make(chan struct{})
	go func() { j.Append(entry(1, "a")); j.Append(entry(2, "b")); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Append hung")
	}
	if strings.Count(buf.String(), "\n") != 1 {
		t.Fatalf("want one log line: %q", buf.String())
	}
	n, _ := r.Read(make([]byte, 16))
	if n != 0 {
		t.Fatal("entry was written to the FIFO")
	}
}

func TestExistingFileTightened(t *testing.T) {
	p := filepath.Join(t.TempDir(), FileName)
	if err := os.WriteFile(p, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	j := Open(p, 1<<20, quiet())
	j.Append(entry(1, "a"))
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
}

func TestUnwritablePathDropsQuietly(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	p := filepath.Join(t.TempDir(), "missing", FileName)
	j := Open(p, 1<<20, log)
	j.Append(entry(1, "a"))
	j.Append(entry(2, "b"))
	out := strings.TrimSpace(buf.String())
	if n := strings.Count(out, "\n") + 1; out == "" || n != 1 {
		t.Fatalf("want exactly one log line, got %d: %q", n, buf.String())
	}
	if _, err := Read(p); err != nil {
		t.Fatal(err)
	}
}

func TestReadSkipsGarbage(t *testing.T) {
	p := filepath.Join(t.TempDir(), FileName)
	j := Open(p, 1<<20, quiet())
	j.Append(entry(1, "a"))
	f, _ := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0o600)
	f.WriteString("not json\n{\"time\":\n")
	f.Close()
	j.Append(entry(2, "b"))
	got, err := Read(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[1].PID != 2 {
		t.Fatalf("got %+v", got)
	}
}

func TestReadMissingIsEmpty(t *testing.T) {
	got, err := Read(filepath.Join(t.TempDir(), FileName))
	if err != nil || len(got) != 0 {
		t.Fatalf("got %v, %v", got, err)
	}
}

func TestFileMode0600(t *testing.T) {
	p := filepath.Join(t.TempDir(), FileName)
	j := Open(p, 1<<20, quiet())
	j.Append(entry(1, "a"))
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
}

func readFile(path string) ([]Entry, error) {
	f, err := openIfExists(path)
	if f == nil {
		return nil, err
	}
	defer f.Close()
	return parse(f), nil
}

func TestJournalFailuresWarnedAgainEachMinute(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	dir := filepath.Join(t.TempDir(), "d")
	p := filepath.Join(dir, FileName)
	j := Open(p, 1<<20, log)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	j.now = func() time.Time { return now }
	j.Append(entry(1, "a")) // missing directory: fails
	j.Append(entry(2, "b"))
	if n, since := j.Lost(); n != 2 || !since.Equal(now) {
		t.Fatalf("lost %d since %v", n, since)
	}
	if c := strings.Count(buf.String(), "dropping entries"); c != 1 {
		t.Fatalf("%d warnings within the minute:\n%s", c, buf.String())
	}
	now = now.Add(time.Minute)
	j.Append(entry(3, "c"))
	if c := strings.Count(buf.String(), "dropping entries"); c != 2 || !strings.Contains(buf.String(), "dropped=2") {
		t.Fatalf("no second warning with the count:\n%s", buf.String())
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	j.Append(entry(4, "d"))
	if !strings.Contains(buf.String(), "observation journal writable again") {
		t.Fatalf("no recovery line:\n%s", buf.String())
	}
	if n, _ := j.Lost(); n != 3 {
		t.Fatalf("lost %d after recovery, want the 3 dropped", n)
	}
	// A later failure is warned about at once.
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	j.Append(entry(5, "e"))
	if c := strings.Count(buf.String(), "dropping entries"); c != 3 {
		t.Fatalf("a new failure was not warned about:\n%s", buf.String())
	}
}

// A rotation renames the file; its directory is synced afterwards so
// that both names survive a power loss.
func TestRotationSyncsDirectory(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, FileName)
	line, _ := json.Marshal(entry(1, "x"))
	j := Open(p, int64(len(line)+1)*2, quiet())
	var synced []string
	j.syncDir = func(d string) { synced = append(synced, d) }
	j.Append(entry(1, "x"))
	j.Append(entry(2, "x"))
	if len(synced) != 0 {
		t.Fatalf("synced without a rotation: %v", synced)
	}
	j.Append(entry(3, "x"))
	if len(synced) != 1 || synced[0] != dir {
		t.Fatalf("synced = %v, want [%s]", synced, dir)
	}
}
