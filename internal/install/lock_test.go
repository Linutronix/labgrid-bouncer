// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Linutronix/labgrid-bouncer/internal/sshdconf"
)

func lockRoot(t *testing.T) sshdconf.Sys {
	t.Helper()
	root := t.TempDir()
	if err := os.Mkdir(root+"/run", 0o755); err != nil {
		t.Fatal(err)
	}
	return sshdconf.Sys{Root: root}
}

func TestLockExcludesSecond(t *testing.T) {
	s := lockRoot(t)
	unlock, err := Lock(s, "setup")
	if err != nil {
		t.Fatal(err)
	}
	_, err = Lock(s, "remove")
	if err == nil {
		t.Fatal("second lock taken while the first is held")
	}
	if !strings.Contains(err.Error(), "setup") || !strings.Contains(err.Error(), "pid") {
		t.Errorf("message does not name the holder: %v", err)
	}
	h, held := LockHolder(s)
	if !held || !strings.Contains(h, "setup") {
		t.Errorf("holder %q held %v", h, held)
	}
	unlock()
	unlock2, err := Lock(s, "remove")
	if err != nil {
		t.Fatalf("lock after unlock: %v", err)
	}
	unlock2()
	if _, held := LockHolder(s); held {
		t.Error("held after unlock")
	}
}

func TestLockRefusesSymlink(t *testing.T) {
	s := lockRoot(t)
	if err := os.Symlink(s.Root+"/elsewhere", s.Root+LockPath); err != nil {
		t.Fatal(err)
	}
	if _, err := Lock(s, "setup"); err == nil {
		t.Fatal("lock followed a symlink")
	}
	if _, err := os.Lstat(s.Root + "/elsewhere"); err == nil {
		t.Error("symlink target created")
	}
}

func TestLockHolderWithoutFile(t *testing.T) {
	s := lockRoot(t)
	if _, held := LockHolder(s); held {
		t.Error("held without a lock file")
	}
	if _, err := os.Lstat(s.Root + LockPath); err == nil {
		t.Error("LockHolder created the file")
	}
}

// The refusal names the holder's pid and the way out of a hung run.
func TestLockRefusalSaysWhatToDoWhenHung(t *testing.T) {
	s := lockRoot(t)
	unlock, err := Lock(s, "setup")
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	_, err = Lock(s, "remove")
	if err == nil {
		t.Fatal("second lock taken")
	}
	pid := strconv.Itoa(os.Getpid())
	for _, want := range []string{"pid " + pid, "kill " + pid, `"labgrid-bouncer remove"`, "setup again"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("message lacks %q: %v", want, err)
		}
	}
}

// LockHolder must never make a setup or remove started at the same
// moment refuse.
func TestLockHolderNeverBlocksALock(t *testing.T) {
	s := lockRoot(t)
	unlock, err := Lock(s, "setup")
	if err != nil {
		t.Fatal(err)
	}
	unlock()
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
				LockHolder(s)
			}
		}
	}()
	for i := 0; i < 2000; i++ {
		unlock, err := Lock(s, "setup")
		if err != nil {
			close(stop)
			<-done
			t.Fatalf("lock refused while only LockHolder ran (try %d): %v", i, err)
		}
		unlock()
	}
	close(stop)
	<-done
}

// Without /run the lock cannot be taken; the message says why.
func TestLockMissingRun(t *testing.T) {
	s := sshdconf.Sys{Root: t.TempDir()}
	_, err := Lock(s, "setup")
	if err == nil || !strings.Contains(err.Error(), "/run does not exist") {
		t.Fatalf("%v", err)
	}
	if h, held := LockHolder(s); held {
		t.Errorf("held by %q without /run", h)
	}
}

// A run that loses the race reads the holder's name in the moment
// between the winner's flock and its writing that name: the refusal
// still names the winner's pid.
func TestLockRefusalNamesHolderWritingLate(t *testing.T) {
	s := lockRoot(t)
	f, err := os.OpenFile(s.Root+LockPath, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		time.Sleep(30 * time.Millisecond)
		_, _ = f.WriteAt([]byte("labgrid-bouncer setup (pid 4242)\n"), 0)
	}()
	_, err = Lock(s, "remove")
	<-done
	if err == nil || !strings.Contains(err.Error(), "labgrid-bouncer setup (pid 4242) is running") {
		t.Errorf("refusal does not name the holder that wrote its name late: %v", err)
	}
}

func TestLockHolderReadsTheTableAgain(t *testing.T) {
	s := lockRoot(t)
	unlock, err := Lock(s, "setup")
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	read := readLocks
	defer func() { readLocks = read }()
	calls := 0
	readLocks = func() ([]byte, error) {
		calls++
		if calls == 1 {
			return []byte("1: FLOCK  ADVISORY  WRITE 1 00:00:1 0 EOF\n"), nil
		}
		return read()
	}
	if h, held := LockHolder(s); !held || !strings.Contains(h, "setup") {
		t.Errorf("holder %q held %v after a read that missed the lock", h, held)
	}
	if calls < 2 {
		t.Errorf("the table was read %d time(s)", calls)
	}
}
