// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Linutronix/labgrid-bouncer/internal/sshdconf"
)

// LockPath serialises setup and remove. It lives in /run, which is
// root's, exists before either runs and is not touched by remove
// --purge, so a waiter never holds a lock on a deleted file.
const LockPath = "/run/labgrid-bouncer-setup.lock"

// holderWait bounds how long a refused run waits for the holder's name.
const holderWait = 500 * time.Millisecond

// Lock takes the exclusive lock for one run of what ("setup" or
// "remove") and returns its release. It does not wait: when another
// run holds it the error names that run and its pid. The lock is
// released by the kernel when the process dies.
func Lock(s sshdconf.Sys, what string) (unlock func(), err error) {
	path := s.Root + LockPath
	fd, err := syscall.Open(path, syscall.O_RDWR|syscall.O_CREAT|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		if _, serr := os.Stat(s.Root + "/run"); errors.Is(serr, fs.ErrNotExist) {
			return nil, fmt.Errorf("/run does not exist: setup and remove take their lock %s there; create it (mkdir -m 0755 /run, normally a tmpfs mounted at boot) and run %s again", LockPath, what)
		}
		return nil, fmt.Errorf("lock %s: %w", LockPath, err)
	}
	f := os.NewFile(uintptr(fd), path)
	if err := ownLockFile(f); err != nil {
		f.Close()
		return nil, err
	}
	if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		holder := readHolder(f)
		// The holder writes its name just after taking the lock; a run
		// started at the same moment may read before it does.
		for wait := time.Now().Add(holderWait); holder == "" && time.Now().Before(wait); {
			time.Sleep(5 * time.Millisecond)
			holder = readHolder(f)
		}
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			stop := "stop it"
			if pid := holderPID(holder); pid != "" {
				stop = "stop it (kill " + pid + ")"
			}
			if holder == "" {
				holder = "another setup or remove"
			}
			return nil, fmt.Errorf("%s is running (lock %s); wait for it to end, then run %s again. "+
				"If it hangs, %s, then run \"labgrid-bouncer remove\" (it finishes or undoes what that run left) or setup again", holder, LockPath, what, stop)
		}
		return nil, fmt.Errorf("lock %s: %w", LockPath, err)
	}
	if err := f.Truncate(0); err == nil {
		_, _ = f.WriteAt([]byte(fmt.Sprintf("labgrid-bouncer %s (pid %d)\n", what, os.Getpid())), 0)
	}
	return func() {
		_ = f.Truncate(0)
		f.Close()
	}, nil
}

// LockHolder reports the run that holds the lock, if any. It creates
// nothing and takes no lock: the kernel's table of locks says whether
// one is held, so a setup started at the same moment never sees this
// as a holder.
func LockHolder(s sshdconf.Sys) (holder string, held bool) {
	path := s.Root + LockPath
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", false
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	holder = readHolder(f)
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return holder, holder != ""
	}
	locked, ok := flockHeld(st)
	if !ok {
		// Without /proc/locks: the holder writes its name and clears it
		// when it ends.
		return holder, holder != ""
	}
	if !locked {
		return "", false
	}
	if holder == "" {
		holder = "a setup or remove"
	}
	return holder, true
}

// flockHeld looks the file up in /proc/locks; ok is false when that
// table cannot be read.
func flockHeld(st syscall.Stat_t) (held, ok bool) {
	// The kernel hands the table out in pieces, and a lock that goes
	// away between two of them makes it skip one that stays. Only
	// several readings that all miss the lock say it is not held.
	for i := 0; i < lockReadings; i++ {
		data, err := readLocks()
		if err != nil {
			return false, false
		}
		if inLocks(data, st) {
			return true, true
		}
	}
	return false, true
}

const lockReadings = 4

var readLocks = func() ([]byte, error) { return os.ReadFile("/proc/locks") }

func inLocks(data []byte, st syscall.Stat_t) bool {
	// "1: FLOCK  ADVISORY  WRITE 1234 08:01:5678 0 EOF"; a waiter's
	// line has "->" after the number and holds nothing.
	dev := uint64(st.Dev)
	major := (dev>>8)&0xfff | (dev>>32)&^uint64(0xfff)
	minor := dev&0xff | (dev>>12)&^uint64(0xff)
	id := fmt.Sprintf("%02x:%02x:%d", major, minor, st.Ino)
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) >= 6 && f[1] == "FLOCK" && f[5] == id {
			return true
		}
	}
	return false
}

// holderPID is the pid in a holder's name, "" when there is none.
func holderPID(holder string) string {
	_, rest, ok := strings.Cut(holder, "(pid ")
	if !ok {
		return ""
	}
	pid, _, _ := strings.Cut(rest, ")")
	if _, err := strconv.Atoi(pid); err != nil {
		return ""
	}
	return pid
}

// LockHeldBySelf reports whether holder names this process.
func LockHeldBySelf(holder string) bool {
	return strings.HasSuffix(holder, fmt.Sprintf("(pid %d)", os.Getpid()))
}

func readHolder(f *os.File) string {
	b := make([]byte, 128)
	n, _ := f.ReadAt(b, 0)
	return strings.TrimSpace(string(b[:n]))
}

// ownLockFile refuses a lock file that is not a regular file owned by
// this process's user: one planted by someone else could be held by
// them for ever.
func ownLockFile(f *os.File) error {
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.Mode().IsRegular() || !ok || int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("lock %s is not a regular file owned by this user; delete it and run the command again", LockPath)
	}
	return nil
}
