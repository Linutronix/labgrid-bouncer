// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/Linutronix/labgrid-bouncer/internal/config"
	"github.com/Linutronix/labgrid-bouncer/internal/sshdconf"
)

// StateDirSafe refuses a StateDir that someone other than this
// process's user (root) could change: a symbolic link, not a
// directory, another owner, or writable by group or others. Root's
// setup, remove and check-setup read and delete in it, and whoever
// can change it could point them at any file. A missing directory is
// safe.
func StateDirSafe(s sshdconf.Sys) error {
	if err := stateParentsSafe(s); err != nil {
		return err
	}
	fi, err := os.Lstat(s.Root + StateDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	fix := fmt.Sprintf("fix: chown root:root %s; chmod 0700 %s", StateDir, StateDir)
	switch {
	case fi.Mode()&fs.ModeSymlink != 0:
		return fmt.Errorf("%s is a symbolic link; root's setup and remove do not follow it: replace it by a directory (mkdir -m 0700 %s) holding what the link pointed to", StateDir, StateDir)
	case !fi.IsDir():
		return fmt.Errorf("%s is not a directory", StateDir)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%s: no ownership information", StateDir)
	}
	if int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%s is owned by uid %d, not root (mode %04o): someone else can change what root's setup and remove read and delete in it; %s", StateDir, st.Uid, fi.Mode().Perm(), fix)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s is writable by group or others (mode %04o): someone else can change what root's setup and remove read and delete in it; %s", StateDir, fi.Mode().Perm(), fix)
	}
	return nil
}

// stateParentsSafe applies the configuration file rule to the
// directories above StateDir, as named and as resolved: whoever can
// write one can replace the state directory.
func stateParentsSafe(s sshdconf.Sys) error {
	full := s.Root + filepath.Dir(StateDir)
	resolved, err := filepath.EvalSymlinks(full)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, start := range []string{full, resolved} {
		for p := start; s.Root == "" || strings.HasPrefix(p, s.Root+"/"); p = filepath.Dir(p) {
			fi, err := os.Stat(p)
			if err != nil {
				return err
			}
			st, ok := fi.Sys().(*syscall.Stat_t)
			if !ok {
				return fmt.Errorf("%s: no ownership information", p)
			}
			if (st.Uid != 0 && int(st.Uid) != os.Geteuid()) || fi.Mode().Perm()&0o022 != 0 {
				host := strings.TrimPrefix(p, s.Root)
				if host == "" {
					host = "/"
				}
				u := &config.UnsafeError{Path: host, UID: st.Uid, Mode: fi.Mode()}
				if int(st.Uid) == os.Geteuid() {
					u.UID = 0
				}
				return fmt.Errorf("%v: someone other than root can replace %s below it. Fix: %s", u, StateDir, u.Fix(""))
			}
			if p == filepath.Dir(p) {
				break
			}
		}
	}
	return nil
}

// readNoFollow reads a regular file without following a link.
func readNoFollow(path string) ([]byte, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("%s is a symbolic link", path)
		}
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	return io.ReadAll(f)
}
