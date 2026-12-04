// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// OwnerStat reports the owner and mode of path, following links.
type OwnerStat func(path string) (uid uint32, mode fs.FileMode, err error)

// OSOwnerStat is the OwnerStat of the running system.
func OSOwnerStat(path string) (uint32, fs.FileMode, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return 0, 0, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, fmt.Errorf("%s: no ownership information", path)
	}
	return st.Uid, fi.Mode(), nil
}

// UnsafeError names a file or directory that someone other than root
// can change.
type UnsafeError struct {
	Path string // as stat saw it, root prefix included
	UID  uint32
	Mode fs.FileMode
}

func (e *UnsafeError) Error() string {
	if e.UID != 0 {
		return fmt.Sprintf("%s is owned by uid %d, not root (mode %04o)", e.Path, e.UID, e.Mode.Perm())
	}
	return fmt.Sprintf("%s is writable by group or others (owner root, mode %04o)", e.Path, e.Mode.Perm())
}

// Fix is the command that makes the path safe; root is the prefix
// to strip. Only paths below /etc and /usr/local are the
// administrator's to change: anything else is a system or store
// directory, or someone's home, and that layout is not supported.
func (e *UnsafeError) Fix(root string) string {
	p := strings.TrimPrefix(e.Path, root)
	if p == "" {
		p = "/"
	}
	if !strings.HasPrefix(p, "/etc/") && !strings.HasPrefix(p, "/usr/local/") {
		return "none that changes " + p + ": it lies outside /etc and /usr/local, and this layout is not supported; " +
			"place the configuration and the files it names under /etc/labgrid-bouncer (the binary under /usr/local/bin)"
	}
	var cmds []string
	if e.UID != 0 {
		cmds = append(cmds, "chown root "+p)
	}
	if e.Mode.Perm()&0o022 != 0 {
		cmds = append(cmds, "chmod go-w "+p)
	}
	return strings.Join(cmds, "; ")
}

// SafeFile applies sshd's ownership rule to path (root prefixed) and
// every directory above it and above its resolved target: owned by
// root, not writable by group or others. Whoever may change one of
// them decides what the file says. The error for an offender is an
// *UnsafeError.
func SafeFile(root string, st OwnerStat, path string) error {
	if !filepath.IsAbs(path) {
		return fmt.Errorf("%q is not an absolute path", path)
	}
	full := root + path
	resolved, err := filepath.EvalSymlinks(full)
	if err != nil {
		return err
	}
	for _, start := range []string{filepath.Dir(full), resolved} {
		for p := start; ; p = filepath.Dir(p) {
			uid, mode, err := st(p)
			if err != nil {
				return err
			}
			if uid != 0 || mode.Perm()&0o022 != 0 {
				return &UnsafeError{Path: p, UID: uid, Mode: mode}
			}
			if p == filepath.Dir(p) {
				break
			}
		}
	}
	return nil
}

// CheckFiles applies SafeFile to the configuration file at path and
// to every file it names that decides logins (the users file).
func CheckFiles(root string, st OwnerStat, path string, c Config) error {
	if err := SafeFile(root, st, path); err != nil {
		return err
	}
	if c.Users != "" {
		return SafeFile(root, st, c.Users)
	}
	return nil
}
