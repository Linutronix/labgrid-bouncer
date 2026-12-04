// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/Linutronix/labgrid-bouncer/internal/sshdconf"
)

// StateDir holds the setup record and the daemon's state.
const StateDir = "/var/lib/labgrid-bouncer"

func abs(p string) error {
	if !filepath.IsAbs(p) {
		return fmt.Errorf("install: %q is not an absolute path", p)
	}
	return nil
}

// MakeDir creates the directory path with mode when it is missing;
// its parent must exist. created says whether it made it.
func MakeDir(s sshdconf.Sys, path string, mode fs.FileMode) (created bool, err error) {
	if err := abs(path); err != nil {
		return false, err
	}
	full := s.Root + path
	if err := os.Mkdir(full, mode); err != nil {
		if errors.Is(err, fs.ErrExist) {
			if fi, serr := os.Stat(full); serr == nil && fi.IsDir() {
				return false, nil
			}
			return false, fmt.Errorf("install: %s exists and is not a directory", path)
		}
		return false, err
	}
	// The umask must not narrow the mode.
	if err := os.Chmod(full, mode); err != nil {
		os.Remove(full)
		return false, err
	}
	return true, nil
}

// RemoveDir removes path if it is an empty directory; a missing one
// is not an error.
func RemoveDir(s sshdconf.Sys, path string) error {
	if err := abs(path); err != nil {
		return err
	}
	if err := os.Remove(s.Root + path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// RemoveStateDir removes StateDir with everything in it.
func RemoveStateDir(s sshdconf.Sys) error {
	if err := StateDirSafe(s); err != nil {
		return err
	}
	return os.RemoveAll(s.Root + StateDir)
}

// CreateFile writes a new file; an existing one is left alone and
// the error wraps fs.ErrExist.
func CreateFile(s sshdconf.Sys, path string, data []byte, mode fs.FileMode) error {
	if err := abs(path); err != nil {
		return err
	}
	full := s.Root + path
	f, err := os.OpenFile(full, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	fail := func(err error) error {
		f.Close()
		os.Remove(full)
		return err
	}
	if err := f.Chmod(mode); err != nil {
		return fail(err)
	}
	if _, err := f.Write(data); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		os.Remove(full)
		return err
	}
	return nil
}

// RemoveFileIfSame removes path when its content is data. A file
// changed since it was written is kept and reported; a missing one
// is not an error.
func RemoveFileIfSame(s sshdconf.Sys, path string, data []byte) error {
	if err := abs(path); err != nil {
		return err
	}
	got, err := os.ReadFile(s.Root + path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !bytes.Equal(got, data) {
		return fmt.Errorf("install: %s was changed since setup wrote it; left in place", path)
	}
	if err := os.Remove(s.Root + path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// RemoveFile removes path whatever it holds; a missing one is not an
// error and a directory is refused.
func RemoveFile(s sshdconf.Sys, path string) error {
	if err := abs(path); err != nil {
		return err
	}
	fi, err := os.Lstat(s.Root + path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if fi.IsDir() {
		return fmt.Errorf("install: %s is a directory", path)
	}
	if err := os.Remove(s.Root + path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// RemoveUnitLinks removes the enablement links of the unit, which
// "systemctl disable" cannot remove once the unit file is gone.
func RemoveUnitLinks(s sshdconf.Sys) error {
	links, err := filepath.Glob(s.Root + filepath.Dir(UnitPath) + "/*.wants/" + filepath.Base(UnitPath))
	if err != nil {
		return err
	}
	for _, l := range links {
		if fi, err := os.Lstat(l); err != nil || fi.Mode()&fs.ModeSymlink == 0 {
			continue
		}
		if err := os.Remove(l); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// stateFiles are the bouncer's own files in StateDir: the record, the
// daemon's session table, exporter memory and journal (with its
// rotation), and their temporary files.
var stateFiles = []string{"setup.json", ".setup-*.json", "removed.json", "sessions.json", ".sessions-*.tmp",
	"exporters.json", ".exporters-*.tmp", "observations.jsonl", "observations.jsonl.1"}

// RemoveStateFiles removes the bouncer's own files from StateDir and
// leaves anything else, and the directory, in place.
func RemoveStateFiles(s sshdconf.Sys) error {
	if err := StateDirSafe(s); err != nil {
		return err
	}
	for _, pat := range stateFiles {
		matches, err := filepath.Glob(s.Root + StateDir + "/" + pat)
		if err != nil {
			return err
		}
		for _, m := range matches {
			if err := os.Remove(m); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
	}
	return nil
}

// WriteUnit writes UnitPath (0644); an existing unit is not replaced.
func WriteUnit(s sshdconf.Sys, text string) error {
	return CreateFile(s, UnitPath, []byte(text), 0o644)
}

// RemoveUnit removes UnitPath when it still holds text.
func RemoveUnit(s sshdconf.Sys, text string) error {
	return RemoveFileIfSame(s, UnitPath, []byte(text))
}

// Systemctl runs systemctl with arg.
func Systemctl(ctx context.Context, s sshdconf.Sys, arg ...string) error {
	if s.Run == nil {
		return errors.New("install: no command runner configured")
	}
	if _, err := s.Run(ctx, "systemctl", arg...); err != nil {
		return fmt.Errorf("systemctl %s: %w", strings.Join(arg, " "), err)
	}
	return nil
}

// Journal returns the daemon's last log lines, or "" when they
// cannot be read.
func Journal(ctx context.Context, s sshdconf.Sys) string {
	if s.Run == nil {
		return ""
	}
	out, _ := s.Run(ctx, "journalctl", "-u", "labgrid-bouncer", "-n", "20")
	return string(out)
}
