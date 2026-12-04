// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package metrics

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

var (
	// ErrDirMissing: the metrics file's directory does not exist.
	ErrDirMissing = errors.New("directory does not exist")
	// ErrDirUnsafe: someone other than root could change the directory.
	ErrDirUnsafe = errors.New("directory is not safe for a file root writes")
)

// fixOther is the only fix offered for an unsafe directory: changing
// the owner or mode of a shared or system directory can break the host.
const fixOther = "choose a directory owned by root and writable by root only " +
	"(node_exporter's packaged one is /var/lib/prometheus/node-exporter)"

// DirError is a metrics file directory the daemon does not write in.
// It matches ErrDirMissing or ErrDirUnsafe.
type DirError struct {
	Dir     string // as configured
	Problem string
	Fix     string // a step, "" when none
	Missing bool
}

func (e *DirError) Error() string {
	s := "metrics_file directory " + e.Dir + " " + e.Problem
	if e.Fix != "" {
		s += "; fix: " + e.Fix
	}
	return s
}

// Is matches the sentinel for the kind of problem.
func (e *DirError) Is(target error) bool {
	return target == ErrDirMissing && e.Missing || target == ErrDirUnsafe && !e.Missing
}

// OpenDir opens the directory of path (below root, a prefix for tests)
// one component at a time, each relative to the one before and with
// O_NOFOLLOW, so no symbolic link is followed anywhere on the way. The
// directory must be owned by root and writable by no one else (checked
// on the descriptor). The owner may also be the process's effective
// uid, which for the daemon, always root, is root; it lets the tests
// run unprivileged. Whoever owns a directory above it can then only
// move it, never change what is in it: root keeps writing into the
// directory this descriptor names, wherever it is moved.
func OpenDir(root, path string) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, fmt.Errorf("metrics_file %q is not a clean absolute path of a file", path)
	}
	dir := filepath.Dir(path)
	start := root
	if start == "" {
		start = "/"
	}
	fd, err := syscall.Open(start, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: start, Err: err}
	}
	at := ""
	for _, c := range strings.Split(strings.TrimPrefix(dir, "/"), "/") {
		if c == "" {
			continue
		}
		at += "/" + c
		next, err := syscall.Openat(fd, c, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		syscall.Close(fd)
		if errors.Is(err, syscall.ENOTDIR) {
			// Linux reports a link refused by O_NOFOLLOW with O_DIRECTORY
			// as ENOTDIR; this lookup only picks the message.
			if fi, lerr := os.Lstat(root + at); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
				err = syscall.ELOOP
			}
		}
		switch {
		case errors.Is(err, syscall.ENOENT):
			return nil, &DirError{Dir: dir, Problem: "does not exist", Missing: true}
		case errors.Is(err, syscall.ELOOP):
			return nil, &DirError{Dir: dir, Problem: "has a symbolic link at " + at + ", which root does not follow here",
				Fix: "name the directory without links in metrics_file"}
		case errors.Is(err, syscall.ENOTDIR):
			return nil, &DirError{Dir: dir, Problem: "is below " + at + ", which is not a directory"}
		case err != nil:
			return nil, &os.PathError{Op: "open", Path: dir, Err: err}
		}
		fd = next
	}
	d := os.NewFile(uintptr(fd), dir)
	fi, err := d.Stat()
	if err != nil {
		d.Close()
		return nil, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		d.Close()
		return nil, fmt.Errorf("%s: no ownership information", dir)
	}
	switch m := fi.Mode().Perm(); {
	case st.Uid != 0 && int(st.Uid) != os.Geteuid():
		d.Close()
		return nil, &DirError{Dir: dir, Fix: fixOther, Problem: fmt.Sprintf(
			"is owned by uid %d, not root, so its owner could replace the metrics", st.Uid)}
	case m&0o022 != 0:
		d.Close()
		return nil, &DirError{Dir: dir, Fix: fixOther, Problem: fmt.Sprintf(
			"is writable by group or others (mode %04o), so someone else could replace the metrics", st.Mode&0o7777)}
	}
	return d, nil
}

// DirSafe reports why the daemon would not write path, nil when it
// would.
func DirSafe(root, path string) error {
	d, err := OpenDir(root, path)
	if err == nil {
		d.Close()
	}
	return err
}

// File replaces the metrics file atomically. It keeps the directory
// open between writes and works only relative to it. Not safe for
// concurrent use.
type File struct {
	Path string
	Root string // prefix for tests; "" on a host
	Log  *slog.Logger

	dir   *os.File
	cause string // of the last failure logged, "" after a success
}

// Write replaces the file with data (mode 0644) through a temporary
// file and a rename in its directory. A failure is logged once per
// cause, and the first success after one; it also closes the
// directory, which the next write opens and checks afresh.
func (f *File) Write(data []byte) error {
	err := f.write(data)
	if err != nil {
		f.Close()
	}
	log := f.Log
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	switch c := cause(err); {
	case err == nil && f.cause != "":
		log.Info("metrics file written again", "path", f.Path)
		f.cause = ""
	case err != nil && c != f.cause:
		log.Warn("cannot write the metrics file; logins and sessions are not affected (logged once per cause)",
			"path", f.Path, "err", err)
		f.cause = c
	}
	return err
}

// Remove deletes the file, for a clean stop, and closes the directory.
// Errors are ignored: a file left behind only looks stale.
func (f *File) Remove() {
	if f.open() == nil {
		_ = syscall.Unlinkat(int(f.dir.Fd()), filepath.Base(f.Path))
	}
	f.Close()
}

// Close closes the directory.
func (f *File) Close() {
	if f.dir != nil {
		f.dir.Close()
		f.dir = nil
	}
}

// cause names a failure without what changes from one try to the
// next, such as a temporary file's name.
func cause(err error) string {
	var errno syscall.Errno
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrDirMissing), errors.Is(err, ErrDirUnsafe):
		return err.Error()
	case errors.As(err, &errno):
		return errno.Error()
	}
	return fmt.Sprintf("%T", err)
}

func (f *File) tmpPrefix() string { return "." + filepath.Base(f.Path) + "." }

// open opens the directory if it is not open, and removes temporary
// files of this name a crash left in it.
func (f *File) open() error {
	if f.dir != nil {
		return nil
	}
	d, err := OpenDir(f.Root, f.Path)
	if err != nil {
		return err
	}
	f.dir = d
	// A second descriptor to read the entries, close-on-exec from the
	// start: the daemon runs loginctl concurrently.
	if fd, err := syscall.Openat(int(d.Fd()), ".", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0); err == nil {
		list := os.NewFile(uintptr(fd), d.Name())
		ents, _ := list.ReadDir(-1)
		list.Close()
		for _, e := range ents {
			if n := e.Name(); strings.HasPrefix(n, f.tmpPrefix()) && strings.HasSuffix(n, ".tmp") {
				_ = syscall.Unlinkat(int(d.Fd()), n)
			}
		}
	}
	return nil
}

func (f *File) write(data []byte) error {
	if err := f.open(); err != nil {
		return err
	}
	dfd := int(f.dir.Fd())
	name := fmt.Sprintf("%s%016x.tmp", f.tmpPrefix(), rand.Uint64())
	fd, err := syscall.Openat(dfd, name,
		syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o644)
	if err != nil {
		return &os.PathError{Op: "create", Path: filepath.Join(filepath.Dir(f.Path), name), Err: err}
	}
	tmp := os.NewFile(uintptr(fd), name)
	err = tmp.Chmod(0o644) // the umask must not narrow it
	if err == nil {
		_, err = tmp.Write(data)
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		if rerr := syscall.Renameat(dfd, name, dfd, filepath.Base(f.Path)); rerr != nil {
			err = &os.PathError{Op: "rename", Path: f.Path, Err: rerr}
		}
	}
	if err != nil {
		_ = syscall.Unlinkat(dfd, name)
	}
	return err
}
