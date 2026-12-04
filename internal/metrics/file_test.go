// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package metrics

import (
	"bytes"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// safeRoot is a test root no one else can write, whatever the umask.
func safeRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	return root
}

func mkdirMode(t *testing.T, p string, mode fs.FileMode) {
	t.Helper()
	if err := os.Mkdir(p, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
}

func newFile(t *testing.T, root, path string) (*File, *bytes.Buffer) {
	t.Helper()
	var logs bytes.Buffer
	f := &File{Path: path, Root: root, Log: slog.New(slog.NewTextHandler(&logs, nil))}
	t.Cleanup(f.Close)
	return f, &logs
}

func names(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

func TestFileWritesAtomically(t *testing.T) {
	root := safeRoot(t)
	if err := os.MkdirAll(root+"/var/lib/textfile", 0o755); err != nil {
		t.Fatal(err)
	}
	f, _ := newFile(t, root, "/var/lib/textfile/labgrid-bouncer.prom")
	for _, text := range []string{"a 1\n", "a 2\n"} {
		if err := f.Write([]byte(text)); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(root + "/var/lib/textfile/labgrid-bouncer.prom")
		if err != nil || string(got) != text {
			t.Fatalf("file = %q, %v", got, err)
		}
	}
	fi, err := os.Stat(root + "/var/lib/textfile/labgrid-bouncer.prom")
	if err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("mode = %v, %v", fi.Mode(), err)
	}
	if n := names(t, root+"/var/lib/textfile"); len(n) != 1 {
		t.Fatalf("left behind: %v", n)
	}
}

// A link at the file's name is replaced, never written through. Only
// root can put one there; this is the rename's own guarantee.
func TestFileReplacesLinkAtItsName(t *testing.T) {
	root := safeRoot(t)
	mkdirMode(t, root+"/m", 0o755)
	victim := filepath.Join(root, "victim")
	if err := os.WriteFile(victim, []byte("keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, root+"/m/x.prom"); err != nil {
		t.Fatal(err)
	}
	f, _ := newFile(t, root, "/m/x.prom")
	if err := f.Write([]byte("a 1\n")); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep\n" {
		t.Fatalf("written through the link: %q", b)
	}
	if fi, err := os.Lstat(root + "/m/x.prom"); err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("not replaced: %v %v", fi, err)
	}
}

func TestDirSafe(t *testing.T) {
	root := safeRoot(t)
	mkdirMode(t, root+"/ok", 0o755)
	mkdirMode(t, root+"/open", 0o777) // a parent anyone may change
	mkdirMode(t, root+"/open/sub", 0o755)
	mkdirMode(t, root+"/groupw", 0o775)
	mkdirMode(t, root+"/sticky", 0o1777)
	if err := os.Symlink(root+"/ok", root+"/link"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("ok", root+"/rel"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(root+"/missing", root+"/dangling"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(root+"/plain", nil, 0o644); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		path string
		want error // nil: safe
		says string
	}{
		{"/ok/x.prom", nil, ""},
		{"/open/sub/x.prom", nil, ""},
		{"/missing/x.prom", ErrDirMissing, "does not exist"},
		{"/ok/missing/x.prom", ErrDirMissing, "does not exist"},
		{"/link/x.prom", ErrDirUnsafe, "symbolic link at /link"},
		{"/rel/x.prom", ErrDirUnsafe, "symbolic link at /rel"},
		{"/dangling/x.prom", ErrDirUnsafe, "symbolic link at /dangling"},
		{"/groupw/x.prom", ErrDirUnsafe, "writable by group or others"},
		{"/sticky/x.prom", ErrDirUnsafe, "writable by group or others"},
		{"/open/x.prom", ErrDirUnsafe, "writable by group or others"},
		{"/plain/x.prom", ErrDirUnsafe, "/plain, which is not a directory"},
	}
	for _, c := range cases {
		err := DirSafe(root, c.path)
		switch {
		case c.want == nil && err != nil:
			t.Errorf("%s: %v", c.path, err)
		case c.want != nil && !errors.Is(err, c.want):
			t.Errorf("%s: err = %v, want %v", c.path, err, c.want)
		case c.want != nil && !strings.Contains(err.Error(), c.says):
			t.Errorf("%s: %v lacks %q", c.path, err, c.says)
		case err != nil && strings.Contains(err.Error(), root):
			t.Errorf("%s: test root in %v", c.path, err)
		}
		// No fix may change a directory: only another one is safe.
		var de *DirError
		if errors.As(err, &de) && (strings.Contains(de.Fix, "chmod") || strings.Contains(de.Fix, "chown")) {
			t.Errorf("%s: fix %q changes a directory", c.path, de.Fix)
		}
	}
	for _, bad := range []string{"relative/x.prom", "/a/../x.prom", "/"} {
		if err := DirSafe(root, bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// The owner of a parent directory can move the directory away and put
// a link to anywhere at its name: root keeps writing into the
// directory it opened, which only root can change.
func TestFileKeepsItsDirectory(t *testing.T) {
	root := safeRoot(t)
	mkdirMode(t, root+"/svc", 0o755) // stands for a service account's home
	mkdirMode(t, root+"/svc/textfile", 0o755)
	mkdirMode(t, root+"/victim", 0o755)
	f, _ := newFile(t, root, "/svc/textfile/x.prom")
	if err := f.Write([]byte("a 1\n")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(root+"/svc/textfile", root+"/svc/moved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(root+"/victim", root+"/svc/textfile"); err != nil {
		t.Fatal(err)
	}
	if err := f.Write([]byte("a 2\n")); err != nil {
		t.Fatal(err)
	}
	if n := names(t, root+"/victim"); len(n) != 0 {
		t.Fatalf("written through the swapped name: %v", n)
	}
	if b, _ := os.ReadFile(root + "/svc/moved/x.prom"); string(b) != "a 2\n" {
		t.Fatalf("moved directory holds %q", b)
	}
	f.Remove()
	if n := names(t, root+"/svc/moved"); len(n) != 0 {
		t.Fatalf("not removed: %v", n)
	}
	if n := names(t, root+"/victim"); len(n) != 0 {
		t.Fatalf("victim changed: %v", n)
	}
}

// A directory removed after it was opened fails the next write; the
// one after opens the path afresh.
func TestFileReopensAfterFailure(t *testing.T) {
	root := safeRoot(t)
	mkdirMode(t, root+"/m", 0o755)
	f, _ := newFile(t, root, "/m/x.prom")
	if err := f.Write([]byte("a 1\n")); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(root + "/m"); err != nil {
		t.Fatal(err)
	}
	if err := f.Write([]byte("a 2\n")); err == nil {
		t.Fatal("wrote into a removed directory")
	}
	mkdirMode(t, root+"/m", 0o755)
	if err := f.Write([]byte("a 3\n")); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(root + "/m/x.prom"); string(b) != "a 3\n" {
		t.Fatalf("file = %q", b)
	}
}

// Temporary files of this name left by a crash go when the directory
// is opened; nothing else in it is touched.
func TestFileRemovesLeftoverTemporaries(t *testing.T) {
	root := safeRoot(t)
	mkdirMode(t, root+"/m", 0o755)
	for _, n := range []string{".x.prom.1a2b.tmp", ".x.prom.ff.tmp", "other.prom", ".y.prom.1a.tmp", ".x.prom.keep"} {
		if err := os.WriteFile(root+"/m/"+n, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	f, _ := newFile(t, root, "/m/x.prom")
	if err := f.Write([]byte("a 1\n")); err != nil {
		t.Fatal(err)
	}
	got := names(t, root+"/m")
	slices.Sort(got)
	want := []string{".x.prom.keep", ".y.prom.1a.tmp", "other.prom", "x.prom"}
	if !slices.Equal(got, want) {
		t.Fatalf("names = %v, want %v", got, want)
	}
}

// Remove deletes the file on a clean stop, also when this run never
// wrote it.
func TestFileRemove(t *testing.T) {
	root := safeRoot(t)
	mkdirMode(t, root+"/m", 0o755)
	if err := os.WriteFile(root+"/m/x.prom", []byte("old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f, _ := newFile(t, root, "/m/x.prom")
	f.Remove()
	if n := names(t, root+"/m"); len(n) != 0 {
		t.Fatalf("left: %v", n)
	}
	missing, _ := newFile(t, root, "/none/x.prom")
	missing.Remove() // nothing to do, no panic
}

// A failure is logged once per cause, its recovery once, and the next
// different failure again.
func TestFileLogsOncePerCause(t *testing.T) {
	root := safeRoot(t)
	f, logs := newFile(t, root, "/m/x.prom")
	for range 3 {
		if err := f.Write([]byte("a 1\n")); !errors.Is(err, ErrDirMissing) {
			t.Fatalf("err = %v", err)
		}
	}
	if n := strings.Count(logs.String(), "level=WARN"); n != 1 {
		t.Fatalf("%d warnings:\n%s", n, logs)
	}
	mkdirMode(t, root+"/m", 0o777)
	for range 2 {
		if err := f.Write([]byte("a 1\n")); !errors.Is(err, ErrDirUnsafe) {
			t.Fatalf("err = %v", err)
		}
	}
	if n := strings.Count(logs.String(), "level=WARN"); n != 2 {
		t.Fatalf("%d warnings:\n%s", n, logs)
	}
	if err := os.Chmod(root+"/m", 0o755); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := f.Write([]byte("a 1\n")); err != nil {
			t.Fatal(err)
		}
	}
	if n := strings.Count(logs.String(), "metrics file written again"); n != 1 {
		t.Fatalf("recovery logged %d times:\n%s", n, logs)
	}
}

// A directory the writer cannot write in fails the write, logged once,
// and leaves nothing behind.
func TestFileUnwritableDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes in any directory")
	}
	root := safeRoot(t)
	mkdirMode(t, root+"/m", 0o555)
	t.Cleanup(func() { _ = os.Chmod(root+"/m", 0o755) })
	f, logs := newFile(t, root, "/m/x.prom")
	for range 3 {
		if err := f.Write([]byte("a 1\n")); !errors.Is(err, fs.ErrPermission) {
			t.Fatalf("err = %v", err)
		}
	}
	if n := strings.Count(logs.String(), "level=WARN"); n != 1 {
		t.Fatalf("%d warnings:\n%s", n, logs)
	}
	if n := names(t, root+"/m"); len(n) != 0 {
		t.Fatalf("left behind: %v", n)
	}
}
