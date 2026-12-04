// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeOwner struct {
	owner map[string]uint32
	mode  map[string]fs.FileMode
}

func (f fakeOwner) stat(p string) (uint32, fs.FileMode, error) {
	m, ok := f.mode[p]
	if !ok {
		m = 0o755
	}
	return f.owner[p], m, nil
}

func safeTree(t *testing.T) (root string) {
	t.Helper()
	root = t.TempDir()
	if err := os.MkdirAll(root+"/etc/labgrid-bouncer", 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{DefaultPath, "/etc/labgrid-bouncer/users.toml"} {
		if err := os.WriteFile(root+f, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestSafeFile(t *testing.T) {
	root := safeTree(t)
	if err := SafeFile(root, fakeOwner{}.stat, DefaultPath); err != nil {
		t.Fatalf("root-owned chain: %v", err)
	}
	file, dir := root+DefaultPath, root+"/etc/labgrid-bouncer"
	for _, tc := range []struct {
		name string
		st   fakeOwner
		bad  string
		fix  string
	}{
		{"group-writable file", fakeOwner{mode: map[string]fs.FileMode{file: 0o664}}, file, "chmod go-w " + DefaultPath},
		{"foreign owner", fakeOwner{owner: map[string]uint32{file: 1000}}, file, "chown root " + DefaultPath},
		{"writable directory", fakeOwner{mode: map[string]fs.FileMode{dir: fs.ModeDir | 0o775}}, dir, "chmod go-w /etc/labgrid-bouncer"},
		{"foreign directory", fakeOwner{owner: map[string]uint32{dir: 1000}}, dir, "chown root /etc/labgrid-bouncer"},
	} {
		err := SafeFile(root, tc.st.stat, DefaultPath)
		var u *UnsafeError
		if !errors.As(err, &u) {
			t.Errorf("%s: err = %v", tc.name, err)
			continue
		}
		if u.Path != tc.bad || !strings.Contains(err.Error(), tc.bad) {
			t.Errorf("%s: names %q: %v", tc.name, u.Path, err)
		}
		if fix := u.Fix(root); !strings.Contains(fix, tc.fix) {
			t.Errorf("%s: fix %q lacks %q", tc.name, fix, tc.fix)
		}
	}
}

// A symlink's target and the directories above it are checked too.
func TestSafeFileSymlink(t *testing.T) {
	root := safeTree(t)
	evil := root + "/home/alice/config.toml"
	if err := os.MkdirAll(filepath.Dir(evil), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(evil, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	link := "/etc/labgrid-bouncer/link.toml"
	if err := os.Symlink(evil, root+link); err != nil {
		t.Fatal(err)
	}
	st := fakeOwner{owner: map[string]uint32{root + "/home/alice": 1000}}
	if err := SafeFile(root, st.stat, link); err == nil || !strings.Contains(err.Error(), "/home/alice") {
		t.Errorf("err = %v", err)
	}
}

func TestCheckFilesUsers(t *testing.T) {
	root := safeTree(t)
	users := root + "/etc/labgrid-bouncer/users.toml"
	st := fakeOwner{mode: map[string]fs.FileMode{users: 0o666}}
	c := Config{Users: "/etc/labgrid-bouncer/users.toml"}
	if err := CheckFiles(root, st.stat, DefaultPath, c); err == nil || !strings.Contains(err.Error(), "users.toml") {
		t.Errorf("err = %v", err)
	}
	if err := CheckFiles(root, st.stat, DefaultPath, Config{}); err != nil {
		t.Errorf("without users: %v", err)
	}
}

func TestSafeFileMissing(t *testing.T) {
	root := safeTree(t)
	if err := SafeFile(root, fakeOwner{}.stat, "/etc/labgrid-bouncer/absent.toml"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("err = %v", err)
	}
	if err := SafeFile(root, fakeOwner{}.stat, "relative.toml"); err == nil {
		t.Error("relative path accepted")
	}
}

// Outside /etc and /usr/local the offender is a system or store
// directory, or someone's home: the fix never changes it, it says the
// layout is not supported.
func TestUnsafeFixOutsideEtc(t *testing.T) {
	for _, p := range []string{"/nix/store/abc-config", "/home/alice", "/", "/etc", "/usr", "/var/lib"} {
		u := &UnsafeError{Path: "/r" + p, UID: 1000, Mode: fs.ModeDir | 0o775}
		fix := u.Fix("/r")
		if strings.Contains(fix, "chmod") || strings.Contains(fix, "chown") ||
			!strings.Contains(fix, "not supported") || !strings.Contains(fix, "/etc/labgrid-bouncer") {
			t.Errorf("%s: fix %q", p, fix)
		}
	}
	for _, p := range []string{"/etc/labgrid-bouncer", "/usr/local/etc/lb.toml"} {
		u := &UnsafeError{Path: p, Mode: 0o664}
		if fix := u.Fix(""); fix != "chmod go-w "+p {
			t.Errorf("%s: fix %q", p, fix)
		}
	}
}
