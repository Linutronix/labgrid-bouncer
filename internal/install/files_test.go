// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Linutronix/labgrid-bouncer/internal/observe"
	"github.com/Linutronix/labgrid-bouncer/internal/sshdconf"
)

func TestMakeDir(t *testing.T) {
	s := rootSys(t)
	created, err := MakeDir(s, "/etc", 0o755)
	if err != nil || !created {
		t.Fatalf("created %v err %v", created, err)
	}
	fi, err := os.Stat(s.Root + "/etc")
	if err != nil || fi.Mode().Perm() != 0o755 || !fi.IsDir() {
		t.Fatalf("stat %v %v", fi, err)
	}
	created, err = MakeDir(s, "/etc", 0o700)
	if err != nil || created {
		t.Errorf("second: created %v err %v", created, err)
	}
	if _, err := MakeDir(s, "/missing/parent", 0o755); err == nil {
		t.Error("parent created implicitly")
	}
	if err := os.WriteFile(s.Root+"/file", nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := MakeDir(s, "/file", 0o755); err == nil {
		t.Error("a file taken for a directory")
	}
	if _, err := MakeDir(s, "relative", 0o755); err == nil {
		t.Error("relative path accepted")
	}
}

func TestRemoveDirOnlyEmpty(t *testing.T) {
	s := rootSys(t)
	if err := RemoveDir(s, "/gone"); err != nil {
		t.Errorf("missing: %v", err)
	}
	if err := os.MkdirAll(s.Root+"/d/sub", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := RemoveDir(s, "/d"); err == nil {
		t.Error("non-empty directory removed")
	}
	if err := RemoveDir(s, "/d/sub"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.Root + "/d/sub"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("still there: %v", err)
	}
}

func TestRemoveStateDir(t *testing.T) {
	s := rootSys(t)
	if err := RemoveStateDir(s); err != nil {
		t.Errorf("missing: %v", err)
	}
	if err := (Record{Status: "pending"}).Save(s); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.Root+StateDir+"/journal", []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RemoveStateDir(s); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.Root + StateDir); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("still there: %v", err)
	}
	if _, err := os.Stat(s.Root + "/var/lib"); err != nil {
		t.Errorf("parent gone: %v", err)
	}
}

func TestCreateFileAndRemoveIfSame(t *testing.T) {
	s := rootSys(t)
	p := "/etc/x.toml"
	if err := os.MkdirAll(s.Root+"/etc", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := CreateFile(s, p, []byte("a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(s.Root + p)
	if err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("stat %v %v", fi, err)
	}
	if err := CreateFile(s, p, []byte("b\n"), 0o644); !errors.Is(err, fs.ErrExist) {
		t.Errorf("overwrite: %v", err)
	}
	if b, _ := os.ReadFile(s.Root + p); string(b) != "a\n" {
		t.Errorf("content %q", b)
	}
	if err := RemoveFileIfSame(s, p, []byte("other\n")); err == nil {
		t.Error("changed file removed")
	}
	if _, err := os.Stat(s.Root + p); err != nil {
		t.Errorf("gone after refusal: %v", err)
	}
	if err := RemoveFileIfSame(s, p, []byte("a\n")); err != nil {
		t.Fatal(err)
	}
	if err := RemoveFileIfSame(s, p, []byte("a\n")); err != nil {
		t.Errorf("missing: %v", err)
	}
	entries, _ := os.ReadDir(s.Root + "/etc")
	if len(entries) != 0 {
		t.Errorf("left behind: %v", entries)
	}
}

func TestSystemctlAndJournal(t *testing.T) {
	var calls []string
	s := sshdconf.Sys{Root: t.TempDir(), Run: func(_ context.Context, name string, arg ...string) ([]byte, error) {
		calls = append(calls, strings.Join(append([]string{name}, arg...), " "))
		if name == "journalctl" {
			return []byte("line one\nline two\n"), nil
		}
		return nil, errors.New("exit status 1")
	}}
	err := Systemctl(context.Background(), s, "enable", "--now", "x.service")
	if err == nil || !strings.Contains(err.Error(), "systemctl enable --now x.service") {
		t.Errorf("err = %v", err)
	}
	if got := Journal(context.Background(), s); got != "line one\nline two\n" {
		t.Errorf("journal %q", got)
	}
	want := "systemctl enable --now x.service\njournalctl -u labgrid-bouncer -n 20"
	if strings.Join(calls, "\n") != want {
		t.Errorf("calls %q", calls)
	}
	if err := Systemctl(context.Background(), sshdconf.Sys{}, "daemon-reload"); err == nil {
		t.Error("nil Run accepted")
	}
}

func TestWriteAndRemoveUnit(t *testing.T) {
	s := rootSys(t)
	if err := os.MkdirAll(filepath.Dir(s.Root+UnitPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := WriteUnit(s, "unit\n"); err != nil {
		t.Fatal(err)
	}
	if err := WriteUnit(s, "unit\n"); !errors.Is(err, fs.ErrExist) {
		t.Errorf("second write: %v", err)
	}
	if err := RemoveUnit(s, "other\n"); err == nil {
		t.Error("foreign unit removed")
	}
	if err := RemoveUnit(s, "unit\n"); err != nil {
		t.Fatal(err)
	}
	if err := RemoveUnit(s, "unit\n"); err != nil {
		t.Errorf("missing: %v", err)
	}
}

func TestRemoveFile(t *testing.T) {
	s := rootSys(t)
	if err := RemoveFile(s, "/gone"); err != nil {
		t.Errorf("missing: %v", err)
	}
	if err := os.WriteFile(s.Root+"/f", []byte("edited"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := RemoveFile(s, "/f"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(s.Root + "/f"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("still there: %v", err)
	}
	if err := os.Mkdir(s.Root+"/d", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := RemoveFile(s, "/d"); err == nil {
		t.Error("a directory removed")
	}
	if err := RemoveFile(s, "relative"); err == nil {
		t.Error("relative path accepted")
	}
}

func TestRemoveUnitLinks(t *testing.T) {
	s := rootSys(t)
	wants := s.Root + "/etc/systemd/system/multi-user.target.wants"
	if err := os.MkdirAll(wants, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := RemoveUnitLinks(s); err != nil {
		t.Errorf("none: %v", err)
	}
	if err := os.Symlink(UnitPath, wants+"/labgrid-bouncer.service"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wants+"/other.service", nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := RemoveUnitLinks(s); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(wants + "/labgrid-bouncer.service"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("link left: %v", err)
	}
	if _, err := os.Lstat(wants + "/other.service"); err != nil {
		t.Errorf("other removed: %v", err)
	}
}

func TestRemoveStateFiles(t *testing.T) {
	s := rootSys(t)
	dir := s.Root + StateDir
	if err := RemoveStateFiles(s); err != nil {
		t.Errorf("no directory: %v", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	own := []string{"setup.json", ".setup-1.json", "sessions.json", ".sessions-1.tmp",
		"exporters.json", ".exporters-1.tmp", observe.FileName, observe.FileName + ".1"}
	for _, n := range append(own, "other") {
		if err := os.WriteFile(dir+"/"+n, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := RemoveStateFiles(s); err != nil {
		t.Fatal(err)
	}
	left, _ := os.ReadDir(dir)
	if len(left) != 1 || left[0].Name() != "other" {
		t.Errorf("left %v", left)
	}
}
