// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeStat struct {
	owner map[string]uint32
	mode  map[string]fs.FileMode
}

func (f fakeStat) stat(p string) (uint32, fs.FileMode, error) {
	m, ok := f.mode[p]
	if !ok {
		m = 0o755
	}
	return f.owner[p], m, nil // owner defaults to 0 (root)
}

func TestSafePath(t *testing.T) {
	root := t.TempDir()
	s := rootSys(t)
	s.Root = root
	dir := filepath.Join(root, "usr", "local", "bin")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "labgrid-bouncer")
	if err := os.WriteFile(bin, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	const rel = "/usr/local/bin/labgrid-bouncer"
	ok := fakeStat{}
	if err := SafePath(s, ok.stat, rel); err != nil {
		t.Fatalf("root-owned chain: %v", err)
	}

	tests := []struct {
		name string
		st   fakeStat
		path string
		bad  string // what the error must name
	}{
		{"group-writable file", fakeStat{mode: map[string]fs.FileMode{bin: 0o775}}, rel, bin},
		{"world-writable parent", fakeStat{mode: map[string]fs.FileMode{dir: 0o757}}, rel, dir},
		{"foreign owner", fakeStat{owner: map[string]uint32{dir: 1000}}, rel, dir},
	}
	for _, tc := range tests {
		err := SafePath(s, tc.st.stat, tc.path)
		if err == nil || !strings.Contains(err.Error(), tc.bad) {
			t.Errorf("%s: err = %v, want it to name %s", tc.name, err, tc.bad)
		}
	}

	// A symlink is followed and its target checked.
	evil := filepath.Join(root, "tmp", "evil")
	if err := os.MkdirAll(filepath.Dir(evil), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(evil, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(evil, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	st := fakeStat{owner: map[string]uint32{evil: 1000}}
	err := SafePath(s, st.stat, "/usr/local/bin/link")
	if err == nil || !strings.Contains(err.Error(), evil) {
		t.Errorf("symlink: err = %v, want it to name %s", err, evil)
	}

	if err := SafePath(s, ok.stat, "/usr/local/bin/absent"); err == nil {
		t.Error("missing file accepted")
	}
}

func TestSafePathRefusesRelative(t *testing.T) {
	s := rootSys(t)
	for _, p := range []string{"labgrid-bouncer", "./bin/x", ""} {
		if err := SafePath(s, fakeStat{}.stat, p); err == nil {
			t.Errorf("%q accepted", p)
		}
	}
}
