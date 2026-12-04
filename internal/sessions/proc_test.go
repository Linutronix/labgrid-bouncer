// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package sessions

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strconv"
	"syscall"
	"testing"
	"time"
)

func writeStat(t *testing.T, root string, pid int, content string) {
	t.Helper()
	d := filepath.Join(root, itoa(pid))
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "stat"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

// statLine builds a stat line with the given comm, state, ppid and
// start time; fields 5..21 are filler.
func statLine(pid int, comm, state string, ppid int, start uint64) string {
	s := itoa(pid) + " (" + comm + ") " + state + " " + itoa(ppid)
	for i := 5; i <= 21; i++ {
		s += " 0"
	}
	return s + " " + itoa(int(start)) + " 0 0\n"
}

func TestParseStatOddComm(t *testing.T) {
	line := statLine(42, "(a) b)", "S", 7, 123456)
	st, ppid, start, ok := parseStat([]byte(line))
	if !ok || st != 'S' || ppid != 7 || start != 123456 {
		t.Fatalf("got %c %d %d %v", st, ppid, start, ok)
	}
	if _, _, _, ok := parseStat([]byte("garbage")); ok {
		t.Fatal("garbage parsed")
	}
}

func TestFakeProcTree(t *testing.T) {
	root := t.TempDir()
	writeStat(t, root, 10, statLine(10, "sshd (x)", "S", 1, 1000))
	writeStat(t, root, 11, statLine(11, "sh", "S", 10, 1001))
	writeStat(t, root, 12, statLine(12, "sleep", "S", 11, 1002))
	writeStat(t, root, 13, statLine(13, "other", "S", 1, 1003))
	writeStat(t, root, 14, statLine(14, "zomb", "Z", 1, 1004))
	if err := os.MkdirAll(filepath.Join(root, "15"), 0o755); err != nil {
		t.Fatal(err) // vanished: no stat file
	}
	if err := os.MkdirAll(filepath.Join(root, "self"), 0o755); err != nil {
		t.Fatal(err)
	}
	p := OSProcs(root)
	tree := p.Tree(10)
	sort.Ints(tree[1:])
	if !reflect.DeepEqual(tree, []int{10, 11, 12}) {
		t.Fatalf("tree = %v", tree)
	}
	if s, ok := p.Start(10); !ok || s != 1000 {
		t.Fatalf("start = %d %v", s, ok)
	}
	if _, ok := p.Start(14); ok {
		t.Fatal("zombie counted alive")
	}
	if _, ok := p.Start(99); ok {
		t.Fatal("missing counted alive")
	}
}

func TestOSProcsRealTree(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs /proc")
	}
	cmd := exec.Command("sh", "-c", "sleep 60 & sleep 60 & wait")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pgid := cmd.Process.Pid
	waited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(waited) }()
	t.Cleanup(func() {
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		select {
		case <-waited:
		case <-time.After(5 * time.Second):
		}
	})

	p := OSProcs("/proc")
	var tree []int
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if tree = p.Tree(pgid); len(tree) == 3 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if len(tree) != 3 || tree[0] != pgid {
		t.Fatalf("tree = %v", tree)
	}
	s1, ok1 := p.Start(pgid)
	s2, ok2 := p.Start(pgid)
	if !ok1 || !ok2 || s1 != s2 || s1 == 0 {
		t.Fatalf("start %d %d %v %v", s1, s2, ok1, ok2)
	}

	tb := openT(t, filepath.Join(t.TempDir(), "s.json"), nil)
	tb.Add(Session{Names: []string{"alice"}, PID: pgid, Start: s1})
	ended := Reap(tb, p, func(Session) bool { return false }, false, nil)
	if len(ended) != 1 {
		t.Fatalf("ended = %v", ended)
	}
	deadline = time.Now().Add(2 * time.Second)
	for {
		alive := 0
		for _, pid := range tree {
			if _, ok := p.Start(pid); ok {
				alive++
			}
		}
		if alive == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d processes still alive", alive)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestOSProcsParent(t *testing.T) {
	root := t.TempDir()
	writeStat(t, root, 10, statLine(10, "a) (b", "S", 7, 1000))
	writeStat(t, root, 14, statLine(14, "zomb", "Z", 1, 1004))
	p := OSProcs(root)
	if pp, ok := p.Parent(10); !ok || pp != 7 {
		t.Fatalf("parent = %d %v", pp, ok)
	}
	if _, ok := p.Parent(99); ok {
		t.Fatal("missing pid has a parent")
	}
	if _, ok := p.Parent(14); ok {
		t.Fatal("zombie has a parent")
	}
}

func TestOSProcsUID(t *testing.T) {
	root := t.TempDir()
	writeStat(t, root, 10, statLine(10, "sshd", "S", 1, 1000))
	writeStat(t, root, 11, statLine(11, "sshd", "S", 1, 1001))
	writeStat(t, root, 12, statLine(12, "sshd", "S", 1, 1002))
	status := func(pid int, content string) {
		t.Helper()
		f := filepath.Join(root, itoa(pid), "status")
		if err := os.WriteFile(f, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Real uid is the first of the four values; effective differs here.
	status(10, "Name:\tsshd\nUid:\t0\t1500\t0\t0\nGid:\t0\t0\t0\t0\n")
	status(11, "Name:\tsshd\nUid:\t1500\t0\t0\t0\n")
	status(12, "Name:\tsshd\nUid:\tnope\n")
	p := OSProcs(root)
	if uid, ok := p.UID(10); !ok || uid != 0 {
		t.Fatalf("uid(10) = %d %v, want 0 true", uid, ok)
	}
	if uid, ok := p.UID(11); !ok || uid != 1500 {
		t.Fatalf("uid(11) = %d %v, want 1500 true", uid, ok)
	}
	if _, ok := p.UID(12); ok {
		t.Fatal("malformed Uid line gave a uid")
	}
	if _, ok := p.UID(99); ok {
		t.Fatal("missing pid gave a uid")
	}
}
