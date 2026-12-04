// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package sessions

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// Procs is the view of the process table that Reap needs.
type Procs interface {
	Start(pid int) (uint64, bool) // false: no such process
	Parent(pid int) (int, bool)   // false: no such process
	UID(pid int) (int, bool)      // real uid; false: unreadable
	Tree(pid int) []int           // pid first, then all descendants
	Signal(pid int, sig syscall.Signal) error
}

type osProcs struct{ root string }

// OSProcs reads process state under procRoot ("/proc") and signals
// with kill(2).
func OSProcs(procRoot string) Procs { return osProcs{root: procRoot} }

// parseStat extracts state, parent pid and start time from a stat
// file. It cuts after the last ")" because the command name may hold
// spaces and parentheses.
func parseStat(b []byte) (state byte, ppid int, start uint64, ok bool) {
	i := bytes.LastIndexByte(b, ')')
	if i < 0 {
		return 0, 0, 0, false
	}
	// f[0] is field 3 (state), so field n is f[n-3].
	f := strings.Fields(string(b[i+1:]))
	if len(f) < 20 || len(f[0]) != 1 {
		return 0, 0, 0, false
	}
	pp, err := strconv.Atoi(f[1])
	if err != nil {
		return 0, 0, 0, false
	}
	st, err := strconv.ParseUint(f[19], 10, 64)
	if err != nil {
		return 0, 0, 0, false
	}
	return f[0][0], pp, st, true
}

func (o osProcs) stat(pid int) (state byte, ppid int, start uint64, ok bool) {
	b, err := os.ReadFile(filepath.Join(o.root, strconv.Itoa(pid), "stat"))
	if err != nil {
		return 0, 0, 0, false
	}
	return parseStat(b)
}

// Start reports the start time of pid. A zombie counts as gone.
func (o osProcs) Start(pid int) (uint64, bool) {
	state, _, start, ok := o.stat(pid)
	if !ok || state == 'Z' || state == 'X' {
		return 0, false
	}
	return start, true
}

// Parent reports the parent pid of pid. A zombie counts as gone.
func (o osProcs) Parent(pid int) (int, bool) {
	state, ppid, _, ok := o.stat(pid)
	if !ok || state == 'Z' || state == 'X' {
		return 0, false
	}
	return ppid, true
}

// UID reports the real uid of pid from its status file.
func (o osProcs) UID(pid int) (int, bool) {
	b, err := os.ReadFile(filepath.Join(o.root, strconv.Itoa(pid), "status"))
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(b), "\n") {
		v, found := strings.CutPrefix(line, "Uid:")
		if !found {
			continue
		}
		f := strings.Fields(v)
		if len(f) < 1 {
			return 0, false
		}
		uid, err := strconv.Atoi(f[0])
		return uid, err == nil && uid >= 0
	}
	return 0, false
}

func (o osProcs) Tree(pid int) []int {
	entries, err := os.ReadDir(o.root)
	if err != nil {
		return []int{pid}
	}
	children := map[int][]int{}
	for _, e := range entries {
		n, err := strconv.Atoi(e.Name())
		if err != nil || n <= 0 {
			continue
		}
		if _, ppid, _, ok := o.stat(n); ok {
			children[ppid] = append(children[ppid], n)
		}
	}
	out := []int{pid}
	seen := map[int]bool{pid: true}
	for i := 0; i < len(out); i++ {
		for _, c := range children[out[i]] {
			if !seen[c] {
				seen[c] = true
				out = append(out, c)
			}
		}
	}
	return out
}

func (o osProcs) Signal(pid int, sig syscall.Signal) error {
	return syscall.Kill(pid, sig)
}
