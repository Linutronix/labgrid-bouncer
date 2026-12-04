// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package check

import (
	"bufio"
	"os"
	"slices"
	"strconv"
	"strings"
)

// LookupUID reads a passwd-format file; ok is false when the name is
// not in it or its line is malformed. NIS markers ("+", "-") never
// match: their ids are not in the file.
func LookupUID(path, name string) (uid int, ok bool) {
	if name == "" || name[0] == '+' || name[0] == '-' {
		return 0, false
	}
	f, err := os.Open(path)
	if err != nil {
		return 0, false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.SplitN(sc.Text(), ":", 4)
		if fields[0] != name {
			continue
		}
		// The first entry wins, as in libc.
		if len(fields) < 4 {
			return 0, false
		}
		n, err := strconv.Atoi(fields[2])
		if err != nil || n < 0 {
			return 0, false
		}
		return n, true
	}
	return 0, false
}

// privileged reports whether an account needs listing: root, system
// accounts, nobody, and any account whose id is unknown.
func privileged(login string, uid int) bool {
	return login == "root" || uid < 0 || uid < 1000 || uid == 65534
}

// LookupGroups returns the group ids of login: the primary group from
// a passwd-format file, whose entry must carry uid, then every group
// in a group-format file that lists login as a member, as far as the
// files tell; nil when login with uid is not in the passwd file.
func LookupGroups(passwdPath, groupPath, login string, uid int) (gids []uint32) {
	if login == "" || uid < 0 {
		return nil
	}
	n, ok := LookupUID(passwdPath, login)
	if !ok || n != uid {
		return nil
	}
	primary, ok := field(passwdPath, login, 3)
	if !ok {
		return nil
	}
	gids = []uint32{primary}
	f, err := os.Open(groupPath)
	if err != nil {
		return gids
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.SplitN(sc.Text(), ":", 4)
		if len(fs) < 4 || !slices.Contains(strings.Split(fs[3], ","), login) {
			continue
		}
		g, err := strconv.ParseUint(fs[2], 10, 32)
		if err != nil {
			continue
		}
		if !slices.Contains(gids, uint32(g)) {
			gids = append(gids, uint32(g))
		}
	}
	return gids
}

// field returns numeric field i of the first passwd entry for name.
func field(path, name string, i int) (uint32, bool) {
	f, err := os.Open(path)
	if err != nil {
		return 0, false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.SplitN(sc.Text(), ":", 5)
		if fs[0] != name {
			continue
		}
		if len(fs) <= i {
			return 0, false
		}
		n, err := strconv.ParseUint(fs[i], 10, 32)
		return uint32(n), err == nil
	}
	return 0, false
}
