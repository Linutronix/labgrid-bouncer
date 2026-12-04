// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"strings"
	"testing"
)

// The views are sshd -T output as the local sshd prints it, list
// settings joined by sshdconf: one entry per line becomes one blank.
func TestAccessRefused(t *testing.T) {
	for _, tc := range []struct {
		name        string
		view        map[string]string
		user        string
		groups      []string
		groupsKnown bool
		want        bool
	}{
		{"allow list names alice", map[string]string{"allowusers": "admin alice bob"}, "alice", nil, true, false},
		{"allow list names bob last", map[string]string{"allowusers": "admin alice bob"}, "bob", nil, true, false},
		{"allow list lacks carol", map[string]string{"allowusers": "admin alice bob"}, "carol", nil, true, true},
		{"allow entry from one host", map[string]string{"allowusers": "admin carol@203.0.113.7"}, "carol", nil, true, false},
		{"allow wildcard", map[string]string{"allowusers": "a*"}, "alice", nil, true, false},
		{"deny from one host", map[string]string{"denyusers": "carol@203.0.113.7 *@198.51.100.9"}, "carol", nil, true, false},
		{"deny everyone from one host", map[string]string{"denyusers": "carol@203.0.113.7 *@198.51.100.9"}, "alice", nil, true, false},
		{"deny everywhere", map[string]string{"denyusers": "carol@203.0.113.7 bob"}, "bob", nil, true, true},
		{"deny any host", map[string]string{"denyusers": "bob@*"}, "bob", nil, true, true},
		{"deny before allow", map[string]string{"denyusers": "alice", "allowusers": "alice"}, "alice", nil, true, true},
		{"deny group", map[string]string{"denygroups": "nogo"}, "alice", []string{"lab", "nogo"}, true, true},
		{"deny group, groups unknown", map[string]string{"denygroups": "nogo"}, "alice", []string{"lab", "nogo"}, false, true},
		{"allow group member", map[string]string{"allowgroups": "lab admins"}, "alice", []string{"lab"}, true, false},
		{"allow group not member", map[string]string{"allowgroups": "lab admins"}, "alice", []string{"users"}, true, true},
		{"allow group not member, groups unknown", map[string]string{"allowgroups": "lab admins"}, "alice", []string{"users"}, false, false},
		{"nothing set", map[string]string{"allowusers": "", "denyusers": ""}, "alice", nil, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := accessRefused(tc.view, tc.user, tc.groups, tc.groups, tc.groupsKnown); got != tc.want {
				t.Errorf("accessRefused = %v, want %v", got, tc.want)
			}
		})
	}
}

// AllowUsers with several entries: sshd admits every one of them, so
// their keys and passwords are ways in.
func TestVerifyAllowUsersList(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.addPasswd("alice:x:1001:1001::/home/alice:/bin/sh\n")
	c.put("/home/alice/.ssh/authorized_keys", edKey+"\n", 0o600)
	c.prev["allowusers"] = "admin alice labgrid"
	c.check()
	c.want(t, "open", "alice can log in with the keys in /home/alice/.ssh/authorized_keys")
	if strings.Contains(c.console, "which sshd does not accept now") {
		t.Errorf("alice taken as refused:\n%s", c.console)
	}
	c.prev["allowusers"] = "admin labgrid"
	c.check()
	c.want(t, "info", "alice has keys in /home/alice/.ssh/authorized_keys, which sshd does not accept now")
	c.prev["allowusers"] = "admin labgrid alice@203.0.113.7"
	c.check()
	c.want(t, "open", "alice can log in with the keys in /home/alice/.ssh/authorized_keys")
}

// A DenyUsers entry with a host refuses only connections from there.
func TestVerifyDenyUsersFromHost(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.put("/home/labgrid/.ssh/authorized_keys", edKey+"\n", 0o600)
	c.prev["denyusers"] = "carol@203.0.113.7 *@198.51.100.9"
	c.check()
	c.want(t, "open", "labgrid can log in with the keys in /home/labgrid/.ssh/authorized_keys")
}

// sshd reads authorized_keys as the user; a file root cannot read is
// not known to be empty.
func TestVerifyAuthorizedKeysUnreadable(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.mkdir("/home/labgrid/.ssh")
	if err := os.Symlink("authorized_keys", c.Root+"/home/labgrid/.ssh/authorized_keys"); err != nil {
		t.Fatal(err)
	}
	_, code := c.check("--strict")
	c.want(t, "open", "labgrid: cannot read /home/labgrid/.ssh/authorized_keys", "sshd reads it as the user")
	if code != 1 {
		t.Errorf("--strict code %d", code)
	}
	if strings.Contains(c.console, "ok    authorized_keys") {
		t.Errorf("ok line printed:\n%s", c.console)
	}
}

// Two /etc/group names share a gid: sshd sees one of them only, so a
// DenyGroups naming either does not count the account refused.
func TestVerifyDenyGroupsDuplicateGid(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.addPasswd("alice:x:1001:1001::/home/alice:/bin/sh\n")
	c.editLines("/etc/group", func(s string) string { return s + "alice:x:1001:\nstaff2:x:1001:\n" })
	c.put("/home/alice/.ssh/authorized_keys", edKey+"\n", 0o600)
	c.prev["denygroups"] = "staff2"
	c.check()
	c.want(t, "open", "alice can log in with the keys in /home/alice/.ssh/authorized_keys")
	c.editLines("/etc/group", func(s string) string { return strings.Replace(s, "staff2:x:1001:\n", "staff2:x:1002:alice\n", 1) })
	c.check()
	c.want(t, "info", "alice has keys in /home/alice/.ssh/authorized_keys, which sshd does not accept now")
}
