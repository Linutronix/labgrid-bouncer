// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/Linutronix/labgrid-bouncer/internal/install"
)

// alice comes from LDAP through sss: getent lists her, /etc/passwd
// does not.
func ldapHost(t *testing.T, enumerate bool) *csHost {
	t.Helper()
	c := newInstalled(t, "--enforce")
	c.put("/etc/nsswitch.conf", "passwd: files sss\ngroup: files sss\n", 0o644)
	c.getent = map[string]string{"passwd": "root:x:0:0:root:/root:/bin/sh\nlabgrid:x:1000:1000::/home/labgrid:/bin/sh\n"}
	if enumerate {
		c.getent["passwd"] += "alice:*:1001:1001:Alice:/home/alice:/bin/bash\n"
	}
	return c
}

func TestVerifyDirectoryAccountsListed(t *testing.T) {
	c := ldapHost(t, true)
	c.put("/home/alice/.ssh/authorized_keys", edKey+"\n", 0o600)
	c.prev["passwordauthentication"] = "yes"
	_, code := c.check("--strict")
	if code != 1 {
		t.Errorf("--strict code %d", code)
	}
	c.want(t, "open", "alice can log in with the keys in /home/alice/.ssh/authorized_keys")
	c.want(t, "open", "accounts: accounts can come from sss", "getent passwd listed 1", "passwords")
	if b := c.block(t, "accounts: accounts can come from sss"); !strings.Contains(b, "log in with their password") {
		t.Errorf("block %q", b)
	}
	for _, f := range c.findings() {
		if f.level == "ok" && strings.HasPrefix(f.text, "password logins") {
			t.Errorf("password ok line: %s\n%s", f.text, c.console)
		}
	}
}

func TestVerifyDirectoryAccountsNotListed(t *testing.T) {
	c := ldapHost(t, false)
	c.check()
	c.want(t, "open", "accounts: accounts can come from sss", "getent passwd listed none of them")
	b := c.block(t, "accounts: accounts can come from sss")
	if !strings.Contains(b, "authorized_keys") || strings.Contains(b, "log in with their password") {
		t.Errorf("block %q", b)
	}
	c.want(t, "ok", "password logins: off for every account in /etc/passwd", "not for accounts from sss")

	// Passwords off and no keys file: only the bouncer's commands.
	c.prev["authorizedkeysfile"] = "none"
	c.check()
	c.want(t, "info", "accounts: accounts can come from sss")
	if b := c.block(t, "accounts: accounts can come from sss"); !strings.Contains(b, "gated like anyone else") {
		t.Errorf("block %q", b)
	}
}

func TestVerifyDirectoryAccountsGetentFails(t *testing.T) {
	c := ldapHost(t, false)
	c.getent = nil
	c.check()
	c.want(t, "open", "accounts: accounts can come from sss", "getent passwd failed")
}

// compat with a "+" line takes accounts from NIS.
func TestVerifyCompatNIS(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.put("/etc/nsswitch.conf", "passwd: compat\ngroup: compat\n", 0o644)
	c.addPasswd("+::::::\n")
	c.getent = map[string]string{"passwd": ""}
	c.check()
	c.want(t, "open", "accounts: accounts can come from nis")

	c = newInstalled(t, "--enforce")
	c.put("/etc/nsswitch.conf", "passwd: compat files systemd\ngroup: files systemd\n", 0o644)
	c.check()
	if strings.Contains(c.console, "accounts: accounts can come from") {
		t.Errorf("local sources reported:\n%s", c.console)
	}
}

// systemd's userdb adds memberships from records in /etc/userdb.
func TestGroupsFromFilesUserdb(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.put("/etc/nsswitch.conf", "passwd: files systemd\ngroup: files systemd\n", 0o644)
	v := &verifier{e: c.env()}
	if !v.groupsFromFiles() {
		t.Fatal("files systemd without userdb records")
	}
	c.put("/etc/userdb/alice:lab.membership", "", 0o644)
	v = &verifier{e: c.env()}
	if v.groupsFromFiles() {
		t.Error("userdb membership records not seen")
	}
}

// A directory member of the socket group can send check requests.
func TestVerifySocketGroupDirectoryMember(t *testing.T) {
	c := ldapHost(t, false)
	c.getent["group "+install.ServiceUser] = install.ServiceUser + ":x:999:bob\n"
	c.check()
	c.want(t, "error", "socket group: bob is a member of "+install.ServiceUser)
}

// A Match Group block that depends on the connection may match local
// accounts through groups the directory adds.
func TestVerifyMatchGroupDirectoryGroup(t *testing.T) {
	c := ldapHost(t, false)
	c.appendSSHD("Match Group ldaplab Address 10.0.0.0/8\n  PasswordAuthentication yes\n")
	_, code := c.check("--strict")
	c.want(t, "open", "the Match block at", "labgrid")
	if code != 1 {
		t.Errorf("--strict code %d", code)
	}
}

// --account examines an account getent passwd does not enumerate:
// looked up by name, it is judged as a listed one is.
func TestVerifyNamedAccount(t *testing.T) {
	c := ldapHost(t, false)
	c.put("/home/alice/.ssh/authorized_keys", edKey+"\n", 0o600)
	c.check()
	if strings.Contains(c.console, "alice can log in") {
		t.Fatalf("alice examined without --account:\n%s", c.console)
	}
	c.getent["passwd alice"] = "alice:*:1001:1001:Alice:/home/alice:/bin/bash\n"
	if _, code := c.check("--strict", "--account", "alice", "--account", "bob"); code != 1 {
		t.Errorf("--strict: code %d", code)
	}
	c.want(t, "open", "alice can log in with the keys in /home/alice/.ssh/authorized_keys")
	c.want(t, "open", "accounts: accounts can come from sss", "listed none of them", "the 1 named with --account (alice)")
	c.want(t, "open", "accounts: --account bob: getent passwd bob found nothing (it lists no such account)")
	c.want(t, "ok", "other login methods:", "every account in /etc/passwd or named with --account")
	if !slices.Contains(c.calls, "getent passwd alice") || slices.Contains(c.calls, "getent passwd root") {
		t.Errorf("getent calls %q", c.calls)
	}

	// A name /etc/passwd has is not looked up again.
	c.calls = nil
	c.check("--account", "labgrid")
	if slices.Contains(c.calls, "getent passwd labgrid") || strings.Contains(c.console, "--account labgrid") {
		t.Errorf("labgrid looked up: %q\n%s", c.calls, c.console)
	}
}

// An account asked about and not answered fails --strict; a user id
// or another spelling is reported as the account getent answers with.
func TestVerifyNamedAccountAnswers(t *testing.T) {
	c := ldapHost(t, false)
	c.prev["authorizedkeysfile"] = "none"
	if _, code := c.check("--strict"); code != 0 {
		t.Fatalf("--strict without --account: %d\n%s", code, c.console)
	}
	if _, code := c.check("--strict", "--account", "bob"); code != 1 {
		t.Errorf("--strict, bob not found: code %d", code)
	}
	c.calls = nil
	c.getent["passwd 1001"] = "alice:*:1001:1001:Alice:/home/alice:/bin/bash\n"
	c.getent["passwd Alice"] = "alice:*:1001:1001:Alice:/home/alice:/bin/bash\n"
	c.getentFail = map[string]error{"passwd carol": errors.New("exit status 3")}
	if _, code := c.check("--strict", "--account", "1001", "--account", "Alice", "--account", "carol"); code != 1 {
		t.Errorf("--strict, carol fails: code %d", code)
	}
	c.want(t, "info", "accounts: --account 1001: getent passwd 1001 answers with the account alice, which check-setup examined")
	c.want(t, "open", "accounts: --account carol: getent passwd carol found nothing (it failed: exit status 3")
	if strings.Contains(c.console, "--account Alice: getent passwd Alice found nothing") {
		t.Errorf("Alice reported missing:\n%s", c.console)
	}
}

func TestCheckSetupAccountFlag(t *testing.T) {
	c := newInstalled(t, "--enforce")
	for _, bad := range []string{"", "-x", "a:b", "a b"} {
		if out, code := c.check("--account", bad); code != 2 || !strings.Contains(out, "not an account name") {
			t.Errorf("--account %q: code %d\n%s", bad, code, out)
		}
	}
}

// Only systemd's own userdb services leave nss-systemd with no account
// from elsewhere; any other service, or an unreadable directory, may
// serve accounts.
func TestUserdbServices(t *testing.T) {
	for _, tc := range []struct {
		socks []string
		mode  os.FileMode
		want  bool
	}{
		{nil, 0o755, false},
		{[]string{"io.systemd.DynamicUser", "io.systemd.Multiplexer", "io.systemd.NameServiceSwitch", "io.systemd.DropIn"}, 0o755, false},
		{[]string{"io.systemd.DynamicUser", "io.systemd.Home"}, 0o755, true},
		{[]string{"io.systemd.Machine"}, 0o755, true},
		{[]string{"io.example.Directory"}, 0o755, true},
		{[]string{"io.systemd.DynamicUser"}, 0o000, true},
	} {
		if tc.mode == 0 && os.Geteuid() == 0 {
			continue // root reads it anyway; TestUserdbUnreadable covers the error
		}
		c := newInstalled(t, "--enforce")
		c.put("/etc/nsswitch.conf", "passwd: files systemd\ngroup: files systemd\n", 0o644)
		c.mkdir("/run/systemd/userdb")
		for _, s := range tc.socks {
			c.put("/run/systemd/userdb/"+s, "", 0o644)
		}
		if err := os.Chmod(c.Root+"/run/systemd/userdb", tc.mode); err != nil {
			t.Fatal(err)
		}
		v := &verifier{e: c.env()}
		if got := !v.groupsFromFiles(); got != tc.want {
			t.Errorf("%q mode %o: foreign %v, want %v", tc.socks, tc.mode, got, tc.want)
		}
		os.Chmod(c.Root+"/run/systemd/userdb", 0o755)
	}
}

// A userdb directory that cannot be listed, for any user running
// check-setup, may serve accounts.
func TestUserdbUnreadable(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.put("/etc/nsswitch.conf", "passwd: files systemd\ngroup: files systemd\n", 0o644)
	c.mkdir("/run/systemd")
	c.put("/run/systemd/userdb", "", 0o644) // not a directory: listing fails
	v := &verifier{e: c.env()}
	if v.groupsFromFiles() {
		t.Error("groups from files only, although userdb could not be listed")
	}
}

// An initgroups line decides the groups sshd's Match Group sees.
func TestInitgroupsSources(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.put("/etc/nsswitch.conf", "passwd: files\ngroup: files\ninitgroups: files sss\n", 0o644)
	v := &verifier{e: c.env()}
	if got := v.foreignSources("group"); !slices.Equal(got, []string{"sss"}) {
		t.Errorf("group sources %q", got)
	}
	if got := v.foreignSources("passwd"); len(got) != 0 {
		t.Errorf("passwd sources %q", got)
	}
}
