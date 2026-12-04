// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// The hosts below run check-setup against what the real sshd printed
// for their files. testdata/sshd-T/HOST.txt holds every sshd run
// check-setup made and its output; with LABGRID_BOUNCER_RECORD_SSHD=1
// the test runs /usr/sbin/sshd (as an ordinary user, on a copy of the
// host's /etc/ssh) and writes the files again.
const recordSSHDVar = "LABGRID_BOUNCER_RECORD_SSHD"

// debianSSHD is the stock sshd_config of Debian 13, comments left out:
// password logins are on unless something turns them off.
const debianSSHD = "Include /etc/ssh/sshd_config.d/*.conf\n" +
	"KbdInteractiveAuthentication no\nUsePAM yes\nX11Forwarding yes\nPrintMotd no\n" +
	"AcceptEnv LANG LC_* COLORTERM NO_COLOR\nSubsystem sftp /usr/lib/openssh/sftp-server\n"

const cloudInit = "/etc/ssh/sshd_config.d/50-cloud-init.conf"

type hostWant struct {
	level, prefix string
	parts         []string
}

type sshdHost struct {
	name    string
	about   string
	setup   func(c *csHost)
	want    []hostWant
	absent  []string // texts the output must not contain
	present []string // texts the output must contain
	strict  int      // check-setup --strict exit status
}

func hw(level, prefix string, parts ...string) hostWant { return hostWant{level, prefix, parts} }

const (
	unqualifiedDecides = "sshd: sshd asks the bouncer through the principals and keys commands for every account in /etc/passwd"
	qualified          = "for connections the Match blocks above do not match"
	cannotEval         = "cannot be evaluated for every connection"
	wideText           = wideWhat
)

// dirNoEnum adds sss as a passwd and group source that enumerates
// nothing (sssd's default), with the drop-in check-setup's directory
// finding recommends: passwords and keyboard-interactive off, no
// authorized_keys file.
func dirNoEnum(c *csHost) {
	c.put("/etc/nsswitch.conf", "passwd: files sss\ngroup: files sss\n", 0o644)
	c.getent = map[string]string{"passwd": "root:x:0:0:root:/root:/bin/sh\nlabgrid:x:1000:1000::/home/labgrid:/bin/sh\n"}
	c.put("/etc/ssh/sshd_config.d/00-lab.conf", "PasswordAuthentication no\nKbdInteractiveAuthentication no\nAuthorizedKeysFile none\n", 0o644)
}

// shadow gives labgrid (and admin, when there) a password hash.
func withPasswords(c *csHost, names ...string) {
	lines := "root:*:19000::::::\n"
	for _, n := range names {
		lines += n + ":$y$j9T$salt$hash:19000::::::\n"
	}
	c.put("/etc/shadow", lines, 0o640)
}

var sshdHosts = []sshdHost{
	{
		name:  "clean",
		about: "Debian with cloud-init's drop-in turning passwords off; no Match block",
		setup: func(c *csHost) { withPasswords(c, "labgrid") },
		want: []hostWant{
			hw("ok", unqualifiedDecides),
			hw("ok", "Match blocks: none that depends on the connection sets a keyword that decides logins"),
			hw("ok", "password logins: off for every account in /etc/passwd"),
			hw("ok", "authorized_keys: no account in /etc/passwd has an active line"),
		},
		absent: []string{qualified, "not evaluated:"},
		strict: 0,
	},
	{
		name:  "n1",
		about: "passwords on globally, off for every address but 10.0.0.0/8",
		setup: func(c *csHost) {
			c.put(cloudInit, "PasswordAuthentication yes\n", 0o644)
			c.appendSSHD("Match Address *,!10.0.0.0/8\n  PasswordAuthentication no\n")
			withPasswords(c, "labgrid")
		},
		want: []hostWant{
			// It only narrows: listed, but not a way in.
			hw("info", "the Match block at /etc/ssh/sshd_config line 8 (Match Address *,!10.0.0.0/8) sets PasswordAuthentication no", cannotEval),
			hw("open", "password logins are not seen by the bouncer: labgrid has a password"),
		},
		absent: []string{"password logins: off", "(not evaluated by sshd)"},
		strict: 1,
	},
	{
		name:  "n2",
		about: "AllowUsers admin, and AllowUsers * for 10.0.0.0/8 only",
		setup: func(c *csHost) {
			c.addPasswd("admin:x:1001:1001::/home/admin:/bin/bash\n")
			c.put(cloudInit, "PasswordAuthentication yes\n", 0o644)
			c.appendSSHD("AllowUsers admin\nMatch Address 10.0.0.0/8\n  AllowUsers *\n")
			c.put("/home/labgrid/.ssh/authorized_keys", edKey+"\n", 0o600)
			withPasswords(c, "labgrid", "admin")
		},
		want: []hostWant{
			hw("open", "the Match block at /etc/ssh/sshd_config line 9 (Match Address 10.0.0.0/8) sets AllowUsers *", cannotEval),
			hw("open", "labgrid can log in with the keys in /home/labgrid/.ssh/authorized_keys (1 key) for connections the Match block at /etc/ssh/sshd_config line 9"),
			hw("open", "password logins are not seen by the bouncer: labgrid", "Match Address 10.0.0.0/8"),
		},
		present: []string{"which logins sshd accepts for the connections it matches is decided by the block's settings: certificate logins still reach the bouncer"},
		absent:  []string{"which sshd does not accept now"},
		strict:  1,
	},
	{
		name:  "narrow-address",
		about: "a block turning key logins off for one network: the rest keep them",
		setup: func(c *csHost) {
			c.appendSSHD("Match Address 192.0.2.0/24\n  PubkeyAuthentication no\n")
		},
		want: []hostWant{
			hw("info", "the Match block at /etc/ssh/sshd_config line 8 (Match Address 192.0.2.0/24) sets PubkeyAuthentication no", cannotEval),
			hw("ok", unqualifiedDecides),
			hw("ok", "password logins: off for every account in /etc/passwd"),
		},
		absent: []string{qualified, "fix:   first make sure"},
		strict: 0,
	},
	{
		name:  "loosen-address",
		about: "a block turning passwords on for 10.0.0.0/8",
		setup: func(c *csHost) {
			c.appendSSHD("Match Address 10.0.0.0/8\n  PasswordAuthentication yes\n")
			withPasswords(c, "labgrid")
		},
		want: []hostWant{
			hw("open", "the Match block at /etc/ssh/sshd_config line 8 (Match Address 10.0.0.0/8) sets PasswordAuthentication yes", cannotEval),
			hw("open", "password logins are not seen by the bouncer: labgrid", "has a password"),
		},
		strict: 1,
	},
	{
		name:  "nested-include",
		about: "a Match User block in a file included from a Match Address block",
		setup: func(c *csHost) {
			c.put("/etc/ssh/lab.conf", "Match User labgrid\n  KbdInteractiveAuthentication yes\n", 0o644)
			c.appendSSHD("Match Address 192.0.2.0/24\n  Include /etc/ssh/lab.conf\n")
			withPasswords(c, "labgrid")
		},
		want: []hostWant{
			hw("open", "the Match block at /etc/ssh/lab.conf line 1 (Match User labgrid), within /etc/ssh/sshd_config line 8 (Match Address 192.0.2.0/24)",
				"KbdInteractiveAuthentication yes", cannotEval),
			hw("open", "password logins are not seen by the bouncer: labgrid has a password"),
		},
		strict: 1,
	},
	{
		name:  "user-and-address",
		about: "Match User and Address together",
		setup: func(c *csHost) {
			c.appendSSHD("Match User labgrid Address 10.0.0.0/8\n  PasswordAuthentication yes\n")
			withPasswords(c, "labgrid")
		},
		want: []hostWant{
			hw("open", "the Match block at /etc/ssh/sshd_config line 8 (Match User labgrid Address 10.0.0.0/8)", "accounts it can match: labgrid", cannotEval),
			hw("open", "password logins are not seen by the bouncer: labgrid has a password"),
		},
		strict: 1,
	},
	{
		name:  "match-all-after",
		about: "Match all after a connection block does not undo it: the first value wins",
		setup: func(c *csHost) {
			c.appendSSHD("Match Address 10.0.0.0/8\n  PasswordAuthentication yes\nMatch all\n  PasswordAuthentication no\n")
			withPasswords(c, "labgrid")
		},
		want: []hostWant{
			hw("open", "the Match block at /etc/ssh/sshd_config line 8 (Match Address 10.0.0.0/8)", cannotEval),
			hw("open", "password logins are not seen by the bouncer: labgrid has a password"),
		},
		strict: 1,
	},
	{
		name:  "keysfile-only",
		about: "a connection block naming another AuthorizedKeysFile",
		setup: func(c *csHost) {
			c.appendSSHD("Match Address 10.0.0.0/8\n  AuthorizedKeysFile /etc/ssh/keys/%u\n")
			c.put("/etc/ssh/keys/labgrid", edKey+"\n", 0o644)
		},
		want: []hostWant{
			hw("open", "the Match block at /etc/ssh/sshd_config line 8 (Match Address 10.0.0.0/8) sets AuthorizedKeysFile /etc/ssh/keys/%u", cannotEval),
			hw("open", "labgrid can log in with the keys in /etc/ssh/keys/labgrid (1 key) for connections the Match block at /etc/ssh/sshd_config line 8"),
		},
		strict: 1,
	},
	{
		name:  "permitrootlogin-only",
		about: "root may log in with a password from 10.0.0.0/8",
		setup: func(c *csHost) {
			c.put(cloudInit, "PasswordAuthentication yes\n", 0o644)
			c.appendSSHD("Match Address 10.0.0.0/8\n  PermitRootLogin yes\n")
			c.put("/etc/shadow", "root:$y$j9T$salt$hash:19000::::::\nlabgrid:!:19000::::::\n", 0o640)
		},
		want: []hostWant{
			hw("open", "the Match block at /etc/ssh/sshd_config line 8 (Match Address 10.0.0.0/8) sets PermitRootLogin yes", cannotEval),
			hw("open", "password logins are not seen by the bouncer for accounts it does not gate: root", "Match Address 10.0.0.0/8"),
		},
		strict: 1,
	},
	{
		name:  "authmethods-only",
		about: "a password needs a key as well, except from 10.0.0.0/8",
		setup: func(c *csHost) {
			c.put(cloudInit, "PasswordAuthentication yes\n", 0o644)
			c.appendSSHD("AuthenticationMethods publickey,password\nMatch Address 10.0.0.0/8\n  AuthenticationMethods any\n")
			withPasswords(c, "labgrid")
		},
		want: []hostWant{
			hw("open", "the Match block at /etc/ssh/sshd_config line 9 (Match Address 10.0.0.0/8) sets AuthenticationMethods any", cannotEval),
			hw("open", "password logins are not seen by the bouncer: labgrid has a password", "Match Address 10.0.0.0/8"),
		},
		strict: 1,
	},
	{
		name:  "localport",
		about: "a Match LocalPort block, which plain sshd -T refuses without lport",
		setup: func(c *csHost) {
			c.appendSSHD("Match LocalPort 2222\n  PasswordAuthentication yes\n")
			withPasswords(c, "labgrid")
		},
		want: []hostWant{
			hw("open", "the Match block at /etc/ssh/sshd_config line 8 (Match LocalPort 2222)", cannotEval, "LocalPort"),
			hw("open", "password logins are not seen by the bouncer: labgrid has a password"),
		},
		absent: []string{"lport' not in connection test specification"},
		strict: 1,
	},
	{
		name:  "host",
		about: "a Match Host block",
		setup: func(c *csHost) {
			c.appendSSHD("Match Host *.example.org\n  KbdInteractiveAuthentication yes\n")
			withPasswords(c, "labgrid")
		},
		want: []hostWant{
			hw("open", "the Match block at /etc/ssh/sshd_config line 8 (Match Host *.example.org)", cannotEval, "Host"),
			hw("open", "password logins are not seen by the bouncer: labgrid has a password"),
		},
		strict: 1,
	},
	{
		name:  "access-only",
		about: "a connection block that only forces a command: info, ok lines unqualified",
		setup: func(c *csHost) {
			c.appendSSHD("Match Address 10.0.0.0/8\n  ForceCommand /usr/bin/false\n  AllowTcpForwarding no\n")
		},
		want: []hostWant{
			hw("info", "the Match block at /etc/ssh/sshd_config line 8 (Match Address 10.0.0.0/8) sets", "ForceCommand /usr/bin/false", "not evaluated"),
			hw("ok", unqualifiedDecides),
			hw("ok", "password logins: off for every account in /etc/passwd"),
		},
		absent: []string{qualified, "not evaluated: "},
		strict: 0,
	},
	{
		name:  "cloud-image",
		about: "an ordinary cloud image: admin with sudo and a key, root's message key, sync",
		setup: func(c *csHost) {
			c.addPasswd("sync:x:4:65534:sync:/bin:/bin/sync\nadmin:x:1001:1001::/home/admin:/bin/bash\n")
			c.put("/home/admin/.ssh/authorized_keys", edKey+"\n", 0o600)
			c.put("/root/.ssh/authorized_keys", `no-port-forwarding,no-agent-forwarding,no-X11-forwarding,command="echo 'Please login as the user \"admin\" rather than the user \"root\".';echo;sleep 10;exit 142" `+edKey+"\n", 0o600)
			c.put("/etc/shadow", "root:*:19000::::::\nadmin:!:19000::::::\nlabgrid:!:19000::::::\n", 0o640)
		},
		want: []hostWant{
			hw("open", "admin can log in with the keys in /home/admin/.ssh/authorized_keys (1 key)"),
			hw("info", "root has 1 key in /root/.ssh/authorized_keys whose forced command only prints a message and ends"),
			hw("ok", "password logins: off for every account in /etc/passwd"),
		},
		absent: []string{"sync (/bin/sync)", "root can log in with the keys", qualified},
		// admin's key is a way past the bouncer: justified.
		strict: 1,
	},
	{
		name:  "user-block-only",
		about: "a Match User block loosening passwords: sshd evaluates it exactly",
		setup: func(c *csHost) {
			c.appendSSHD("Match User labgrid\n  PasswordAuthentication yes\n")
			withPasswords(c, "labgrid")
		},
		want: []hostWant{
			hw("open", "account labgrid is decided by a Match block", "passwordauthentication yes"),
			hw("open", "password logins are not seen by the bouncer: labgrid has a password"),
			hw("ok", "Match blocks: none that depends on the connection sets a keyword that decides logins"),
		},
		present: []string{"every account in /etc/passwd; for labgrid a Match block above changes other login settings"},
		absent:  []string{"except labgrid", cannotEval, "not evaluated: ", "(not evaluated by sshd)"},
		strict:  1,
	},
	// The hosts below catch a view per block, which does not model
	// sshd's first value per keyword.
	{
		name:  "a01-subset",
		about: "key required; passwords from 10.0.0.0/8, key required again for 10.9.0.0/16, any method on port 2222",
		setup: func(c *csHost) {
			c.appendSSHD("Port 22\nPort 2222\nAuthenticationMethods publickey\nMatch Address 10.0.0.0/8\n  PasswordAuthentication yes\n" +
				"Match Address 10.9.0.0/16\n  AuthenticationMethods publickey\nMatch LocalPort 2222\n  AuthenticationMethods any\n")
			withPasswords(c, "labgrid")
		},
		want: []hostWant{
			hw("open", "password logins are not seen by the bouncer: labgrid has a password, and password logins are on for connections the Match blocks at", wideText),
		},
		absent: []string{"ok    password logins"},
		strict: 1,
	},
	{
		name:  "a02-crosskey",
		about: "key required; Match User turns passwords on, Match Address turns them off and lifts the key",
		setup: func(c *csHost) {
			c.appendSSHD("AuthenticationMethods publickey\nMatch User labgrid\n  PasswordAuthentication yes\nMatch Address 10.0.0.0/8\n" +
				"  PasswordAuthentication no\n  AuthenticationMethods any\n")
			withPasswords(c, "labgrid")
		},
		want: []hostWant{
			hw("open", "password logins are not seen by the bouncer: labgrid has a password, and password logins are on for connections the Match block at /etc/ssh/sshd_config line 11"),
		},
		absent: []string{"line 12: PasswordAuthentication no", "ok    password logins"},
		strict: 1,
	},
	{
		name:  "a03-negated-only",
		about: "an address list of negations only, which never matches",
		setup: func(c *csHost) {
			c.appendSSHD("Match Address !10.0.0.0/8\n  PasswordAuthentication yes\n")
			withPasswords(c, "labgrid")
		},
		want: []hostWant{
			hw("info", "the Match block at /etc/ssh/sshd_config line 8 (Match Address !10.0.0.0/8) never matches", "only negated"),
			hw("ok", "password logins: off for every account in /etc/passwd"),
		},
		absent: []string{"password logins are not seen", qualified},
		strict: 0,
	},
	{
		name:  "a04-version",
		about: "Match Version, which sshd applies in every view",
		setup: func(c *csHost) {
			c.appendSSHD("Match Version OpenSSH_10*\n  PasswordAuthentication yes\n")
			withPasswords(c, "labgrid")
		},
		want: []hostWant{
			hw("open", "password logins are not seen by the bouncer: labgrid has a password"),
		},
		absent: []string{cannotEval, "(not evaluated by sshd)"},
		strict: 1,
	},
	{
		name:  "a06-include-leading",
		about: "a setting at the top of a file included from a connection block",
		setup: func(c *csHost) {
			c.put("/etc/ssh/inc.conf", "PasswordAuthentication yes\nMatch User nobody\n  PubkeyAuthentication no\n", 0o644)
			c.appendSSHD("Match Address 10.0.0.0/8\n  Include /etc/ssh/inc.conf\n  KbdInteractiveAuthentication yes\n")
			withPasswords(c, "labgrid")
		},
		want: []hostWant{
			hw("open", "the Match block at /etc/ssh/sshd_config line 8 (Match Address 10.0.0.0/8) sets", cannotEval),
			hw("open", "password logins are not seen by the bouncer: labgrid has a password"),
		},
		present: []string{"  /etc/ssh/inc.conf line 1: PasswordAuthentication yes", "  /etc/ssh/sshd_config line 10: KbdInteractiveAuthentication yes"},
		strict:  1,
	},
	{
		name:  "a07-user-first-narrow",
		about: "Match User turns passwords off before Match Address turns them on: sshd keeps no for labgrid on every connection",
		setup: func(c *csHost) {
			c.put(cloudInit, "PasswordAuthentication yes\n", 0o644)
			c.appendSSHD("Match User labgrid\n  PasswordAuthentication no\nMatch Address 10.0.0.0/8\n  PasswordAuthentication yes\n")
			withPasswords(c, "labgrid")
		},
		want: []hostWant{
			// The other accounts have passwords on everywhere already.
			hw("info", "the Match block at /etc/ssh/sshd_config line 10 (Match Address 10.0.0.0/8) sets PasswordAuthentication yes: it changes no login"),
		},
		present: []string{"PasswordAuthentication cannot take effect for"},
		absent:  []string{"not evaluated:", "password logins are not seen by the bouncer: labgrid"},
		strict:  0,
	},
	{
		name:  "a09-allowusers-accumulate",
		about: "AllowUsers admin; root from 10.0.0.0/8, labgrid on port 2222",
		setup: func(c *csHost) {
			c.addPasswd("admin:x:1001:1001::/home/admin:/bin/bash\n")
			c.put("/home/labgrid/.ssh/authorized_keys", edKey+"\n", 0o600)
			c.appendSSHD("AllowUsers admin\nMatch Address 10.0.0.0/8\n  AllowUsers root\nMatch LocalPort 2222\n  AllowUsers labgrid\n")
		},
		want: []hostWant{
			hw("open", "the Match block at /etc/ssh/sshd_config line 9 (Match Address 10.0.0.0/8) sets AllowUsers root", cannotEval),
			hw("open", "the Match block at /etc/ssh/sshd_config line 11 (Match LocalPort 2222) sets AllowUsers labgrid", cannotEval),
			hw("open", "labgrid can log in with the keys in /home/labgrid/.ssh/authorized_keys (1 key) for connections the Match blocks at"),
		},
		absent: []string{"narrows"},
		strict: 1,
	},
	{
		name:  "a10-denyusers-narrow",
		about: "DenyUsers nobody for one network: it closes, never opens",
		setup: func(c *csHost) {
			c.appendSSHD("Match Address 192.0.2.0/24\n  DenyUsers nobody\n")
		},
		want: []hostWant{
			hw("info", "the Match block at /etc/ssh/sshd_config line 8 (Match Address 192.0.2.0/24) sets DenyUsers nobody", cannotEval),
			hw("ok", unqualifiedDecides),
		},
		present: []string{"not evaluated: ", "  /etc/ssh/sshd_config line 9: DenyUsers nobody"},
		absent:  []string{"fix:   first make sure", qualified},
		strict:  0,
	},
	{
		name:  "a18-forwarding",
		about: "forwarding off, on for 10.0.0.0/8; a system account without a shell has a key",
		setup: func(c *csHost) {
			c.addPasswd("svc:x:900:900::/home/svc:/usr/sbin/nologin\n")
			c.put("/home/svc/.ssh/authorized_keys", edKey+"\n", 0o600)
			c.appendSSHD("AllowTcpForwarding no\nMatch Address 10.0.0.0/8\n  AllowTcpForwarding yes\n")
		},
		want: []hostWant{
			hw("open", "system account svc can log in with the keys in /home/svc/.ssh/authorized_keys"),
		},
		present: []string{"port forwarding (ssh -N -L) works"},
		absent:  []string{"sshd forbids port forwarding for it"},
		strict:  0,
	},
	{
		name:  "c01-deny-replaced-by-connection",
		about: "DenyUsers labgrid, replaced by DenyUsers nobody for one network",
		setup: func(c *csHost) {
			c.put("/home/labgrid/.ssh/authorized_keys", edKey+"\n", 0o600)
			c.appendSSHD("DenyUsers labgrid\nMatch Address 192.0.2.0/24\n  DenyUsers nobody\n")
		},
		want: []hostWant{
			hw("open", "the Match block at /etc/ssh/sshd_config line 9 (Match Address 192.0.2.0/24) sets DenyUsers nobody", cannotEval),
			// sshd's own view from 192.0.2.1 admits labgrid: no note.
			hw("open", "labgrid can log in with the keys in /home/labgrid/.ssh/authorized_keys (1 key)"),
		},
		absent: []string{"narrows"},
		strict: 1,
	},
	{
		name:  "c02-deny-replaced-by-user",
		about: "DenyUsers labgrid, replaced by DenyUsers nobody in a Match User block",
		setup: func(c *csHost) {
			c.put("/home/labgrid/.ssh/authorized_keys", edKey+"\n", 0o600)
			c.appendSSHD("DenyUsers labgrid\nMatch User labgrid\n  DenyUsers nobody\n")
		},
		want: []hostWant{
			hw("open", "account labgrid is decided by a Match block", "denyusers nobody"),
			hw("open", "labgrid can log in with the keys in /home/labgrid/.ssh/authorized_keys (1 key)"),
		},
		absent: []string{"narrows", cannotEval},
		strict: 1,
	},
	{
		name:  "eq-criteria",
		about: "criteria written with =, as sshd 10 reads them",
		setup: func(c *csHost) {
			c.appendSSHD("Match User=labgrid\n  PasswordAuthentication yes\nMatch User root Address=10.0.0.0/8\n  KbdInteractiveAuthentication yes\n")
			withPasswords(c, "labgrid")
		},
		want: []hostWant{
			hw("open", "account labgrid is decided by a Match block", "passwordauthentication yes"),
			hw("open", "the Match block at /etc/ssh/sshd_config line 10 (Match User root Address=10.0.0.0/8)", cannotEval, "(Address)", "accounts it can match: root"),
		},
		absent: []string{"criterion check-setup does not know"},
		strict: 1,
	},
	{
		name:  "a19-many-accounts",
		about: "210 accounts, a block for u01* from 10.0.0.0/8",
		setup: func(c *csHost) {
			c.manyAccounts(210)
			c.appendSSHD("Match User u01* Address 10.0.0.0/8\n  PasswordAuthentication yes\n")
			withPasswords(c, "labgrid", "u0123")
		},
		want: []hostWant{
			hw("open", "the Match block at /etc/ssh/sshd_config line 8 (Match User u01* Address 10.0.0.0/8)", "accounts it can match: u0100, u0101", "and 92 more"),
			hw("open", "password logins are not seen by the bouncer", "u0123 has a password"),
		},
		strict: 1,
	},
	{
		name:  "localport-eq",
		about: "Match LocalPort=2222, the form sshd 10 also reads: passwords on port 2222",
		setup: func(c *csHost) {
			c.appendSSHD("Port 22\nPort 2222\nMatch LocalPort=2222\n  PasswordAuthentication yes\n")
			withPasswords(c, "labgrid")
		},
		want: []hostWant{
			hw("open", "the Match block at /etc/ssh/sshd_config line 10 (Match LocalPort=2222) sets PasswordAuthentication yes", cannotEval, "(LocalPort)"),
			hw("open", "password logins are not seen by the bouncer: labgrid has a password", "Match LocalPort=2222"),
		},
		absent: []string{"sshd -T failed", "lport' not in connection test specification"},
		strict: 1,
	},
	{
		name:  "eq-criteria-all",
		about: "every criterion with an argument written NAME=VALUE",
		setup: func(c *csHost) {
			// The real sshd looks groups up on the machine it runs on.
			c.appendSSHD("Match Group=root\n  PasswordAuthentication yes\nMatch Host=*.example.org\n  KbdInteractiveAuthentication yes\n" +
				"Match LocalAddress=10.0.0.1\n  PubkeyAuthentication no\nMatch RDomain=vrf1\n  HostbasedAuthentication yes\n" +
				"Match Version=OpenSSH_*\n  MaxAuthTries 9\n")
			withPasswords(c, "labgrid")
		},
		want: []hostWant{
			hw("info", "account root is decided by a Match block", "passwordauthentication yes"),
			hw("open", "the Match block at /etc/ssh/sshd_config line 10 (Match Host=*.example.org)", cannotEval, "(Host)"),
			hw("info", "the Match block at /etc/ssh/sshd_config line 12 (Match LocalAddress=10.0.0.1)", cannotEval, "(LocalAddress)"),
			hw("open", "the Match block at /etc/ssh/sshd_config line 14 (Match RDomain=vrf1)", cannotEval, "(RDomain)"),
			hw("open", "hostbased logins are not seen by the bouncer: labgrid"),
		},
		absent: []string{"criterion check-setup does not know", "Match Version=OpenSSH_*) sets"},
		strict: 1,
	},
	{
		name:  "akf-none-narrow",
		about: "AuthorizedKeysFile none for 10.0.0.0/8: sshd reads no key file there",
		setup: func(c *csHost) {
			c.put("/home/labgrid/.ssh/authorized_keys", edKey+"\n", 0o600)
			c.appendSSHD("Match Address 10.0.0.0/8\n  AuthorizedKeysFile none\n")
		},
		want: []hostWant{
			hw("info", "the Match block at /etc/ssh/sshd_config line 8 (Match Address 10.0.0.0/8) sets AuthorizedKeysFile none", cannotEval),
			// Every other connection reads the file: still a way in.
			hw("open", "labgrid can log in with the keys in /home/labgrid/.ssh/authorized_keys (1 key)"),
		},
		absent: []string{"keys in /home/labgrid/none", wideText},
		strict: 1,
	},
	{
		name:  "akf-none-global",
		about: "AuthorizedKeysFile none, and the usual file for 10.0.0.0/8: a way in from there",
		setup: func(c *csHost) {
			c.put("/home/labgrid/.ssh/authorized_keys", edKey+"\n", 0o600)
			c.appendSSHD("AuthorizedKeysFile none\nMatch Address 10.0.0.0/8\n  AuthorizedKeysFile .ssh/authorized_keys\n")
		},
		want: []hostWant{
			hw("open", "the Match block at /etc/ssh/sshd_config line 9 (Match Address 10.0.0.0/8) sets AuthorizedKeysFile .ssh/authorized_keys", cannotEval),
			hw("open", "labgrid can log in with the keys in /home/labgrid/.ssh/authorized_keys (1 key) for connections the Match block at /etc/ssh/sshd_config line 9", wideText),
		},
		strict: 1,
	},
	{
		name:  "akf-none-and-path",
		about: "none next to a path for 10.0.0.0/8: sshd skips none and reads the path",
		setup: func(c *csHost) {
			c.put("/etc/ssh/keys/labgrid", edKey+"\n", 0o644)
			c.appendSSHD("Match Address 10.0.0.0/8\n  AuthorizedKeysFile none /etc/ssh/keys/%u\n")
		},
		want: []hostWant{
			hw("open", "the Match block at /etc/ssh/sshd_config line 8 (Match Address 10.0.0.0/8) sets AuthorizedKeysFile none /etc/ssh/keys/%u", cannotEval),
			hw("open", "labgrid can log in with the keys in /etc/ssh/keys/labgrid (1 key) for connections the Match block at /etc/ssh/sshd_config line 8", wideText),
		},
		strict: 1,
	},
	{
		name:  "ignorerhosts-shosts",
		about: "hostbased logins on; IgnoreRhosts shosts-only for 10.0.0.0/8 reads .shosts there",
		setup: func(c *csHost) {
			c.appendSSHD("HostbasedAuthentication yes\nMatch Address 10.0.0.0/8\n  IgnoreRhosts shosts-only\n")
		},
		want: []hostWant{
			hw("open", "the Match block at /etc/ssh/sshd_config line 9 (Match Address 10.0.0.0/8) sets IgnoreRhosts shosts-only", cannotEval),
			hw("open", "hostbased logins are not seen by the bouncer: labgrid"),
		},
		strict: 1,
	},
	{
		name:  "strictmodes-file",
		about: "labgrid's key file is group-writable: sshd ignores it under StrictModes",
		setup: func(c *csHost) {
			c.put("/home/labgrid/.ssh/authorized_keys", edKey+"\n", 0o664)
		},
		want: []hostWant{
			hw("info", "labgrid has keys in /home/labgrid/.ssh/authorized_keys, which sshd ignores: the file is writable by group or others (StrictModes yes)"),
		},
		absent: []string{"labgrid can log in with the keys"},
		strict: 0,
	},
	{
		name:  "strictmodes-dir",
		about: "labgrid's .ssh directory is writable by others: sshd ignores the file in it",
		setup: func(c *csHost) {
			c.put("/home/labgrid/.ssh/authorized_keys", edKey+"\n", 0o600)
			c.chmod("/home/labgrid/.ssh", 0o777)
		},
		want: []hostWant{
			hw("info", "labgrid has keys in /home/labgrid/.ssh/authorized_keys, which sshd ignores: the directory /home/labgrid/.ssh is writable by group or others"),
		},
		absent: []string{"labgrid can log in with the keys"},
		strict: 0,
	},
	{
		name:  "strictmodes-owner",
		about: "labgrid's key file belongs to another account: sshd ignores it",
		setup: func(c *csHost) {
			c.put("/home/labgrid/.ssh/authorized_keys", edKey+"\n", 0o644)
			c.owner["/home/labgrid/.ssh/authorized_keys"] = 1001
		},
		want: []hostWant{
			hw("info", "labgrid has keys in /home/labgrid/.ssh/authorized_keys, which sshd ignores: the file is owned by uid 1001, neither root nor labgrid"),
		},
		absent: []string{"labgrid can log in with the keys"},
		strict: 0,
	},
	{
		name:  "strictmodes-owner-own",
		about: "labgrid's key file and directories belong to labgrid or root, read-only to others: sshd reads it",
		setup: func(c *csHost) {
			c.put("/home/labgrid/.ssh/authorized_keys", edKey+"\n", 0o644)
			c.owner["/home/labgrid/.ssh/authorized_keys"] = 1000
			c.owner["/home/labgrid/.ssh"] = 1000
			c.owner["/home/labgrid"] = 1000
		},
		want: []hostWant{
			hw("open", "labgrid can log in with the keys in /home/labgrid/.ssh/authorized_keys (1 key)"),
		},
		absent: []string{"which sshd ignores"},
		strict: 1,
	},
	{
		name:  "strictmodes-above-home",
		about: "a writable directory above the home directory: sshd stops at the home directory and reads the file",
		setup: func(c *csHost) {
			c.put("/home/labgrid/.ssh/authorized_keys", edKey+"\n", 0o600)
			c.chmod("/home", 0o777)
		},
		want: []hostWant{
			hw("open", "labgrid can log in with the keys in /home/labgrid/.ssh/authorized_keys (1 key)"),
		},
		absent: []string{"which sshd ignores"},
		strict: 1,
	},
	{
		name:  "strictmodes-off",
		about: "StrictModes no: sshd reads a group-writable key file",
		setup: func(c *csHost) {
			c.put("/home/labgrid/.ssh/authorized_keys", edKey+"\n", 0o664)
			c.appendSSHD("StrictModes no\n")
		},
		want: []hostWant{
			hw("open", "labgrid can log in with the keys in /home/labgrid/.ssh/authorized_keys (1 key)"),
		},
		absent: []string{"which sshd ignores"},
		strict: 1,
	},
	{
		name:  "strictmodes-link",
		about: "the key file is a link to a group-writable file: sshd follows the link, check-setup does not judge it",
		setup: func(c *csHost) {
			c.put("/srv/keys/labgrid", edKey+"\n", 0o664)
			c.mkdir("/home/labgrid/.ssh")
			c.symlink("../../../srv/keys/labgrid", "/home/labgrid/.ssh/authorized_keys")
		},
		want: []hostWant{
			hw("open", "labgrid can log in with the keys in /home/labgrid/.ssh/authorized_keys (1 key)"),
		},
		absent: []string{"which sshd ignores"},
		strict: 1,
	},
	{
		name:  "first-wins-address-first",
		about: "Match Address turns passwords on before Match User turns them off: labgrid has them from 10.0.0.0/8",
		setup: func(c *csHost) {
			c.appendSSHD("Match Address 10.0.0.0/8\n  PasswordAuthentication yes\nMatch User labgrid\n  PasswordAuthentication no\n")
			withPasswords(c, "labgrid")
		},
		want: []hostWant{
			hw("open", "password logins are not seen by the bouncer: labgrid has a password, and password logins are on for connections the Match block at /etc/ssh/sshd_config line 8", wideText),
		},
		strict: 1,
	},
	{
		name:  "first-wins-negated-user",
		about: "a Match User block before the Address block that leaves labgrid out: labgrid has passwords from 10.0.0.0/8",
		setup: func(c *csHost) {
			c.appendSSHD("Match User *,!labgrid\n  PasswordAuthentication no\nMatch Address 10.0.0.0/8\n  PasswordAuthentication yes\n")
			withPasswords(c, "labgrid")
		},
		want: []hostWant{
			hw("open", "password logins are not seen by the bouncer: labgrid has a password, and password logins are on for connections the Match block at /etc/ssh/sshd_config line 10", wideText),
		},
		strict: 1,
	},
	{
		name:  "first-wins-other-keyword",
		about: "the Match User block before the Address block sets another keyword: labgrid has passwords from 10.0.0.0/8",
		setup: func(c *csHost) {
			c.appendSSHD("Match User labgrid\n  KbdInteractiveAuthentication no\nMatch Address 10.0.0.0/8\n  PasswordAuthentication yes\n")
			withPasswords(c, "labgrid")
		},
		want: []hostWant{
			hw("open", "password logins are not seen by the bouncer: labgrid has a password, and password logins are on for connections the Match block at /etc/ssh/sshd_config line 10", wideText),
		},
		strict: 1,
	},
	{
		name:  "first-wins-include-order",
		about: "an Address block included from a Match User block, before the User block's own line: sshd reads the Address block's line first",
		setup: func(c *csHost) {
			c.put("/etc/ssh/inc.conf", "Match Address 10.0.0.0/8\n  PasswordAuthentication yes\n", 0o644)
			c.appendSSHD("Match User labgrid\n  Include /etc/ssh/inc.conf\n  PasswordAuthentication no\n")
			withPasswords(c, "labgrid")
		},
		want: []hostWant{
			hw("open", "password logins are not seen by the bouncer: labgrid has a password, and password logins are on for connections the Match block at /etc/ssh/inc.conf line 1", wideText),
		},
		strict: 1,
	},
	{
		name:  "first-wins-match-all",
		about: "Match all turns passwords off before Match Address turns them on: off for every connection",
		setup: func(c *csHost) {
			c.appendSSHD("Match all\n  PasswordAuthentication no\nMatch Address 10.0.0.0/8\n  PasswordAuthentication yes\n")
			withPasswords(c, "labgrid")
		},
		want: []hostWant{
			hw("info", "the Match block at /etc/ssh/sshd_config line 10 (Match Address 10.0.0.0/8) sets PasswordAuthentication yes: it changes no login"),
			hw("ok", "password logins: off for every account in /etc/passwd"),
		},
		present: []string{"PasswordAuthentication cannot take effect for"},
		absent:  []string{"not evaluated:", "it only narrows", "password logins are not seen"},
		strict:  0,
	},
	{
		name:  "first-wins-shadowed-one",
		about: "Match User turns passwords off for labgrid before Match Address turns them on: still on for the other accounts",
		setup: func(c *csHost) {
			c.appendSSHD("Match User labgrid\n  PasswordAuthentication no\nMatch Address 10.0.0.0/8\n  PasswordAuthentication yes\n")
			withPasswords(c, "labgrid")
		},
		want: []hostWant{
			// Shadowed for labgrid only: it opens passwords to root
			// and labgrid-bouncer, so it stays open and unevaluated.
			hw("open", "the Match block at /etc/ssh/sshd_config line 10 (Match Address 10.0.0.0/8) sets PasswordAuthentication yes", cannotEval),
		},
		present: []string{"line 11: PasswordAuthentication yes"},
		absent:  []string{"it changes no login", "cannot take effect", "password logins are not seen by the bouncer: labgrid"},
		strict:  0,
	},
	{
		name:  "first-wins-methods",
		about: "a Match User block requires a key before an Address block lifts it and turns passwords on",
		setup: func(c *csHost) {
			c.appendSSHD("Match User labgrid\n  AuthenticationMethods publickey\nMatch Address 10.0.0.0/8\n  PasswordAuthentication yes\n  AuthenticationMethods any\n")
			withPasswords(c, "labgrid")
		},
		want: []hostWant{
			hw("info", "account labgrid is decided by a Match block", "authenticationmethods publickey"),
			// Judged keyword by keyword, the block still loosens
			// PasswordAuthentication for labgrid.
			hw("open", "the Match block at /etc/ssh/sshd_config line 10 (Match Address 10.0.0.0/8)", cannotEval),
		},
		present: []string{"AuthenticationMethods cannot take effect for labgrid"},
		absent:  []string{"line 12: AuthenticationMethods any", "password logins are not seen by the bouncer: labgrid"},
		strict:  1,
	},
	{
		name:  "first-wins-dir-all-listed",
		about: "accounts also from sss; a Match User block for every listed account turns passwords off before Match Address turns them on: a directory account gets passwords from 10.0.0.0/8",
		setup: func(c *csHost) {
			dirNoEnum(c)
			c.appendSSHD("Match User root,labgrid,labgrid-bouncer\n  PasswordAuthentication no\nMatch Address 10.0.0.0/8\n  PasswordAuthentication yes\n")
			withPasswords(c, "labgrid")
		},
		want: []hostWant{
			hw("open", "the Match block at /etc/ssh/sshd_config line 10 (Match Address 10.0.0.0/8)", cannotEval, "accounts check-setup cannot see"),
			hw("ok", "authorized_keys: sshd reads no authorized_keys file (AuthorizedKeysFile none)"),
		},
		present: []string{qualified},
		absent:  []string{"active line in none"},
		strict:  1,
	},
	{
		name:  "first-wins-dir-user",
		about: "accounts also from sss; Match User labgrid turns passwords off before Match Address turns them on",
		setup: func(c *csHost) {
			dirNoEnum(c)
			c.appendSSHD("Match User labgrid\n  PasswordAuthentication no\nMatch Address 10.0.0.0/8\n  PasswordAuthentication yes\n")
			withPasswords(c, "labgrid")
		},
		want: []hostWant{
			hw("open", "the Match block at /etc/ssh/sshd_config line 10 (Match Address 10.0.0.0/8)", cannotEval, "accounts check-setup cannot see"),
			hw("ok", "authorized_keys: sshd reads no authorized_keys file (AuthorizedKeysFile none)"),
		},
		present: []string{qualified},
		absent:  []string{"active line in none"},
		strict:  1,
	},
	{
		name:  "first-wins-local-all-listed",
		about: "accounts only in /etc/passwd; a Match User block for every account turns passwords off before Match Address turns them on: off for every connection",
		setup: func(c *csHost) {
			c.appendSSHD("Match User root,labgrid,labgrid-bouncer\n  PasswordAuthentication no\nMatch Address 10.0.0.0/8\n  PasswordAuthentication yes\n")
			withPasswords(c, "labgrid")
		},
		want: []hostWant{
			hw("info", "the Match block at /etc/ssh/sshd_config line 10 (Match Address 10.0.0.0/8) sets PasswordAuthentication yes: it changes no login"),
			hw("ok", "password logins: off for every account in /etc/passwd"),
		},
		present: []string{"PasswordAuthentication cannot take effect for"},
		absent:  []string{"not evaluated:", "it only narrows", "password logins are not seen", "accounts check-setup cannot see"},
		strict:  0,
	},
	{
		name:  "first-wins-userdb-service",
		about: "passwd and group from files and systemd, with a userdb service other than systemd's own: it may serve accounts check-setup cannot see",
		setup: func(c *csHost) {
			c.put("/etc/nsswitch.conf", "passwd: files systemd\ngroup: files systemd\n", 0o644)
			c.put("/run/systemd/userdb/io.example.Directory", "", 0o644)
			c.appendSSHD("Match User root,labgrid,labgrid-bouncer\n  PasswordAuthentication no\nMatch Address 10.0.0.0/8\n  PasswordAuthentication yes\n")
			withPasswords(c, "labgrid")
		},
		want: []hostWant{
			hw("open", "the Match block at /etc/ssh/sshd_config line 10 (Match Address 10.0.0.0/8)", cannotEval, "accounts check-setup cannot see"),
			hw("open", "accounts: accounts can come from systemd (userdb)"),
		},
		strict: 1,
	},
	{
		name:  "first-wins-userdb-own",
		about: "passwd and group from files and systemd, with only systemd's own userdb services: no account from elsewhere",
		setup: func(c *csHost) {
			c.put("/etc/nsswitch.conf", "passwd: files systemd\ngroup: files systemd\n", 0o644)
			for _, s := range []string{"io.systemd.DynamicUser", "io.systemd.Multiplexer", "io.systemd.NameServiceSwitch", "io.systemd.DropIn"} {
				c.put("/run/systemd/userdb/"+s, "", 0o644)
			}
			c.appendSSHD("Match User root,labgrid,labgrid-bouncer\n  PasswordAuthentication no\nMatch Address 10.0.0.0/8\n  PasswordAuthentication yes\n")
			withPasswords(c, "labgrid")
		},
		want: []hostWant{
			hw("info", "the Match block at /etc/ssh/sshd_config line 10 (Match Address 10.0.0.0/8) sets PasswordAuthentication yes: it changes no login"),
			hw("ok", "password logins: off for every account in /etc/passwd"),
		},
		present: []string{"PasswordAuthentication cannot take effect for"},
		absent:  []string{"not evaluated:", "it only narrows", "accounts check-setup cannot see"},
		strict:  0,
	},
	{
		name:  "initgroups-directory",
		about: "group from files, initgroups from files and sss: a Match Group block may match a local account through a directory group",
		setup: func(c *csHost) {
			c.put("/etc/nsswitch.conf", "passwd: files\ngroup: files\ninitgroups: files sss\n", 0o644)
			c.editLines("/etc/group", func(s string) string { return s + "admins:x:3000:root\n" })
			c.appendSSHD("Match Group admins Address 10.0.0.0/8\n  PasswordAuthentication yes\n")
			withPasswords(c, "labgrid")
		},
		want: []hostWant{
			hw("open", "the Match block at /etc/ssh/sshd_config line 8 (Match Group admins Address 10.0.0.0/8)", cannotEval),
		},
		strict: 1,
	},
}

func TestSSHDHosts(t *testing.T) {
	record := os.Getenv(recordSSHDVar) == "1"
	var hostKey string
	if record {
		hostKey = filepath.Join(t.TempDir(), "hk")
		if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", hostKey).CombinedOutput(); err != nil {
			t.Fatalf("ssh-keygen: %v %s", err, out)
		}
	}
	for _, h := range sshdHosts {
		t.Run(h.name, func(t *testing.T) {
			c := newInstalled(t, "--enforce")
			c.put("/etc/ssh/sshd_config", debianSSHD, 0o644)
			c.put(cloudInit, "PasswordAuthentication no\n", 0o644)
			c.put("/etc/ssh/sshd_config.d/10-ca.conf", "TrustedUserCAKeys /etc/ssh/lab_ca.pub\n", 0o644)
			h.setup(c)
			file := filepath.Join("testdata", "sshd-T", h.name+".txt")
			var rec *sshdRecord
			if record {
				rec = &sshdRecord{runs: map[string]int{}}
				c.realSSHD = func(arg []string) ([]byte, error) { return rec.run(t, c.Root, hostKey, arg) }
			} else {
				rec = readSSHDRecord(t, file)
				c.realSSHD = rec.replay(t)
			}
			out, code := c.check()
			if code != 0 {
				t.Errorf("check-setup: code %d\n%s", code, out)
			}
			_, scode := c.check("--strict")
			if record {
				rec.write(t, file, h.about)
			}
			if scode != h.strict {
				t.Errorf("--strict: code %d, want %d", scode, h.strict)
			}
			for _, x := range h.want {
				c.want(t, x.level, x.prefix, x.parts...)
			}
			// Texts are compared with the wrapping undone as well.
			flat := strings.Join(strings.Fields(c.console), " ")
			for _, a := range h.present {
				if !strings.Contains(c.console, a) && !strings.Contains(flat, a) {
					t.Errorf("output lacks %q", a)
				}
			}
			for _, a := range h.absent {
				if strings.Contains(c.console, a) || strings.Contains(flat, a) {
					t.Errorf("output has %q", a)
				}
			}
			blocksBeforeAbove(t, c.console)
			if t.Failed() {
				t.Logf("output:\n%s", c.console)
			}
		})
	}
}

// sshdRecord is the sshd runs of one host: arguments to output.
type sshdRecord struct {
	runs map[string]int // arguments joined with blanks: index in outs
	outs []sshdOut
	keys []string // runs in the order made
}

type sshdOut struct {
	out string
	err string // "" when sshd succeeded
}

// run runs the real sshd on a copy of root's /etc/ssh, every path in
// it moved under the copy, and records what it printed.
func (r *sshdRecord) run(t *testing.T, root, hostKey string, arg []string) ([]byte, error) {
	key := strings.Join(arg, " ")
	if i, ok := r.runs[key]; ok {
		return r.outs[i].result()
	}
	cp := t.TempDir()
	copySSHDir(t, root, cp)
	cmd := exec.Command("/usr/sbin/sshd", append([]string{"-f", cp + "/etc/ssh/sshd_config",
		"-o", "HostKey=" + hostKey, "-o", "PidFile=none"}, arg...)...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	var o sshdOut
	for _, l := range strings.Split(stdout.String(), "\n") {
		if l != "" && !strings.HasPrefix(l, "hostkey ") {
			o.out += strings.ReplaceAll(l, cp, "") + "\n"
		}
	}
	if err != nil {
		o.err = err.Error()
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			o.err += ": " + strings.ReplaceAll(strings.ReplaceAll(msg, cp, ""), "\n", " ")
		}
	}
	i := len(r.outs)
	for j, p := range r.outs {
		if p == o {
			i = j
		}
	}
	if i == len(r.outs) {
		r.outs = append(r.outs, o)
	}
	r.runs[key] = i
	r.keys = append(r.keys, key)
	return o.result()
}

func (o sshdOut) result() ([]byte, error) {
	if o.err != "" {
		return []byte(o.out), errors.New(o.err)
	}
	return []byte(o.out), nil
}

var includeArgs = regexp.MustCompile(`(?i)^(\s*include\s+)(.*)$`)

// copySSHDir copies root's /etc/ssh to dst/etc/ssh, with every Include
// argument moved under dst: sshd reads a relative one under /etc/ssh.
func copySSHDir(t *testing.T, root, dst string) {
	t.Helper()
	src := root + "/etc/ssh"
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		to := dst + "/etc/ssh" + strings.TrimPrefix(p, src)
		if d.IsDir() {
			return os.MkdirAll(to, 0o755)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		var b strings.Builder
		for _, l := range strings.SplitAfter(string(data), "\n") {
			m := includeArgs.FindStringSubmatch(strings.TrimRight(l, "\n"))
			if m == nil {
				b.WriteString(l)
				continue
			}
			var args []string
			for _, a := range strings.Fields(m[2]) {
				if !strings.HasPrefix(a, "/") {
					a = "/etc/ssh/" + a
				}
				args = append(args, dst+a)
			}
			b.WriteString(m[1] + strings.Join(args, " ") + "\n")
		}
		return os.WriteFile(to, []byte(b.String()), 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
}

func (r *sshdRecord) write(t *testing.T, file, about string) {
	t.Helper()
	ver, _ := exec.Command("/usr/sbin/sshd", "-V").CombinedOutput()
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n# sshd output for check-setup, recorded with %s=1 from %s\n",
		about, recordSSHDVar, strings.TrimSpace(string(ver)))
	seen := map[string]bool{}
	for _, k := range r.keys {
		if !seen[k] {
			seen[k] = true
			fmt.Fprintf(&b, "run %d %s\n", r.runs[k], k)
		}
	}
	for i, o := range r.outs {
		if o.err != "" {
			fmt.Fprintf(&b, "== %d error %s\n", i, o.err)
		} else {
			fmt.Fprintf(&b, "== %d\n", i)
		}
		b.WriteString(o.out)
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readSSHDRecord(t *testing.T, file string) *sshdRecord {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("%v (record with %s=1)", err, recordSSHDVar)
	}
	r := &sshdRecord{runs: map[string]int{}}
	cur := -1
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		l := sc.Text()
		switch {
		case strings.HasPrefix(l, "#") && cur < 0:
		case strings.HasPrefix(l, "run ") && cur < 0:
			n, args, _ := strings.Cut(l[4:], " ")
			i, err := strconv.Atoi(n)
			if err != nil {
				t.Fatalf("%s: %q", file, l)
			}
			r.runs[args] = i
		case strings.HasPrefix(l, "== "):
			f := strings.SplitN(l[3:], " ", 3)
			cur = len(r.outs)
			o := sshdOut{}
			if len(f) == 3 && f[1] == "error" {
				o.err = f[2]
			}
			r.outs = append(r.outs, o)
		case cur >= 0:
			r.outs[cur].out += l + "\n"
		default:
			t.Fatalf("%s: %q", file, l)
		}
	}
	return r
}

func (r *sshdRecord) replay(t *testing.T) func(arg []string) ([]byte, error) {
	return func(arg []string) ([]byte, error) {
		key := strings.Join(arg, " ")
		i, ok := r.runs[key]
		if !ok || i >= len(r.outs) {
			t.Errorf("no recorded sshd output for %q: the files changed, record again with %s=1", key, recordSSHDVar)
			return nil, errors.New("not recorded")
		}
		return r.outs[i].result()
	}
}

func (h *fakeSetup) chmod(p string, mode fs.FileMode) {
	h.t.Helper()
	if err := os.Chmod(h.Root+p, mode); err != nil {
		h.t.Fatal(err)
	}
}

func (h *fakeSetup) symlink(target, p string) {
	h.t.Helper()
	if err := os.Symlink(target, h.Root+p); err != nil {
		h.t.Fatal(err)
	}
}

// blocksBeforeAbove fails when a line refers to the Match blocks
// above before any finding about a Match block was printed.
func blocksBeforeAbove(t *testing.T, out string) {
	t.Helper()
	flat := strings.Join(strings.Fields(out), " ")
	ref := -1
	for _, s := range []string{"Match blocks above", "a Match block above"} {
		if i := strings.Index(flat, s); i >= 0 && (ref < 0 || i < ref) {
			ref = i
		}
	}
	if ref < 0 {
		return
	}
	block := blockFinding.FindStringIndex(flat)
	if block == nil || block[0] > ref {
		t.Errorf("a line refers to the Match blocks above before any Match block finding")
	}
}

var blockFinding = regexp.MustCompile(`(open|info|warn) +(the Match block at|accounts? [^:]*? (is|are) decided by a Match block|sshd applies other login settings|/[^ ]+ line \d+:)`)
