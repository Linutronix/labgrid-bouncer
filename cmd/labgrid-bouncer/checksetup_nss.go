// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// userdbDirs are where systemd-userdbd reads user, group and
// membership records (userdb(5) search path).
var userdbDirs = []string{"/etc/userdb", "/run/userdb", "/run/host/userdb", "/usr/local/lib/userdb", "/usr/lib/userdb"}

// nssSources are the sources nsswitch.conf names for db. A missing
// file or line is glibc's default, files; ok is false when the file
// exists but cannot be read.
func (v *verifier) nssSources(db string) (srcs []string, ok bool) {
	srcs, found, ok := v.nssLine(db)
	if ok && !found {
		return []string{"files"}, true
	}
	return srcs, ok
}

// nssLine is db's line in nsswitch.conf; found is false when there is
// none.
func (v *verifier) nssLine(db string) (srcs []string, found, ok bool) {
	data, err := os.ReadFile(v.root() + "/etc/nsswitch.conf")
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, true
	}
	if err != nil {
		return nil, false, false
	}
	for _, line := range strings.Split(string(data), "\n") {
		line, _, _ = strings.Cut(line, "#")
		name, list, found := strings.Cut(line, ":")
		if !found || strings.TrimSpace(name) != db {
			continue
		}
		for _, s := range strings.Fields(list) {
			if !strings.HasPrefix(s, "[") {
				srcs = append(srcs, s)
			}
		}
		return srcs, true, true
	}
	return nil, false, true
}

// foreignSources lists the sources of db ("passwd" or "group") that
// can add accounts, groups or memberships check-setup does not read
// in /etc: compat counts when the file has a +/- line (NIS), systemd
// when userdb records or systemd-homed are there.
func (v *verifier) foreignSources(db string) []string {
	cached, done := v.nssCache[db]
	if done {
		return cached
	}
	srcs, ok := v.nssSources(db)
	if db == "group" {
		// getgrouplist, which sshd's Match Group uses, reads the
		// initgroups line when there is one.
		if ini, found, _ := v.nssLine("initgroups"); found {
			srcs = append(slices.Clone(srcs), ini...)
		}
	}
	var out []string
	if !ok {
		out = []string{"an unreadable /etc/nsswitch.conf"}
	}
	for _, s := range srcs {
		switch s {
		case "files":
		case "compat":
			if v.compatLines(db) {
				out = append(out, "nis")
			}
		case "systemd":
			if v.userdbRecords(db) {
				out = append(out, "systemd (userdb)")
			}
		default:
			if !slices.Contains(out, s) {
				out = append(out, s)
			}
		}
	}
	if v.nssCache == nil {
		v.nssCache = map[string][]string{}
	}
	v.nssCache[db] = out
	return out
}

// compatLines reports a +/- line in /etc/passwd or /etc/group, which
// compat resolves through NIS.
func (v *verifier) compatLines(db string) bool {
	data, err := os.ReadFile(v.root() + "/etc/" + db)
	if err != nil {
		return true
	}
	for _, l := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(l, "+") || strings.HasPrefix(l, "-") {
			return true
		}
	}
	return false
}

// ownUserdbServices are the services in /run/systemd/userdb that
// serve no login account from elsewhere (systemd.io/USER_GROUP_API):
// the multiplexer and NSS bridge pass on what other sources hold,
// DynamicUser serves service users, DropIn the record files read below.
var ownUserdbServices = []string{"io.systemd.Multiplexer", "io.systemd.NameServiceSwitch",
	"io.systemd.DynamicUser", "io.systemd.DropIn"}

// userdbRecords reports records systemd's NSS module serves beyond the
// dynamic users of services: any other userdb service (systemd-homed
// among them), or record files.
func (v *verifier) userdbRecords(db string) bool {
	ents, err := os.ReadDir(v.root() + "/run/systemd/userdb")
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return true
	}
	for _, e := range ents {
		if !slices.Contains(ownUserdbServices, e.Name()) {
			return true
		}
	}
	exts := []string{".user"}
	if db == "group" {
		exts = []string{".group", ".membership"}
	}
	for _, d := range userdbDirs {
		ents, err := os.ReadDir(v.root() + d)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return true
		}
		for _, e := range ents {
			if slices.Contains(exts, filepath.Ext(e.Name())) {
				return true
			}
		}
	}
	return false
}

// groupsFromFiles reports whether every group membership comes from
// /etc/group.
func (v *verifier) groupsFromFiles() bool { return len(v.foreignSources("group")) == 0 }

// getentTimeout bounds one getent run: a directory service that does
// not answer must not hold check-setup.
const getentTimeout = 30 * time.Second

func (v *verifier) getent(ctx context.Context, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, getentTimeout)
	defer cancel()
	return v.e.Sys.Run(ctx, "getent", args...)
}

// directoryAccounts adds the accounts getent passwd lists that
// /etc/passwd does not, when passwd has a source outside /etc; they are
// examined as local accounts are, except for their passwords.
func (v *verifier) directoryAccounts(ctx context.Context) {
	v.dirSources = v.foreignSources("passwd")
	if len(v.dirSources) > 0 {
		if out, err := v.getent(ctx, "passwd"); err != nil {
			v.getentErr = err
		} else {
			v.addPasswdLines(out, false)
		}
	}
	v.namedAccounts(ctx)
}

// namedAccounts looks up each --account name that is not examined
// already: directory services often do not enumerate their accounts.
func (v *verifier) namedAccounts(ctx context.Context) {
	for _, n := range v.named {
		if v.hasAccount(n) {
			continue
		}
		out, err := v.getent(ctx, "passwd", n)
		if err == nil {
			if got := v.addPasswdLines(out, true); len(got) > 0 {
				if got[0] != n {
					v.add(lvInfo, "accounts: --account "+n+": getent passwd "+n+" answers with the account "+got[0]+", which check-setup examined",
						"getent takes a user id as well as a name, and a directory service may ignore the case of names; sshd logs a login under that name in to "+got[0], "")
				}
				continue
			}
		}
		// getent exits 2 for a key it cannot find.
		why := "it lists no such account"
		if err != nil && !strings.HasPrefix(err.Error(), "exit status 2") {
			why = "it failed: " + oneLine(err)
		}
		v.addGated(lvOpen, "accounts: --account "+n+": getent passwd "+n+" found nothing ("+why+"), so check-setup did not examine "+n,
			"check-setup was asked about this account and has no answer: if a directory service holds it but did not answer, its logins are not judged here",
			"check the name, and that the directory service answers: getent passwd "+n)
	}
}

func (v *verifier) hasAccount(name string) bool {
	return slices.ContainsFunc(v.accounts, func(a account) bool { return a.name == name })
}

// addPasswdLines adds the accounts of getent passwd output; named
// marks the answer to getent passwd NAME. It returns the names of the
// accounts in the output, those examined already included.
func (v *verifier) addPasswdLines(out []byte, named bool) []string {
	var names []string
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Split(line, ":")
		if len(f) < 7 || f[0] == "" {
			continue
		}
		uid, err1 := strconv.Atoi(f[2])
		gid, err2 := strconv.Atoi(f[3])
		if err1 != nil || err2 != nil {
			continue
		}
		names = append(names, f[0])
		if v.hasAccount(f[0]) {
			continue
		}
		v.accounts = append(v.accounts, account{name: f[0], uid: uid, gid: gid, home: f[5], shell: f[6],
			gated:     !privilegedAccount(f[0], uid) || slices.Contains(v.cfg.Accounts, f[0]),
			directory: true, named: named})
	}
	return names
}

// directoryNames are the examined accounts not in /etc/passwd: listed
// by getent passwd (named false) or found for --account (named true).
func (v *verifier) directoryNames(named bool) []string {
	var out []string
	for _, a := range v.accounts {
		if a.directory && a.named == named {
			out = append(out, a.name)
		}
	}
	return out
}

// inPasswd names where the accounts an ok line covers come from, and
// scopeNote what it does not cover: an ok line never speaks for
// accounts check-setup did not examine.
func (v *verifier) inPasswd() string {
	listed, named := len(v.directoryNames(false)) > 0, len(v.directoryNames(true)) > 0
	switch {
	case listed && named:
		return "in /etc/passwd, listed by getent passwd or named with --account"
	case listed:
		return "in /etc/passwd or listed by getent passwd"
	case named:
		return "in /etc/passwd or named with --account"
	}
	return "in /etc/passwd"
}

func (v *verifier) scopeNote() string {
	if len(v.dirSources) == 0 {
		return ""
	}
	return " (not for accounts from " + strings.Join(v.dirSources, ", ") + " that check-setup cannot see: see the accounts finding)"
}

// directoryFinding tells what check-setup cannot see of the accounts
// from directory services, and what sshd's global view makes of them.
func (v *verifier) directoryFinding() {
	if len(v.dirSources) == 0 || v.sshdErr != nil {
		return
	}
	srcs := strings.Join(v.dirSources, ", ")
	text := "accounts: accounts can come from " + srcs + " (/etc/nsswitch.conf passwd), not only /etc/passwd; "
	switch n := len(v.directoryNames(false)); {
	case v.getentErr != nil:
		text += "getent passwd failed (" + oneLine(v.getentErr) + "), so check-setup examined none it lists"
	case n == 0:
		text += "getent passwd listed none of them (enumeration is off), so check-setup examined none it lists"
	default:
		text += fmt.Sprintf("getent passwd listed %d and check-setup examined those", n)
	}
	if named := v.directoryNames(true); len(named) > 0 {
		text += ", and the " + strconv.Itoa(len(named)) + " named with --account (" + shortList(named, 5) + ")"
	}
	text += "; it cannot see the others, nor the passwords of any of them"
	g := v.global
	pw := methodOn(g, "passwordauthentication") || methodOn(g, "kbdinteractiveauthentication") ||
		methodOn(g, "challengeresponseauthentication")
	var kf []string
	if g["pubkeyauthentication"] != "no" {
		for _, p := range strings.Fields(g["authorizedkeysfile"]) {
			if !strings.EqualFold(p, "none") {
				kf = append(kf, p)
			}
		}
	}
	var means []string
	if pw {
		means = append(means, "password or keyboard-interactive logins are on in sshd's view: those users log in with their password without the bouncer, holding a place or not")
	}
	if len(kf) > 0 {
		means = append(means, "sshd reads their authorized_keys files ("+strings.Join(kf, " ")+"), which check-setup cannot see for unlisted accounts: keys there log in without the bouncer")
	}
	fix := lockoutNote + "\nthen, in a file in /etc/ssh/sshd_config.d that sorts before the others:\n" +
		"PasswordAuthentication no\nKbdInteractiveAuthentication no\nAuthorizedKeysFile none\n" +
		"then: " + v.reloadFix() + "\nadministrators then log in with exempt certificates, or keys listed in bypass_keys" +
		"\nto have check-setup examine an account getent passwd does not list: check-setup --account NAME"
	if len(means) == 0 {
		v.add(lvInfo, text, v.unconditional("password and keyboard-interactive logins are off and sshd reads no authorized_keys file in its view: their key and certificate logins go to the bouncer's commands, so they are gated like anyone else"), "")
		return
	}
	v.addGated(lvOpen, text, strings.Join(means, "; "), fix)
}

// directoryGroupMembers are the members of group name that getent
// lists beyond /etc/group, when groups can come from elsewhere.
func (v *verifier) directoryGroupMembers(ctx context.Context, name string, local []string) []string {
	if v.groupsFromFiles() {
		return nil
	}
	out, err := v.getent(ctx, "group", name)
	if err != nil {
		return nil
	}
	var extra []string
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Split(line, ":")
		if len(f) < 4 || f[0] != name {
			continue
		}
		for _, m := range strings.Split(f[3], ",") {
			if m = strings.TrimSpace(m); m != "" && !slices.Contains(local, m) && !slices.Contains(extra, m) {
				extra = append(extra, m)
			}
		}
	}
	return extra
}
