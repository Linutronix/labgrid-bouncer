// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/Linutronix/labgrid-bouncer/internal/config"
	"github.com/Linutronix/labgrid-bouncer/internal/install"
)

// hostFindings are check-setup's findings about the files and runs
// around the installation, found before the rest: a setup or remove
// in progress, configuration files someone other than root can
// change, and the state directory.
func hostFindings(v *verifier) []finding {
	var out []finding
	if holder, held := install.LockHolder(v.e.Sys); held && !install.LockHeldBySelf(holder) {
		out = append(out, finding{Level: lvWarn, Text: holder + " is in progress",
			Means: "what is reported below may change while it runs",
			Fix:   "run check-setup again when it has ended"})
	}
	out = append(out, configFileFindings(v)...)
	return append(out, stateDirFindings(v)...)
}

// configFileFindings applies the configuration file rule to the file
// the check reads and to the users file it names.
func configFileFindings(v *verifier) []finding {
	path := v.cfgPath
	if path == "" {
		path = config.DefaultPath
	}
	root := v.e.Sys.Root
	if _, err := os.Lstat(root + path); err != nil {
		return nil
	}
	c := v.cfg
	if c.Users == "" {
		c, _, _ = config.LoadLenient(root + path)
	}
	err := config.CheckFiles(root, v.p.ownerStat, path, c)
	var u *config.UnsafeError
	if err != nil && !errors.As(err, &u) {
		return []finding{fileErrFinding(v, path, c, err)}
	}
	if u == nil {
		return nil
	}
	return []finding{{Level: lvError, Text: "configuration files: " + v.p.unroot(u.Error()),
		Means: "whoever can change it decides who logs in; the check treats " + path + " as unreadable and refuses every login it decides (observe mode included), and the daemon does not start",
		Fix:   u.Fix(root) + "; then " + v.restartFix()}}
}

// fileErrFinding reports a configured file that is missing or cannot
// be checked: the check treats it as unreadable.
func fileErrFinding(v *verifier, path string, c config.Config, err error) finding {
	what, means := path, "the check treats "+path+" as unreadable and refuses every login it decides (observe mode included), and the daemon does not start"
	if c.Users != "" && config.SafeFile(v.e.Sys.Root, v.p.ownerStat, path) == nil {
		what, means = c.Users, "the check does not read it, so the keys it names belong to no one and their logins are refused in enforce mode"
	}
	fix := "create it, or remove users from " + path
	if what == path {
		fix = "restore it"
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return finding{Level: lvError, Text: "configuration files: cannot check " + what + ": " + v.p.unroot(err.Error()),
			Means: means, Fix: "make it readable by root; then " + v.restartFix()}
	}
	return finding{Level: lvError, Text: "configuration files: " + what + " is missing",
		Means: means, Fix: fix + "; then " + v.restartFix()}
}

// stateDirFindings reports a state directory that is not as setup
// and the unit make it: root's, mode 0700.
func stateDirFindings(v *verifier) []finding {
	if err := install.StateDirSafe(v.e.Sys); err != nil {
		return []finding{{Level: lvError, Text: "state directory: " + v.p.unroot(err.Error()),
			Means: "setup and remove refuse to work in it; someone other than root can change the daemon's journal and session table"}}
	}
	fi, err := os.Lstat(v.e.Sys.Root + install.StateDir)
	if err != nil || fi.Mode().Perm()&0o077 == 0 {
		return nil
	}
	return []finding{{Level: lvWarn,
		Text:  fmt.Sprintf("state directory: %s is readable by group or others (mode %04o)", install.StateDir, fi.Mode().Perm()&fs.ModePerm),
		Means: "the daemon's journal names the logins it saw",
		Fix:   "chmod 0700 " + install.StateDir}}
}
