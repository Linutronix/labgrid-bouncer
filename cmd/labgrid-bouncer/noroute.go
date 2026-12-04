// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"strings"

	"github.com/Linutronix/labgrid-bouncer/internal/sshdconf"
)

// noRouteMsg is the refusal of setup or remove (cmd) when sshd runs
// and cannot be reloaded, with the masters it found and the steps to
// go on by hand.
func noRouteMsg(cmd string, rt sshdconf.Route) string {
	if len(rt.Masters) == 0 {
		return rt.Describe() + "; nothing was changed"
	}
	var b strings.Builder
	b.WriteString(rt.Why)
	switch cmd {
	case "setup":
		b.WriteString(".\nsetup cannot tell which sshd to reload after writing the drop-in, so it does not write it; nothing was changed:\n")
	default:
		b.WriteString(".\nremove cannot tell which sshd to reload after deleting the drop-in, so it does not delete it; nothing was changed:\n")
	}
	for _, m := range rt.Masters {
		b.WriteString("  " + m.Describe() + "\n")
	}
	if cmd == "setup" {
		b.WriteString("To go on: set PidFile to a path (not none) in /etc/ssh/sshd_config and restart the sshd started from that file, so that setup reloads it by its pid; " +
			"or start every other sshd with -f naming a configuration that does not include " + sshdconf.DropInDir + ". Then run setup again")
		return b.String()
	}
	b.WriteString("To finish by hand: delete " + dropInFile + ", check the configuration with \"sshd -t\", then send kill -HUP <pid> to each sshd above that reads the drop-in " +
		"(for one marked unknown, look at the configuration its -f names, sshd_config without -f); then " + runAgain +
		": with the drop-in gone it needs no reload and removes the rest")
	return b.String()
}

// goneNoRouteNote is what remove prints when the drop-in is already
// gone and the sshd that may still use it cannot be told.
func goneNoRouteNote(rt sshdconf.Route) string {
	var pids []string
	for _, m := range rt.Masters {
		if !m.Known || m.ReadsDropIn {
			pids = append(pids, m.Describe())
		}
	}
	msg := "sshd: " + dropInFile + " is gone and remove cannot tell which sshd to reload (" + rt.Why + "); " +
		"if the sshd that read it has not been sent kill -HUP <pid> since it was deleted, do that now"
	if len(pids) > 0 {
		msg += ":\n  " + strings.Join(pids, "\n  ")
	}
	return msg
}
