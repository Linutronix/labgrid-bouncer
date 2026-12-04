// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"io"
	"os"

	"github.com/Linutronix/labgrid-bouncer/internal/install"
	"github.com/Linutronix/labgrid-bouncer/internal/sshdconf"
)

// selinux is the kernel's SELinux view setup, remove and check-setup
// ask.
func (e setupEnv) selinux() install.SELinux {
	if e.SELinux != nil {
		return e.SELinux
	}
	return install.HostSELinux(e.Sys)
}

// sshdSessions are where OpenSSH 9.8 and later keep sshd-session,
// which sshd executes for each connection and which runs the check.
var sshdSessions = []string{
	"/usr/libexec/openssh/sshd-session",
	"/usr/lib/openssh/sshd-session",
	"/usr/libexec/sshd-session",
}

// selinuxReach reports what keeps the check that sshd starts from
// binary from reaching the daemon at socket ("": the contexts the
// module and systemd will give them).
func (e setupEnv) selinuxReach(binary, socket string) (*install.SELinuxProblem, error) {
	path := install.SELinuxPath{Binary: binary, Socket: socket}
	for _, m := range sshdconf.Masters(e.Sys) {
		path.SSHD = append(path.SSHD, m.PID)
	}
	if len(path.SSHD) == 0 {
		sshd, err := sshdconf.SSHD(e.Sys)
		if err != nil {
			return nil, err
		}
		path.SSHDBinary = sshd
	}
	for _, s := range sshdSessions {
		if _, err := os.Stat(e.Sys.Root + s); err == nil {
			path.Session = s
			break
		}
	}
	return install.SELinuxReach(e.selinux(), path)
}

const (
	selinuxUnsupported = "SELinux is enforcing; labgrid-bouncer is not supported there and enforce mode would refuse every login it gates"
	selinuxObserveLost = "SELinux is enforcing: not supported; observations will probably be lost"
	selinuxCutOff      = "sshd's check cannot reach the daemon's socket: in enforce mode every certificate login it gates is refused (exempt principals and keys still log in), in observe mode nothing is recorded"
)

const selinuxModuleUsage = `usage: labgrid-bouncer selinux-module

prints the SELinux policy module that lets sshd's check reach the
daemon's socket on the RHEL family's targeted policy; load it with
  labgrid-bouncer selinux-module > labgrid_bouncer.cil
  semodule -i labgrid_bouncer.cil
`

func runSELinuxModule(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		fmt.Fprint(stdout, selinuxModuleUsage)
		return 0
	}
	if len(args) > 0 {
		fmt.Fprint(stderr, selinuxModuleUsage)
		return 2
	}
	if _, err := io.WriteString(stdout, install.SELinuxCIL); err != nil {
		fmt.Fprintf(stderr, "labgrid-bouncer: selinux-module: %v\n", err)
		return 1
	}
	return 0
}
