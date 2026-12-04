// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"fmt"
	"os"
	"strings"
	"unicode"

	"github.com/Linutronix/labgrid-bouncer/internal/sshdconf"
)

// Systemd reports whether systemd is the init system.
func Systemd(s sshdconf.Sys) bool {
	_, err := os.Stat(s.Root + "/run/systemd/system")
	return err == nil
}

// SELinuxEnforcing reports whether SELinux is in enforcing mode.
func SELinuxEnforcing(s sshdconf.Sys) bool {
	data, err := os.ReadFile(s.Root + "/sys/fs/selinux/enforce")
	return err == nil && strings.TrimSpace(string(data)) == "1"
}

// Unit returns the systemd unit text. Exit status 78 (bad
// configuration) is not restarted. ProtectSystem=full leaves a
// state_dir or socket outside the defaults writable.
// No CAP_SYS_PTRACE: ProtectKernelTunables= and ProtectControlGroups=
// give the unit a /proc of its own without the host's hidepid, and
// hidepid without gid= hides nothing from group root, which the daemon
// runs as.
func Unit(binary, configPath string) (string, error) {
	if err := unitSafe(binary); err != nil {
		return "", err
	}
	if configPath != "" {
		if err := unitSafe(configPath); err != nil {
			return "", err
		}
	}
	exec := binary + " serve"
	if configPath != "" {
		exec += " --config " + configPath
	}
	return `[Unit]
Description=labgrid-bouncer: ssh logins follow labgrid places
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=` + exec + `
Restart=on-failure
RestartSec=5
RestartPreventExitStatus=78
RuntimeDirectory=labgrid-bouncer
RuntimeDirectoryMode=0755
StateDirectory=labgrid-bouncer
StateDirectoryMode=0700
NoNewPrivileges=yes
ProtectSystem=full
ProtectHome=yes
PrivateTmp=yes
ProtectControlGroups=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
CapabilityBoundingSet=CAP_KILL CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER

[Install]
WantedBy=multi-user.target
`, nil
}

// unitSafe refuses what systemd would split, expand or quote in an
// ExecStart line.
func unitSafe(p string) error {
	if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "%\"'\\$") ||
		strings.IndexFunc(p, unicode.IsSpace) >= 0 {
		return fmt.Errorf("install: %q cannot be used in the unit: need an absolute path without whitespace, %%, quotes, backslash or $", p)
	}
	return nil
}
