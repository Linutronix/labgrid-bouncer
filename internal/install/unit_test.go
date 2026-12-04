// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Linutronix/labgrid-bouncer/internal/sshdconf"
)

const unitHead = `[Unit]
Description=labgrid-bouncer: ssh logins follow labgrid places
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=`

const unitTail = `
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
`

func TestUnitText(t *testing.T) {
	const bin = "/usr/local/bin/labgrid-bouncer"
	got, err := Unit(bin, "")
	if want := unitHead + bin + " serve" + unitTail; err != nil || got != want {
		t.Errorf("default (%v):\n%s", err, got)
	}
	got, err = Unit(bin, "/etc/lb/other.toml")
	if want := unitHead + bin + " serve --config /etc/lb/other.toml" + unitTail; err != nil || got != want {
		t.Errorf("with config (%v):\n%s", err, got)
	}
}

func TestUnitRefusesUnsafePaths(t *testing.T) {
	const ok = "/usr/local/bin/labgrid-bouncer"
	for _, p := range []string{"rel/bin", "/opt/my bin/x", "/opt/100%/x", `/opt/"x`,
		"/opt/'x", `/opt/a\b`, "/opt/$HOME/x", "/opt/a\nb", ""} {
		if _, err := Unit(p, ""); err == nil {
			t.Errorf("binary %q accepted", p)
		}
		if _, err := Unit(ok, p); p != "" && err == nil {
			t.Errorf("config %q accepted", p)
		}
	}
}

func TestSystemd(t *testing.T) {
	s := rootSys(t)
	if Systemd(s) {
		t.Error("true on an empty root")
	}
	if err := os.MkdirAll(filepath.Join(s.Root, "run/systemd/system"), 0o755); err != nil {
		t.Fatal(err)
	}
	if !Systemd(s) {
		t.Error("false with /run/systemd/system")
	}
}

func TestSELinuxEnforcing(t *testing.T) {
	s := rootSys(t)
	if SELinuxEnforcing(s) {
		t.Error("true without selinuxfs")
	}
	p := filepath.Join(s.Root, "sys/fs/selinux/enforce")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	for content, want := range map[string]bool{"1": true, "0": false, "1\n": true, "": false} {
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := SELinuxEnforcing(s); got != want {
			t.Errorf("%q: %v", content, got)
		}
	}
}

// A unit whose bounding set differs from the one this version writes
// is not the bouncer's as written: remove leaves it.
func TestRemoveUnitKeepsOtherCapabilities(t *testing.T) {
	s := sshdconf.Sys{Root: t.TempDir()}
	if err := os.MkdirAll(s.Root+"/etc/systemd/system", 0o755); err != nil {
		t.Fatal(err)
	}
	text, err := Unit("/usr/local/bin/labgrid-bouncer", "")
	if err != nil {
		t.Fatal(err)
	}
	other := strings.Replace(text, " CAP_FOWNER\n", " CAP_FOWNER CAP_SYS_PTRACE\n", 1)
	if other == text {
		t.Fatal("no CapabilityBoundingSet line ending in CAP_FOWNER in the unit")
	}
	if err := WriteUnit(s, other); err != nil {
		t.Fatal(err)
	}
	if err := RemoveUnit(s, text); err == nil {
		t.Error("unit with another bounding set removed")
	}
	if _, err := os.Lstat(s.Root + UnitPath); err != nil {
		t.Errorf("unit gone: %v", err)
	}
}
