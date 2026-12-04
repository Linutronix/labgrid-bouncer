// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"strings"
	"testing"
)

func TestExporterName(t *testing.T) {
	for _, tc := range []struct {
		args        string
		name        string
		given, sure bool
	}{
		{"-c coord:20408 /etc/labgrid/exporter.yaml", "", false, true},
		{"--isolated -n rack-02 exporter.yaml", "rack-02", true, true},
		{"-nrack-02 exporter.yaml", "rack-02", true, true},
		{"-in rack-02 exporter.yaml", "rack-02", true, true},
		{"--name=rack-02 exporter.yaml", "rack-02", true, true},
		{"--na rack-02 exporter.yaml", "rack-02", true, true},
		{"--hostname rack-02 exporter.yaml", "", false, true},
		{"--pystuck --pystuck-port 1 exporter.yaml", "", false, true},
		{"--pystuck-p 1 exporter.yaml", "", false, true},
		{"-c x -- exporter.yaml", "", false, true},
		{"--h x exporter.yaml", "", false, false}, // --help, --hostname
		{"-x exporter.yaml", "", false, false},
		{"exporter.yaml -n", "", false, false},
	} {
		name, given, sure := exporterName(strings.Fields(tc.args))
		if name != tc.name || given != tc.given || sure != tc.sure {
			t.Errorf("%q: %q %v %v, want %q %v %v", tc.args, name, given, sure, tc.name, tc.given, tc.sure)
		}
	}
	for argv, want := range map[string]bool{
		"/usr/bin/python3 /usr/local/bin/labgrid-exporter -n x e.yaml":             true,
		"/usr/local/bin/labgrid-exporter e.yaml":                                   true,
		"python3 -m labgrid.remote.exporter e.yaml":                                true,
		"pkill -f labgrid-exporter":                                                false,
		"/usr/sbin/sshd -D":                                                        false,
		"/usr/bin/env python3 /usr/bin/labgrid-exporter e.yaml":                    true,
		"env -u HOME LG=1 python3 -u /usr/bin/labgrid-exporter e.yaml":             true,
		"python3 /usr/lib/python3/dist-packages/labgrid/remote/exporter.py e.yaml": true,
		"python3 -X dev -m labgrid.remote.exporter e.yaml":                         true,
		"python3 -mlabgrid.remote.exporter e.yaml":                                 true,
		"/usr/bin/nice /usr/bin/labgrid-exporter e.yaml":                           true,
		"python3 -c import labgrid-exporter":                                       false,
		"python3 /usr/bin/other labgrid-exporter":                                  false,
	} {
		if _, ok := exporterArgs(strings.Fields(argv)); ok != want {
			t.Errorf("%q: %v", argv, ok)
		}
	}
}

func (c *csHost) exporterProc(pid string, uts string, argv ...string) {
	c.t.Helper()
	c.put("/proc/"+pid+"/cmdline", strings.Join(argv, "\x00")+"\x00", 0o644)
	if uts != "" {
		c.symlink(uts, "/proc/"+pid+"/ns/uts")
	}
}

// A second exporter on the host under a name the daemon does not
// count: its resources were not examined.
func TestVerifyOtherExporter(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.exporterProc("500", "", "/usr/bin/python3", "/usr/local/bin/labgrid-exporter", "--isolated", "-n", "rack-01", "/etc/labgrid/a.yaml")
	c.check("--strict")
	c.want(t, "ok", "resources: labgrid clients reach every resource through ssh to this host")

	c.exporterProc("600", "", "/usr/local/bin/labgrid-exporter", "-n", "rack-02", "/etc/labgrid/b.yaml")
	if _, code := c.check("--strict"); code != 1 {
		t.Errorf("--strict: code %d", code)
	}
	c.want(t, "open", "resources: exporter rack-02 runs on this host (pid 600), and the bouncer does not count it")
	if strings.Contains(c.console, "reach every resource through ssh") {
		t.Errorf("ok line next to an unexamined exporter:\n%s", c.console)
	}
}

// Without -n the exporter registers with its host name, which is this
// host's only in the same UTS namespace.
func TestVerifyExporterDefaultName(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.put("/proc/sys/kernel/hostname", "rack-01\n", 0o644)
	c.mkdir("/proc/self/ns")
	c.symlink("uts:[4026531838]", "/proc/self/ns/uts")
	c.mkdir("/proc/500/ns")
	c.exporterProc("500", "uts:[4026531838]", "/usr/local/bin/labgrid-exporter", "--isolated", "/etc/labgrid/a.yaml")
	if _, code := c.check("--strict"); code != 0 {
		t.Errorf("--strict: code %d\n%s", code, c.console)
	}
	c.mkdir("/proc/600/ns")
	c.exporterProc("600", "uts:[4026532001]", "/usr/local/bin/labgrid-exporter", "/etc/labgrid/b.yaml")
	c.check()
	// It may be one the daemon counts: check-setup says it cannot
	// tell, not that holders of its places are refused.
	c.want(t, "open", "resources: an exporter whose name is unknown (it registers with its host name, which check-setup cannot read for it) runs on this host (pid 600)",
		"check-setup cannot tell whether the bouncer counts it")
	if strings.Contains(c.console, "(pid 600), and the bouncer does not count it") {
		t.Errorf("claims an exporter of unknown name is not counted:\n%s", c.console)
	}
}
