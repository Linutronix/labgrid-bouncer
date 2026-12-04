// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func TestCheckSetupMetricsFile(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.status.Unit = unitName
	c.check()
	for _, f := range c.findings() {
		if strings.HasPrefix(f.text, "metrics") {
			t.Fatalf("metrics reported without metrics_file:\n%s", c.console)
		}
	}

	const prom = "/var/lib/node_exporter/labgrid-bouncer.prom"
	c.addConfig(`metrics_file = "` + prom + `"`)
	c.status.MetricsFile, c.status.MetricsWritten = prom, time.Now()
	c.check()
	c.want(t, lvWarn, "metrics:", "/var/lib/node_exporter", "does not exist")
	if b := c.block(t, "metrics:"); !strings.Contains(b, "logins") || !strings.Contains(b, "mkdir") {
		t.Errorf("means and fix:\n%s", b)
	}

	c.mkdir("/var/lib/node_exporter")
	c.check()
	c.want(t, lvOK, "metrics: written to "+prom+" by the daemon")

	if err := os.Chmod(c.Root+"/var/lib/node_exporter", 0o777); err != nil {
		t.Fatal(err)
	}
	c.check()
	c.want(t, lvWarn, "metrics:", "writable by group or others")
	if strings.Contains(c.console, c.Root) {
		t.Errorf("test root shown:\n%s", c.console)
	}

	// No fix may change a directory that is not the bouncer's.
	if strings.Contains(c.console, "chmod") || strings.Contains(c.console, "chown") {
		t.Errorf("fix changes a directory:\n%s", c.console)
	}

	// A link anywhere on the way is not followed.
	if err := os.Chmod(c.Root+"/var/lib/node_exporter", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("node_exporter", c.Root+"/var/lib/textfile"); err != nil {
		t.Fatal(err)
	}
	c.setConfig(`metrics_file = "`+prom+`"`,
		`metrics_file = "/var/lib/textfile/labgrid-bouncer.prom"`)
	c.check()
	c.want(t, lvWarn, "metrics:", "symbolic link at /var/lib/textfile")

	// PrivateTmp hides /tmp from node_exporter.
	c.setConfig(`metrics_file = "/var/lib/textfile/labgrid-bouncer.prom"`,
		`metrics_file = "/tmp/labgrid-bouncer.prom"`)
	c.check()
	c.want(t, lvWarn, "metrics:", "private")
	if strings.Contains(c.console, "chmod") {
		t.Errorf("fix changes /tmp:\n%s", c.console)
	}

	// The unit makes /etc read-only for the daemon.
	c.setConfig(`metrics_file = "/tmp/labgrid-bouncer.prom"`,
		`metrics_file = "/etc/labgrid-bouncer/metrics.prom"`)
	c.check()
	c.want(t, lvWarn, "metrics:", "read-only")

	// A daemon not started by the unit is not hardened by it.
	c.status.Unit = ""
	c.check()
	if strings.Contains(c.console, "ProtectSystem") || strings.Contains(c.console, "read-only for the daemon") {
		t.Errorf("unit hardening named for a daemon outside the unit:\n%s", c.console)
	}
}

// "ok" needs the daemon's word that it wrote the file lately; without
// it check-setup says what it knows.
func TestCheckSetupMetricsWritten(t *testing.T) {
	const prom = "/var/lib/node_exporter/labgrid-bouncer.prom"
	for _, tc := range []struct {
		name  string
		set   func(c *csHost)
		level string
		text  string
	}{
		{"written lately", func(c *csHost) { c.status.MetricsWritten = time.Now().Add(-10 * time.Second) },
			lvOK, "metrics: written to " + prom + " by the daemon"},
		{"never written", func(c *csHost) { c.status.MetricsWritten = time.Time{} },
			lvWarn, "metrics: the daemon has not written " + prom + " yet"},
		{"stale", func(c *csHost) { c.status.MetricsWritten = time.Now().Add(-10 * time.Minute) },
			lvWarn, "metrics: the daemon last wrote " + prom},
		{"no metrics file", func(c *csHost) { c.status.MetricsFile = "" },
			lvWarn, "metrics: the running daemon writes no metrics file; the configuration names " + prom},
		{"another file", func(c *csHost) { c.status.MetricsFile = "/srv/other.prom" },
			lvWarn, "metrics: the running daemon writes /srv/other.prom; the configuration names " + prom},
		{"daemon down", func(c *csHost) { c.down = errors.New("connect: no such file or directory") },
			lvInfo, "metrics: the directory of " + prom + " is ready; whether the daemon writes the file is not known"},
	} {
		c := newInstalled(t, "--enforce")
		c.addConfig(`metrics_file = "` + prom + `"`)
		c.mkdir("/var/lib/node_exporter")
		c.status.MetricsFile, c.status.MetricsWritten = prom, time.Now()
		tc.set(c)
		c.check()
		c.want(t, tc.level, tc.text)
		if tc.level != lvOK && strings.Contains(c.console, "ok    metrics") {
			t.Errorf("%s: ok concluded:\n%s", tc.name, c.console)
		}
	}
}
