// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"strings"
	"testing"
)

func TestMetricsFile(t *testing.T) {
	c, err := Load(write(t, "coordinator = \"c:1\"\n"))
	if err != nil || c.MetricsFile != "" {
		t.Fatalf("default %q, %v", c.MetricsFile, err)
	}
	c, err = Load(write(t, "coordinator = \"c:1\"\nmetrics_file = \"/var/lib/node_exporter/labgrid-bouncer.prom\"\n"))
	if err != nil || c.MetricsFile != "/var/lib/node_exporter/labgrid-bouncer.prom" {
		t.Fatalf("set: %q, %v", c.MetricsFile, err)
	}
	for _, bad := range []string{"rel.prom", "/a/../b.prom", "/a/", "/", "/a//b.prom", "/a/b\\n.prom"} {
		_, err := Load(write(t, "coordinator = \"c:1\"\nmetrics_file = \""+bad+"\"\n"))
		if err == nil || !strings.Contains(err.Error(), "metrics_file") {
			t.Errorf("%q: err = %v", bad, err)
		}
		// The check never writes it: an invalid value must not change
		// how it decides.
		_, unknown, err := LoadLenient(write(t, "coordinator = \"c:1\"\nmetrics_file = \""+bad+"\"\n"))
		if err != nil || strings.Join(unknown, ",") != "metrics_file" {
			t.Errorf("%q lenient: unknown %v, err %v", bad, unknown, err)
		}
	}
}
