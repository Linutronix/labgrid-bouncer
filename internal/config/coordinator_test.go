// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestNormalizeCoordinator(t *testing.T) {
	for in, want := range map[string]string{
		"rack-01":                  "rack-01:20408",
		"rack-01:20408":            "rack-01:20408",
		"coordinator.example:5000": "coordinator.example:5000",
		"10.0.0.1":                 "10.0.0.1:20408",
		"10.0.0.1:1":               "10.0.0.1:1",
		"::1":                      "[::1]:20408",
		"[::1]":                    "[::1]:20408",
		"[::1]:20409":              "[::1]:20409",
		"fe80::1%eth0":             "[fe80::1%eth0]:20408",
		"2001:db8::5":              "[2001:db8::5]:20408",
	} {
		if got, err := NormalizeCoordinator(in); err != nil || got != want {
			t.Errorf("%q: got %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", " ", "a b", "a:b:c", "rack-01:", ":20408", "rack-01:0",
		"rack-01:70000", "rack-01:x", "[rack-01]", "[::1", "dns:///rack-01", "rack-01/x"} {
		if got, err := NormalizeCoordinator(bad); err == nil {
			t.Errorf("%q accepted as %q", bad, got)
		}
	}
}

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "c.toml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadNormalizesCoordinator(t *testing.T) {
	p := writeConfig(t, `coordinator = "rack-01"`+"\n")
	c, err := Load(p)
	if err != nil || c.Coordinator != "rack-01:20408" {
		t.Errorf("strict: %q %v", c.Coordinator, err)
	}
	c, unknown, err := LoadLenient(p)
	if err != nil || c.Coordinator != "rack-01:20408" || len(unknown) != 0 {
		t.Errorf("lenient: %q %v %v", c.Coordinator, unknown, err)
	}
}

func TestLoadBadCoordinator(t *testing.T) {
	p := writeConfig(t, `coordinator = "a:b:c"`+"\n")
	if _, err := Load(p); err == nil {
		t.Error("strict accepted a:b:c")
	}
	// The check never uses the address: a bad one must not count as
	// an unrecognised setting, which changes the previous rule.
	c, unknown, err := LoadLenient(p)
	if err != nil || slices.Contains(unknown, "coordinator") || c.Coordinator != "a:b:c" {
		t.Errorf("lenient: %q %v %v", c.Coordinator, unknown, err)
	}
}
