// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"strings"
	"testing"
)

// Without a command, and with help or --help, the commands are listed.
func TestUsageListsCommands(t *testing.T) {
	for _, args := range [][]string{nil, {"help"}, {"--help"}, {"-h"}} {
		var out, errb bytes.Buffer
		code := run(args, &out, &errb)
		text := out.String() + errb.String()
		for _, c := range []string{"setup", "check-setup", "report", "status", "remove", "serve", "check", "version"} {
			if !strings.Contains(text, "\n  "+c+" ") {
				t.Errorf("%q: %s not listed:\n%s", args, c, text)
			}
		}
		if want := map[bool]int{true: 2, false: 0}[args == nil]; code != want {
			t.Errorf("%q: code %d, want %d", args, code, want)
		}
	}
}

// The usage promises that COMMAND --help shows a command's options.
func TestCommandHelp(t *testing.T) {
	for _, c := range []string{"setup", "check-setup", "report", "status", "remove", "serve", "check"} {
		var out, errb bytes.Buffer
		run([]string{c, "--help"}, &out, &errb)
		if text := out.String() + errb.String(); !strings.Contains(text, "usage: labgrid-bouncer "+c+" ") {
			t.Errorf("%s --help:\n%s", c, text)
		}
	}
}
