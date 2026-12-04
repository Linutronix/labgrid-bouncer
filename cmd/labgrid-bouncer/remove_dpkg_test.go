// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"strings"
	"testing"

	"github.com/Linutronix/labgrid-bouncer/internal/config"
	"github.com/Linutronix/labgrid-bouncer/internal/install"
)

// Run by the deb's prerm, remove names the package's purge for what it
// kept: the program is about to be deleted with the package.
func TestRemoveUnderDpkgNamesPackagePurge(t *testing.T) {
	h := newSetupHost(t)
	installedWithJournal(t, h)
	e := h.env()
	e.Getenv = func(k string) string {
		if k == "DPKG_MAINTSCRIPT_PACKAGE" {
			return "labgrid-bouncer"
		}
		return ""
	}
	out, errb, code := h.removeWith(e)
	if code != 0 {
		t.Fatalf("remove: code %d\n%s\n%s", code, out, errb)
	}
	for _, p := range []string{config.DefaultPath, install.StateDir} {
		if !strings.Contains(out, "kept "+p) {
			t.Errorf("output does not name %s as kept:\n%s", p, out)
		}
	}
	if n := strings.Count(out, `"apt purge labgrid-bouncer" deletes it`); n != 2 {
		t.Errorf("want the package's purge named twice, got %d:\n%s", n, out)
	}
	if strings.Contains(out, "remove --purge") {
		t.Errorf("remove under dpkg advises remove --purge:\n%s", out)
	}
}

// Another package's maintainer scripts do not change the advice.
func TestRemoveUnderOtherPackageKeepsAdvice(t *testing.T) {
	h := newSetupHost(t)
	installedWithJournal(t, h)
	e := h.env()
	e.Getenv = func(k string) string {
		if k == "DPKG_MAINTSCRIPT_PACKAGE" {
			return "something-else"
		}
		return ""
	}
	out, errb, code := h.removeWith(e)
	if code != 0 || strings.Contains(out, "apt purge") || !strings.Contains(out, `"labgrid-bouncer remove --purge" would have deleted it`) {
		t.Errorf("remove: code %d\n%s\n%s", code, out, errb)
	}
}
