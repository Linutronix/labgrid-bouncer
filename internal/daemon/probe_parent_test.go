// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package daemon

import (
	"os"
	"path/filepath"
	"testing"
)

// rootNamedSelf reads only status files, which hidepid and a missing
// CAP_SYS_PTRACE leave readable where stat is: never /proc/PID/exe.
func TestRootNamedSelf(t *testing.T) {
	const self = "Name:\tlabgrid-bouncer\nUid:\t0\t0\t0\t0\n"
	for _, c := range []struct {
		name, status string
		want         bool
	}{
		{"root, same name", "Name:\tlabgrid-bouncer\nState:\tS (sleeping)\nUid:\t0\t0\t0\t0\n", true},
		{"effective uid not root", "Name:\tlabgrid-bouncer\nUid:\t0\t1000\t0\t0\n", false},
		{"real uid not root", "Name:\tlabgrid-bouncer\nUid:\t1000\t0\t0\t0\n", false},
		{"another program", "Name:\tbash\nUid:\t0\t0\t0\t0\n", false},
		{"no Uid line", "Name:\tlabgrid-bouncer\n", false},
		{"unreadable", "", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			for dir, body := range map[string]string{"self": self, "1001": c.status} {
				if body == "" {
					continue
				}
				if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(root, dir, "status"), []byte(body), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if got := rootNamedSelf(root, 1001); got != c.want {
				t.Errorf("rootNamedSelf = %t, want %t", got, c.want)
			}
		})
	}
}
