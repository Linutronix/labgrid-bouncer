// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package check

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLookupUID(t *testing.T) {
	p := filepath.Join(t.TempDir(), "passwd")
	body := "+@netgroup:::::::\n" +
		"root:x:0:0:root:/root:/bin/bash\n" +
		"alice:x:1000:1000::/home/alice:/bin/bash\n" +
		"alice2:x:1001:1001::/home/alice2:/bin/bash\n" +
		"broken:x:abc:1::/:/bin/sh\n" +
		"short:x\n"
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		uid  int
		ok   bool
	}{
		{"root", 0, true},
		{"alice", 1000, true},
		{"alice2", 1001, true},
		{"ali", 0, false},
		{"bob", 0, false},
		{"broken", 0, false},
		{"short", 0, false},
		{"+@netgroup", 0, false},
		{"+", 0, false},
		{"", 0, false},
	}
	for _, c := range cases {
		uid, ok := LookupUID(p, c.name)
		if ok != c.ok || (ok && uid != c.uid) {
			t.Errorf("%q: got %d, %v; want %d, %v", c.name, uid, ok, c.uid, c.ok)
		}
	}
	if _, ok := LookupUID(filepath.Join(t.TempDir(), "none"), "root"); ok {
		t.Error("missing file reported ok")
	}
}
