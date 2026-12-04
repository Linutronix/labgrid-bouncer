// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package sshdconf

import (
	"strings"
	"testing"
)

// Every login keyword sshd allows in a Match block has an order.
func TestEveryLoginKeywordOrdered(t *testing.T) {
	for kw, c := range matchKeywords {
		if c != Login {
			continue
		}
		k := DumpKey(strings.ToLower(kw))
		if _, ok := orders[k]; !ok {
			t.Errorf("%s (%s) has no order", kw, k)
		}
	}
}

func TestLoosens(t *testing.T) {
	for _, tc := range []struct {
		key, val, than string
		want           bool
	}{
		{"passwordauthentication", "yes", "no", true},
		{"passwordauthentication", "no", "yes", false},
		{"passwordauthentication", "yes", "yes", false},
		{"ignorerhosts", "no", "yes", true},
		{"ignorerhosts", "shosts-only", "yes", true},
		{"ignorerhosts", "no", "shosts-only", true},
		{"ignorerhosts", "shosts-only", "no", false},
		{"ignorerhosts", "yes", "shosts-only", false},
		{"permitrootlogin", "yes", "prohibit-password", true},
		{"permitrootlogin", "without-password", "prohibit-password", false},
		{"permitrootlogin", "forced-commands-only", "prohibit-password", false},
		{"permitrootlogin", "prohibit-password", "no", true},
		{"authenticationmethods", "any", "publickey", true},
		{"authenticationmethods", "publickey", "any", false},
		{"authenticationmethods", "publickey,password", "publickey", true},
		{"allowusers", "root", "admin", true},
		{"allowusers", "admin", "admin root", false},
		{"allowusers", "admin", "", false},
		{"allowusers", "", "admin", true},
		{"denyusers", "nobody", "labgrid", true},
		{"denyusers", "labgrid nobody", "labgrid", false},
		{"denyusers", "nobody", "", false},
		{"denyusers", "", "nobody", true},
		{"maxauthtries", "10", "6", true},
		{"maxauthtries", "3", "6", false},
		{"requiredrsasize", "1024", "2048", true},
		{"authorizedkeysfile", "/etc/ssh/keys/%u", ".ssh/authorized_keys", true},
		{"authorizedkeysfile", ".ssh/authorized_keys", ".ssh/authorized_keys", false},
		{"authorizedkeysfile", "none", ".ssh/authorized_keys", false},
		{"authorizedkeysfile", "NONE", ".ssh/authorized_keys", false},
		{"authorizedkeysfile", "none .ssh/authorized_keys", ".ssh/authorized_keys", false},
		{"authorizedkeysfile", "none /etc/ssh/keys/%u", ".ssh/authorized_keys", true},
		{"authorizedkeysfile", ".ssh/authorized_keys", "none", true},
		{"allowtcpforwarding", "yes", "no", true},
		{"allowtcpforwarding", "local", "remote", true},
		{"allowtcpforwarding", "no", "local", false},
		{"permitopen", "any", "none", true},
		{"permitopen", "none", "any", false},
		{"somepatchedkeyword", "x", "y", true},
	} {
		if got := Loosens(tc.key, tc.val, tc.than); got != tc.want {
			t.Errorf("Loosens(%s, %q, %q) = %v, want %v", tc.key, tc.val, tc.than, got, tc.want)
		}
	}
}

func TestWidest(t *testing.T) {
	for _, tc := range []struct {
		key  string
		vals []string
		want string
	}{
		{"passwordauthentication", []string{"no", "yes", "no"}, "yes"},
		{"ignorerhosts", []string{"yes", "no"}, "no"},
		{"ignorerhosts", []string{"yes", "shosts-only"}, "shosts-only"},
		{"ignorerhosts", []string{"no", "shosts-only", "yes"}, "no"},
		{"authorizedkeysfile", []string{"none", ".ssh/authorized_keys"}, ".ssh/authorized_keys"},
		{"authorizedkeysfile", []string{"none", "None"}, "none"},
		{"permitrootlogin", []string{"no", "forced-commands-only", "without-password"}, "prohibit-password"},
		{"authenticationmethods", []string{"publickey", "publickey,password", "any"}, "any"},
		{"authenticationmethods", []string{"publickey", "publickey,keyboard-interactive"}, "publickey"},
		{"authenticationmethods", []string{"publickey", "password"}, "password"},
		{"allowusers", []string{"admin", "root", "labgrid admin"}, "admin root labgrid"},
		{"allowusers", []string{"admin", ""}, ""},
		{"denyusers", []string{"labgrid nobody", "nobody"}, "nobody"},
		{"denyusers", []string{"labgrid", "nobody"}, ""},
		{"maxauthtries", []string{"6", "10", "3"}, "10"},
		{"requiredrsasize", []string{"2048", "1024"}, "1024"},
		{"authorizedkeysfile", []string{".ssh/authorized_keys .ssh/authorized_keys2", "/etc/ssh/keys/%u", ".ssh/authorized_keys"}, ".ssh/authorized_keys .ssh/authorized_keys2 /etc/ssh/keys/%u"},
		{"allowtcpforwarding", []string{"no", "local", "remote"}, "yes"},
		{"permitopen", []string{"none", "host:22"}, "host:22"},
		{"permitopen", []string{"host:22", "any"}, "any"},
	} {
		if got := Widest(tc.key, tc.vals); got != tc.want {
			t.Errorf("Widest(%s, %q) = %q, want %q", tc.key, tc.vals, got, tc.want)
		}
	}
	// Commands and files that are one value each: every candidate.
	if got := Candidates("authorizedkeyscommand", []string{"/a %u", "/b %u", "/a %u"}); strings.Join(got, "|") != "/a %u|/b %u" {
		t.Errorf("Candidates = %q", got)
	}
}
