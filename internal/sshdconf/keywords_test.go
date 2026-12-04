// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package sshdconf

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// tableKeywords reads testdata/servconf-keywords.txt: every keyword
// of sshd's table, and whether sshd accepts it in a Match block.
func tableKeywords(t *testing.T) map[string]bool {
	t.Helper()
	data, err := os.ReadFile("testdata/servconf-keywords.txt")
	if err != nil {
		t.Fatal(err)
	}
	entry := regexp.MustCompile(`\{ "([a-z0-9]+)", s[A-Za-z0-9]+, (SSHCFG_[A-Z_|]+) \}`)
	out := map[string]bool{}
	for _, l := range strings.Split(string(data), "\n") {
		m := entry.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		out[m[1]] = out[m[1]] || strings.Contains(m[2], "SSHCFG_ALL") || strings.Contains(m[2], "SSHCFG_MATCH")
	}
	if len(out) < 100 {
		t.Fatalf("only %d keywords read from the table", len(out))
	}
	return out
}

func TestEveryMatchKeywordClassified(t *testing.T) {
	table := tableKeywords(t)
	for kw, inMatch := range table {
		_, ok := byLower[kw]
		switch {
		case inMatch && !ok:
			t.Errorf("%s is allowed in a Match block and not classified", kw)
		case !inMatch && ok:
			t.Errorf("%s is classified but sshd does not allow it in a Match block", kw)
		}
	}
	for kw := range matchKeywords {
		if _, ok := table[strings.ToLower(kw)]; !ok {
			t.Errorf("%s is classified but not in sshd's table", kw)
		}
	}
}

func TestKeywordClass(t *testing.T) {
	for kw, want := range map[string]Class{
		"passwordauthentication":          Login,
		"kbdinteractiveauthentication":    Login,
		"permitemptypasswords":            Login,
		"pubkeyauthentication":            Login,
		"authenticationmethods":           Login,
		"authorizedkeysfile":              Login,
		"authorizedkeyscommand":           Login,
		"authorizedkeyscommanduser":       Login,
		"authorizedprincipalsfile":        Login,
		"authorizedprincipalscommand":     Login,
		"authorizedprincipalscommanduser": Login,
		"trustedusercakeys":               Login,
		"hostbasedauthentication":         Login,
		"gssapiauthentication":            Login,
		"kerberosauthentication":          Login,
		"permitrootlogin":                 Login,
		"allowusers":                      Login,
		"denyusers":                       Login,
		"allowgroups":                     Login,
		"denygroups":                      Login,
		"pubkeyacceptedalgorithms":        Login,
		"casignaturealgorithms":           Login,
		"maxauthtries":                    Login,
		"revokedkeys":                     Login,
		"chrootdirectory":                 Access,
		"forcecommand":                    Access,
		"permitopen":                      Access,
		"allowtcpforwarding":              Access,
		"exposeauthinfo":                  Other,
		"somepatchedkeyword":              Login,
	} {
		if got := KeywordClass(kw); got != want {
			t.Errorf("KeywordClass(%s) = %d, want %d", kw, got, want)
		}
	}
}

func TestKeywordName(t *testing.T) {
	if got := KeywordName("passwordauthentication"); got != "PasswordAuthentication" {
		t.Errorf("%s", got)
	}
	if got := KeywordName("somepatchedkeyword"); got != "somepatchedkeyword" {
		t.Errorf("%s", got)
	}
}

func TestDumpKey(t *testing.T) {
	for kw, want := range map[string]string{
		"challengeresponseauthentication": "kbdinteractiveauthentication",
		"pubkeyacceptedkeytypes":          "pubkeyacceptedalgorithms",
		"passwordauthentication":          "passwordauthentication",
	} {
		if got := DumpKey(kw); got != want {
			t.Errorf("DumpKey(%s) = %s, want %s", kw, got, want)
		}
	}
}
