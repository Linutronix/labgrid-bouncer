// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDefaults(t *testing.T) {
	c, err := Load(write(t, `coordinator = "coord:20408"`))
	if err != nil {
		t.Fatal(err)
	}
	if c.Coordinator != "coord:20408" {
		t.Errorf("coordinator = %q", c.Coordinator)
	}
	if !c.HonourAllowed {
		t.Error("honour_allowed should default to true")
	}
	if c.ReleaseGrace.Duration != 0 {
		t.Errorf("release_grace = %v", c.ReleaseGrace)
	}
	if c.CoordinatorGrace.Duration != 15*time.Second {
		t.Errorf("coordinator_grace = %v", c.CoordinatorGrace)
	}
	if c.StateDir != "/var/lib/labgrid-bouncer" {
		t.Errorf("state_dir = %q", c.StateDir)
	}
	if c.Socket != "/run/labgrid-bouncer/check.sock" {
		t.Errorf("socket = %q", c.Socket)
	}
	if c.Host != "" {
		t.Errorf("host = %q, want empty", c.Host)
	}
}

func TestExplicitHost(t *testing.T) {
	c, err := Load(write(t, "coordinator = \"c:1\"\nhost = \"rack-01\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Host != "rack-01" {
		t.Errorf("host = %q", c.Host)
	}
}

func TestExplicitEmptyHostRejected(t *testing.T) {
	p := write(t, "coordinator = \"c:1\"\nhost = \"\"\n")
	_, err := Load(p)
	if err == nil || !strings.Contains(err.Error(), p+": host must not be empty") {
		t.Fatalf("err = %v", err)
	}
}

func TestWhitespaceRejected(t *testing.T) {
	_, err := Load(write(t, "coordinator = \"c:1\"\nbypass_principals = [\" \"]\n"))
	if err == nil || !strings.Contains(err.Error(), "bypass_principals") {
		t.Fatalf("err = %v", err)
	}
	_, err = Load(write(t, "coordinator = \"  \"\n"))
	if err == nil || !strings.Contains(err.Error(), "coordinator") {
		t.Fatalf("err = %v", err)
	}
}

func TestHonourAllowedFalse(t *testing.T) {
	c, err := Load(write(t, "coordinator = \"c:1\"\nhonour_allowed = false\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.HonourAllowed {
		t.Error("honour_allowed = false was not honoured")
	}
}

func TestUnknownKey(t *testing.T) {
	p := write(t, "coordinator = \"c:1\"\ncolour = \"blue\"\nbogus = 1\n")
	_, err := Load(p)
	if err == nil {
		t.Fatal("want error")
	}
	for _, k := range []string{"colour", "bogus", p} {
		if !strings.Contains(err.Error(), k) {
			t.Errorf("error %q does not name %q", err, k)
		}
	}
}

func TestMissingCoordinator(t *testing.T) {
	_, err := Load(write(t, `users = "/etc/users.toml"`))
	if err == nil || !strings.Contains(err.Error(), "coordinator") {
		t.Fatalf("err = %v", err)
	}
}

func TestDurations(t *testing.T) {
	c, err := Load(write(t, "coordinator = \"c:1\"\nrelease_grace = \"2m\"\ncoordinator_grace = \"15s\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.ReleaseGrace.Duration != 2*time.Minute || c.CoordinatorGrace.Duration != 15*time.Second {
		t.Errorf("got %v %v", c.ReleaseGrace, c.CoordinatorGrace)
	}
	for _, bad := range []string{"x", "-5s"} {
		_, err := Load(write(t, "coordinator = \"c:1\"\nrelease_grace = \""+bad+"\"\n"))
		if err == nil {
			t.Errorf("duration %q: want error", bad)
		}
	}
}

func TestEmptyListEntries(t *testing.T) {
	for _, key := range []string{"exporters", "bypass_principals", "bypass_keys", "require_principals", "accounts"} {
		_, err := Load(write(t, "coordinator = \"c:1\"\n"+key+" = [\"a\", \"\"]\n"))
		if err == nil || !strings.Contains(err.Error(), key) {
			t.Errorf("%s: err = %v", key, err)
		}
	}
}

func TestMissingFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "nope.toml")
	_, err := Load(p)
	if err == nil || !strings.Contains(err.Error(), p) {
		t.Fatalf("err = %v", err)
	}
}

func TestSyntaxErrorKeepsLine(t *testing.T) {
	p := write(t, "coordinator = \"c:1\"\nthis is not toml\n")
	_, err := Load(p)
	if err == nil || !strings.Contains(err.Error(), p) || !strings.Contains(err.Error(), "line 2") {
		t.Fatalf("err = %v", err)
	}
}

func TestAccounts(t *testing.T) {
	c, err := Load(write(t, "coordinator = \"c:1\"\naccounts = [\"labgrid\"]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Accounts) != 1 || c.Accounts[0] != "labgrid" {
		t.Errorf("accounts = %v", c.Accounts)
	}
	c, err = Load(write(t, `coordinator = "c:1"`))
	if err != nil || len(c.Accounts) != 0 {
		t.Errorf("default accounts = %v, %v", c.Accounts, err)
	}
}

func TestExemptAccounts(t *testing.T) {
	c, err := Load(write(t, "coordinator = \"c:1\"\nexempt_accounts = [\"root\"]\n"))
	if err != nil || len(c.ExemptAccounts) != 1 || c.ExemptAccounts[0] != "root" {
		t.Errorf("exempt_accounts = %v, %v", c.ExemptAccounts, err)
	}
	c, err = Load(write(t, `coordinator = "c:1"`))
	if err != nil || len(c.ExemptAccounts) != 0 {
		t.Errorf("default = %v, %v", c.ExemptAccounts, err)
	}
	_, err = Load(write(t, "coordinator = \"c:1\"\nexempt_accounts = [\" \"]\n"))
	if err == nil || !strings.Contains(err.Error(), "exempt_accounts") {
		t.Errorf("empty entry: %v", err)
	}
}

func TestSocketGroup(t *testing.T) {
	c, err := Load(write(t, `coordinator = "c:1"`))
	if err != nil {
		t.Fatal(err)
	}
	if c.SocketGroup != "" {
		t.Errorf("socket_group default = %q", c.SocketGroup)
	}
	c, err = Load(write(t, "coordinator = \"c:1\"\nsocket_group = \"labgrid-check\""))
	if err != nil {
		t.Fatal(err)
	}
	if c.SocketGroup != "labgrid-check" {
		t.Errorf("socket_group = %q", c.SocketGroup)
	}
}

func TestLoadLenientReportsUnknownKeys(t *testing.T) {
	p := write(t, `coordinator = "coord:20408"
bypass_principals = ["admin"]
colour = "blue"
[extra]
x = 1
`)
	c, unknown, err := LoadLenient(p)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(unknown, ",") != "colour,extra,extra.x" {
		t.Errorf("unknown = %v", unknown)
	}
	if c.Coordinator != "coord:20408" || len(c.BypassPrincipals) != 1 ||
		c.BypassPrincipals[0] != "admin" {
		t.Errorf("config = %+v", c)
	}
	if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "colour") {
		t.Errorf("strict Load: %v", err)
	}
}

func TestLoadLenientStillRejectsOtherErrors(t *testing.T) {
	for name, body := range map[string]string{
		"syntax":      "coordinator = ",
		"type":        "coordinator = \"c\"\nhonour_allowed = \"yes\"",
		"blank entry": "coordinator = \"c\"\naccounts = [\"\"]",
		"no coord":    "colour = \"blue\"",
	} {
		if _, _, err := LoadLenient(write(t, body)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestModeDefaultEnforce(t *testing.T) {
	c, err := Load(write(t, `coordinator = "c:1"`))
	if err != nil {
		t.Fatal(err)
	}
	if c.Mode != "enforce" || c.Observe() {
		t.Errorf("mode = %q, observe = %v", c.Mode, c.Observe())
	}
	if c.PreviousPrincipalsFile != "" {
		t.Errorf("previous file = %q", c.PreviousPrincipalsFile)
	}
}

func TestModeObserve(t *testing.T) {
	c, err := Load(write(t, "coordinator = \"c:1\"\nmode = \"observe\"\n"+
		"previous_principals_file = \"/etc/ssh/principals/%u\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Mode != "observe" || !c.Observe() {
		t.Errorf("mode = %q, observe = %v", c.Mode, c.Observe())
	}
	if c.PreviousPrincipalsFile != "/etc/ssh/principals/%u" {
		t.Errorf("previous file = %q", c.PreviousPrincipalsFile)
	}
}

func TestModeInvalidStrict(t *testing.T) {
	p := write(t, "coordinator = \"c:1\"\nmode = \"watch\"\n")
	_, err := Load(p)
	if err == nil || !strings.Contains(err.Error(), p) ||
		!strings.Contains(err.Error(), "mode") ||
		!strings.Contains(err.Error(), "observe") ||
		!strings.Contains(err.Error(), "enforce") ||
		strings.Contains(err.Error(), "unknown keys") {
		t.Fatalf("err = %v", err)
	}
}

func TestModeInvalidLenient(t *testing.T) {
	c, unknown, err := LoadLenient(write(t, "coordinator = \"c:1\"\nmode = \"watch\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Mode != "enforce" || strings.Join(unknown, ",") != "mode" {
		t.Errorf("mode = %q, unknown = %v", c.Mode, unknown)
	}
}

func TestValidPreviousFile(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want bool
	}{
		{"/etc/ssh/principals/%u", true},
		{"/etc/ssh/principals/%U", true},
		{"/etc/100%%/x", true},
		{"/etc/ssh/principals", true},
		{"principals/%u", false},
		{"/etc/ssh/%h", false},
		{"/etc/ssh/%x", false},
		{"/etc/ssh/%", false},
		{"", false},
		{"/etc/a\x00b", false},
		{"/etc/a\nb", false},
		{"/etc/../x", false},
		{"/etc/..", false},
		{"/etc/a..b/%u", true},
	} {
		if got := ValidPreviousFile(tc.in); got != tc.want {
			t.Errorf("ValidPreviousFile(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestPreviousFileInvalidStrict(t *testing.T) {
	p := write(t, "coordinator = \"c:1\"\nprevious_principals_file = \"rel/%u\"\n")
	_, err := Load(p)
	if err == nil || !strings.Contains(err.Error(), "previous_principals_file") ||
		strings.Contains(err.Error(), "unknown keys") {
		t.Fatalf("err = %v", err)
	}
}

func TestPreviousFileInvalidLenient(t *testing.T) {
	c, unknown, err := LoadLenient(write(t,
		"coordinator = \"c:1\"\nprevious_principals_file = \"rel/%u\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.PreviousPrincipalsFile != "rel/%u" ||
		strings.Join(unknown, ",") != "previous_principals_file" {
		t.Errorf("file = %q, unknown = %v", c.PreviousPrincipalsFile, unknown)
	}
}

func TestPeek(t *testing.T) {
	good := "coordinator = \"c:1\"\nmode = \"observe\"\n" +
		"previous_principals_file = \"/etc/p/%u\"\n"
	if m, f, _ := Peek(write(t, good)); m != "observe" || f != "/etc/p/%u" {
		t.Errorf("good: %q %q", m, f)
	}
	bad := good + "release_grace = \"x\"\nhonour_allowed = \"yes\"\n"
	if m, f, _ := Peek(write(t, bad)); m != "observe" || f != "/etc/p/%u" {
		t.Errorf("bad duration: %q %q", m, f)
	}
	if m, f, _ := Peek(filepath.Join(t.TempDir(), "nope.toml")); m != "enforce" || f != "" {
		t.Errorf("missing: %q %q", m, f)
	}
	if m, f, err := Peek(write(t, "mode = 3\nprevious_principals_file = 4\n")); m != "enforce" || f != "" || err == nil {
		t.Errorf("mode = 3: %q %q %v", m, f, err)
	}
}

func TestPeekSyntaxErrorElsewhere(t *testing.T) {
	body := "coordinator = \"c:1\"\n" +
		"mode = \"observe\" # trial\n" +
		"  previous_principals_file = \"/etc/p/%u\"\n" +
		"mode = \"enforce\"\n" +
		"[tables]\n" +
		"mode = \"observe\"\n" +
		"broken = \"unclosed\n"
	if m, f, _ := Peek(write(t, body)); m != "enforce" || f != "/etc/p/%u" {
		t.Errorf("got %q %q", m, f)
	}
	if m, f, _ := Peek(write(t, "mode = \"observe\"\nx = \"open\n")); m != "observe" || f != "" {
		t.Errorf("got %q %q", m, f)
	}
}

func TestPeekIgnoresIgnoredLines(t *testing.T) {
	for name, body := range map[string]string{
		"basic multiline":   "x = \"\"\"\nmode = \"observe\"\n\"\"\"\nbroken = \"open\n",
		"literal multiline": "x = '''\nmode = \"observe\"\n'''\nbroken = \"open\n",
		"comment":           "# mode = \"observe\"\nbroken = \"open\n",
	} {
		if m, _, _ := Peek(write(t, body)); m != "enforce" {
			t.Errorf("%s: mode = %q", name, m)
		}
	}
	after := "x = \"\"\"\na\n\"\"\"\nmode = \"observe\"\nbroken = \"open\n"
	if m, _, _ := Peek(write(t, after)); m != "observe" {
		t.Errorf("after multiline: mode = %q", m)
	}
}

func TestPeekNormalisesMode(t *testing.T) {
	for _, v := range []string{"watch", "observ", "", "OBSERVE"} {
		if m, _, _ := Peek(write(t, "mode = \""+v+"\"\n")); m != "enforce" {
			t.Errorf("valid toml %q: %q", v, m)
		}
		if m, _, _ := Peek(write(t, "mode = \""+v+"\"\nbroken = \"open\n")); m != "enforce" {
			t.Errorf("fallback %q: %q", v, m)
		}
	}
}

func TestPeekCRLF(t *testing.T) {
	body := "mode = \"observe\"\r\npreviously = 1\r\nbroken = \"open\r\n"
	if m, _, _ := Peek(write(t, body)); m != "observe" {
		t.Errorf("mode = %q", m)
	}
}

func TestPeekDuplicateModeDisagree(t *testing.T) {
	agree := "mode = \"observe\"\nmode = \"observe\"\nbroken = \"open\n"
	if m, _, _ := Peek(write(t, agree)); m != "observe" {
		t.Errorf("agree: %q", m)
	}
	for _, body := range []string{
		"mode = \"observe\"\nmode = \"enforce\"\nbroken = \"open\n",
		"mode = \"enforce\"\nmode = \"observe\"\nbroken = \"open\n",
	} {
		if m, _, _ := Peek(write(t, body)); m != "enforce" {
			t.Errorf("disagree: %q", m)
		}
	}
}

func TestPeekIgnoresTables(t *testing.T) {
	body := "coordinator = \"c:1\"\n[extra]\nmode = \"observe\"\n" +
		"previous_principals_file = \"/x\"\n"
	// The key inside a table is not the setting, and may be a slip.
	if m, f, err := Peek(write(t, body)); m != "enforce" || f != "" || err == nil {
		t.Errorf("valid toml: %q %q %v", m, f, err)
	}
	broken := body + "bad = \"open\n"
	if m, f, err := Peek(write(t, broken)); m != "enforce" || f != "" || err == nil {
		t.Errorf("fallback: %q %q %v", m, f, err)
	}
}

func TestPeekPreviousStates(t *testing.T) {
	const broken = "accounts = [\n"
	for _, c := range []struct {
		name, body string
		want       string
		unknown    bool
	}{
		{"valid value", "previous_principals_file = \"/etc/p/%u\"\n", "/etc/p/%u", false},
		{"valid absent", "mode = \"observe\"\n", "", false},
		{"valid quoted key", "\"previous_principals_file\" = '/etc/p/%u'\n", "/etc/p/%u", false},
		{"valid not a string", "previous_principals_file = 4\n", "", true},
		{"valid misspelt", "previous_principals_files = \"/etc/p/%u\"\n", "", true},
		{"valid in a table", "[x]\nprevious_principals_file = \"/etc/p/%u\"\n", "", true},
		{"valid known lists", "bypass_principals = [\"a\"]\nrequire_principals = [\"b\"]\n", "", false},
		{"broken value", "previous_principals_file = \"/etc/p/%u\" # old\n" + broken, "/etc/p/%u", false},
		{"broken value after error", broken + "previous_principals_file = \"/etc/p/%u\"\n", "/etc/p/%u", false},
		{"broken absent", "mode = \"observe\"\nbypass_principals = [\"a\"]\n" + broken, "", false},
		{"broken single quotes", "previous_principals_file = '/etc/p/%u'\n" + broken, "", true},
		{"broken quoted key", "\"previous_principals_file\" = \"/etc/p/%u\"\n" + broken, "", true},
		{"broken not a string", "previous_principals_file = 4\n" + broken, "", true},
		{"broken escape", "previous_principals_file = \"/etc/p\\\\%u\"\n" + broken, "", true},
		{"broken in a table", "[x]\nprevious_principals_file = \"/etc/p/%u\"\n" + broken, "", true},
		{"broken in a multi-line string", "x = \"\"\"\nprevious_principals_file = \"/etc/p/%u\"\n", "", true},
		{"broken in a comment only", "# previous_principals_file = \"/etc/p/%u\"\n" + broken, "", true},
		{"broken comment and value", "# previous_principals_file = \"/x\"\nprevious_principals_file = \"/etc/p/%u\"\n" + broken, "/etc/p/%u", false},
		{"broken two values", "previous_principals_file = \"/a\"\nprevious_principals_file = \"/b\"\n" + broken, "", true},
		{"broken misspelt", "previous_principal_file = \"/etc/p/%u\"\n" + broken, "", true},
		{"broken trailing comment", "x = 1 # previous_principals_file = \"/etc/p/%u\"\n" + broken, "", true},
		// A quoted key is a TOML string: "\u005f" is "_", so this is the
		// setting, in a form the scan does not decode.
		{"broken escaped quoted key", "\"previous\\u005fprincipals_file\" = \"/etc/p/%u\"\n" + broken, "", true},
		{"broken unrelated escaped key", "\"a\\\"=b\" = 1\nprevious_principals_file = \"/etc/p/%u\"\n" + broken, "/etc/p/%u", false},
	} {
		_, f, err := Peek(write(t, c.body))
		if f != c.want || (err != nil) != c.unknown {
			t.Errorf("%s: file %q err %v; want %q unknown %v", c.name, f, err, c.want, c.unknown)
		}
	}
}

func TestPeekModeUnreadableForm(t *testing.T) {
	for _, body := range []string{
		"\"mode\" = \"observe\"\nbroken = \"open\n",
		"mode = 'observe'\nbroken = \"open\n",
		"mode = 'observe'\nmode = \"observe\"\nbroken = \"open\n",
	} {
		if m, _, _ := Peek(write(t, body)); m != "enforce" {
			t.Errorf("%q: mode %q", body, m)
		}
	}
}

func TestMaybePreviousKey(t *testing.T) {
	for k, want := range map[string]bool{
		"previous_principals_files":  true,
		"previous_principal_file":    true,
		"Previous_Principals_File":   true,
		"x.previous_principals_file": true,
		"principals_file":            true,
		"previous_principals_file":   false,
		"bypass_principals":          false,
		"require_principals":         false,
		"require_principal":          false,
		"colour":                     false,
	} {
		if got := MaybePreviousKey(k); got != want {
			t.Errorf("%q: %v", k, got)
		}
	}
}

func TestEndSessionScopeDefault(t *testing.T) {
	c, err := Load(write(t, `coordinator = "c:1"`))
	if err != nil {
		t.Fatal(err)
	}
	if !c.EndSessionScope {
		t.Error("end_session_scope should default to true")
	}
	c, err = Load(write(t, "coordinator = \"c:1\"\nend_session_scope = false\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.EndSessionScope {
		t.Error("end_session_scope = false not honoured")
	}
}

// With no valid previous file, an unrecognised key may be a misspelt
// previous_principals_file: Peek must not report the previous rule as
// known, whether the file decodes as TOML or not.
func TestPeekUnknownKeyWithoutPreviousFile(t *testing.T) {
	for name, body := range map[string]string{
		"decodes":       "coordinator = \"c:1\"\nmode = \"observe\"\naccounts = \"labgrid\"\nprevios_principal_file = \"/etc/ssh/auth_principals/%u\"\n",
		"does not":      "coordinator = \"c:1\"\nmode = \"observe\"\nprevios_principal_file = \"/etc/ssh/auth_principals/%u\"\nbroken = \"open\n",
		"table":         "mode = \"observe\"\nbroken = \"open\n[extra]\nx = 1\n",
		"quoted key":    "mode = \"observe\"\n\"previos_file\" = \"/p/%u\"\nbroken = \"open\n",
		"invalid value": "mode = \"observe\"\nprevious_principals_file = \"relative/%u\"\nother = 1\n",
	} {
		m, f, err := Peek(write(t, body))
		if m != "observe" || f != "" || err == nil {
			t.Errorf("%s: mode %q, file %q, err %v; want observe, no file, an error", name, m, f, err)
		}
	}
	// A valid previous file is known whatever else the file holds.
	body := "mode = \"observe\"\nprevious_principals_file = \"/etc/p/%u\"\nother = 1\nbroken = \"open\n"
	if m, f, err := Peek(write(t, body)); m != "observe" || f != "/etc/p/%u" || err != nil {
		t.Errorf("valid previous file: %q %q %v", m, f, err)
	}
	// Known keys only, no previous file: sshd's default rule is known.
	body = "coordinator = \"c:1\"\nmode = \"observe\"\naccounts = \"labgrid\"\n"
	if m, f, err := Peek(write(t, body)); m != "observe" || f != "" || err != nil {
		t.Errorf("known keys only: %q %q %v", m, f, err)
	}
	body = "coordinator = \"c:1\"\nmode = \"observe\"\naccounts = [\n  \"labgrid\",\n]\nrelease_grace = 3 3\n"
	if m, f, err := Peek(write(t, body)); m != "observe" || f != "" || err != nil {
		t.Errorf("known keys only, not TOML: %q %q %v", m, f, err)
	}
}
