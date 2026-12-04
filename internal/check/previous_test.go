// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package check

import (
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Linutronix/labgrid-bouncer/internal/config"
)

func TestExpandFile(t *testing.T) {
	for _, c := range []struct {
		pattern, login string
		uid            int
		want           string
		ok             bool
	}{
		{"/etc/ssh/principals/%u", "alice", 1000, "/etc/ssh/principals/alice", true},
		{"/etc/ssh/principals/%U", "alice", 1000, "/etc/ssh/principals/1000", true},
		{"/etc/ssh/principals/%%u", "alice", 1000, "/etc/ssh/principals/%u", true},
		{"/p/%u-%U%%", "alice", 1000, "/p/alice-1000%", true},
		{"/p/%u", "alice", -1, "/p/alice", true},
		{"/p/%U", "alice", -1, "", false},
		{"/p/%u", "a/b", 1000, "", false},
		{"/p/%u", "..", 1000, "", false},
		{"/p/%u", ".", 1000, "", false},
		{"/p/fixed", "a/b", 1000, "/p/fixed", true},
		{"/p/%h", "alice", 1000, "", false},
		{"/p/%", "alice", 1000, "", false},
	} {
		got, ok := expandFile(c.pattern, c.login, c.uid)
		if got != c.want || ok != c.ok {
			t.Errorf("expandFile(%q, %q, %d) = %q, %v; want %q, %v",
				c.pattern, c.login, c.uid, got, ok, c.want, c.ok)
		}
	}
}

func TestAdmits(t *testing.T) {
	for _, c := range []struct {
		name       string
		out        string
		principals []string
		want       bool
	}{
		{"plain name", "alice\n", []string{"alice"}, true},
		{"second principal", "bob\n", []string{"alice", "bob"}, true},
		{"after options", `from="10.0.0.1" alice` + "\n", []string{"alice"}, true},
		{"options are not a name", `from="10.0.0.1" alice` + "\n", []string{`from="10.0.0.1"`}, false},
		{"leading blanks", " \t alice\n", []string{"alice"}, true},
		{"comment and blank lines", "# alice\n\n   \nbob\n", []string{"alice"}, false},
		{"comment then name", "# lab\n\nalice\n", []string{"alice"}, true},
		{"trailing blank", "alice \n", []string{"alice"}, true},
		{"trailing tab", "alice\t\n", []string{"alice"}, true},
		{"trailing comment", "alice # c\n", []string{"alice"}, true},
		{"hash cuts the name", "alice#x\n", []string{"alice"}, true},
		{"hash cuts the line", "x#y alice\n", []string{"alice"}, false},
		{"hash inside an option value", `from="#" alice` + "\n", []string{"alice"}, false},
		{"options and a comment", `from="10.0.0.1" alice # laptop`, []string{"alice"}, true},
		{"trailing CR", "alice\r\n", []string{"alice"}, false},
		{"tab separated", "from=\"10.0.0.1\"\talice\n", []string{"alice"}, true},
		{"tab separated flags", "restrict,pty\t\talice\n", []string{"alice"}, true},
		{"space wins over tab", "pty\tb c\n", []string{"c"}, true},
		{"blanks after the separator", "pty \t alice\n", []string{"alice"}, true},
		{"flags", "restrict,pty,no-agent-forwarding alice\n", []string{"alice"}, true},
		{"option case", "PTY alice\n", []string{"alice"}, true},
		{"quoted blank in a value", `command="echo hi",from="10.0.0.1" alice` + "\n", []string{"alice"}, true},
		{"escaped quote in a value", `command="say \"hi\"" alice` + "\n", []string{"alice"}, true},
		{"text after the options", `from="10.0.0.1" laptop alice` + "\n", []string{"alice"}, true},
		{"a name is not an option", "bob alice\n", []string{"alice"}, false},
		{"a name is not an option 2", "bob alice\n", []string{"bob"}, false},
		{"unknown option", `colour="red" alice` + "\n", []string{"alice"}, false},
		{"flag with a value", `pty="1" alice` + "\n", []string{"alice"}, false},
		{"value without quotes", "from=10.0.0.1 alice\n", []string{"alice"}, false},
		{"missing end quote", `from="10.0.0.1 alice` + "\n", []string{"alice"}, false},
		{"junk after an option", `pty;x alice` + "\n", []string{"alice"}, false},
		{"blank after a comma", "pty, alice\n", []string{"alice"}, true},
		{"tab after a comma", "pty,\talice\n", []string{"alice"}, true},
		{"empty tokens", ",pty,,no-pty alice\n", []string{"alice"}, true},
		{"only a comma", ", alice\n", []string{"alice"}, true},
		{"unknown after a comma", "pty,bob alice\n", []string{"alice"}, false},
		{"NUL ends the line", "alice\x00 bob\n", []string{"alice"}, true},
		{"NUL hides the rest", "alice\x00 bob\n", []string{"bob"}, false},
		{"NUL line then name", "x\x00y\nbob\n", []string{"bob"}, true},
		{"no newline at end", "alice", []string{"alice"}, true},
		{"no match", "alice\nbob\n", []string{"carol"}, false},
		{"empty principals", "alice\n", nil, false},
		{"empty output", "", []string{"alice"}, false},
		{"prefix is not a match", "alice\n", []string{"ali"}, false},
	} {
		if got := admits(c.out, c.principals); got != c.want {
			t.Errorf("%s: admits(%q, %q) = %v", c.name, c.out, c.principals, got)
		}
	}
}

// treeStat stands in for a host where root owns everything: paths
// under base report their real mode and the owner from owners (root
// when absent), every path above base is a root-owned 0755 directory.
func treeStat(t *testing.T, owners map[string]uint32) (string, statFunc) {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	return base, func(p string) (uint32, uint32, fs.FileMode, error) {
		if p != base && !strings.HasPrefix(p, base+"/") {
			return 0, 0, fs.ModeDir | 0o755, nil
		}
		fi, err := os.Stat(p)
		if err != nil {
			return 0, 0, 0, err
		}
		return owners[p], 0, fi.Mode(), nil
	}
}

func mkfile(t *testing.T, p, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
}

// fileEnv is an observe-mode Env whose previous file is
// base/principals/%u on the tree of treeStat.
func fileEnv(t *testing.T, owners map[string]uint32) (Env, string, *strings.Builder) {
	t.Helper()
	base, stat := treeStat(t, owners)
	var logb strings.Builder
	return Env{
		Cfg: config.Config{
			Mode:                   "observe",
			PreviousPrincipalsFile: base + "/principals/%u",
		},
		UID:  1000,
		Stat: stat,
		Log:  slog.New(slog.NewTextHandler(&logb, nil)),
	}, base, &logb
}

const prevContent = "# lab principals\n\nfrom=\"10.0.0.1\" alice\n  carol\n"

func TestPreviousNone(t *testing.T) {
	e := Env{Cfg: config.Config{Mode: "observe"}}
	if got := previous("alice", e); got != "alice\n" {
		t.Errorf("alice: %q", got)
	}
	for _, l := range []string{"", "a b", "a#b", "a\nb", "a\x00b"} {
		if got := previous(l, e); got != "" {
			t.Errorf("%q: %q", l, got)
		}
	}
}

func TestPreviousFile(t *testing.T) {
	e, base, logb := fileEnv(t, nil)
	mkfile(t, base+"/principals/alice", prevContent)
	mkfile(t, base+"/principals/bob", "bob\n")
	if got := previous("alice", e); got != prevContent {
		t.Errorf("alice: %q", got)
	}
	if got := previous("bob", e); got != "bob\n" {
		t.Errorf("bob: %q", got)
	}
	if logb.Len() != 0 {
		t.Errorf("log %q", logb.String())
	}
	if got := previous("carol", e); got != "" {
		t.Errorf("missing file: %q", got)
	}
	if n := strings.Count(logb.String(), "\n"); n != 1 || !strings.Contains(logb.String(), "level=ERROR") {
		t.Errorf("missing file: want one error line, log %q", logb.String())
	}
}

func TestPreviousFileUID(t *testing.T) {
	e, base, _ := fileEnv(t, nil)
	e.Cfg.PreviousPrincipalsFile = base + "/principals/%U"
	mkfile(t, base+"/principals/1000", "alice\n")
	if got := previous("alice", e); got != "alice\n" {
		t.Errorf("uid 1000: %q", got)
	}
	e.UID = -1
	if got := previous("alice", e); got != "" {
		t.Errorf("unknown uid: %q", got)
	}
}

func TestPreviousFileGroupWritableIgnored(t *testing.T) {
	for _, mode := range []os.FileMode{0o664, 0o646, 0o666} {
		e, base, logb := fileEnv(t, nil)
		p := base + "/principals/alice"
		mkfile(t, p, "alice\n")
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		if got := previous("alice", e); got != "" {
			t.Errorf("mode %v: %q", mode, got)
		}
		if !strings.Contains(logb.String(), "level=ERROR") {
			t.Errorf("mode %v: log %q", mode, logb.String())
		}
	}
}

func TestPreviousFileForeignOwnerIgnored(t *testing.T) {
	e, base, _ := fileEnv(t, nil)
	p := base + "/principals/alice"
	mkfile(t, p, "alice\n")
	e.Stat = ownedBy(e.Stat, p, 1001)
	if got := previous("alice", e); got != "" {
		t.Errorf("owned by 1001, account 1000: %q", got)
	}
}

type statFunc = func(string) (uint32, uint32, fs.FileMode, error)

// ownedBy reports p as owned by uid and everything else as stat does.
func ownedBy(stat statFunc, p string, uid uint32) statFunc {
	return func(q string) (uint32, uint32, fs.FileMode, error) {
		u, g, m, err := stat(q)
		if q == p {
			u = uid
		}
		return u, g, m, err
	}
}

// withGroup reports p with group gid and everything else as stat does.
func withGroup(stat statFunc, p string, gid uint32) statFunc {
	return func(q string) (uint32, uint32, fs.FileMode, error) {
		u, g, m, err := stat(q)
		if q == p {
			g = gid
		}
		return u, g, m, err
	}
}

func TestPreviousFileOwnedByAccountAccepted(t *testing.T) {
	e, base, _ := fileEnv(t, nil)
	p := base + "/principals/alice"
	mkfile(t, p, "alice\n")
	e.Stat = ownedBy(ownedBy(e.Stat, p, 1000), base+"/principals", 1000)
	if got := previous("alice", e); got != "alice\n" {
		t.Errorf("owned by the account: %q", got)
	}
	e.UID = -1
	if got := previous("alice", e); got != "" {
		t.Errorf("unknown id, owner not root: %q", got)
	}
	e.Stat = ownedBy(e.Stat, p, 0)
	if got := previous("alice", e); got != "" {
		t.Errorf("unknown id, owner root: %q", got)
	}
}

func TestPreviousFileUnsafeDirectoryIgnored(t *testing.T) {
	e, base, _ := fileEnv(t, nil)
	mkfile(t, base+"/principals/alice", "alice\n")
	if err := os.Chmod(base+"/principals", 0o777); err != nil {
		t.Fatal(err)
	}
	if got := previous("alice", e); got != "" {
		t.Errorf("world-writable directory: %q", got)
	}
	if err := os.Chmod(base+"/principals", 0o775); err != nil {
		t.Fatal(err)
	}
	if got := previous("alice", e); got != "" {
		t.Errorf("group-writable directory: %q", got)
	}
	if err := os.Chmod(base+"/principals", 0o755); err != nil {
		t.Fatal(err)
	}
	e.Stat = ownedBy(e.Stat, base, 1001)
	if got := previous("alice", e); got != "" {
		t.Errorf("directory of another user: %q", got)
	}
}

func TestPreviousFileSymlinkChecksTarget(t *testing.T) {
	e, base, _ := fileEnv(t, nil)
	mkfile(t, base+"/open/alice", "alice\n")
	if err := os.Chmod(base+"/open", 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(base+"/principals", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(base+"/open/alice", base+"/principals/alice"); err != nil {
		t.Fatal(err)
	}
	if got := previous("alice", e); got != "" {
		t.Errorf("link into a writable directory: %q", got)
	}
}

func TestPreviousFileNotRegularIgnored(t *testing.T) {
	e, base, _ := fileEnv(t, nil)
	if err := os.MkdirAll(base+"/principals/alice", 0o755); err != nil {
		t.Fatal(err)
	}
	if got := previous("alice", e); got != "" {
		t.Errorf("directory: %q", got)
	}
}

func TestPreviousFileTooLargeIgnored(t *testing.T) {
	e, base, _ := fileEnv(t, nil)
	full := strings.Repeat("#", 64<<10-len("alice\n")) + "\nalice"
	mkfile(t, base+"/principals/alice", full)
	if len(full) != 64<<10 {
		t.Fatalf("test content is %d bytes", len(full))
	}
	if got := previous("alice", e); got != full {
		t.Errorf("exactly 64 KiB: got %d bytes", len(got))
	}
	mkfile(t, base+"/principals/alice", full+"\n")
	if got := previous("alice", e); got != "" {
		t.Errorf("64 KiB plus one: got %d bytes", len(got))
	}
}

func TestPreviousInvalidPattern(t *testing.T) {
	var logb strings.Builder
	e := Env{
		Cfg: config.Config{Mode: "observe", PreviousPrincipalsFile: "principals/%u"},
		Log: slog.New(slog.NewTextHandler(&logb, nil)),
	}
	if got := previous("alice", e); got != "" {
		t.Errorf("got %q", got)
	}
	if !strings.Contains(logb.String(), "previous rule unknown") {
		t.Errorf("log %q", logb.String())
	}
}

func TestPreviousUnknownSettings(t *testing.T) {
	for _, c := range []struct {
		name string
		key  string
		file bool
		want string
	}{
		{"misspelt previous key", "prev_principal_file", false, ""},
		{"other name for it", "authorized_principal_file", false, ""},
		{"unrelated key", "colour", false, ""},
		{"key in a table", "extra.previous_principals_file", false, ""},
		{"valid file and a misspelt key", "prev_principal_file", true, "alice\n# from the file\n"},
		{"valid file and an unrelated key", "colour", true, "alice\n# from the file\n"},
	} {
		e, base, logb := fileEnv(t, nil)
		mkfile(t, base+"/principals/alice", "alice\n# from the file\n")
		if !c.file {
			e.Cfg.PreviousPrincipalsFile = ""
		}
		e.UnknownKeys = []string{c.key}
		if got := previous("alice", e); got != c.want {
			t.Errorf("%s: got %q", c.name, got)
		}
		if c.want == "" && !strings.Contains(logb.String(), "previous rule unknown: unrecognised setting "+c.key) {
			t.Errorf("%s: log %q", c.name, logb.String())
		}
	}
	// No unknown key and no file: sshd's own rule.
	e, _, _ := fileEnv(t, nil)
	e.Cfg.PreviousPrincipalsFile = ""
	if got := previous("alice", e); got != "alice\n" {
		t.Errorf("no key, no file: %q", got)
	}
}

// TestPreviousFileReadableByAccount: sshd reads the file as the login
// account, so the check answers only when that account could. Group
// lists from files may miss memberships, so a non-member is answered
// only when the group and other bits agree.
func TestPreviousFileReadableByAccount(t *testing.T) {
	groups := func(gids ...uint32) func(string, int) []uint32 {
		return func(string, int) []uint32 { return gids }
	}
	for _, c := range []struct {
		name     string
		uid      int
		owner    uint32
		group    uint32
		fileMode os.FileMode
		dirMode  os.FileMode
		groups   func(string, int) []uint32
		readable bool
	}{
		{"group and other read", 1000, 0, 0, 0o644, 0o755, groups(100), true},
		{"no other read", 1000, 0, 0, 0o640, 0o755, groups(100), false},
		{"only other read, not a listed member", 1000, 0, 200, 0o604, 0o755, groups(100), false},
		{"group read, member", 1000, 0, 100, 0o640, 0o755, groups(100), true},
		{"group read, supplementary member", 1000, 0, 200, 0o640, 0o755, groups(100, 200), true},
		{"group read, not a listed member", 1000, 0, 200, 0o640, 0o755, groups(100), false},
		{"member, group bits rule over other", 1000, 0, 100, 0o604, 0o755, groups(100), false},
		{"owner read", 1000, 1000, 0, 0o600, 0o755, groups(100), true},
		{"owner, owner bits rule over other", 1000, 1000, 0, 0o044, 0o755, groups(100), false},
		{"root reads anything", 0, 0, 0, 0o600, 0o700, groups(0), true},
		{"directory not searchable", 1000, 0, 0, 0o644, 0o750, groups(100), false},
		{"directory searchable by group", 1000, 0, 100, 0o644, 0o750, groups(100), true},
		{"directory only other search", 1000, 0, 200, 0o644, 0o705, groups(100), false},
		{"groups nil, group and other read", 1000, 0, 200, 0o644, 0o755, nil, true},
		{"groups nil, only other read", 1000, 0, 200, 0o604, 0o755, nil, false},
	} {
		e, base, logb := fileEnv(t, nil)
		e.UID = c.uid
		e.Groups = c.groups
		p := base + "/principals/alice"
		mkfile(t, p, "alice\n")
		e.Stat = withGroup(withGroup(ownedBy(e.Stat, p, c.owner), p, c.group), base+"/principals", c.group)
		if err := os.Chmod(p, c.fileMode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(base+"/principals", c.dirMode); err != nil {
			t.Fatal(err)
		}
		got := previous("alice", e)
		if (got == "alice\n") != c.readable {
			t.Errorf("%s: got %q; log %q", c.name, got, logb.String())
		}
		if !c.readable && !strings.Contains(logb.String(), "cannot read") {
			t.Errorf("%s: log %q", c.name, logb.String())
		}
	}
}

func TestPreviousFileACLRefused(t *testing.T) {
	e, base, logb := fileEnv(t, nil)
	p := base + "/principals/alice"
	mkfile(t, p, "alice\n")
	for _, q := range []string{p, base + "/principals", "/"} {
		logb.Reset()
		e.ACL = func(x string) (bool, error) { return x == q, nil }
		if got := previous("alice", e); got != "" {
			t.Errorf("ACL on %s: %q", q, got)
		}
		if !strings.Contains(logb.String(), "access ACL") {
			t.Errorf("ACL on %s: log %q", q, logb.String())
		}
	}
	e.ACL = func(string) (bool, error) { return false, errors.New("io error") }
	if got := previous("alice", e); got != "" {
		t.Errorf("ACL unreadable: %q", got)
	}
	e.ACL = func(string) (bool, error) { return false, nil }
	if got := previous("alice", e); got != "alice\n" {
		t.Errorf("no ACL: %q", got)
	}
}

// TestPreviousFileLinkDirectoriesSearched: the kernel looks a link up
// in its own directory, so the account needs search there too.
func TestPreviousFileLinkDirectoriesSearched(t *testing.T) {
	e, base, logb := fileEnv(t, nil)
	e.Groups = func(string, int) []uint32 { return []uint32{100} }
	mkfile(t, base+"/real/alice", "alice\n")
	if err := os.MkdirAll(base+"/principals", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../real/alice", base+"/principals/alice"); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(base+"/principals", 0o755); err != nil {
		t.Fatal(err)
	}
	if got := previous("alice", e); got != "alice\n" {
		t.Fatalf("searchable link directory: %q; log %q", got, logb.String())
	}
	if err := os.Chmod(base+"/principals", 0o750); err != nil {
		t.Fatal(err)
	}
	if got := previous("alice", e); got != "" {
		t.Errorf("link directory not searchable: %q", got)
	}
	if !strings.Contains(logb.String(), "cannot read") {
		t.Errorf("log %q", logb.String())
	}
}

func TestLookupGroups(t *testing.T) {
	dir := t.TempDir()
	pw, gr := filepath.Join(dir, "passwd"), filepath.Join(dir, "group")
	mkfile(t, pw, "alice:x:1000:100::/home/alice:/bin/sh\nbob:x:1001:101::/home/bob:/bin/sh\n")
	mkfile(t, gr, "users:x:100:\nlab:x:200:bob,alice\nother:x:300:carol\nbad:x:zz:alice\n")
	if gids := LookupGroups(pw, gr, "alice", 1000); len(gids) != 2 || gids[0] != 100 || gids[1] != 200 {
		t.Errorf("alice: %v", gids)
	}
	if gids := LookupGroups(pw, gr, "alice", 1001); len(gids) != 0 {
		t.Errorf("uid not the one in passwd: %v", gids)
	}
	if gids := LookupGroups(pw, gr, "carol", 1002); len(gids) != 0 {
		t.Errorf("not in passwd: %v", gids)
	}
	if gids := LookupGroups(pw, filepath.Join(dir, "none"), "alice", 1000); len(gids) != 1 || gids[0] != 100 {
		t.Errorf("group file missing: %v", gids)
	}
}
