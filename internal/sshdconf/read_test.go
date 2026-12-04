// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package sshdconf

import (
	"strings"
	"testing"
)

func TestSplitLine(t *testing.T) {
	cases := []struct {
		line, kw string
		args     []string
		bad      bool
	}{
		{"PasswordAuthentication yes # temporary", "passwordauthentication", []string{"yes"}, false},
		{"PasswordAuthentication=yes", "passwordauthentication", []string{"yes"}, false},
		{"PasswordAuthentication = yes", "passwordauthentication", []string{"yes"}, false},
		{"  passwordAUTHENTICATION\tyes\t", "passwordauthentication", []string{"yes"}, false},
		{`Match User "labgrid"`, "match", []string{"User", "labgrid"}, false},
		{`Match User "a b",c Address 10.0.0.0/8`, "match", []string{"User", "a b,c", "Address", "10.0.0.0/8"}, false},
		{`Include "/etc/ssh/conf d/*.conf" other.conf`, "include", []string{"/etc/ssh/conf d/*.conf", "other.conf"}, false},
		{"AuthorizedKeysFile .ssh/a#b #c", "authorizedkeysfile", []string{".ssh/a#b"}, false},
		{"Banner 'x y'", "banner", []string{"x y"}, false},
		{`ForceCommand echo \"q\ r`, "forcecommand", []string{"echo", `"q r`}, false},
		{"# PasswordAuthentication yes", "", nil, false},
		{"   ", "", nil, false},
		{`Match User "labgrid`, "", nil, true},
		{`"Match" Address 192.0.2.0/24`, "match", []string{"Address", "192.0.2.0/24"}, false},
		{`"PasswordAuthentication" yes`, "passwordauthentication", []string{"yes"}, false},
		{`Pass"wordAuthentication" yes`, "passwordauthentication", []string{"yes"}, false},
		{`"PasswordAuthentication"=yes`, "passwordauthentication", []string{"=yes"}, false},
		{"PasswordAuthentication yes\f", "passwordauthentication", []string{"yes"}, false},
		{`"Match User labgrid`, "", nil, false},
		{"PasswordAuthentication", "", nil, true},
		{"PasswordAuthentication   ", "", nil, true},
	}
	for _, c := range cases {
		kw, args, err := SplitLine(c.line)
		if (err != nil) != c.bad || kw != c.kw || strings.Join(args, "|") != strings.Join(c.args, "|") {
			t.Errorf("%q: %q %q %v; want %q %q bad=%v", c.line, kw, args, err, c.kw, c.args, c.bad)
		}
	}
}

func TestIncludedForms(t *testing.T) {
	cases := map[string]struct {
		conf string
		want bool
	}{
		"equals form":      {"Include=/etc/ssh/sshd_config.d/*.conf\n", true},
		"quoted keyword":   {"\"Include\" /etc/ssh/sshd_config.d/*.conf\n", true},
		"trailing comment": {"Include /etc/ssh/sshd_config.d/*.conf # drop-ins\n", true},
		"wider glob":       {"Include /etc/ssh/sshd_config.d/*\n", true},
		"relative":         {"Include sshd_config.d/*.conf\n", true},
		"commented arg":    {"Include #/etc/ssh/sshd_config.d/*.conf\n", false},
		"dot glob only":    {"Include /etc/ssh/sshd_config.d/.*.conf\n", false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHost(t, c.conf)
			got, err := Included(h.Sys)
			if err != nil || got != c.want {
				t.Fatalf("Included = %v, %v; want %v", got, err, c.want)
			}
		})
	}
}

// An Include at global level in an included file reads the drop-in at
// global level; one inside a Match block does not.
func TestIncludedThroughIncludedFile(t *testing.T) {
	h := newHost(t, "Include /etc/ssh/main.d/*.conf\n")
	h.write(t, "/etc/ssh/main.d/a.conf", "Include /etc/ssh/sshd_config.d/*.conf\n")
	if ok, err := Included(h.Sys); !ok || err != nil {
		t.Errorf("global include in included file: %v %v", ok, err)
	}
	h2 := newHost(t, "Match User bob\nInclude /etc/ssh/main.d/*.conf\n")
	h2.write(t, "/etc/ssh/main.d/a.conf", "Include /etc/ssh/sshd_config.d/*.conf\n")
	if ok, err := Included(h2.Sys); ok || err != nil {
		t.Errorf("include within a Match block: %v %v", ok, err)
	}
}

func TestReadFilesOrderAndDropIn(t *testing.T) {
	h := newHost(t, "Port 22\nInclude /etc/ssh/sshd_config.d/*.conf\nUsePAM yes\nMatch User bob\n  PasswordAuthentication yes\n")
	h.write(t, DropInDir+"/00-aaa.conf", "\"AuthorizedPrincipalsFile\" /etc/ssh/p/%u # early\n")
	h.write(t, DropInDir+"/50-late.conf", "Match Address 192.0.2.1\n  AuthorizedKeysFile /k\n")
	h.write(t, DropInDir+"/.hidden.conf", "PermitRootLogin yes\n")
	f, err := ReadFiles(h.Sys)
	if err != nil || len(f.Problems) != 0 {
		t.Fatalf("%v %v", err, f.Problems)
	}
	var got []string
	for _, s := range f.Settings {
		m := ""
		if s.Match != nil {
			m = " in " + s.Match.Where()
		}
		got = append(got, s.Keyword+" "+strings.Join(s.Args, ",")+m)
	}
	want := []string{
		"port 22",
		"authorizedprincipalsfile /etc/ssh/p/%u",
		"authorizedkeysfile /k in " + DropInDir + "/50-late.conf line 1 (Match Address 192.0.2.1)",
		"usepam yes",
		"passwordauthentication yes in /etc/ssh/sshd_config line 4 (Match User bob)",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("settings:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if f.DropIn != f.Settings[2].Seq {
		t.Errorf("DropIn %d, want the Seq of the 50-late.conf setting %d", f.DropIn, f.Settings[2].Seq)
	}
	if len(f.Blocks) != 2 || len(f.Read) != 3 {
		t.Errorf("blocks %d, files %v", len(f.Blocks), f.Read)
	}
}

func TestReadFilesProblems(t *testing.T) {
	h := newHost(t, "Include ~/x.conf\nMatch User \"bob\nInclude /etc/ssh/sshd_config.d/*.conf\n")
	f, err := ReadFiles(h.Sys)
	if err != nil || len(f.Problems) != 2 || f.DropIn != 2 {
		t.Fatalf("%v %+v DropIn %d", err, f.Problems, f.DropIn)
	}
	if _, err := ReadFiles(Sys{Root: t.TempDir()}); err == nil {
		t.Error("no error for a missing sshd_config")
	}
}

// Dirs are the directories whose entries decide which files sshd
// reads: a file deleted or renamed there changes only the directory.
func TestReadFilesDirs(t *testing.T) {
	h := newHost(t, "Include /etc/ssh/sshd_config.d/*.conf\nInclude /etc/ssh/extra/a.conf other/*.conf\n")
	h.write(t, "/etc/ssh/sshd_config.d/10-x.conf", "Port 22\n")
	f, err := ReadFiles(h.Sys)
	if err != nil {
		t.Fatal(err)
	}
	want := "/etc/ssh/sshd_config.d|/etc/ssh/extra|/etc/ssh/other"
	if got := strings.Join(f.Dirs, "|"); got != want {
		t.Errorf("Dirs %q, want %q", got, want)
	}
	h = newHost(t, "Include ssh_extra.conf\n")
	if f, _ := ReadFiles(h.Sys); strings.Join(f.Dirs, "|") != "/etc/ssh" {
		t.Errorf("an Include in sshd_config's directory: Dirs %q", f.Dirs)
	}
}
