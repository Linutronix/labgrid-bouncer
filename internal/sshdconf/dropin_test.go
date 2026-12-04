// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package sshdconf

import (
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestIncluded(t *testing.T) {
	cases := map[string]struct {
		conf string
		want bool
	}{
		"first line":    {"Include /etc/ssh/sshd_config.d/*.conf\nPort 22\n", true},
		"after setting": {"Port 22\nUsePAM yes\nInclude /etc/ssh/sshd_config.d/*.conf\n", true},
		"lower case":    {"include /etc/ssh/sshd_config.d/*.conf\n", true},
		"none":          {"Port 22\n", false},
		"commented":     {"#Include /etc/ssh/sshd_config.d/*.conf\nPort 22\n", false},
		"other dir":     {"Include /etc/ssh/other.d/*.conf\n", false},
		"inside match":  {"Port 22\nMatch User bob\n  Include /etc/ssh/sshd_config.d/*.conf\n", false},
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

func TestBlockLinesOrder(t *testing.T) {
	b := testBlock
	b.Config = "/etc/lb.yaml"
	lines := b.Lines()
	idx := func(prefix string) int {
		for i, l := range lines {
			if strings.HasPrefix(l, prefix) {
				return i
			}
		}
		t.Fatalf("no line %q", prefix)
		return -1
	}
	if idx("AuthorizedPrincipalsCommand ") > idx("AuthorizedKeysCommand ") {
		t.Fatal("keys command precedes principals command")
	}
	want := "AuthorizedPrincipalsCommand /usr/local/bin/labgrid-bouncer check --config /etc/lb.yaml principals %u %t %k %U"
	if got := lines[idx("AuthorizedPrincipalsCommand ")]; got != want {
		t.Fatalf("got %q", got)
	}
	if !strings.Contains(lines[idx("AuthorizedKeysCommand ")], "check --config /etc/lb.yaml keys") {
		t.Fatal("--config missing from keys command")
	}
	if lines[len(lines)-1] != "AuthorizedPrincipalsFile none" {
		t.Fatal("last line")
	}
}

func TestInstall(t *testing.T) {
	h := newHost(t, stdConf)
	p, err := Install(h.Sys, testBlock)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(p)
	if string(data) != strings.Join(testBlock.Lines(), "\n")+"\n" {
		t.Fatalf("content %q", data)
	}
	st, _ := os.Stat(p)
	if st.Mode().Perm() != 0o644 {
		t.Fatalf("mode %v", st.Mode())
	}
	conf, _ := os.ReadFile(h.Root + "/etc/ssh/sshd_config")
	if string(conf) != stdConf {
		t.Fatal("sshd_config changed")
	}
	ents, _ := os.ReadDir(h.Root + DropInDir)
	if len(ents) != 1 {
		t.Fatalf("leftover files: %v", ents)
	}
}

func TestInstallTwiceRefused(t *testing.T) {
	h := newHost(t, stdConf)
	if _, err := Install(h.Sys, testBlock); err != nil {
		t.Fatal(err)
	}
	if _, err := Install(h.Sys, testBlock); !errors.Is(err, ErrExists) {
		t.Fatalf("err = %v", err)
	}
}

func TestInstallNotIncluded(t *testing.T) {
	h := newHost(t, "Port 22\n")
	if _, err := Install(h.Sys, testBlock); !errors.Is(err, ErrNotIncluded) {
		t.Fatalf("err = %v", err)
	}
	if ents, _ := os.ReadDir(h.Root + DropInDir); len(ents) != 0 {
		t.Fatal("something was written")
	}
}

func TestUninstall(t *testing.T) {
	h := newHost(t, stdConf)
	p, _ := Install(h.Sys, testBlock)
	if err := Uninstall(h.Sys, testBlock); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("file still there")
	}
}

func TestUninstallModified(t *testing.T) {
	h := newHost(t, stdConf)
	p, _ := Install(h.Sys, testBlock)
	os.WriteFile(p, []byte("Port 2222\n"), 0o644)
	if err := Uninstall(h.Sys, testBlock); !errors.Is(err, ErrModified) {
		t.Fatalf("err = %v", err)
	}
	if data, _ := os.ReadFile(p); string(data) != "Port 2222\n" {
		t.Fatal("file touched")
	}
}

func TestUninstallAlreadyGone(t *testing.T) {
	h := newHost(t, stdConf)
	if err := Uninstall(h.Sys, testBlock); err != nil {
		t.Fatal(err)
	}
}

func TestPresent(t *testing.T) {
	h := newHost(t, stdConf)
	if e, s := Present(h.Sys, testBlock); e || s {
		t.Fatal("present before install")
	}
	p, _ := Install(h.Sys, testBlock)
	if e, s := Present(h.Sys, testBlock); !e || !s {
		t.Fatal("not present after install")
	}
	os.WriteFile(p, []byte("x\n"), 0o644)
	if e, s := Present(h.Sys, testBlock); !e || s {
		t.Fatal("modified file reported same")
	}
}

func TestBlockLinesExact(t *testing.T) {
	head := `# Written by "labgrid-bouncer setup"; undo with "labgrid-bouncer remove".`
	bin := "/usr/local/bin/labgrid-bouncer"
	want := []string{
		head,
		"AuthorizedPrincipalsCommand " + bin + " check principals %u %t %k %U",
		"AuthorizedPrincipalsCommandUser lgbouncer",
		"AuthorizedKeysCommand " + bin + " check keys %u %t %k %U",
		"AuthorizedKeysCommandUser lgbouncer",
		"AuthorizedPrincipalsFile none",
	}
	if got := testBlock.Lines(); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q", got)
	}
	b := testBlock
	b.Config = "/etc/lb.yaml"
	want[1] = "AuthorizedPrincipalsCommand " + bin + " check --config /etc/lb.yaml principals %u %t %k %U"
	want[3] = "AuthorizedKeysCommand " + bin + " check --config /etc/lb.yaml keys %u %t %k %U"
	if got := b.Lines(); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q", got)
	}
}

func TestWriteAtomicNeverReplaces(t *testing.T) {
	dir := t.TempDir()
	p := dir + "/x.conf"
	os.WriteFile(p, []byte("theirs\n"), 0o644)
	if err := writeAtomic(p, []byte("mine\n")); !errors.Is(err, os.ErrExist) {
		t.Fatalf("err = %v", err)
	}
	if data, _ := os.ReadFile(p); string(data) != "theirs\n" {
		t.Fatal("existing file replaced")
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 1 {
		t.Fatalf("temp file left: %v", ents)
	}
}

func TestNilRunIsAnError(t *testing.T) {
	h := newHost(t, stdConf)
	s := Sys{Root: h.Root}
	if _, err := Effective(t.Context(), s, ""); err == nil {
		t.Fatal("want error")
	}
	if err := Test(t.Context(), s); err == nil {
		t.Fatal("want error")
	}
}

func TestBlockOurs(t *testing.T) {
	text := strings.Join(testBlock.Lines(), "\n") + "\n"
	if !testBlock.Ours([]byte(text)) {
		t.Error("setup's own text is not ours")
	}
	four := strings.ReplaceAll(text, " %U", "")
	if !testBlock.Ours([]byte("# deployed\n\n" + four)) {
		t.Error("four-argument form with other comments is not ours")
	}
	for name, bad := range map[string]string{
		"extra":     text + "UsePAM yes\n",
		"quote":     text + "Banner \"x\n",
		"duplicate": strings.Replace(text, "AuthorizedPrincipalsFile none\n", "", 1) + "AuthorizedPrincipalsFile none\nAuthorizedPrincipalsFile none\n",
		"mixed":     strings.Replace(text, " %U", "", 1),
		"missing":   strings.ReplaceAll(strings.Replace(text, "AuthorizedPrincipalsFile none\n", "", 1), " %U", ""),
	} {
		if testBlock.Ours([]byte(bad)) {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestUninstallOursAndReinstate(t *testing.T) {
	h := newHost(t, "Include /etc/ssh/sshd_config.d/*.conf\n")
	text := "# deployed\n" + strings.Join(testBlock.Lines()[1:], "\n") + "\n"
	h.write(t, DropInDir+"/"+DropInName, text)
	if err := Uninstall(h.Sys, testBlock); !errors.Is(err, ErrModified) {
		t.Fatalf("Uninstall: %v", err)
	}
	data, err := UninstallOurs(h.Sys, testBlock)
	if err != nil || string(data) != text {
		t.Fatalf("UninstallOurs: %q %v", data, err)
	}
	if exists, _ := PresentOurs(h.Sys, testBlock); exists {
		t.Fatal("still there")
	}
	if err := Reinstate(h.Sys, data); err != nil {
		t.Fatal(err)
	}
	if exists, ours := PresentOurs(h.Sys, testBlock); !exists || !ours {
		t.Errorf("after Reinstate: %v %v", exists, ours)
	}
	if err := Reinstate(h.Sys, data); !errors.Is(err, ErrExists) {
		t.Errorf("second Reinstate: %v", err)
	}
}
