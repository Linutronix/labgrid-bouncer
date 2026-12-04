// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Linutronix/labgrid-bouncer/internal/config"
	"github.com/Linutronix/labgrid-bouncer/internal/sshdconf"
)

// The deb's maintainer scripts run when the program may already be
// gone, so they read the record and know the paths in shell. These
// tests hold the scripts to the Go side.

func debScript(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "packaging", "deb", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// shellVar returns the value the script assigns to name.
func shellVar(t *testing.T, script, name string) string {
	t.Helper()
	m := regexp.MustCompile(`(?m)^` + name + `=(\S+)$`).FindStringSubmatch(script)
	if m == nil {
		t.Fatalf("no %s= in the script", name)
	}
	v := m[1]
	for _, r := range regexp.MustCompile(`\$(\w+)`).FindAllStringSubmatch(v, -1) {
		v = strings.Replace(v, r[0], shellVar(t, script, r[1]), 1)
	}
	return v
}

func TestDebScriptPaths(t *testing.T) {
	prerm, postinst, postrm := debScript(t, "prerm"), debScript(t, "postinst"), debScript(t, "postrm")
	for _, c := range []struct {
		script, name, want string
	}{
		{prerm, "RECORD", RecordPath},
		{prerm, "HOLD", StateDir + "/.dpkg-remove"},
		{prerm, "UNDONE", StateDir + "/.dpkg-undone"},
		{prerm, "CONFIG", config.DefaultPath},
		{postinst, "UNDONE", StateDir + "/.dpkg-undone"},
		{prerm, "DROPIN", sshdconf.DropInDir + "/" + sshdconf.DropInName},
		{postinst, "RECORD", RecordPath},
		{postinst, "UNIT", filepath.Base(UnitPath)},
		{postrm, "STATE", StateDir},
		{postrm, "REMOVED", RemovedPath},
		{postrm, "CONFIG_DIR", ConfigDir},
		{postrm, "CONFIG", config.DefaultPath},
	} {
		if got := shellVar(t, c.script, c.name); got != c.want {
			t.Errorf("%s=%s, want %s", c.name, got, c.want)
		}
	}
	if !strings.Contains(postrm, `rm -f "$STATE/.dpkg-remove" "$STATE/.dpkg-undone"`) {
		t.Error("postrm's purge does not delete the prerm's files")
	}
	for _, f := range []string{".dpkg-remove", ".dpkg-undone"} {
		for _, pat := range stateFiles {
			if ok, _ := filepath.Match(pat, f); ok {
				t.Errorf("the prerm's %s is one of the bouncer's state files (%s)", f, pat)
			}
		}
	}
	build := debScript(t, "build.sh")
	for _, s := range []string{prerm, postinst} {
		bin := shellVar(t, s, "BIN")
		if !strings.Contains(build, `"$pkg`+bin+`"`) {
			t.Errorf("the scripts' BIN=%s is not where build.sh installs the program", bin)
		}
	}
}

// TestDebScriptsReadRecord marshals records as Save does and applies
// the scripts' own patterns to them.
func TestDebScriptsReadRecord(t *testing.T) {
	data, err := json.MarshalIndent(Record{
		Binary: "/usr/bin/labgrid-bouncer", ConfigPath: config.DefaultPath,
		WroteConfig: true, CreatedConfigDir: true, CreatedStateDir: true,
	}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	rec := string(data) + "\n"
	sedBinary := regexp.MustCompile(`(?m)^  "Binary": "(.*)",$`)
	for _, s := range []string{"prerm", "postinst"} {
		if !strings.Contains(debScript(t, s), `sed -n 's/^  "Binary": "\(.*\)",$/\1/p'`) {
			t.Errorf("%s does not read Binary with the pattern tested here", s)
		}
	}
	if m := sedBinary.FindStringSubmatch(rec); m == nil || m[1] != "/usr/bin/labgrid-bouncer" {
		t.Errorf("the scripts' pattern does not find Binary in\n%s", rec)
	}
	postrm := debScript(t, "postrm")
	if !strings.Contains(postrm, `grep -q "^  \"$1\": true,\?\$" "$REMOVED"`) {
		t.Error("postrm does not read the flags with the pattern tested here")
	}
	if !strings.Contains(postrm, `grep -q "^  \"ConfigPath\": \"$CONFIG\",\$" "$REMOVED"`) {
		t.Error("postrm does not read ConfigPath with the pattern tested here")
	}
	for _, f := range []string{"WroteConfig", "CreatedConfigDir", "CreatedStateDir"} {
		if !regexp.MustCompile(`(?m)^  "` + f + `": true,?$`).MatchString(rec) {
			t.Errorf("flag %s: the pattern does not match\n%s", f, rec)
		}
		if !strings.Contains(postrm, "flag "+f) {
			t.Errorf("postrm does not read %s", f)
		}
	}
	if !regexp.MustCompile(`(?m)^  "ConfigPath": "` + regexp.QuoteMeta(config.DefaultPath) + `",$`).MatchString(rec) {
		t.Errorf("ConfigPath: the pattern does not match\n%s", rec)
	}
}

// TestDebPurgeStateFiles: the purge deletes the same files from a
// state directory setup did not create as remove --purge does.
func TestDebPurgeStateFiles(t *testing.T) {
	m := regexp.MustCompile(`(?s)\tfor f in (.*?); do`).FindStringSubmatch(debScript(t, "postrm"))
	if m == nil {
		t.Fatal("no file list in postrm")
	}
	got := strings.Fields(strings.ReplaceAll(m[1], "\\\n", " "))
	want := map[string]bool{}
	for _, f := range stateFiles {
		want[f] = true
	}
	for _, f := range got {
		if !want[f] {
			t.Errorf("postrm deletes %s, which remove --purge does not", f)
		}
		delete(want, f)
	}
	for f := range want {
		t.Errorf("postrm does not delete %s, which remove --purge does", f)
	}
}

// shellBlock returns the text of the script from the comment above
// recorded_config to the end of mode_scan.
func shellBlock(t *testing.T, script string) string {
	t.Helper()
	m := regexp.MustCompile(`(?s)# recorded_config prints.*?\nmode_scan\(\) \{.*?\n\}\n`).FindString(script)
	if m == "" {
		t.Fatal("no recorded_config ... mode_scan block in the script")
	}
	return m
}

// TestDebModeScan: while the daemon is down the check takes the mode
// from config.LoadLenient, or config.Peek when that fails. The
// scripts' mode_scan gives the same answer, or unknown, and unknown
// only where listed.
func TestDebModeScan(t *testing.T) {
	block := shellBlock(t, debScript(t, "postinst"))
	if shellBlock(t, debScript(t, "prerm")) != block {
		t.Fatal("prerm and postinst read the mode differently")
	}
	for _, s := range []string{"prerm", "postinst"} {
		if shellVar(t, debScript(t, s), "CONFIG") != config.DefaultPath {
			t.Errorf("%s: CONFIG is not %s", s, config.DefaultPath)
		}
	}
	cases := []struct{ name, text, want string }{
		{"observe", "mode = \"observe\"\n", "observe"},
		{"enforce", "mode = \"enforce\"\n", "enforce"},
		{"no mode", "coordinator = \"x:1\"\n", "enforce"},
		{"empty", "", "enforce"},
		{"comment", "# mode = \"observe\"\nmode = \"enforce\"\n", "enforce"},
		{"inline comment", "mode=\"observe\"   # watch first\n", "observe"},
		{"indented", "  \tmode = \"observe\"\n", "observe"},
		{"crlf", "mode = \"observe\"\r\ncoordinator = \"x:1\"\r\n", "observe"},
		{"other mode value", "mode = \"Observe\"\n", "enforce"},
		{"bad value", "mode = \"watch\"\n", "enforce"},
		{"capital key", "Mode = \"observe\"\n", "enforce"},
		{"similar key", "mode_x = \"observe\"\n", "enforce"},
		{"repeat", "mode = \"observe\"\nmode = \"observe\"\n", "observe"},
		{"conflict", "mode = \"observe\"\nmode = \"enforce\"\n", "enforce"},
		{"in a table", "[x]\nmode = \"observe\"\n", "enforce"},
		{"before a table", "mode = \"observe\"\n[x]\nmode = \"enforce\"\n", "observe"},
		{"array of tables", "mode = \"observe\"\n[[x]]\na = 1\n", "observe"},
		{"invalid elsewhere", "mode = \"observe\"\ncoordinator = \n", "observe"},
		{"unknown key", "mode = \"observe\"\nno_such_key = 1\n", "observe"},
		{"literal string", "mode = 'observe'\n", "unknown"},
		{"quoted key", "\"mode\" = \"observe\"\n", "unknown"},
		{"single-quoted key", "'mode' = \"enforce\"\n", "unknown"},
		{"escape", "mode = \"obs\\u0065rve\"\n", "unknown"},
		{"dotted key", "mode.x = \"observe\"\n", "unknown"},
		{"multi-line string", "a = \"\"\"\nmode = \"observe\"\n\"\"\"\n", "unknown"},
		{"literal multi-line", "a = '''\nx\n'''\nmode = \"observe\"\n", "unknown"},
		{"quoted table", "mode = \"observe\"\n[\"a b\"]\n", "unknown"},
	}
	dir := t.TempDir()
	for _, c := range cases {
		path := filepath.Join(dir, strings.ReplaceAll(c.name, " ", "-")+".toml")
		if err := os.WriteFile(path, []byte(c.text), 0o644); err != nil {
			t.Fatal(err)
		}
		goMode := "enforce"
		if cfg, _, err := config.LoadLenient(path); err == nil {
			goMode = cfg.Mode
		} else {
			goMode, _, _ = config.Peek(path)
		}
		cmd := exec.Command("sh", "-c", block+"mode_scan <\"$1\"", "sh", path)
		out, err := cmd.Output()
		got := strings.TrimSpace(string(out))
		if err != nil || got != c.want {
			t.Errorf("%s: mode_scan gives %q (%v), want %q", c.name, got, err, c.want)
		}
		if c.want != "unknown" && c.want != goMode {
			t.Errorf("%s: the check takes %q, the case wants %q", c.name, goMode, c.want)
		}
	}
}

// shellFunc returns the definition of function name in script.
func shellFunc(t *testing.T, script, name string) string {
	t.Helper()
	m := regexp.MustCompile(`(?s)\n` + name + `\(\) \{\n.*?\n\}\n`).FindString(script)
	if m == "" {
		t.Fatalf("no %s() in the script", name)
	}
	return m
}

// TestDebPostinstAdoptsSetup: a first install over a program a setup
// already runs as /usr/bin/labgrid-bouncer is an upgrade of that setup,
// so postinst restarts its daemon as on an upgrade. Another path in
// the record, or no record, is not.
func TestDebPostinstAdoptsSetup(t *testing.T) {
	script := debScript(t, "postinst")
	if !regexp.MustCompile(`(?s)if \[ -n "\$2" \]; then\n\t\trestart_daemon \|\| rc=\$\?\n\telif setup_uses_bin; then\n[^\n]*upgrade[^\n]*\n\t\trestart_daemon \|\| rc=\$\?\n\tfi`).MatchString(script) {
		t.Error("configure does not restart the daemon on a first install over a setup's program")
	}
	funcs := shellFunc(t, script, "same_path") + shellFunc(t, script, "recorded_binary") + shellFunc(t, script, "setup_uses_bin")
	dir := t.TempDir()
	for _, c := range []struct {
		name, binary string
		want         bool
	}{
		{"same path", "/usr/bin/labgrid-bouncer", true},
		{"through a link", "/usr/bin/../bin/labgrid-bouncer", true},
		{"another copy", "/usr/local/bin/labgrid-bouncer", false},
		{"no record", "", false},
	} {
		rec := filepath.Join(dir, strings.ReplaceAll(c.name, " ", "-")+".json")
		if c.binary != "" {
			data, err := json.MarshalIndent(Record{Binary: c.binary, ConfigPath: config.DefaultPath}, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(rec, append(data, '\n'), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		cmd := exec.Command("sh", "-c", "BIN="+shellVar(t, script, "BIN")+"\nRECORD=\"$1\"\n"+funcs+"setup_uses_bin", "sh", rec)
		if got := cmd.Run() == nil; got != c.want {
			t.Errorf("%s: setup_uses_bin %t, want %t", c.name, got, c.want)
		}
	}
}
