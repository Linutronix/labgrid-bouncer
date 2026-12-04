// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package sshdconf

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

const sshdBin = "/usr/sbin/sshd"

func tview(b Block, over map[string]string) string {
	m := map[string]string{
		"authorizedprincipalscommand":     b.command("principals"),
		"authorizedprincipalscommanduser": b.User,
		"authorizedkeyscommand":           b.command("keys"),
		"authorizedkeyscommanduser":       b.User,
		"authorizedprincipalsfile":        "none",
		"port":                            "22",
	}
	for k, v := range over {
		m[k] = v
	}
	var sb strings.Builder
	for k, v := range m {
		sb.WriteString(k + " " + v + "\n")
	}
	return sb.String()
}

func TestEffectiveParses(t *testing.T) {
	h := newHost(t, stdConf)
	h.reply[sshdBin+" -T"] = fakeReply{out: "Port 22\nauthorizedkeyscommand /bin/x check keys %u\nauthorizedprincipalsfile none\n"}
	h.reply[sshdBin+" -T -C user=alice,host=localhost,addr=127.0.0.1"] = fakeReply{out: "port 2222\n"}
	m, err := Effective(t.Context(), h.Sys, "")
	if err != nil {
		t.Fatal(err)
	}
	if m["port"] != "22" || m["authorizedkeyscommand"] != "/bin/x check keys %u" || m["authorizedprincipalsfile"] != "none" {
		t.Fatalf("got %v", m)
	}
	m, err = Effective(t.Context(), h.Sys, "alice")
	if err != nil || m["port"] != "2222" {
		t.Fatalf("got %v, %v", m, err)
	}
}

func TestVerifyClean(t *testing.T) {
	h := newHost(t, stdConf)
	v := tview(testBlock, nil)
	h.reply[sshdBin+" -T"] = fakeReply{out: v}
	viewsFor(h, "alice", v, v)
	probs, err := Verify(t.Context(), h.Sys, testBlock, []string{"alice"})
	if err != nil || len(probs) != 0 {
		t.Fatalf("%v, %v", probs, err)
	}
}

func TestVerifyPrincipalsCommandNone(t *testing.T) {
	h := newHost(t, stdConf)
	v := tview(testBlock, map[string]string{"authorizedprincipalscommand": "none"})
	h.reply[sshdBin+" -T"] = fakeReply{out: v}
	viewsFor(h, "alice", v, v)
	probs, _ := Verify(t.Context(), h.Sys, testBlock, []string{"alice"})
	if len(probs) != 1 || probs[0].User != "" || !strings.Contains(probs[0].Text, "authorizedprincipalscommand ") {
		t.Fatalf("%+v", probs)
	}
}

func TestVerifyMatchOverride(t *testing.T) {
	h := newHost(t, stdConf)
	h.reply[sshdBin+" -T"] = fakeReply{out: tview(testBlock, nil)}
	viewsFor(h, "alice", tview(testBlock, nil), tview(testBlock, nil))
	other := tview(testBlock, map[string]string{"authorizedkeyscommand": "/other"})
	viewsFor(h, "bob", other, other)
	probs, _ := Verify(t.Context(), h.Sys, testBlock, []string{"alice", "bob"})
	if len(probs) != 1 || probs[0].User != "bob" {
		t.Fatalf("%+v", probs)
	}
}

// viewsFor scripts sshd -T -C for user's connection from this host
// and from elsewhere.
func viewsFor(h *fakeHost, user, local, remote string) {
	h.reply[sshdBin+" -T -C user="+user+",host=localhost,addr=127.0.0.1,lport=22"] = fakeReply{out: local}
	h.reply[sshdBin+" -T -C user="+user+",host=example.invalid,addr=192.0.2.1,lport=22"] = fakeReply{out: remote}
}

// A Match Address block for connections from elsewhere is found as
// one for this host is.
func TestVerifyMatchRemoteOnly(t *testing.T) {
	h := newHost(t, stdConf)
	h.reply[sshdBin+" -T"] = fakeReply{out: tview(testBlock, nil)}
	viewsFor(h, "alice", tview(testBlock, nil), tview(testBlock, map[string]string{"authorizedkeyscommand": "/other"}))
	probs, err := Verify(t.Context(), h.Sys, testBlock, []string{"alice"})
	if err != nil || len(probs) != 1 || probs[0].User != "alice" || !strings.Contains(probs[0].Text, "from elsewhere") {
		t.Fatalf("%+v %v", probs, err)
	}
}

func TestVerifyEarlierDropInWins(t *testing.T) {
	h := newHost(t, stdConf)
	v := tview(testBlock, map[string]string{
		"authorizedkeyscommand":     "/usr/bin/other keys",
		"authorizedkeyscommanduser": "nobody",
	})
	h.reply[sshdBin+" -T"] = fakeReply{out: v}
	probs, _ := Verify(t.Context(), h.Sys, testBlock, nil)
	if len(probs) != 2 {
		t.Fatalf("%+v", probs)
	}
	for _, p := range probs {
		if p.User != "" {
			t.Fatalf("%+v", p)
		}
	}
}

func TestVerifyPrincipalsFileNotNone(t *testing.T) {
	h := newHost(t, stdConf)
	h.reply[sshdBin+" -T"] = fakeReply{out: tview(testBlock, map[string]string{"authorizedprincipalsfile": ".ssh/principals"})}
	probs, _ := Verify(t.Context(), h.Sys, testBlock, nil)
	if len(probs) != 1 || !strings.Contains(probs[0].Text, "authorizedprincipalsfile") {
		t.Fatalf("%+v", probs)
	}
}

func TestVerifyRunError(t *testing.T) {
	h := newHost(t, stdConf)
	h.reply[sshdBin+" -T"] = fakeReply{err: errors.New("no host keys")}
	if _, err := Verify(t.Context(), h.Sys, testBlock, nil); err == nil {
		t.Fatal("want error")
	}
}

func TestReadPreviousMapsNone(t *testing.T) {
	h := newHost(t, stdConf)
	h.reply[sshdBin+" -T"] = fakeReply{out: "authorizedprincipalscommand none\nauthorizedprincipalscommanduser none\nauthorizedkeyscommand /usr/bin/sss_ssh_authorizedkeys %u\nauthorizedkeyscommanduser nobody\nauthorizedprincipalsfile .ssh/p\n"}
	p, err := ReadPrevious(t.Context(), h.Sys)
	if err != nil {
		t.Fatal(err)
	}
	want := Previous{PrincipalsFile: ".ssh/p", KeysCommand: "/usr/bin/sss_ssh_authorizedkeys %u", KeysCommandUser: "nobody"}
	if p != want {
		t.Fatalf("got %+v", p)
	}
}

func TestEffectiveRejectsBadUser(t *testing.T) {
	h := newHost(t, stdConf)
	for _, u := range []string{"a,host=evil", "a=b", "a b", "a\tb"} {
		if _, err := Effective(t.Context(), h.Sys, u); err == nil {
			t.Fatalf("%q accepted", u)
		}
	}
	if h.ran(sshdBin) != 0 {
		t.Fatalf("sshd ran: %v", h.calls)
	}
}

func TestReadPreviousRefusesWithDropIn(t *testing.T) {
	h := newHost(t, stdConf)
	h.write(t, DropInDir+"/"+DropInName, "x\n")
	h.reply[sshdBin+" -T"] = fakeReply{out: "port 22\n"}
	if _, err := ReadPrevious(t.Context(), h.Sys); err == nil {
		t.Fatal("want error")
	}
}

func TestEffectiveAt(t *testing.T) {
	h := newHost(t, stdConf)
	h.reply[sshdBin+" -T -C user=alice,host=example.invalid,addr=192.0.2.1,lport=2222"] = fakeReply{out: "passwordauthentication yes\n"}
	m, err := EffectiveAt(t.Context(), h.Sys, Conn{User: "alice", Host: "example.invalid", Addr: "192.0.2.1", LPort: 2222})
	if err != nil || m["passwordauthentication"] != "yes" {
		t.Fatalf("got %v, %v", m, err)
	}
	for _, c := range []Conn{{User: "a,lport=1", Host: "h", Addr: "a"}, {User: "a", Host: "h,x", Addr: "a"}, {User: "a", Host: "h", Addr: "a b"}} {
		if _, err := EffectiveAt(t.Context(), h.Sys, c); err == nil {
			t.Errorf("%+v accepted", c)
		}
	}
}

// missingPrivsep makes sshd fail as it does on a socket-activated
// host whose service has not started yet, until the directory exists.
func missingPrivsep(h *fakeHost, dir string) {
	h.hook = func(line string) (fakeReply, bool) {
		if !strings.HasPrefix(line, "/usr/sbin/sshd -") {
			return fakeReply{}, false
		}
		if _, err := os.Stat(h.Root + dir); err == nil {
			return fakeReply{out: "port 22\n"}, true
		}
		return fakeReply{err: errors.New("exit status 255: Missing privilege separation directory: " + dir)}, true
	}
}

func TestSSHDCreatesMissingPrivsepDir(t *testing.T) {
	for _, f := range []struct {
		name string
		run  func(h *fakeHost) error
	}{
		{"test", func(h *fakeHost) error { return Test(context.Background(), h.Sys) }},
		{"effective", func(h *fakeHost) error {
			m, err := Effective(context.Background(), h.Sys, "")
			if err == nil && m["port"] != "22" {
				return fmt.Errorf("port %q", m["port"])
			}
			return err
		}},
	} {
		h := newHost(t, stdConf)
		h.write(t, "/run/.keep", "")
		missingPrivsep(h, "/run/sshd")
		if err := f.run(h); err != nil {
			t.Fatalf("%s: %v", f.name, err)
		}
		fi, err := os.Stat(h.Root + "/run/sshd")
		if err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o755 {
			t.Fatalf("%s: /run/sshd: %v %v", f.name, fi, err)
		}
		if n := h.ran("/usr/sbin/sshd -"); n != 2 {
			t.Errorf("%s: sshd ran %d times, want 2", f.name, n)
		}
	}
}

func TestSSHDCreatesOnlyARuntimePrivsepDir(t *testing.T) {
	for _, dir := range []string{"/etc/sshd", "/run/../etc/sshd", "/run/a/sshd", "run/sshd", "/run/foo", "/var/run/foo", "/run/sshd/"} {
		h := newHost(t, stdConf)
		h.write(t, "/run/.keep", "")
		h.write(t, "/var/run/.keep", "")
		missingPrivsep(h, dir)
		if err := Test(context.Background(), h.Sys); err == nil {
			t.Errorf("%s: sshd -t passed", dir)
		}
		if n := h.ran("/usr/sbin/sshd -"); n != 1 {
			t.Errorf("%s: sshd ran %d times, want 1", dir, n)
		}
		for _, made := range []string{"/etc/sshd", dir} {
			if fi, err := os.Stat(h.Root + made); err == nil && fi.IsDir() {
				t.Errorf("%s: %s was created", dir, made)
			}
		}
	}
}

func TestSSHDCreatesVarRunPrivsepDir(t *testing.T) {
	h := newHost(t, stdConf)
	h.write(t, "/var/run/.keep", "")
	missingPrivsep(h, "/var/run/sshd")
	if err := Test(context.Background(), h.Sys); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(h.Root + "/var/run/sshd"); err != nil || !fi.IsDir() {
		t.Fatalf("/var/run/sshd: %v %v", fi, err)
	}
}

func TestSSHDReportsCreatedPrivsepDir(t *testing.T) {
	h := newHost(t, stdConf)
	h.write(t, "/run/.keep", "")
	missingPrivsep(h, "/run/sshd")
	var made []string
	h.Sys.OnCreate = func(dir string) { made = append(made, dir) }
	if err := Test(context.Background(), h.Sys); err != nil {
		t.Fatal(err)
	}
	if len(made) != 1 || made[0] != "/run/sshd" {
		t.Errorf("reported %q, want [/run/sshd]", made)
	}
	// Present already: nothing to report.
	if err := Test(context.Background(), h.Sys); err != nil || len(made) != 1 {
		t.Errorf("second run: %v, reported %q", err, made)
	}
}

// sshd -T prints list settings one entry per line (dump_cfg_strarray):
// every entry is kept, joined by a blank.
func TestEffectiveKeepsRepeatedKeys(t *testing.T) {
	h := newHost(t, stdConf)
	h.reply[sshdBin+" -T"] = fakeReply{out: "port 22\nport 2222\n" +
		"allowusers admin\nallowusers alice\nallowusers bob\n" +
		"denyusers carol@203.0.113.7\ndenyusers *@198.51.100.9\n" +
		"allowgroups lab\nallowgroups admins\ndenygroups nogo\n" +
		"authorizedkeysfile .ssh/authorized_keys .ssh/k2\n"}
	m, err := Effective(t.Context(), h.Sys, "")
	if err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]string{
		"port":               "22 2222",
		"allowusers":         "admin alice bob",
		"denyusers":          "carol@203.0.113.7 *@198.51.100.9",
		"allowgroups":        "lab admins",
		"denygroups":         "nogo",
		"authorizedkeysfile": ".ssh/authorized_keys .ssh/k2",
	} {
		if m[k] != want {
			t.Errorf("%s = %q, want %q", k, m[k], want)
		}
	}
}

// sshd -T stops at a Match LocalPort block unless -C names lport; a
// port no block names keeps every such block out of the view.
func TestViewsWithLocalPortBlock(t *testing.T) {
	h := newHost(t, stdConf+"Match LocalPort 65535\n  PasswordAuthentication yes\nMatch LocalPort 22\n  PasswordAuthentication yes\n")
	if _, err := Effective(t.Context(), h.Sys, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := AccountView(t.Context(), h.Sys, "alice"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{sshdBin + " -T -C lport=65534", sshdBin + " -T -C user=alice,lport=65534"} {
		if h.ran(want) != 1 {
			t.Errorf("not run: %q\n%q", want, h.calls)
		}
	}
	h = newHost(t, stdConf)
	if _, err := AccountView(t.Context(), h.Sys, "alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := Effective(t.Context(), h.Sys, ""); err != nil {
		t.Fatal(err)
	}
	if h.ran(sshdBin+" -T -C user=alice") != 1 || h.ran(sshdBin+" -T -C lport") != 0 {
		t.Errorf("%q", h.calls)
	}
}

// sshd 10 also reads a criterion written NAME=VALUE, and takes the
// port as a number.
func TestViewsWithLocalPortEqualsBlock(t *testing.T) {
	h := newHost(t, stdConf+"Match LocalPort=65535\n  PasswordAuthentication yes\nMatch localport=065534 User alice\n  PasswordAuthentication yes\n")
	if _, err := AccountView(t.Context(), h.Sys, "alice"); err != nil {
		t.Fatal(err)
	}
	if want := sshdBin + " -T -C user=alice,lport=65533"; h.ran(want) != 1 {
		t.Errorf("not run: %q\n%q", want, h.calls)
	}
}

func TestParseCriteria(t *testing.T) {
	got := ParseCriteria([]string{"User=alice", "Address", "10.0.0.0/8", "LOCALPORT=2222", "invalid-user", "All"})
	want := []Criterion{{"user", "User", "alice"}, {"address", "Address", "10.0.0.0/8"},
		{"localport", "LOCALPORT", "2222"}, {"invalid-user", "invalid-user", ""}, {"all", "All", ""}}
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
