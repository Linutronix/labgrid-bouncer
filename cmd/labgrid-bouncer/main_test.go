// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// TestMain keeps the tests' check runs out of the host's system log:
// with no socket at syslogPath the check logs to stderr.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "lb-nolog-")
	if err != nil {
		panic(err)
	}
	syslogPath = filepath.Join(dir, "log")
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

func withSyslogPath(t *testing.T, p string) {
	t.Helper()
	old := syslogPath
	syslogPath = p
	t.Cleanup(func() { syslogPath = old })
}

// listenSyslog starts a datagram socket standing in for /dev/log.
func listenSyslog(t *testing.T) (string, *net.UnixConn) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "log")
	l, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: p, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return p, l
}

// stuckSyslog returns a syslog socket nobody reads, filled until a
// send from a fresh sender would block. A sender can also block on its
// own buffer, so senders are added until the first send of a new one
// blocks: then the receiver's queue is full.
func stuckSyslog(t *testing.T) string {
	t.Helper()
	p, _ := listenSyslog(t)
	for senders := 0; senders < 1000; senders++ {
		c, err := net.Dial("unixgram", p)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		for sent := 0; ; sent++ {
			_ = c.SetWriteDeadline(time.Now().Add(20 * time.Millisecond))
			if _, err := c.Write([]byte("x")); err != nil {
				if sent == 0 {
					return p
				}
				break
			}
		}
	}
	t.Fatal("syslog socket never filled")
	return ""
}

// runWithin runs args and fails unless run returns within d.
func runWithin(t *testing.T, d time.Duration, args ...string) (stdout, stderr string) {
	t.Helper()
	var out, errb bytes.Buffer
	done := make(chan struct{})
	go func() { run(args, &out, &errb); close(done) }()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("check did not finish within %v", d)
	}
	return out.String(), errb.String()
}

func writeCfg(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// allowingDaemon answers every request on a fresh socket with allow.
func allowingDaemon(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "check.sock")
	l, err := net.Listen("unix", p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_, _ = bufio.NewReader(c).ReadBytes('\n')
			_, _ = io.WriteString(c, `{"allow":true,"reason":"holder"}`+"\n")
			_ = c.Close()
		}
	}()
	return p
}

func TestStuckSyslogDoesNotDelayExempt(t *testing.T) {
	withSyslogPath(t, stuckSyslog(t))
	cfg := writeCfg(t, `coordinator = "127.0.0.1:1"
socket = "/nonexistent/check.sock"
bypass_principals = ["admin"]
exempt_accounts = ["root"]
`)
	typ, blob := testCert(t, "admin")
	out, _ := runWithin(t, time.Second, "check", "principals", "root", typ, blob, "--config", cfg)
	if out != "admin\n" {
		t.Fatalf("stdout %q", out)
	}
}

func TestStuckSyslogDoesNotDelayHolder(t *testing.T) {
	withSyslogPath(t, stuckSyslog(t))
	cfg := writeCfg(t, `coordinator = "127.0.0.1:1"
socket = "`+allowingDaemon(t)+`"
`)
	typ, blob := testCert(t, "alice")
	out, _ := runWithin(t, time.Second, "check", "principals", "alice", typ, blob, "1000", "--config", cfg)
	if out != "alice\n" {
		t.Fatalf("stdout %q", out)
	}
}

func TestCheckLogsToSyslog(t *testing.T) {
	p, l := listenSyslog(t)
	withSyslogPath(t, p)
	missing := filepath.Join(t.TempDir(), "none.toml")
	out, errs := runWithin(t, time.Second, "check", "keys", "alice", "ssh-ed25519", "!!!", "--config", missing)
	if out != "" || errs != "" {
		t.Fatalf("stdout %q stderr %q", out, errs)
	}
	buf := make([]byte, 4096)
	_ = l.SetReadDeadline(time.Now().Add(time.Second))
	n, err := l.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	got := string(buf[:n])
	// auth facility (4) and severity err (3): 4*8+3.
	if !strings.HasPrefix(got, "<35>labgrid-bouncer[") || !strings.Contains(got, "none.toml") {
		t.Fatalf("syslog datagram %q", got)
	}
}

func TestVersion(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"version"}, &out, &errb); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errb.String())
	}
	if !strings.HasPrefix(out.String(), "labgrid-bouncer ") {
		t.Fatalf("got %q", out.String())
	}
}

func TestUnknownCommand(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"nope"}, &out, &errb); code != 2 {
		t.Fatalf("exit %d", code)
	}
}

func TestCheckUsage(t *testing.T) {
	for _, args := range [][]string{
		{"check"},
		{"check", "keys", "alice", "ssh-ed25519"},
		{"check", "keys", "alice", "ssh-ed25519", "k", "1000", "extra"},
		{"check", "keys", "alice", "ssh-ed25519", "k", "--config"},
	} {
		var out, errb bytes.Buffer
		if code := run(args, &out, &errb); code != 2 {
			t.Errorf("%v: exit %d", args, code)
		}
		if out.Len() != 0 || !strings.Contains(errb.String(), "usage") {
			t.Errorf("%v: stdout %q stderr %q", args, out.String(), errb.String())
		}
	}
}

func TestCheckMissingConfig(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "none.toml")
	for _, args := range [][]string{
		{"check", "keys", "alice", "ssh-ed25519", "!!!", "--config", missing},
		{"check", "--config", missing, "keys", "alice", "ssh-ed25519", "!!!"},
		{"check", "keys", "alice", "ssh-ed25519", "!!!", "--config=" + missing},
	} {
		var out, errb bytes.Buffer
		if code := run(args, &out, &errb); code != 0 {
			t.Errorf("%v: exit %d", args, code)
		}
		if out.Len() != 0 {
			t.Errorf("%v: stdout %q", args, out.String())
		}
		if !strings.Contains(errb.String(), "none.toml") {
			t.Errorf("%v: stderr %q", args, errb.String())
		}
	}
}

// withEUID also restores SIGHUP afterwards: serve, run as root,
// ignores it for the rest of the process.
func withEUID(t *testing.T, uid int) {
	t.Helper()
	old := geteuid
	geteuid = func() int { return uid }
	hup := signal.Ignored(syscall.SIGHUP)
	t.Cleanup(func() {
		geteuid = old
		if !hup {
			// Reset alone keeps SIG_IGN; Notify reinstalls the
			// runtime's handler, whose default for SIGHUP is to exit.
			c := make(chan os.Signal, 1)
			signal.Notify(c, syscall.SIGHUP)
			signal.Stop(c)
		}
	})
}

func TestServeTestsRestoreSIGHUP(t *testing.T) {
	if signal.Ignored(syscall.SIGHUP) {
		t.Skip("SIGHUP was ignored when the tests started")
	}
	t.Run("serve", TestRunServeUsage)
	if signal.Ignored(syscall.SIGHUP) {
		t.Error("SIGHUP still ignored after a serve test")
	}
}

func TestServeRefusesWithoutRoot(t *testing.T) {
	withEUID(t, 1000)
	missing := filepath.Join(t.TempDir(), "none.toml")
	var out, errb bytes.Buffer
	if code := run([]string{"serve", "--config", missing}, &out, &errb); code != 1 {
		t.Fatalf("exit %d, stderr %q", code, errb.String())
	}
	if !strings.Contains(errb.String(), "root") || strings.Contains(errb.String(), "none.toml") {
		t.Fatalf("stderr %q", errb.String())
	}
}

func TestServeAcceptsRoot(t *testing.T) {
	withEUID(t, 0)
	missing := filepath.Join(t.TempDir(), "none.toml")
	var out, errb bytes.Buffer
	if code := run([]string{"serve", "--config", missing}, &out, &errb); code != 78 {
		t.Fatalf("exit %d", code)
	}
	t.Cleanup(func() { signal.Reset(syscall.SIGHUP) })
	if !signal.Ignored(syscall.SIGHUP) {
		t.Error("serve does not ignore SIGHUP")
	}
	// Past the root check: the next failure is the missing config.
	if !strings.Contains(errb.String(), "none.toml") || strings.Contains(errb.String(), "root") {
		t.Fatalf("stderr %q", errb.String())
	}
}

// testCert returns the type and base64 blob of a fresh user
// certificate for principals.
func testCert(t *testing.T, principals ...string) (typ, blob string) {
	t.Helper()
	signer := func() ssh.Signer {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		s, err := ssh.NewSignerFromKey(priv)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	c := &ssh.Certificate{
		Key:             signer().PublicKey(),
		CertType:        ssh.UserCert,
		ValidPrincipals: principals,
		ValidBefore:     ssh.CertTimeInfinity,
	}
	if err := c.SignCert(rand.Reader, signer()); err != nil {
		t.Fatal(err)
	}
	return c.Type(), base64.StdEncoding.EncodeToString(c.Marshal())
}

func TestCheckUnknownKeyKeepsExemption(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.toml")
	body := `coordinator = "127.0.0.1:1"
socket = "` + filepath.Join(dir, "none.sock") + `"
bypass_principals = ["admin"]
exempt_accounts = ["root"]
colour = "blue"
`
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	typ, blob := testCert(t, "admin")
	var out, errb bytes.Buffer
	code := run([]string{"check", "principals", "root", typ, blob, "--config", cfg}, &out, &errb)
	if code != 0 || out.String() != "admin\n" {
		t.Fatalf("exit %d stdout %q stderr %q", code, out.String(), errb.String())
	}
	if !strings.Contains(errb.String(), "colour") {
		t.Fatalf("unknown key not logged: %q", errb.String())
	}
}

func TestSyslogSeverities(t *testing.T) {
	p, l := listenSyslog(t)
	h := newSyslogHandler(func() (net.Conn, error) { return dialSyslog(p) }, io.Discard, "labgrid-bouncer")
	defer h.s.flush(time.Second)
	log := slog.New(h)
	log.Info("i")
	log.Warn("w")
	log.Error("e")
	buf := make([]byte, 4096)
	for _, want := range []string{"<38>", "<36>", "<35>"} { // auth: info, warning, err
		_ = l.SetReadDeadline(time.Now().Add(time.Second))
		n, err := l.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		if got := string(buf[:n]); !strings.HasPrefix(got, want+"labgrid-bouncer[") {
			t.Fatalf("want %s, got %q", want, got)
		}
	}
}

func TestCheckUnknownKeyRefusesHolder(t *testing.T) {
	cfg := writeCfg(t, `coordinator = "127.0.0.1:1"
socket = "`+allowingDaemon(t)+`"
require_principal = ["lab-dev"]
`)
	typ, blob := testCert(t, "alice")
	out, errs := runWithin(t, time.Second, "check", "principals", "alice", typ, blob, "1000", "--config", cfg)
	if out != "" || !strings.Contains(errs, "config has unknown keys") {
		t.Fatalf("stdout %q stderr %q", out, errs)
	}
}

func uidCfg(t *testing.T) string {
	return writeCfg(t, `coordinator = "127.0.0.1:1"
socket = "`+allowingDaemon(t)+`"
`)
}

func TestCheckUIDArgument(t *testing.T) {
	cfg := uidCfg(t)
	typ, blob := testCert(t, "alice")
	out, _ := runWithin(t, time.Second, "check", "principals", "alice", typ, blob, "1000", "--config", cfg)
	if out != "alice\n" {
		t.Fatalf("uid 1000: %q", out)
	}
	out, _ = runWithin(t, time.Second, "check", "principals", "alice", typ, blob, "999", "--config", cfg)
	if out != "" {
		t.Fatalf("uid 999: %q", out)
	}
}

func TestCheckUIDNegativeIsUnknown(t *testing.T) {
	cfg := uidCfg(t)
	typ, blob := testCert(t, "alice")
	for _, u := range []string{"-1", "-5", "abc", ""} {
		out, _ := runWithin(t, time.Second, "check", "principals", "alice", typ, blob, u, "--config", cfg)
		if out != "" {
			t.Errorf("uid %q: %q", u, out)
		}
	}
}

func TestCheckUIDFromPasswd(t *testing.T) {
	old := passwdPath
	passwdPath = filepath.Join(t.TempDir(), "passwd")
	t.Cleanup(func() { passwdPath = old })
	if err := os.WriteFile(passwdPath, []byte("alice:x:1000:1000::/home/alice:/bin/sh\nsvc:x:999:999::/:/bin/sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := uidCfg(t)
	typ, blob := testCert(t, "alice", "svc")
	out, _ := runWithin(t, time.Second, "check", "principals", "alice", typ, blob, "--config", cfg)
	if out != "alice\nsvc\n" {
		t.Fatalf("alice: %q", out)
	}
	for _, l := range []string{"svc", "nobody"} {
		out, _ = runWithin(t, time.Second, "check", "principals", l, typ, blob, "--config", cfg)
		if out != "" {
			t.Errorf("%s: %q", l, out)
		}
	}
}

func TestObserveBrokenConfigStillPrevious(t *testing.T) {
	typ, blob := testCert(t, "alice")
	for name, body := range map[string]string{
		"bad duration": `mode = "observe"
coordinator = "127.0.0.1:1"
socket = "` + allowingDaemon(t) + `"
release_grace = "soon"
`,
		"syntax error after the mode line": `mode = "observe"
coordinator = "127.0.0.1:1"
socket = "` + allowingDaemon(t) + `"
accounts = [
`,
	} {
		out, errs := runWithin(t, 2*time.Second, "check", "principals", "alice", typ, blob, "1000", "--config", writeCfg(t, body))
		if out != "alice\n" {
			t.Errorf("%s: stdout %q stderr %q", name, out, errs)
		}
		if !strings.Contains(errs, "configuration unreadable, observing nothing") {
			t.Errorf("%s: stderr %q", name, errs)
		}
		out, _ = runWithin(t, 2*time.Second, "check", "principals", "bob", typ, blob, "1001", "--config", writeCfg(t, body))
		if out != "bob\n" {
			t.Errorf("%s: login bob: stdout %q", name, out)
		}
	}
	// The previous rule is a file the check cannot use: nothing.
	out, _ := runWithin(t, 2*time.Second, "check", "principals", "alice", typ, blob, "1000", "--config", writeCfg(t, `mode = "observe"
previous_principals_file = "principals/%u"
accounts = [
`))
	if out != "" {
		t.Errorf("invalid previous file: stdout %q", out)
	}
}

func TestEnforceBrokenConfigPrintsNothing(t *testing.T) {
	typ, blob := testCert(t, "alice")
	for _, body := range []string{
		`mode = "enforce"
coordinator = "127.0.0.1:1"
socket = "` + allowingDaemon(t) + `"
release_grace = "soon"
`,
		`coordinator = "127.0.0.1:1"
socket = "` + allowingDaemon(t) + `"
accounts = [
`,
	} {
		out, errs := runWithin(t, 2*time.Second, "check", "principals", "alice", typ, blob, "1000", "--config", writeCfg(t, body))
		if out != "" {
			t.Errorf("stdout %q stderr %q", out, errs)
		}
	}
}

func TestObserveExitsZero(t *testing.T) {
	typ, blob := testCert(t, "alice")
	good := writeCfg(t, `mode = "observe"
coordinator = "127.0.0.1:1"
socket = "/nonexistent/check.sock"
`)
	broken := writeCfg(t, `mode = "observe"
accounts = [
`)
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"principals", "alice", typ, blob, "1000", "--config", good}, "alice\n"},
		{[]string{"principals", "alice", "ssh-ed25519", "!!!", "1000", "--config", good}, "alice\n"},
		{[]string{"keys", "alice", "ssh-ed25519", "!!!", "1000", "--config", good}, ""},
		{[]string{"principals", "root", typ, blob, "--config", good}, "root\n"},
		{[]string{"principals", "alice", typ, blob, "1000", "--config", broken}, "alice\n"},
		{[]string{"keys", "alice", typ, blob, "--config", broken}, ""},
	} {
		var out, errb bytes.Buffer
		code := run(append([]string{"check"}, c.args...), &out, &errb)
		if code != 0 || out.String() != c.want {
			t.Errorf("%v: exit %d stdout %q, want %q; stderr %q", c.args[:2], code, out.String(), c.want, errb.String())
		}
	}
}

func TestObserveBrokenConfigPreviousUnknown(t *testing.T) {
	typ, blob := testCert(t, "alice")
	for name, body := range map[string]string{
		"single-quoted value": "mode = \"observe\"\nprevious_principals_file = '/etc/ssh/principals/%u'\naccounts = [\n",
		"quoted key":          "mode = \"observe\"\n\"previous_principals_file\" = \"/etc/ssh/principals/%u\"\naccounts = [\n",
		"not a string":        "mode = \"observe\"\ncoordinator = \"127.0.0.1:1\"\nprevious_principals_file = 4\n",
		"after a table":       "mode = \"observe\"\n[extra]\nprevious_principals_file = \"/etc/ssh/principals/%u\"\naccounts = [\n",
	} {
		out, errs := runWithin(t, 2*time.Second, "check", "principals", "alice", typ, blob, "1000", "--config", writeCfg(t, body))
		if out != "" {
			t.Errorf("%s: stdout %q", name, out)
		}
		if !strings.Contains(errs, "previous rule unknown") {
			t.Errorf("%s: stderr %q", name, errs)
		}
	}
	// Positively no previous file: the login name.
	out, _ := runWithin(t, 2*time.Second, "check", "principals", "alice", typ, blob, "1000", "--config",
		writeCfg(t, "mode = \"observe\"\nbypass_principals = [\"admin\"]\naccounts = [\n"))
	if out != "alice\n" {
		t.Errorf("no previous file: stdout %q", out)
	}
}

func TestObserveMisspeltPreviousKeyPrintsNothing(t *testing.T) {
	typ, blob := testCert(t, "alice")
	cfg := writeCfg(t, `mode = "observe"
coordinator = "127.0.0.1:1"
socket = "`+allowingDaemon(t)+`"
previous_principals_files = "/etc/ssh/principals/%u"
`)
	out, errs := runWithin(t, 2*time.Second, "check", "principals", "alice", typ, blob, "1000", "--config", cfg)
	if out != "" || !strings.Contains(errs, "previous rule unknown") {
		t.Fatalf("stdout %q stderr %q", out, errs)
	}
}

// rootTree makes every path report root ownership, as on a host where
// root installed the files: under base with its real mode, above it as
// a 0755 directory.
func rootTree(t *testing.T, base string) {
	t.Helper()
	old := checkStat
	checkStat = func(p string) (uint32, uint32, fs.FileMode, error) {
		if p != base && !strings.HasPrefix(p, base+"/") {
			return 0, 0, fs.ModeDir | 0o755, nil
		}
		fi, err := os.Stat(p)
		if err != nil {
			return 0, 0, 0, err
		}
		return 0, 0, fi.Mode(), nil
	}
	t.Cleanup(func() { checkStat = old })
}

func TestObserveBrokenConfigPreviousFileByteForByte(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	rootTree(t, dir)
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "principals"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, "principals"), 0o755); err != nil {
		t.Fatal(err)
	}
	content := "# lab\n\nfrom=\"10.0.0.1\" alice # laptop\nbob \n"
	p := filepath.Join(dir, "principals", "alice")
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	typ, blob := testCert(t, "alice")
	cfg := writeCfg(t, "mode = \"observe\"\nprevious_principals_file = \""+dir+"/principals/%u\"\naccounts = [\n")
	out, errs := runWithin(t, 2*time.Second, "check", "principals", "alice", typ, blob, "1000", "--config", cfg)
	if out != content {
		t.Fatalf("stdout %q stderr %q", out, errs)
	}
}
