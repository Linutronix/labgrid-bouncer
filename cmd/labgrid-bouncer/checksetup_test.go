// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Linutronix/labgrid-bouncer/internal/config"
	"github.com/Linutronix/labgrid-bouncer/internal/daemon"
	"github.com/Linutronix/labgrid-bouncer/internal/install"
	"github.com/Linutronix/labgrid-bouncer/internal/sshdconf"
)

// csHost is a fake host for check-setup: setupHost's machine plus the
// daemon's status reply.
type csHost struct {
	*fakeSetup
	status  daemon.Status
	down    error // the daemon cannot be reached
	asked   []string
	console string // output of the last run

	// conn overrides sshd -T -C per connection address ("127.0.0.1",
	// "192.0.2.1"), after the per-user overrides.
	conn      map[string]map[string]string
	needLPort bool  // a Match LocalPort block: -C without lport fails
	viewsFail error // every sshd -T -C fails
	viewSpecs []string

	// getent's answers: "passwd" for getent passwd, "group NAME" for
	// getent group NAME; a missing key exits 2 as getent does.
	getent     map[string]string
	getentFail map[string]error // getent runs that fail otherwise
	// sshdRuns are the sshd command lines as run, with the running
	// master's options in front.
	sshdRuns []string
	// realSSHD, when set, answers every sshd run instead of the fake:
	// recorded output of the real sshd (sshdhosts_test.go).
	realSSHD func(arg []string) ([]byte, error)
	// viewBudget is setupEnv.ViewBudget.
	viewBudget time.Duration
}

// masterOptions takes the options WithCmdline puts in front of sshd's
// own arguments, and returns the -o settings among them.
func masterOptions(arg []string) (rest []string, set map[string]string) {
	set = map[string]string{}
	for len(arg) > 0 {
		switch arg[0] {
		case "-f", "-p", "-h", "-c", "-g", "-u":
			arg = arg[2:]
		case "-o":
			k, v, _ := strings.Cut(arg[1], "=")
			set[strings.ToLower(k)] = v
			arg = arg[2:]
		case "-4", "-6":
			arg = arg[1:]
		default:
			return arg, set
		}
	}
	return arg, set
}

func withSettings(out []byte, set map[string]string) []byte {
	if len(set) == 0 {
		return out
	}
	var b strings.Builder
	for _, l := range strings.Split(strings.TrimRight(string(out), "\n"), "\n") {
		if k, _, _ := strings.Cut(l, " "); set[k] != "" {
			continue
		}
		b.WriteString(l + "\n")
	}
	for k, v := range set {
		b.WriteString(k + " " + v + "\n")
	}
	return []byte(b.String())
}

// run is sshd -T -C over the fake's per-user view, with conn applied.
func (c *csHost) run(ctx context.Context, name string, arg ...string) ([]byte, error) {
	if name == "getent" {
		c.calls = append(c.calls, "getent "+strings.Join(arg, " "))
		if err := c.getentFail[strings.Join(arg, " ")]; err != nil {
			return nil, err
		}
		out, ok := c.getent[strings.Join(arg, " ")]
		if !ok {
			return nil, errors.New("exit status 2")
		}
		return []byte(out), nil
	}
	if name == "/usr/sbin/sshd" && c.realSSHD != nil {
		c.sshdRuns = append(c.sshdRuns, strings.Join(append([]string{name}, arg...), " "))
		return c.realSSHD(arg)
	}
	if name == "/usr/sbin/sshd" {
		c.sshdRuns = append(c.sshdRuns, strings.Join(append([]string{name}, arg...), " "))
		if rest, set := masterOptions(arg); len(rest) < len(arg) {
			if c.optsFail != "" {
				return nil, errors.New(c.optsFail)
			}
			out, err := c.run(ctx, name, rest...)
			c.sshdRuns = c.sshdRuns[:len(c.sshdRuns)-1]
			return withSettings(out, set), err
		}
	}
	if name != "/usr/sbin/sshd" || len(arg) != 3 || arg[0] != "-T" || arg[1] != "-C" {
		return c.fakeSetup.run(ctx, name, arg...)
	}
	c.viewSpecs = append(c.viewSpecs, arg[2])
	spec := map[string]string{}
	for _, kv := range strings.Split(arg[2], ",") {
		k, v, _ := strings.Cut(kv, "=")
		spec[k] = v
	}
	if c.viewsFail != nil {
		return nil, c.viewsFail
	}
	if c.needLPort && spec["lport"] == "" {
		return nil, errors.New("exit status 255: 'Match LocalPort' in configuration but 'lport' not in connection test specification")
	}
	out, err := c.fakeSetup.run(ctx, name, "-T", "-C", "user="+spec["user"]+",host=localhost,addr=127.0.0.1")
	if err != nil {
		return nil, err
	}
	m := map[string]string{}
	var keys []string
	for _, l := range strings.Split(string(out), "\n") {
		if k, v, ok := strings.Cut(l, " "); ok {
			m[k] = v
			keys = append(keys, k)
		}
	}
	for k, v := range c.conn[spec["addr"]] {
		if _, ok := m[k]; !ok {
			keys = append(keys, k)
		}
		m[k] = v
	}
	var b strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&b, "%s %s\n", k, m[k])
	}
	return []byte(b.String()), nil
}

// newInstalled returns a host installed by setup with args, sshd's
// password logins off and root in exempt_accounts.
func newInstalled(t *testing.T, args ...string) *csHost {
	t.Helper()
	h := newSetupHost(t)
	for k, v := range map[string]string{
		"passwordauthentication":       "no",
		"kbdinteractiveauthentication": "no",
		"pubkeyauthentication":         "yes",
		"authenticationmethods":        "any",
	} {
		h.prev[k] = v
	}
	if out, errb, code := h.setup(append([]string{coord, "--accounts=labgrid"}, args...)...); code != 0 {
		t.Fatalf("setup: code %d\n%s\n%s", code, out, errb)
	}
	c := &csHost{fakeSetup: h}
	c.addConfig(`exempt_accounts = ["root"]`)
	mode := "observe"
	for _, a := range args {
		if a == "--enforce" {
			mode = "enforce"
		}
	}
	c.status = daemon.Status{Version: daemon.ProtocolVersion, Mode: mode, Host: "rack-01", Complete: true,
		Exporters: []string{"rack-01"}, Unproxied: []string{}}
	h.calls, h.withIn = nil, nil
	return c
}

func (c *csHost) addConfig(line string) {
	c.t.Helper()
	c.editLines(config.DefaultPath, func(s string) string { return s + line + "\n" })
}

func (c *csHost) setConfig(old, new string) {
	c.t.Helper()
	text := c.read(config.DefaultPath)
	if !strings.Contains(text, old) {
		c.t.Fatalf("config lacks %q:\n%s", old, text)
	}
	c.put(config.DefaultPath, strings.Replace(text, old, new, 1), 0o644)
}

func (c *csHost) env() setupEnv {
	e := c.fakeSetup.env()
	e.Sys.Run = c.run
	e.ViewBudget = c.viewBudget
	e.Status = func(socket string) (daemon.Status, error) {
		c.asked = append(c.asked, socket)
		if c.down != nil {
			return daemon.Status{}, c.down
		}
		return c.status, nil
	}
	return e
}

func (c *csHost) check(args ...string) (string, int) {
	c.t.Helper()
	var out, errb bytes.Buffer
	code := checkSetup(context.Background(), c.env(), args, &out, &errb)
	c.console = out.String() + errb.String()
	return c.console, code
}

// shown is one finding as printed: wrapped lines joined again.
type shown struct {
	level, text, rest string // rest: means and fix
}

// findings parses the output: a finding starts at a line that does
// not start with a blank; "means:" and "fix:" start its rest; deeper
// lines continue whatever came before. The summary line ends it.
func (c *csHost) findings() []shown {
	var out []shown
	inRest := false
	for _, l := range strings.Split(c.console, "\n") {
		switch {
		case strings.HasPrefix(l, "summary: "):
			return out
		case l == "":
		case l[0] != ' ':
			lv, tx, _ := strings.Cut(l, " ")
			out = append(out, shown{level: lv, text: strings.TrimLeft(tx, " ")})
			inRest = false
		case len(out) == 0:
		default:
			f := &out[len(out)-1]
			tl := strings.TrimSpace(l)
			if strings.HasPrefix(tl, "means: ") || strings.HasPrefix(tl, "fix: ") {
				inRest = true
			}
			if inRest {
				f.rest = strings.TrimSpace(f.rest + " " + tl)
			} else {
				f.text += " " + tl
			}
		}
	}
	return out
}

func (c *csHost) find(t *testing.T, prefix string) shown {
	t.Helper()
	for _, f := range c.findings() {
		if strings.HasPrefix(f.text, prefix) {
			return f
		}
	}
	t.Fatalf("no finding %q in:\n%s", prefix, c.console)
	return shown{}
}

// line returns level and text of the finding whose text starts with
// prefix.
func (c *csHost) line(t *testing.T, prefix string) (level, text string) {
	t.Helper()
	f := c.find(t, prefix)
	return f.level, f.text
}

// want asserts level and that the finding's text contains every part.
func (c *csHost) want(t *testing.T, level, prefix string, parts ...string) {
	t.Helper()
	lv, tx := c.line(t, prefix)
	if lv != level {
		t.Errorf("%q: level %q, want %q\n%s", prefix, lv, level, c.console)
	}
	for _, p := range parts {
		if !strings.Contains(tx, p) {
			t.Errorf("%q lacks %q:\n%s", tx, p, c.console)
		}
	}
}

// block returns the means and fix of the finding, wrapped lines
// joined with blanks.
func (c *csHost) block(t *testing.T, prefix string) string {
	t.Helper()
	return c.find(t, prefix).rest
}

func (c *csHost) noLevel(t *testing.T, level string) {
	t.Helper()
	for _, f := range c.findings() {
		if f.level == level {
			t.Errorf("unexpected %s:\n%s", level, c.console)
			return
		}
	}
}

func TestCheckSetupHealthyEnforce(t *testing.T) {
	c := newInstalled(t, "--enforce")
	before := c.tree()
	out, code := c.check()
	if code != 0 {
		t.Fatalf("code %d\n%s", code, out)
	}
	c.noLevel(t, "error")
	c.noLevel(t, "warn")
	c.want(t, "ok", "mode: enforce")
	c.want(t, "ok", "binary: "+testBin)
	c.want(t, "ok", "command user: labgrid-bouncer")
	c.want(t, "ok", "daemon: running in enforce mode", "0 places held on this host",
		"a free place is not listed: labgrid tells the daemon which resources a place uses only while it is held")
	c.want(t, "ok", "check as labgrid-bouncer:")
	c.want(t, "ok", "sshd: sshd asks the bouncer through the principals and keys commands for every account")
	sameTree(t, before, c.tree())
	for _, l := range c.calls {
		if !strings.HasPrefix(l, "/usr/sbin/sshd -T") && !strings.HasPrefix(l, "systemctl is-active ") &&
			!strings.HasPrefix(l, "systemctl show") && !strings.HasPrefix(l, c.Root+"/usr/bin/setpriv ") {
			t.Errorf("ran %q", l)
		}
	}
}

func TestCheckSetupNotRoot(t *testing.T) {
	c := newInstalled(t)
	c.euid = 1000
	out, code := c.check()
	if code != 1 || !strings.Contains(out, "root") {
		t.Fatalf("code %d\n%s", code, out)
	}
	if len(c.calls) != 0 {
		t.Errorf("ran %q", c.calls)
	}
}

func TestCheckSetupUsage(t *testing.T) {
	c := newInstalled(t)
	for _, a := range [][]string{{"extra"}, {"--config"}, {"--bogus"}} {
		if out, code := c.check(a...); code != 2 || !strings.Contains(out, "usage") {
			t.Errorf("%q: code %d\n%s", a, code, out)
		}
	}
}

func TestCheckSetupBadConfig(t *testing.T) {
	c := newInstalled(t)
	c.addConfig("bogus_key = 1")
	out, code := c.check()
	if code != 1 {
		t.Fatalf("code %d\n%s", code, out)
	}
	fs := c.findings()
	if len(fs) != 1 || fs[0].level != "error" || !strings.HasPrefix(fs[0].text, "configuration: ") ||
		!strings.Contains(fs[0].text, "bogus_key") {
		t.Fatalf("output:\n%s", out)
	}
	if strings.Contains(out, c.Root) {
		t.Errorf("fake root leaks into the output:\n%s", out)
	}
	if b := c.block(t, "configuration: "); !strings.Contains(b, "honours only exempt principals and keys") {
		t.Errorf("unknown key: means and fix:\n%s", b)
	}
}

// A file the check cannot parse at all leaves it no exempt list:
// enforce mode refuses every login it decides.
func TestCheckSetupUnparseableConfig(t *testing.T) {
	c := newInstalled(t)
	c.addConfig(`release_grace = "5x"`)
	out, code := c.check()
	if code != 1 {
		t.Fatalf("code %d\n%s", code, out)
	}
	b := c.block(t, "configuration: ")
	if !strings.Contains(b, "exempt ones included") || strings.Contains(b, "honours only exempt") {
		t.Errorf("bad duration: means and fix:\n%s", b)
	}
}

func TestCheckSetupConfigFlag(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.put("/srv/other.toml", c.read(config.DefaultPath), 0o644)
	c.setConfig(`mode = "enforce"`, `mode = "observe"`)
	c.check("--config", "/srv/other.toml")
	c.want(t, "ok", "mode: enforce")
	c.want(t, "warn", "configuration: sshd's check reads "+config.DefaultPath)
}

func TestCheckSetupExitStatus(t *testing.T) {
	c := newInstalled(t, "--enforce")
	if _, code := c.check(); code != 0 {
		t.Fatalf("healthy: code %d\n%s", code, c.console)
	}
	c.setConfig(`exempt_accounts = ["root"]`, "")
	if _, code := c.check(); code != 0 {
		t.Fatalf("warnings only: code %d\n%s", code, c.console)
	}
	c.want(t, "warn", "root is in neither accounts nor exempt_accounts")
	c.down = errors.New("dial unix /run/labgrid-bouncer/check.sock: connect: no such file or directory")
	if _, code := c.check(); code != 1 {
		t.Fatalf("error: code %d\n%s", code, c.console)
	}
}

// 1. mode

func TestVerifyModeObserve(t *testing.T) {
	c := newInstalled(t)
	c.check()
	c.want(t, "info", "mode: observe: nobody is refused and no session is ended")
	fs := c.findings()
	if last := fs[len(fs)-1]; !strings.Contains(last.text, "only certificate logins are seen") {
		t.Errorf("last finding %q", last.text)
	}
}

func TestVerifyModeEnforce(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.check()
	c.want(t, "ok", "mode: enforce")
	if strings.Contains(c.console, "only certificate logins are seen") {
		t.Error("observe note in enforce mode")
	}
}

func TestVerifySetupPending(t *testing.T) {
	c := newInstalled(t, "--enforce")
	r := c.record()
	r.Status = "pending"
	if err := r.Save(sshdconf.Sys{Root: c.Root}); err != nil {
		t.Fatal(err)
	}
	_, code := c.check()
	if code != 1 {
		t.Fatalf("code %d", code)
	}
	c.want(t, "error", "setup did not finish; run remove")
	if b := c.block(t, "setup did not finish"); !strings.Contains(b, "labgrid-bouncer remove") {
		t.Errorf("fix: %q", b)
	}
}

func TestVerifyRecordUnreadable(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.put(install.RecordPath, "{", 0o600)
	c.check()
	c.want(t, "error", "setup record: ")
}

// 2. binary

func TestVerifyBinaryUnsafe(t *testing.T) {
	c := newInstalled(t, "--enforce")
	if err := os.Chmod(c.Root+"/usr/local/bin", 0o777); err != nil {
		t.Fatal(err)
	}
	_, code := c.check()
	if code != 1 {
		t.Fatalf("code %d", code)
	}
	c.want(t, "error", "binary: sshd will not run "+testBin, "/usr/local/bin is writable")
	if strings.Contains(c.console, "check as labgrid-bouncer: ") && strings.Contains(strings.Join(c.calls, "\n"), "setpriv") {
		t.Error("probe ran with an unusable binary")
	}
}

func TestVerifyBinaryOwner(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.owner[testBin] = 1000
	c.check()
	c.want(t, "error", "binary: sshd will not run "+testBin, "owned by uid 1000")
}

// 3. command user and socket group

func TestVerifyCommandUserMissing(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.editLines("/etc/passwd", func(s string) string { return strings.Replace(s, svcLine, "", 1) })
	c.check()
	c.want(t, "error", "command user: labgrid-bouncer does not exist")
	if b := c.block(t, "command user:"); !strings.Contains(b, "useradd --system --gid labgrid-bouncer") {
		t.Errorf("fix: %q", b)
	}
}

func TestVerifyCommandUserPrimaryGroup(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.editLines("/etc/passwd", func(s string) string {
		return strings.Replace(s, svcLine, "labgrid-bouncer:x:998:1000::/nonexistent:/usr/sbin/nologin\n", 1)
	})
	c.editLines("/etc/group", func(s string) string {
		return strings.Replace(s, svcGroup, "labgrid-bouncer:x:998:labgrid-bouncer\n", 1)
	})
	c.check()
	// A supplementary membership is not enough: the daemon compares
	// the caller's primary group.
	c.want(t, "error", "command user: the primary group of labgrid-bouncer is labgrid (1000), not labgrid-bouncer (998)")
	if b := c.block(t, "command user:"); !strings.Contains(b, "usermod -g labgrid-bouncer labgrid-bouncer") {
		t.Errorf("fix: %q", b)
	}
}

func TestVerifyForeignGroupMember(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.editLines("/etc/group", func(s string) string {
		return strings.Replace(s, svcGroup, "labgrid-bouncer:x:998:labgrid\n", 1)
	})
	c.check()
	c.want(t, "error", "socket group: labgrid is a member of labgrid-bouncer")
	if b := c.block(t, "socket group: labgrid"); !strings.Contains(b, "gpasswd -d labgrid labgrid-bouncer") {
		t.Errorf("fix: %q", b)
	}
}

func TestVerifyForeignPrimaryGroup(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.editLines("/etc/passwd", func(s string) string { return s + "carol:x:1001:998::/home/carol:/bin/sh\n" })
	c.check()
	c.want(t, "error", "socket group: carol has labgrid-bouncer as primary group")
}

func TestVerifySocketGroupUnset(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.setConfig(`socket_group = "labgrid-bouncer"`, "")
	c.check()
	c.want(t, "error", "command user: socket_group is not set")
}

// 4. daemon

// A daemon that cannot read its root caller's process refuses
// check-setup's own request: that is said, not "not reachable".
func TestCheckSetupDaemonCannotReadRootCaller(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.down = errors.New(daemon.NotCheck)
	_, code := c.check()
	if code != 1 {
		t.Fatalf("code %d", code)
	}
	c.want(t, "error", "daemon: refuses check-setup's own request as root: it could not identify check-setup's process")
	b := c.block(t, "daemon:")
	for _, w := range []string{"hidepid", "pid namespace", "every login the check asks about is refused"} {
		if !strings.Contains(b, w) {
			t.Errorf("block lacks %q:\n%s", w, b)
		}
	}
}

// In observe mode such a daemon refuses no login; it observes nothing.
func TestCheckSetupDaemonCannotReadRootCallerObserve(t *testing.T) {
	c := newInstalled(t)
	c.down = errors.New(daemon.NotCheck)
	if _, code := c.check(); code != 1 {
		t.Fatalf("code %d", code)
	}
	b := c.block(t, "daemon:")
	if strings.Contains(b, "refuse") && strings.Contains(b, "every login") {
		t.Errorf("observe block speaks of refused logins:\n%s", b)
	}
	if !strings.Contains(b, "logins still follow the previous rule") || !strings.Contains(b, "nothing is observed") {
		t.Errorf("block:\n%s", b)
	}
}

func TestCheckSetupDaemonDown(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.down = errors.New("dial unix /run/labgrid-bouncer/check.sock: connect: no such file or directory")
	before := c.tree()
	_, code := c.check()
	if code != 1 {
		t.Fatalf("code %d", code)
	}
	c.want(t, "error", "daemon: not reachable at /run/labgrid-bouncer/check.sock")
	b := c.block(t, "daemon:")
	if !strings.Contains(b, "refused") || !strings.Contains(b, "systemctl restart labgrid-bouncer.service") {
		t.Errorf("block %q", b)
	}
	// The probe still proves the binary and the configuration.
	c.want(t, "ok", "check as labgrid-bouncer:")
	if !strings.Contains(strings.Join(c.calls, "\n"), "check --probe --no-socket") {
		t.Errorf("calls %q", c.calls)
	}
	sameTree(t, before, c.tree())
}

func TestVerifyDaemonDownObserve(t *testing.T) {
	c := newInstalled(t)
	c.down = errors.New("connect: no such file or directory")
	c.check()
	c.want(t, "error", "daemon: not reachable")
	if b := c.block(t, "daemon:"); !strings.Contains(b, "previous rule") {
		t.Errorf("block %q", b)
	}
}

func TestVerifyDaemonModeMismatch(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.status.Mode = "observe"
	_, code := c.check()
	if code != 1 {
		t.Fatalf("code %d", code)
	}
	c.want(t, "error", "daemon: the daemon runs in observe, the configuration says enforce: restart it")
}

// A daemon left running across an upgrade speaks an older protocol:
// compatible is a warning, incompatible an error, both name the
// restart.
func TestVerifyDaemonProtocolVersion(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.status.Version = 0
	c.check()
	c.want(t, "warn", "daemon: the running daemon speaks protocol version 0, this program 1")
	if b := c.block(t, "daemon: the running daemon"); !strings.Contains(b, "systemctl restart labgrid-bouncer.service") {
		t.Errorf("block %q", b)
	}

	c = newInstalled(t, "--enforce")
	c.down = &daemon.VersionError{Client: daemon.ProtocolVersion, Daemon: 2}
	if _, code := c.check(); code != 1 {
		t.Fatalf("code %d", code)
	}
	c.want(t, "error", "daemon: the daemon speaks protocol version 2, this program 1: restart the daemon")
	if b := c.block(t, "daemon: the daemon speaks"); !strings.Contains(b, "systemctl restart") ||
		strings.Contains(b, "not reachable") {
		t.Errorf("block %q", b)
	}
}

func TestVerifyDaemonNoPicture(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.status.Complete = false
	c.status.LostFor = "3m0s"
	c.check()
	c.want(t, "warn", "daemon: no current picture of the coordinator (lost for 3m0s)")
}

func TestVerifyDaemonNoExporter(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.status.Exporters = []string{}
	c.check()
	c.want(t, "warn", "daemon: no exporter of this host (rack-01) is known")
}

func TestVerifyProbeFails(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.probeFail = "probe: configuration: open /etc/labgrid-bouncer/config.toml: permission denied"
	_, code := c.check()
	if code != 1 {
		t.Fatalf("code %d", code)
	}
	c.want(t, "error", "check as labgrid-bouncer: ", "permission denied")
	if b := c.block(t, "check as labgrid-bouncer"); !strings.Contains(b, "setpriv --reuid=998 --regid=998 --init-groups -- "+testBin) {
		t.Errorf("fix %q", b)
	}
}

// 5. sshd

func TestVerifyDropInRewritten(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.editLines(dropInPath, func(s string) string {
		return strings.Replace(s, "AuthorizedKeysCommand "+testBin, "AuthorizedKeysCommand /usr/bin/other", 1)
	})
	_, code := c.check()
	if code != 1 {
		t.Fatalf("code %d", code)
	}
	c.want(t, "error", "sshd: the bouncer's settings are not in force", "authorizedkeyscommand")
	if b := c.block(t, "sshd: the bouncer"); !strings.Contains(b, "AuthorizedKeysCommand "+testBin+" check keys %u %t %k %U") {
		t.Errorf("fix lacks the expected lines: %q", b)
	}
}

func TestVerifyFileBeforeDropIn(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.put(sshdconf.DropInDir+"/00-a.conf", "AuthorizedPrincipalsFile /etc/ssh/principals/%u\n", 0o644)
	c.check()
	c.want(t, "error", "sshd: the bouncer's settings are not in force", "authorizedprincipalsfile")
	if b := c.block(t, "sshd: the bouncer"); !strings.Contains(b, "/etc/ssh/sshd_config.d/00-a.conf line 1") {
		t.Errorf("culprit not named: %q", b)
	}
}

func TestVerifyMatchOverridePerUser(t *testing.T) {
	c := newInstalled(t, "--enforce")
	// Only sshd -T shows it: the block is in no file check-setup reads.
	c.match["labgrid"] = map[string]string{"authorizedkeyscommand": "/usr/bin/other %u"}
	c.check()
	c.want(t, "error", "sshd: the bouncer does not decide key logins for labgrid")
	c.want(t, "ok", "sshd: sshd asks the bouncer", "except labgrid")
}

func TestVerifyWithoutRecord(t *testing.T) {
	c := newInstalled(t, "--enforce")
	if err := install.DeleteRecord(sshdconf.Sys{Root: c.Root}); err != nil {
		t.Fatal(err)
	}
	out, code := c.check()
	if code != 0 {
		t.Fatalf("code %d\n%s", code, out)
	}
	c.noLevel(t, "error")
	c.noLevel(t, "warn")
	c.want(t, "ok", "binary: "+testBin)
	c.want(t, "ok", "sshd: ")
}

func TestVerifyWithoutRecordOtherConfig(t *testing.T) {
	c := newInstalled(t, "--enforce")
	install.DeleteRecord(sshdconf.Sys{Root: c.Root})
	c.put("/etc/lb/config.toml", c.read(config.DefaultPath), 0o644)
	c.setConfig(`mode = "enforce"`, `mode = "observe"`)
	b := sshdconf.Block{Binary: testBin, User: install.ServiceUser, Config: "/etc/lb/config.toml"}
	c.put(dropInPath, strings.Join(b.Lines(), "\n")+"\n", 0o644)
	c.check()
	// The configuration sshd's check reads, not the default path.
	c.want(t, "ok", "mode: enforce")
	c.want(t, "ok", "sshd: ")
	if !strings.Contains(strings.Join(c.calls, "\n"), "check --probe --config /etc/lb/config.toml") {
		t.Errorf("probe without --config: %q", c.calls)
	}
}

func TestVerifyWithoutRecordNoBouncer(t *testing.T) {
	c := newInstalled(t, "--enforce")
	install.DeleteRecord(sshdconf.Sys{Root: c.Root})
	os.Remove(c.Root + dropInPath)
	_, code := c.check()
	if code != 1 {
		t.Fatalf("code %d", code)
	}
	c.want(t, "error", "sshd: sshd does not run labgrid-bouncer")
}

func TestVerifyWithoutRecordUserMismatch(t *testing.T) {
	c := newInstalled(t, "--enforce")
	install.DeleteRecord(sshdconf.Sys{Root: c.Root})
	c.editLines(dropInPath, func(s string) string {
		return strings.Replace(s, "AuthorizedKeysCommandUser labgrid-bouncer", "AuthorizedKeysCommandUser nobody", 1)
	})
	c.check()
	c.want(t, "error", "sshd: the bouncer's settings are not in force", "authorizedkeyscommanduser")
}

// Match blocks read from the configuration text

func (c *csHost) appendSSHD(text string) {
	c.editLines("/etc/ssh/sshd_config", func(s string) string { return s + text })
}

func TestVerifyMatchUserGated(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.appendSSHD("Match User labgrid\n    AuthorizedKeysFile /etc/ssh/p/%u\n")
	c.match["labgrid"] = map[string]string{"authorizedkeysfile": "/etc/ssh/p/%u"}
	if _, code := c.check(); code != 0 {
		t.Fatalf("open finding failed the run: code %d", code)
	}
	_, code := c.check("--strict")
	if code != 1 {
		t.Fatalf("code %d", code)
	}
	c.want(t, "open", "account labgrid is decided by a Match block",
		"/etc/ssh/sshd_config line 3", "Match User labgrid", "authorizedkeysfile /etc/ssh/p/%u",
		"sshd -T -C user=labgrid")
	if n := strings.Count(c.console, "account labgrid is decided"); n != 1 {
		t.Errorf("%d findings for one block:\n%s", n, c.console)
	}
}

func TestVerifyMatchUserRootRescue(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.appendSSHD("Match User root\n  AuthorizedPrincipalsCommand none\n  AuthorizedKeysFile /root/.ssh/rescue_keys\n")
	c.match["root"] = map[string]string{"authorizedprincipalscommand": "none", "authorizedkeysfile": "/root/.ssh/rescue_keys"}
	out, code := c.check()
	if code != 0 {
		t.Fatalf("code %d\n%s", code, out)
	}
	c.want(t, "info", "account root is decided by a Match block", "Match User root",
		"authorizedkeysfile /root/.ssh/rescue_keys")
	if b := c.block(t, "account root"); !strings.Contains(b, "without holding a place") {
		t.Errorf("block %q", b)
	}
	if n := strings.Count(out, "account root is decided"); n != 1 {
		t.Errorf("%d findings for one block:\n%s", n, out)
	}
}

func TestVerifyMatchUserRootListed(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.setConfig(`accounts = ["labgrid"]`, `accounts = ["labgrid", "root"]`)
	c.appendSSHD("Match User root\n  AuthorizedKeysFile /root/.ssh/rescue_keys\n")
	c.match["root"] = map[string]string{"authorizedkeysfile": "/root/.ssh/rescue_keys"}
	c.check()
	c.want(t, "open", "account root is decided by a Match block")
}

func TestVerifyMatchAddress(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.appendSSHD("Match Address 10.0.0.0/8\n\tPasswordAuthentication yes\n")
	if _, code := c.check(); code != 0 {
		t.Fatalf("open finding failed the run: code %d", code)
	}
	_, code := c.check("--strict")
	if code != 1 {
		t.Fatalf("code %d", code)
	}
	c.want(t, "open", "the Match block at /etc/ssh/sshd_config line 3 (Match Address 10.0.0.0/8)",
		"PasswordAuthentication yes", "cannot be evaluated for every connection")
}

func TestVerifyMatchInIncludedFile(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.put(sshdconf.DropInDir+"/50-lab.conf", "Port 22\nMatch Group labgrid\n  AuthorizedKeysCommand /usr/bin/other %u\n  AuthorizedKeysCommandUser nobody\n", 0o644)
	c.match["labgrid"] = map[string]string{"authorizedkeyscommand": "/usr/bin/other %u", "authorizedkeyscommanduser": "nobody"}
	c.check()
	c.want(t, "error", "sshd: the bouncer does not decide key logins for labgrid",
		"/etc/ssh/sshd_config.d/50-lab.conf line 2", "Match Group labgrid")
}

// A block that only narrows what sshd accepts for the connections it
// matches cannot open a way in: info, still listed for review, and no
// fix that would drop the hardening.
func TestVerifyMatchNarrowing(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.appendSSHD("Match Address 192.0.2.0/24\n  PubkeyAuthentication no\n  PasswordAuthentication no\n")
	out, code := c.check("--strict")
	if code != 0 {
		t.Fatalf("--strict: code %d\n%s", code, out)
	}
	c.want(t, "info", "the Match block at /etc/ssh/sshd_config line 3 (Match Address 192.0.2.0/24)",
		"cannot be evaluated for every connection")
	if b := c.block(t, "the Match block at"); !strings.Contains(b, "only narrows") || strings.Contains(b, "fix:") {
		t.Errorf("means %q", b)
	}
	if !strings.Contains(out, "/etc/ssh/sshd_config line 4: PubkeyAuthentication no") {
		t.Errorf("not listed under not evaluated:\n%s", out)
	}
}

// A block that loosens one setting and narrows another is open.
func TestVerifyMatchNarrowingAndLoosening(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.appendSSHD("Match Address 192.0.2.0/24\n  PubkeyAuthentication no\n  PasswordAuthentication yes\n")
	if _, code := c.check("--strict"); code != 1 {
		t.Errorf("--strict: code %d", code)
	}
	c.want(t, "open", "the Match block at /etc/ssh/sshd_config line 3 (Match Address 192.0.2.0/24)")
}

func TestVerifyNarrowingOneLine(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.addPasswd("alice:x:1001:1001::/home/alice:/bin/sh\nbob:x:1002:1002::/home/bob:/bin/sh\n")
	c.prev["maxauthtries"] = "6"
	c.appendSSHD("Match User alice,bob,labgrid\n  MaxAuthTries 2\n")
	for _, n := range []string{"alice", "bob", "labgrid"} {
		c.match[n] = map[string]string{"maxauthtries": "2"}
	}
	c.check("--strict")
	if n := strings.Count(c.console, "decided by a Match block"); n != 1 {
		t.Errorf("%d lines:\n%s", n, c.console)
	}
	c.want(t, "info", "accounts labgrid, alice, bob are decided by a Match block")
}

func TestVerifyMatchNoKeyword(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.appendSSHD("Match User labgrid\n  X11Forwarding no\n")
	c.check()
	c.want(t, "ok", "Match blocks: none that depends on the connection sets a keyword that decides logins")
}

// 6. authorized_keys

const (
	edKey  = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA alice@laptop"
	caLine = `cert-authority,principals="alice" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB ca`
)

func TestVerifyAuthorizedKeysGated(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.put("/home/labgrid/.ssh/authorized_keys", "# admins\n\n"+edKey+"\n  "+edKey+"2\n", 0o600)
	if _, code := c.check(); code != 0 {
		t.Fatalf("open finding failed the run: code %d", code)
	}
	_, code := c.check("--strict")
	if code != 1 {
		t.Fatalf("code %d", code)
	}
	c.want(t, "open", "labgrid can log in with the keys in /home/labgrid/.ssh/authorized_keys (2 keys)")
}

func TestVerifyAuthorizedKeysRoot(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.put("/root/.ssh/authorized_keys", edKey+"\n", 0o600)
	out, code := c.check()
	if code != 0 {
		t.Fatalf("code %d\n%s", code, out)
	}
	c.want(t, "info", "root can log in with the keys in /root/.ssh/authorized_keys (1 key)")
}

// A gated account's key is a way past the bouncer; an administrator's
// key that must stay belongs in bypass_keys.
func TestVerifyAuthorizedKeysFixNamesBypassKeys(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.put("/home/labgrid/.ssh/authorized_keys", edKey+"\n", 0o600)
	c.check()
	if b := c.block(t, "labgrid can log in with the keys"); !strings.Contains(b, "bypass_keys in /etc/labgrid-bouncer/config.toml") ||
		!strings.Contains(b, "ssh-keygen -lf /home/labgrid/.ssh/authorized_keys") {
		t.Errorf("fix %q", b)
	}
}

// The key cloud images give root to say which account to use opens
// neither a shell nor a tunnel: info, not a way in.
func TestVerifyAuthorizedKeysMessageOnly(t *testing.T) {
	const cloud = `no-port-forwarding,no-agent-forwarding,no-X11-forwarding,command="echo 'Please login as the user \"admin\" rather than the user \"root\".';echo;sleep 10;exit 142" `
	c := newInstalled(t, "--enforce")
	c.put("/root/.ssh/authorized_keys", cloud+edKey+"\n", 0o600)
	c.check()
	c.want(t, "info", "root has 1 key in /root/.ssh/authorized_keys whose forced command only prints a message and ends")
	if strings.Contains(c.console, "root can log in with the keys") {
		t.Errorf("message key counted as a way in:\n%s", c.console)
	}
	// With forwarding allowed, or a command that runs anything else,
	// it is a key like any other.
	for _, line := range []string{
		strings.Replace(cloud, "no-port-forwarding,", "", 1) + edKey,
		`no-port-forwarding,command="echo hi; /bin/sh" ` + edKey,
		`no-port-forwarding,command="echo $(id)" ` + edKey,
	} {
		c.put("/root/.ssh/authorized_keys", line+"\n", 0o600)
		c.check()
		c.want(t, "info", "root can log in with the keys in /root/.ssh/authorized_keys (1 key)")
	}
}

func TestVerifyAuthorizedKeysNone(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.put("/home/labgrid/.ssh/authorized_keys", "# nothing\n\n   \n", 0o600)
	c.check()
	c.want(t, "ok", "authorized_keys: no account in /etc/passwd has an active line in .ssh/authorized_keys")
}

func TestVerifyAuthorizedKeysTokens(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.prev["authorizedkeysfile"] = "/etc/ssh/keys/%u %h/.ssh/k_%U"
	c.put("/etc/ssh/keys/labgrid", edKey+"\n", 0o644)
	c.put("/home/labgrid/.ssh/k_1000", edKey+"\n", 0o644)
	c.check()
	c.want(t, "open", "labgrid can log in with the keys in /etc/ssh/keys/labgrid (1 key)")
	c.want(t, "open", "labgrid can log in with the keys in /home/labgrid/.ssh/k_1000 (1 key)")
}

func TestVerifyCertAuthorityLine(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.put("/home/labgrid/.ssh/authorized_keys", caLine+"\n", 0o600)
	c.check()
	c.want(t, "open", "certificates signed by the CA in /home/labgrid/.ssh/authorized_keys line 1 log in as labgrid without the bouncer")
	if strings.Contains(c.console, "keys in /home/labgrid/.ssh/authorized_keys") {
		t.Errorf("CA line counted as a key:\n%s", c.console)
	}
}

func TestVerifyCertAuthorityOptionCase(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.put("/home/labgrid/.ssh/authorized_keys", `from="10.0.0.1",Cert-Authority ssh-ed25519 AAAA ca`+"\n", 0o600)
	c.check()
	c.want(t, "open", "certificates signed by the CA in /home/labgrid/.ssh/authorized_keys line 1")
}

// 7. passwords

func TestVerifyPasswordsOff(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.check()
	c.want(t, "ok", "password logins: off")
}

func TestVerifyPasswordsWithPassword(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.prev["passwordauthentication"] = "yes"
	c.put("/etc/shadow", "root:!:19000::::::\nlabgrid:$y$j9T$abc$def:19000::::::\n", 0o640)
	if _, code := c.check(); code != 0 {
		t.Fatalf("open finding failed the run: code %d", code)
	}
	_, code := c.check("--strict")
	if code != 1 {
		t.Fatalf("code %d", code)
	}
	c.want(t, "open", "password logins are not seen by the bouncer", "labgrid")
	if b := c.block(t, "password"); !strings.Contains(b, "PasswordAuthentication no") {
		t.Errorf("fix %q", b)
	}
}

func TestVerifyPasswordsNoPasswordSet(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.prev["kbdinteractiveauthentication"] = "yes"
	c.put("/etc/shadow", "root:*:19000::::::\nlabgrid:!:19000::::::\n", 0o640)
	out, code := c.check()
	if code != 0 {
		t.Fatalf("code %d\n%s", code, out)
	}
	c.want(t, "warn", "password logins are not seen by the bouncer", "none of these has a password")
}

func TestVerifyPasswordsKeyRequired(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.prev["passwordauthentication"] = "yes"
	c.prev["authenticationmethods"] = "publickey,password publickey,keyboard-interactive"
	c.put("/etc/shadow", "labgrid:$y$abc:19000::::::\n", 0o640)
	c.check()
	c.want(t, "ok", "password logins: a key is required as well")
}

// 8. unproxied resources

func TestVerifyUnproxied(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.status.Unproxied = []string{"rack-01/board-01/NetworkSerialPort"}
	_, code := c.check()
	if code != 1 {
		t.Fatalf("code %d", code)
	}
	c.want(t, "error", "rack-01/board-01/NetworkSerialPort can be reached without ssh (exporter not isolated)")
	if b := c.block(t, "rack-01"); !strings.Contains(b, "--isolated") {
		t.Errorf("fix %q", b)
	}
}

func TestVerifyAllProxied(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.check()
	c.want(t, "ok", "resources: labgrid clients reach every resource through ssh to this host")
	c.want(t, "info", "resources: their ports may still listen on the network", "firewall")
}

// 9. privileged accounts

func TestVerifyPrivilegedListed(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.setConfig(`accounts = ["labgrid"]`, `accounts = ["labgrid", "root", "daemon"]`)
	c.check()
	c.want(t, "warn", "privileged accounts in accounts: root, daemon")
}

func TestVerifyRootUnlisted(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.setConfig(`exempt_accounts = ["root"]`, "")
	c.check()
	c.want(t, "warn", "root is in neither accounts nor exempt_accounts: in enforce mode nobody logs in as root with a certificate")
}

func TestVerifyPrivilegedOK(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.check()
	c.want(t, "ok", "privileged accounts: none in accounts; root in exempt_accounts")
}

// 10. the previous rule

func TestVerifyObserveLoginName(t *testing.T) {
	c := newInstalled(t)
	c.check()
	c.want(t, "ok", "previous rule: answers with the login name (sshd's default rule)")
}

func newObservePrevious(t *testing.T) *csHost {
	h := newSetupHost(t)
	for k, v := range map[string]string{"passwordauthentication": "no", "kbdinteractiveauthentication": "no", "authenticationmethods": "any"} {
		h.prev[k] = v
	}
	h.previousFile("/etc/ssh/principals/%u")
	h.put("/etc/ssh/principals/labgrid", "alice\n", 0o644)
	if out, errb, code := h.setup(coord, "--accounts=labgrid"); code != 0 {
		t.Fatalf("setup: %d\n%s\n%s", code, out, errb)
	}
	c := &csHost{fakeSetup: h}
	c.addConfig(`exempt_accounts = ["root"]`)
	c.status = daemon.Status{Mode: "observe", Host: "rack-01", Complete: true, Exporters: []string{"rack-01"}}
	return c
}

func TestVerifyObservePreviousFile(t *testing.T) {
	c := newObservePrevious(t)
	out, code := c.check()
	if code != 0 {
		t.Fatalf("code %d\n%s", code, out)
	}
	c.want(t, "ok", "previous rule: answers with /etc/ssh/principals/%u")
}

func TestVerifyObservePreviousFileUnsafe(t *testing.T) {
	c := newObservePrevious(t)
	if err := os.Chmod(c.Root+"/etc/ssh/principals/labgrid", 0o664); err != nil {
		t.Fatal(err)
	}
	_, code := c.check()
	if code != 1 {
		t.Fatalf("code %d", code)
	}
	c.want(t, "error", "previous rule: previous principals file /etc/ssh/principals/labgrid")
}

func TestVerifyObservePreviousStrictModes(t *testing.T) {
	c := newObservePrevious(t)
	c.prev["strictmodes"] = "no"
	c.check()
	c.want(t, "error", "previous rule: sshd runs with StrictModes no")
}

func TestVerifyObserveOverPreviousCommand(t *testing.T) {
	c := newInstalled(t)
	r := c.record()
	r.Previous.PrincipalsCommand = "/usr/local/bin/principals %u"
	r.Save(sshdconf.Sys{Root: c.Root})
	_, code := c.check()
	if code != 1 {
		t.Fatalf("code %d", code)
	}
	c.want(t, "error", "previous rule: observe mode does not reproduce AuthorizedPrincipalsCommand /usr/local/bin/principals %u; logins differ from before the bouncer")
}

func TestVerifyObservePreviousFileDropped(t *testing.T) {
	c := newInstalled(t)
	r := c.record()
	r.Previous.PrincipalsFile = "/etc/ssh/principals/%u"
	r.Save(sshdconf.Sys{Root: c.Root})
	c.check()
	c.want(t, "error", "previous rule: observe mode does not reproduce AuthorizedPrincipalsFile /etc/ssh/principals/%u; logins differ from before the bouncer")
}

func TestVerifyObservePreviousFileAdded(t *testing.T) {
	c := newInstalled(t)
	c.addConfig(`previous_principals_file = "/etc/ssh/principals/%u"`)
	c.check()
	c.want(t, "error", "previous rule: observe mode answers with /etc/ssh/principals/%u, but sshd had no principals file")
}

func TestVerifyEnforceNoPreviousLine(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.check()
	if strings.Contains(c.console, "previous rule:") {
		t.Errorf("previous rule in enforce mode:\n%s", c.console)
	}
}

// 11. SELinux

func TestVerifySELinuxObserve(t *testing.T) {
	c := newInstalled(t)
	c.put("/sys/fs/selinux/enforce", "1", 0o644)
	c.check()
	c.want(t, "warn", "SELinux is enforcing: not supported; observations will probably be lost")
}

func TestVerifySELinuxEnforce(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.put("/sys/fs/selinux/enforce", "1", 0o644)
	_, code := c.check()
	if code != 1 {
		t.Fatalf("code %d", code)
	}
	c.want(t, "error", "SELinux is enforcing; labgrid-bouncer is not supported there and enforce mode would refuse every login it gates")
}

func TestVerifySELinuxOff(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.put("/sys/fs/selinux/enforce", "0", 0o644)
	c.check()
	c.want(t, "ok", "SELinux: not enforcing")
}

// A host with several problems changes nothing either.
func TestCheckSetupWritesNothing(t *testing.T) {
	c := newInstalled(t)
	c.put("/home/labgrid/.ssh/authorized_keys", edKey+"\n"+caLine+"\n", 0o600)
	c.appendSSHD("Match Address 10.0.0.0/8\n  PasswordAuthentication yes\n")
	c.status.Unproxied = []string{"rack-01/board-01/NetworkSerialPort"}
	c.put("/etc/shadow", "labgrid:$y$abc:19000::::::\n", 0o640)
	c.prev["passwordauthentication"] = "yes"
	install.DeleteRecord(sshdconf.Sys{Root: c.Root})
	before := c.tree()
	if _, code := c.check(); code != 1 {
		t.Fatalf("code %d\n%s", code, c.console)
	}
	sameTree(t, before, c.tree())
	for _, l := range c.calls {
		if !strings.HasPrefix(l, "/usr/sbin/sshd -T") && !strings.HasPrefix(l, c.Root+"/usr/bin/setpriv ") &&
			!strings.HasPrefix(l, "systemctl is-active ") && !strings.HasPrefix(l, "systemctl show") {
			t.Errorf("ran %q", l)
		}
	}
}

func TestVerifySocketGroupMissing(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.setConfig(`socket_group = "labgrid-bouncer"`, `socket_group = "lgcheck"`)
	c.check()
	c.want(t, "error", "command user: the socket group lgcheck does not exist")
}

func TestVerifyOtherCommandUser(t *testing.T) {
	c := newInstalled(t, "--enforce")
	install.DeleteRecord(sshdconf.Sys{Root: c.Root})
	c.editLines("/etc/passwd", func(s string) string { return s + "lgcheck:x:997:997::/nonexistent:/usr/sbin/nologin\n" })
	c.editLines("/etc/group", func(s string) string { return s + "lgcheck:x:997:\n" })
	c.setConfig(`socket_group = "labgrid-bouncer"`, `socket_group = "lgcheck"`)
	c.editLines(dropInPath, func(s string) string {
		return strings.ReplaceAll(s, "CommandUser labgrid-bouncer", "CommandUser lgcheck")
	})
	c.check()
	c.want(t, "ok", "command user: lgcheck, primary group lgcheck")
	c.want(t, "ok", "check as lgcheck: runs")
	if !strings.Contains(strings.Join(c.calls, "\n"), "setpriv --reuid=997 --regid=997 --init-groups -- "+testBin+" check --probe") {
		t.Errorf("probe did not run as lgcheck: %q", c.calls)
	}
}

// sshd runs the keys command as its own user: the probe runs as each.
func TestVerifyKeysCommandUserProbed(t *testing.T) {
	c := newInstalled(t, "--enforce")
	install.DeleteRecord(sshdconf.Sys{Root: c.Root})
	c.editLines("/etc/passwd", func(s string) string { return s + "lgkeys:x:996:998::/nonexistent:/usr/sbin/nologin\n" })
	c.editLines(dropInPath, func(s string) string {
		return strings.ReplaceAll(s, "AuthorizedKeysCommandUser labgrid-bouncer", "AuthorizedKeysCommandUser lgkeys")
	})
	c.check()
	c.want(t, "ok", "check as labgrid-bouncer: runs")
	c.want(t, "ok", "check as lgkeys: runs")
	if !strings.Contains(strings.Join(c.calls, "\n"), "setpriv --reuid=996 --regid=998 --init-groups -- ") {
		t.Errorf("probe did not run as lgkeys: %q", c.calls)
	}
}

// The fix for a missing socket_group names the command user's group.
func TestVerifySocketGroupFixNamesCommandUsersGroup(t *testing.T) {
	c := newInstalled(t, "--enforce")
	install.DeleteRecord(sshdconf.Sys{Root: c.Root})
	c.editLines("/etc/passwd", func(s string) string { return s + "lgcheck:x:997:997::/nonexistent:/usr/sbin/nologin\n" })
	c.editLines("/etc/group", func(s string) string { return s + "lgcheck:x:997:\n" })
	c.setConfig(`socket_group = "labgrid-bouncer"`, "")
	c.editLines(dropInPath, func(s string) string {
		return strings.ReplaceAll(s, "CommandUser labgrid-bouncer", "CommandUser lgcheck")
	})
	c.check()
	if b := c.block(t, "command user: socket_group is not set"); !strings.Contains(b, `socket_group = "lgcheck"`) {
		t.Errorf("fix %q", b)
	}
}

func TestVerifySSHDFails(t *testing.T) {
	c := newInstalled(t, "--enforce")
	os.Remove(c.Root + "/usr/sbin/sshd")
	_, code := c.check()
	if code != 1 {
		t.Fatalf("code %d", code)
	}
	c.want(t, "error", "sshd: sshd -T failed")
	if strings.Contains(c.console, "password logins") || strings.Contains(c.console, "authorized_keys:") {
		t.Errorf("findings from a view that was not read:\n%s", c.console)
	}
}

func TestVerifyMatchUnreadableInclude(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.appendSSHD("Include /etc/ssh/bad[.conf\n")
	c.check()
	c.want(t, "open", "/etc/ssh/sshd_config line 3: Include /etc/ssh/bad[.conf", "cannot be confirmed with sshd -T")
}

func TestVerifyMatchNoAccount(t *testing.T) {
	for _, crit := range []string{"User backup", "Group ldap-admins"} {
		c := newInstalled(t, "--enforce")
		c.appendSSHD("Match " + crit + "\n  AuthorizedKeysFile /etc/ssh/backup_keys\n")
		_, code := c.check("--strict")
		c.want(t, "open", "the Match block at /etc/ssh/sshd_config line 3 (Match "+crit+") sets AuthorizedKeysFile",
			"matches no local account")
		if b := c.block(t, "the Match block at"); !strings.Contains(b, "sss, LDAP") {
			t.Errorf("block %q", b)
		}
		if code != 1 {
			t.Errorf("%s: --strict code %d", crit, code)
		}
	}
	c := newInstalled(t, "--enforce")
	c.appendSSHD("Match User backup\n  PubkeyAuthentication no\n")
	c.check()
	if strings.Contains(c.console, "Match User backup") {
		t.Errorf("narrowing block reported:\n%s", c.console)
	}
}

func TestVerifyMatchNegatedUser(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.appendSSHD("Match User *,!labgrid\n  AuthorizedKeysFile /etc/ssh/other_keys\n")
	c.match["root"] = map[string]string{"authorizedkeysfile": "/etc/ssh/other_keys"}
	out, code := c.check()
	if code != 0 {
		t.Fatalf("code %d\n%s", code, out)
	}
	c.want(t, "info", "account root is decided by a Match block", "Match User *,!labgrid")
	if strings.Contains(out, "account labgrid is decided") {
		t.Errorf("negated account reported:\n%s", out)
	}
}

func TestVerifyPasswordsNoShadow(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.prev["passwordauthentication"] = "yes"
	c.check()
	c.want(t, "warn", "password logins are not seen by the bouncer; /etc/shadow could not be read")
}

func TestVerifyUnproxiedDaemonDown(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.down = errors.New("connect: no such file or directory")
	c.check()
	if strings.Contains(c.console, "resources:") {
		t.Errorf("resources reported without the daemon:\n%s", c.console)
	}
}

func TestCheckSetupStrict(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.put("/home/labgrid/.ssh/authorized_keys", edKey+"\n", 0o600)
	if _, code := c.check(); code != 0 {
		t.Fatalf("open finding without --strict: code %d\n%s", code, c.console)
	}
	if _, code := c.check("--strict"); code != 1 {
		t.Fatalf("--strict: code %d\n%s", code, c.console)
	}
}

func TestCheckSetupStrictIgnoresUngated(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.put("/root/.ssh/authorized_keys", edKey+"\n", 0o600)
	if _, code := c.check("--strict"); code != 0 {
		t.Fatalf("code %d\n%s", code, c.console)
	}
}

func TestCheckSetupSummary(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.put("/home/labgrid/.ssh/authorized_keys", edKey+"\n"+caLine+"\n", 0o600)
	c.check()
	last := strings.Join(strings.Fields(c.console[strings.Index(c.console, "\nsummary: ")+1:]), " ")
	if !strings.HasPrefix(last, "summary: ") || !strings.Contains(last, " 2 open") || !strings.Contains(last, " 0 error") ||
		!strings.Contains(last, "2 ways in that the bouncer does not see; run with --strict to fail on them") {
		t.Errorf("summary %q", last)
	}
	c = newInstalled(t, "--enforce")
	c.check()
	if last := c.console[strings.Index(c.console, "\nsummary: ")+1:]; strings.Contains(last, "--strict") {
		t.Errorf("summary %q", last)
	}
}

func TestCheckSetupLineWidth(t *testing.T) {
	c := newInstalled(t)
	c.put("/home/labgrid/.ssh/authorized_keys", edKey+"\n"+caLine+"\n", 0o600)
	c.appendSSHD("Match Address 10.0.0.0/8\n  PasswordAuthentication yes\n")
	c.status.Unproxied = []string{"rack-01/board-01/NetworkSerialPort"}
	c.status.Mode = "enforce"
	c.addPasswd("toor:x:0:0::/root:/bin/sh\n")
	c.check()
	if !strings.Contains(c.console, "--strict") {
		t.Fatalf("no summary hint:\n%s", c.console)
	}
	inFix := false
	for _, l := range strings.Split(c.console, "\n") {
		switch {
		case strings.HasPrefix(l, "      fix:   "):
			inFix = true
		case !strings.HasPrefix(l, "             "):
			inFix = false
		}
		if !inFix && utf8.RuneCountInString(l) > width {
			t.Errorf("%d columns: %q", utf8.RuneCountInString(l), l)
		}
	}
	// A command to copy is never broken.
	if !strings.Contains(c.console, "\n             make these settings the same for every connection, or check by hand which connections the block matches: sshd -T -C user=NAME,host=HOST,addr=ADDRESS,lport=PORT; then ") {
		t.Errorf("command broken:\n%s", c.console)
	}
}

// A binary under a long path keeps its fix commands whole.
func TestCheckSetupLongBinaryFix(t *testing.T) {
	c := newInstalled(t, "--enforce")
	long := "/opt/labgrid-bouncer/releases/0.1.0-rc1/linux-arm64/bin/labgrid-bouncer-ünïcödé"
	c.put(long, "binary", 0o777)
	install.DeleteRecord(sshdconf.Sys{Root: c.Root})
	c.editLines(dropInPath, func(s string) string { return strings.ReplaceAll(s, testBin, long) })
	c.check()
	found := false
	for _, l := range strings.Split(c.console, "\n") {
		if strings.HasSuffix(l, "chmod 0755 "+long) || strings.Contains(l, "chmod 0755 "+long+";") {
			found = true
		}
		if !utf8.ValidString(l) {
			t.Errorf("invalid UTF-8: %q", l)
		}
	}
	if !found {
		t.Errorf("no whole chmod line for %s:\n%s", long, c.console)
	}
}

// The text of a block can hide what sshd applies; the account's own
// sshd -T view cannot.
func TestVerifyMatchQuotedAndCommented(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.appendSSHD("Match User \"labgrid\"\n  PasswordAuthentication yes # temporary\n")
	c.match["labgrid"] = map[string]string{"passwordauthentication": "yes"}
	c.put("/etc/shadow", "labgrid:$y$abc:19000::::::\n", 0o640)
	c.check()
	c.want(t, "open", "password logins are not seen by the bouncer", "labgrid")
	c.want(t, "open", "account labgrid is decided by a Match block", "passwordauthentication yes",
		"/etc/ssh/sshd_config line 3 (Match User labgrid)")
	if strings.Contains(c.console, "only narrows") || strings.Contains(c.console, "password logins: off") {
		t.Errorf("text scan or global view used:\n%s", c.console)
	}
}

func TestVerifyMatchConnectionQuoted(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.appendSSHD("Match Address \"10.0.0.0/8\"\n  PasswordAuthentication=yes #x\n")
	c.check()
	c.want(t, "open", "the Match block at /etc/ssh/sshd_config line 3 (Match Address 10.0.0.0/8)",
		"PasswordAuthentication yes", "cannot be evaluated for every connection")
}

func TestVerifyMatchIncludeQuotedInsideMatch(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.put("/etc/ssh/extra d/a.conf", "PasswordAuthentication yes\nMatch LocalPort 2222\n  KbdInteractiveAuthentication yes\n", 0o644)
	c.appendSSHD("Match Address 192.0.2.1\n  Include \"extra d/*.conf\"\n  PubkeyAuthentication yes\n")
	c.check()
	// The included setting belongs to the including block; the
	// included file's own Match ends with that file.
	c.want(t, "open", "the Match block at /etc/ssh/sshd_config line 3 (Match Address 192.0.2.1)",
		"PasswordAuthentication yes")
	c.want(t, "open", "the Match block at /etc/ssh/extra d/a.conf line 2 (Match LocalPort 2222)",
		"KbdInteractiveAuthentication yes")
	if f := c.find(t, "the Match block at /etc/ssh/extra d/a.conf"); strings.Contains(f.text, "PubkeyAuthentication") {
		t.Errorf("Match extended past its file: %q", f.text)
	}
}

func TestVerifyNarrowingBlockHidesNothing(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.appendSSHD("Match User labgrid\n  PubkeyAuthentication yes\n")
	c.match["labgrid"] = map[string]string{"authorizedkeyscommand": "/usr/bin/other %u"}
	_, code := c.check()
	c.want(t, "error", "sshd: the bouncer does not decide key logins for labgrid", `authorizedkeyscommand is "/usr/bin/other %u"`)
	if code != 1 {
		t.Errorf("code %d", code)
	}
}

func TestVerifyPasswordsPerAccount(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.match["labgrid"] = map[string]string{"passwordauthentication": "yes"}
	c.put("/etc/shadow", "labgrid:$y$abc:19000::::::\n", 0o640)
	c.check()
	c.want(t, "open", "password logins are not seen by the bouncer: labgrid has a password")
}

func TestVerifyPasswordsPerAccountKeyRequired(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.prev["passwordauthentication"] = "yes"
	c.match["labgrid"] = map[string]string{"authenticationmethods": "publickey,password"}
	c.put("/etc/shadow", "labgrid:$y$abc:19000::::::\n", 0o640)
	c.check()
	if strings.Contains(c.console, "labgrid has a password") {
		t.Errorf("key required for labgrid:\n%s", c.console)
	}
}

func TestVerifyAuthorizedKeysPerAccount(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.match["labgrid"] = map[string]string{"authorizedkeysfile": "/etc/ssh/keys/%u"}
	c.put("/etc/ssh/keys/labgrid", edKey+"\n", 0o644)
	c.check()
	c.want(t, "open", "labgrid can log in with the keys in /etc/ssh/keys/labgrid (1 key)")
}

func TestVerifyAuthorizedKeysPubkeyOff(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.match["labgrid"] = map[string]string{"pubkeyauthentication": "no"}
	c.put("/home/labgrid/.ssh/authorized_keys", edKey+"\n", 0o600)
	c.check()
	if strings.Contains(c.console, "labgrid can log in with the keys") {
		t.Errorf("keys counted with PubkeyAuthentication no:\n%s", c.console)
	}
	c.want(t, "warn", "labgrid: PubkeyAuthentication is no", "holders can never log in")
}

func TestVerifyOtherMethods(t *testing.T) {
	for _, m := range []struct{ key, text string }{
		{"hostbasedauthentication", "hostbased logins are not seen by the bouncer"},
		{"gssapiauthentication", "GSSAPI logins are not seen by the bouncer"},
		{"kerberosauthentication", "Kerberos password logins are not seen by the bouncer"},
	} {
		t.Run(m.key, func(t *testing.T) {
			c := newInstalled(t, "--enforce")
			c.check()
			if strings.Contains(c.console, m.text) {
				t.Fatalf("reported while off:\n%s", c.console)
			}
			c.prev[m.key] = "yes"
			c.check()
			c.want(t, "open", m.text, "labgrid")
			c = newInstalled(t, "--enforce")
			c.match["labgrid"] = map[string]string{m.key: "yes"}
			c.check()
			c.want(t, "open", m.text, "labgrid")
		})
	}
}

func TestVerifyNoCA(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.match["labgrid"] = map[string]string{"trustedusercakeys": "none"}
	c.check()
	c.want(t, "warn", "certificates: sshd trusts no CA for labgrid")
}

func TestVerifyExporterNotInPicture(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.addConfig(`exporters = ["rack-01", "rack-09"]`)
	c.status.Exporters = []string{"rack-01", "rack-09"}
	c.status.Known = []string{"rack-01", "rack-02"}
	c.check()
	c.want(t, "warn", "daemon: configured exporters not in the coordinator's picture: rack-09")
	if b := c.block(t, "daemon: configured exporters"); !strings.Contains(b, "refused") {
		t.Errorf("block %q", b)
	}
}

func TestVerifyExporterAbsent(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.status.Exporters = []string{"rack-01"}
	c.status.Absent = []daemon.StatusExporter{{Name: "rack-01", For: "5s", CountsFor: "10s", Forgotten: true}}
	c.check()
	c.want(t, "warn", "daemon: exporter rack-01 of this host not connected for 5s")
	if b := c.block(t, "daemon: exporter rack-01"); !strings.Contains(b, "10s") {
		t.Errorf("block %q", b)
	}
	if strings.Contains(c.console, "running in enforce mode, picture complete") {
		t.Errorf("reported as fine:\n%s", c.console)
	}
}

// What a failing session table means depends on the mode: enforce
// refuses logins meanwhile, observe changes no access.
func TestVerifySessionTableNotWritten(t *testing.T) {
	for _, tc := range []struct {
		args               []string
		means, reason, not string
	}{
		{[]string{"--enforce"}, "logins are being refused until the table can be written",
			"do not restart the daemon until it writes the table again: a restart forgets the session scopes recorded since the failure, so what those sessions leave behind is not ended with them",
			"would never end them"},
		{nil, "a daemon restarted now would not know the sessions admitted since",
			"do not restart the daemon until it writes the table again: a restarted daemon would never end the sessions admitted since the failure",
			"refused"},
	} {
		c := newInstalled(t, tc.args...)
		c.status.Exporters = []string{"rack-01"}
		c.status.SessionTableNotWritten = true
		c.status.SessionTableNotWrittenSince = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
		_, code := c.check()
		c.want(t, "error", "daemon: session table not written since 2026-01-02T03:04:05Z")
		b := c.block(t, "daemon: session table")
		for _, w := range []string{tc.means, tc.reason, "sessions.json", "journalctl -u labgrid-bouncer"} {
			if !strings.Contains(b, w) {
				t.Errorf("%v: block lacks %q:\n%s", tc.args, w, b)
			}
		}
		if strings.Contains(b, tc.not) {
			t.Errorf("%v: block says %q:\n%s", tc.args, tc.not, b)
		}
		if strings.Contains(c.console, "picture complete") {
			t.Errorf("reported as fine:\n%s", c.console)
		}
		if code != 1 {
			t.Errorf("exit %d, want 1", code)
		}
	}
}

func TestVerifyListedExporterAbsentNotAlsoMissing(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.addConfig(`exporters = ["rack-01"]`)
	c.status.Exporters = []string{"rack-01"}
	c.status.Known = []string{}
	c.status.Absent = []daemon.StatusExporter{{Name: "rack-01", For: "5s", CountsFor: "10s"}}
	c.check()
	c.want(t, "warn", "daemon: exporter rack-01 of this host not connected for 5s")
	if strings.Contains(c.console, "configured exporters not in the coordinator's picture") {
		t.Errorf("an absent exporter is also reported as misnamed:\n%s", c.console)
	}
}

const filesNote = "sshd settings are read from its files as they are now; the running sshd uses what it loaded at its last reload"

func TestVerifySSHDFilesNote(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.check()
	c.want(t, "info", filesNote)
	if n := strings.Count(c.console, "as they are now"); n != 1 {
		t.Errorf("note printed %d times", n)
	}
}

// sshdRunning makes pid 4242 an sshd master whose pid file was
// written at the given time.
func (c *csHost) sshdRunning(written time.Time) {
	c.put("/run/sshd.pid", "4242\n", 0o644)
	c.put("/proc/4242/comm", "sshd\n", 0o644)
	c.put("/proc/4242/stat", "4242 (sshd) S 1 4242 4242 0 -1\n", 0o644)
	if err := os.Chtimes(c.Root+"/run/sshd.pid", written, written); err != nil {
		c.t.Fatal(err)
	}
}

func TestVerifySSHDFilesNewer(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.sshdRunning(time.Now().Add(-time.Hour))
	c.check()
	c.want(t, "warn", "sshd: files changed after sshd last loaded its configuration", dropInPath)
	if b := c.block(t, "sshd: files changed"); !strings.Contains(b, "systemctl reload ssh.service") {
		t.Errorf("fix %q", b)
	}
	c.sshdRunning(time.Now().Add(time.Hour))
	c.check()
	if strings.Contains(c.console, "files changed after") {
		t.Errorf("warned with a newer pid file:\n%s", c.console)
	}
}

func TestVerifyReloadCommand(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.prev["passwordauthentication"] = "yes"
	c.check()
	if b := c.block(t, "password logins"); !strings.Contains(b, "sshd -t && systemctl reload ssh.service") ||
		strings.Contains(b, "(or sshd)") {
		t.Errorf("service: %q", b)
	}
	c.active = map[string]bool{"ssh.socket": true}
	c.check()
	if b := c.block(t, "password logins"); !strings.Contains(b, "ssh.socket") || !strings.Contains(b, "next connection") {
		t.Errorf("socket: %q", b)
	}
	os.RemoveAll(c.Root + "/run/systemd")
	c.check()
	if b := c.block(t, "password logins"); !strings.Contains(b, "kill -HUP $(cat /run/sshd.pid)") {
		t.Errorf("no systemd: %q", b)
	}
}

// sshdProc adds an sshd process to the fake /proc: comm, parent and
// command line ("sshd: ..." is a title set by setproctitle).
func (c *csHost) sshdProc(pid, ppid int, comm string, argv ...string) {
	c.t.Helper()
	d := fmt.Sprintf("/proc/%d/", pid)
	c.put(d+"comm", comm+"\n", 0o644)
	c.put(d+"stat", fmt.Sprintf("%d (%s) S %d %d %d 0 -1\n", pid, comm, ppid, pid, pid), 0o644)
	c.put(d+"cmdline", strings.Join(argv, "\x00")+"\x00", 0o644)
}

func TestVerifySeveralSSHDMasters(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.sshdProc(100, 1, "sshd", "/usr/sbin/sshd", "-D")
	c.sshdProc(200, 1, "sshd", "sshd: /usr/sbin/sshd -D -p 2222 [listener] 0 of 10-100 startups")
	c.sshdProc(300, 100, "sshd", "sshd: alice [priv]")
	c.sshdProc(400, 100, "sshd-session", "sshd-session: alice [priv]")
	// Both read the drop-in with what check-setup examined; a port
	// changes nothing it judges.
	c.check()
	c.want(t, "info", "sshd: 2 sshd master processes run (pids 100, 200); each reads the bouncer's drop-in")

	// A second sshd with its own file, which does not include the
	// drop-in: logins on its port bypass the bouncer.
	c = newInstalled(t, "--enforce")
	c.put("/etc/ssh/sshd_config_alt", "Port 2222\n", 0o644)
	c.sshdProc(100, 1, "sshd", "/usr/sbin/sshd", "-D")
	c.sshdProc(200, 1, "sshd", "/usr/sbin/sshd", "-D", "-f", "/etc/ssh/sshd_config_alt")
	if _, code := c.check("--strict"); code != 1 {
		t.Errorf("--strict: code %d", code)
	}
	c.want(t, "open", "sshd: the sshd at pid 200 (port unknown, configuration /etc/ssh/sshd_config_alt) does not read the bouncer's drop-in")
	if b := c.block(t, "sshd: the sshd at pid 200"); strings.Contains(b, "kill") {
		t.Errorf("fix %q", b)
	}

	// One reads the drop-in with options check-setup did not apply.
	c = newInstalled(t, "--enforce")
	c.sshdProc(100, 1, "sshd", "/usr/sbin/sshd", "-D")
	c.sshdProc(200, 1, "sshd", "/usr/sbin/sshd", "-D", "-o", "PasswordAuthentication=yes")
	c.check()
	c.want(t, "open", "sshd: the sshd at pid 200 (port unknown, configuration /etc/ssh/sshd_config) reads the bouncer's drop-in, but with options check-setup did not examine: -o PasswordAuthentication=yes")
	c = newInstalled(t, "--enforce")
	c.sshdProc(100, 1, "sshd", "/usr/sbin/sshd", "-D")
	c.check()
	if strings.Contains(c.console, "master processes") {
		t.Errorf("one master reported:\n%s", c.console)
	}
}

// Before OpenSSH 9.8 a session's privileged process is called sshd,
// and after a restart of the master it is a child of pid 1.
func TestVerifySSHDMastersSkipSessions(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.sshdProc(100, 1, "sshd", "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups")
	c.sshdProc(200, 1, "sshd", "sshd: admin [priv]")
	c.sshdProc(201, 200, "sshd", "sshd: admin@pts/0")
	c.sshdProc(300, 1, "sshd", "sshd: alice [priv]")
	c.check()
	if strings.Contains(c.console, "master processes") {
		t.Errorf("sessions counted:\n%s", c.console)
	}
}

func TestVerifyFourArgumentForm(t *testing.T) {
	for _, withRecord := range []bool{true, false} {
		c := newInstalled(t, "--enforce")
		if !withRecord {
			install.DeleteRecord(sshdconf.Sys{Root: c.Root})
		}
		c.editLines(dropInPath, func(s string) string { return strings.ReplaceAll(s, " %k %U", " %k") })
		out, code := c.check()
		if code != 0 || strings.Contains(out, "not in force") {
			t.Fatalf("record %v: code %d\n%s", withRecord, code, out)
		}
		c.want(t, "warn", "sshd: the commands use the four-argument form without %U")
		b := c.block(t, "sshd: the commands use")
		for _, want := range []string{
			"AuthorizedPrincipalsCommand " + testBin + " check principals %u %t %k %U",
			"AuthorizedKeysCommand " + testBin + " check keys %u %t %k %U",
		} {
			if !strings.Contains(b, want) {
				t.Errorf("fix lacks %q: %q", want, b)
			}
		}
		c.want(t, "ok", "sshd: sshd asks the bouncer")
	}
}

func TestFixesDoNotLockOut(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.prev["passwordauthentication"] = "yes"
	c.prev["gssapiauthentication"] = "yes"
	c.put("/etc/shadow", "labgrid:$y$abc:19000::::::\n", 0o640)
	c.put("/home/labgrid/.ssh/authorized_keys", edKey+"\n", 0o600)
	c.put("/root/.ssh/authorized_keys", edKey+"\n", 0o600)
	c.check()
	const note = "first make sure you can log in with a key or an exempt certificate"
	for _, f := range []string{"password logins are not seen", "GSSAPI logins", "labgrid can log in with the keys"} {
		b := strings.Join(strings.Fields(c.block(t, f)), " ")
		fix := b[strings.Index(b, "fix: "):]
		if !strings.HasPrefix(fix, "fix: "+note) {
			t.Errorf("%s: fix does not start with the note: %q", f, fix)
		}
	}
	if b := c.block(t, "password logins are not seen"); strings.Index(b, "passwd -l") < strings.Index(b, note) {
		t.Errorf("passwd -l before the note: %q", b)
	}
	if b := strings.Join(strings.Fields(c.block(t, "root can log in with the keys")), " "); !strings.HasSuffix(b, "fix: nothing, if this is intended") {
		t.Errorf("root's keys: %q", b)
	}
}

func TestFixBinaryNeverChmodsSharedDirectory(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.put("/opt/tools/labgrid-bouncer", "binary", 0o755)
	os.Chmod(c.Root+"/opt/tools", 0o777)
	install.DeleteRecord(sshdconf.Sys{Root: c.Root})
	c.editLines(dropInPath, func(s string) string { return strings.ReplaceAll(s, testBin, "/opt/tools/labgrid-bouncer") })
	c.check()
	b := c.block(t, "binary: sshd will not run")
	if !strings.Contains(b, "install it as /usr/local/bin/labgrid-bouncer") || strings.Contains(b, "chmod go-w") {
		t.Errorf("fix %q", b)
	}
	c = newInstalled(t, "--enforce")
	os.Chmod(c.Root+testBin, 0o777)
	c.check()
	if b := c.block(t, "binary: sshd will not run"); !strings.Contains(b, "chmod 0755 "+testBin) {
		t.Errorf("file fix %q", b)
	}
}

func TestFixesNameSettings(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.setConfig(`accounts = ["labgrid"]`, `accounts = ["labgrid", "daemon"]`)
	c.setConfig(`exempt_accounts = ["root"]`, "")
	c.check()
	for _, f := range []string{"privileged accounts in accounts", "root is in neither"} {
		b := c.block(t, f)
		if !strings.Contains(b, "bypass_principals") || !strings.Contains(b, "bypass_keys") || !strings.Contains(b, "exempt_accounts") {
			t.Errorf("%s: %q", f, b)
		}
	}
}

func (c *csHost) addPasswd(lines string) {
	data, err := os.ReadFile(c.Root + "/etc/passwd")
	if err != nil {
		c.t.Fatal(err)
	}
	c.put("/etc/passwd", string(data)+lines, 0o644)
}

func TestVerifyUID0Alias(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.addPasswd("toor:x:0:0::/root:/bin/sh\n")
	_, code := c.check("--strict")
	c.want(t, "open", "account toor has user id 0, the same as root")
	// Not an account the bouncer gates, and possibly intended.
	if code != 0 {
		t.Errorf("--strict code %d", code)
	}
}

func TestVerifySystemAccounts(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.addPasswd("sync:x:4:65534::/bin:/bin/sync\ndaemon:x:1:1::/usr/sbin:/usr/sbin/nologin\n" +
		"backup:x:34:34::/var/backups:/usr/sbin/nologin\ngames:x:5:60::/usr/games:/bin/sh\n" +
		"halt:x:7:0::/sbin:/sbin/halt\n")
	c.put("/var/backups/.ssh/authorized_keys", edKey+"\n", 0o600)
	c.check()
	c.want(t, "info", "system accounts with a login shell: games (/bin/sh)")
	if strings.Contains(c.console, "/bin/sync)") || strings.Contains(c.console, "/sbin/halt)") {
		t.Errorf("one-shot command taken as a login shell:\n%s", c.console)
	}
	_, code := c.check("--strict")
	if code != 0 {
		t.Errorf("--strict code %d", code)
	}
	c.want(t, "open", "system account backup can log in with the keys in /var/backups/.ssh/authorized_keys (1 key)")
	if b := c.block(t, "system account backup"); !strings.Contains(b, "no shell, but port forwarding (ssh -N -L) works") {
		t.Errorf("block %q", b)
	}
	if strings.Contains(c.console, "daemon (") {
		t.Errorf("daemon reported:\n%s", c.console)
	}
	c.prev["denyusers"] = "backup"
	c.check()
	c.want(t, "info", "system account backup has keys in /var/backups/.ssh/authorized_keys", "DenyUsers")
}

func TestVerifyRemoveUnfinished(t *testing.T) {
	c := newInstalled(t, "--enforce")
	sys := sshdconf.Sys{Root: c.Root}
	rec, found, err := install.LoadRecord(sys)
	if err != nil || !found {
		t.Fatal(found, err)
	}
	rec.SetupStatus, rec.Status = rec.Status, "removing"
	if err := rec.Save(sys); err != nil {
		t.Fatal(err)
	}
	_, code := c.check()
	c.want(t, "error", "remove did not finish; run labgrid-bouncer remove again")
	if code != 1 {
		t.Errorf("code %d", code)
	}
}

func TestSetupPrintsCheckSetup(t *testing.T) {
	h := newSetupHost(t)
	h.prev["passwordauthentication"] = "yes"
	h.put("/etc/shadow", "labgrid:$y$abc:19000::::::\n", 0o640)
	h.status = &daemon.Status{Mode: "enforce", Host: "rack-01", Complete: true,
		Exporters: []string{"rack-01"}, Unproxied: []string{"rack-01/g/a"}}
	out, errb, code := h.setup(coord, "--accounts=labgrid", "--enforce")
	if code != 0 {
		t.Fatalf("code %d (findings must not change it)\n%s\n%s", code, out, errb)
	}
	set, check := strings.Index(out, "set up in enforce mode"), strings.Index(out, "\ncheck-setup:\n")
	if set < 0 || check < set {
		t.Fatalf("check-setup not after setup's output:\n%s", out)
	}
	for _, want := range []string{"open  password logins are not seen", "error rack-01/g/a can be reached without ssh", "summary: "} {
		if !strings.Contains(out[check:], want) {
			t.Errorf("lacks %q:\n%s", want, out[check:])
		}
	}

	// No report when setup did not set the host up now.
	_, _, _ = h.setup(coord, "--accounts=labgrid", "--enforce")
	h2 := newSetupHost(t)
	dry, _, _ := h2.setup(coord, "--dry-run")
	again, _, _ := h.setup(coord, "--accounts=labgrid", "--enforce")
	h3 := newSetupHost(t)
	h3.failSave = 2
	failed, failedErr, _ := h3.setup(coord)
	for name, s := range map[string]string{"dry run": dry, "already set up": again, "failed": failed + failedErr} {
		if strings.Contains(s, "summary: ") {
			t.Errorf("%s printed findings:\n%s", name, s)
		}
	}
}

func TestSetupWaitsForPicture(t *testing.T) {
	h := newSetupHost(t)
	n := 0
	h.statusHook = func(st daemon.Status) daemon.Status {
		n++
		st.Complete = n > 3
		return st
	}
	out, _, code := h.setup(coord, "--accounts=labgrid", "--enforce")
	if code != 0 || n < 4 || strings.Contains(out, "no current picture") {
		t.Fatalf("code %d, asked %d\n%s", code, n, out)
	}
}

func TestVerifyMatchQuotedKeywords(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.appendSSHD("\"Match\" Address 192.0.2.0/24\n  \"PasswordAuthentication\" yes\n")
	c.check()
	c.want(t, "open", "the Match block at /etc/ssh/sshd_config line 3 (Match Address 192.0.2.0/24)",
		"PasswordAuthentication yes")
}

// glob(3) without GLOB_PERIOD does not match a leading dot.
func TestVerifyIncludeSkipsDotfiles(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.put("/etc/ssh/extra/.hidden.conf", "Match Address 192.0.2.0/24\n  PasswordAuthentication yes\n", 0o644)
	c.put("/etc/ssh/extra/a.conf", "Match Address 198.51.100.0/24\n  KbdInteractiveAuthentication yes\n", 0o644)
	c.appendSSHD("Include /etc/ssh/extra/*\n")
	c.check()
	c.want(t, "open", "the Match block at /etc/ssh/extra/a.conf line 1")
	if strings.Contains(c.console, ".hidden.conf") {
		t.Errorf("dotfile included:\n%s", c.console)
	}
}

// A Match in a file included from inside another Match applies only
// where both match (servconf.c: the include runs with the enclosing
// block's state, SSHCFG_NEVERMATCH when it is inactive).
func TestVerifyMatchNestedThroughInclude(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.put("/etc/ssh/x.conf", "Match User labgrid\n  PasswordAuthentication yes\n", 0o644)
	c.appendSSHD("Match Address 192.0.2.0/24\n  Include x.conf\n")
	c.check()
	c.want(t, "open", "the Match block at /etc/ssh/x.conf line 1 (Match User labgrid), within "+
		"/etc/ssh/sshd_config line 3 (Match Address 192.0.2.0/24)", "PasswordAuthentication yes",
		"accounts it can match: labgrid", "cannot be evaluated for every connection", "Address")
}

func TestVerifyIncludeUnreadableContinues(t *testing.T) {
	c := newInstalled(t, "--enforce")
	if err := os.MkdirAll(c.Root+"/etc/ssh/extra/a.conf", 0o755); err != nil {
		t.Fatal(err)
	}
	c.put("/etc/ssh/extra/b.conf", "Match Address 192.0.2.0/24\n  PasswordAuthentication yes\n", 0o644)
	c.appendSSHD("Include /etc/ssh/extra/*.conf\n")
	c.check()
	c.want(t, "open", "/etc/ssh/extra/a.conf: cannot be read", "cannot be confirmed with sshd -T")
	c.want(t, "open", "the Match block at /etc/ssh/extra/b.conf line 1")
}

func TestVerifyMatchUnknownCriterion(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.appendSSHD("Match Planet mars\n  PasswordAuthentication yes\n")
	c.check()
	c.want(t, "open", "the Match block at /etc/ssh/sshd_config line 3 (Match Planet mars)", "cannot be evaluated for every connection")
	c = newInstalled(t, "--enforce")
	c.appendSSHD("Match Planet mars\n  Banner /etc/issue\n")
	c.check()
	c.want(t, "warn", "the Match block at /etc/ssh/sshd_config line 3 (Match Planet mars)", "criterion")
}

func TestVerifyBadQuotesLine(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.appendSSHD("Match Address 192.0.2.0/24\n  PasswordAuthentication \"yes\n")
	c.check()
	c.want(t, "open", "/etc/ssh/sshd_config line 4", "cannot be confirmed with sshd -T")
}

func TestVerifyViewsTwoConnections(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.check()
	for _, want := range []string{"user=labgrid,host=localhost,addr=127.0.0.1,lport=22",
		"user=labgrid,host=example.invalid,addr=192.0.2.1,lport=22"} {
		if !slices.Contains(c.viewSpecs, want) {
			t.Errorf("no view %q in %q", want, c.viewSpecs)
		}
	}
}

// A block for loopback must not stand for every connection.
func TestVerifyLoopbackBlock(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.prev["passwordauthentication"] = "yes"
	c.appendSSHD("Match Address 127.0.0.1\n  PasswordAuthentication no\n")
	c.conn = map[string]map[string]string{"127.0.0.1": {"passwordauthentication": "no"}}
	c.put("/etc/shadow", "labgrid:$y$abc:19000::::::\n", 0o640)
	c.check()
	c.want(t, "open", "password logins are not seen by the bouncer: labgrid has a password")
	if strings.Contains(c.console, "password logins: off") {
		t.Errorf("loopback view used:\n%s", c.console)
	}
}

func TestVerifyConnectionDifferenceUnexplained(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.conn = map[string]map[string]string{"192.0.2.1": {"kbdinteractiveauthentication": "yes"}}
	c.check("--strict")
	c.want(t, "open", "sshd applies other login settings to some connections than to others",
		"kbdinteractiveauthentication yes (from elsewhere: no)", "labgrid")
}

func TestVerifyConnectionBlockReportedOnce(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.appendSSHD("Match Address 192.0.2.0/24\n  KbdInteractiveAuthentication yes\n")
	c.conn = map[string]map[string]string{"192.0.2.1": {"kbdinteractiveauthentication": "yes"}}
	c.check()
	c.want(t, "open", "the Match block at /etc/ssh/sshd_config line 3 (Match Address 192.0.2.0/24)")
	if strings.Contains(c.console, "from elsewhere") || strings.Contains(c.console, "is decided by a Match block") {
		t.Errorf("block reported twice:\n%s", c.console)
	}
}

func TestVerifyOKLinesQualified(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.appendSSHD("Match Address 198.51.100.0/24\n  PasswordAuthentication yes\n")
	c.check()
	for _, f := range []string{"authorized_keys: no account", "other login methods:", "sshd: sshd asks the bouncer"} {
		if !strings.Contains(c.find(t, f).text, "for connections the Match blocks above do not match") {
			t.Errorf("%s not qualified:\n%s", f, c.console)
		}
	}
	c.want(t, "warn", "password logins are not seen by the bouncer; /etc/shadow could not be read")
	if b := c.block(t, "password logins are not seen"); !strings.Contains(b, "labgrid, root, labgrid-bouncer for connections the Match block at /etc/ssh/sshd_config line 3") {
		t.Errorf("means %q", b)
	}
	c = newInstalled(t, "--enforce")
	c.check()
	if strings.Contains(c.console, "do not match") {
		t.Errorf("qualified without a block:\n%s", c.console)
	}
}

// A block that only narrows leaves the ok lines true for every
// connection: they are not qualified.
func TestVerifyOKLinesNotQualifiedForNarrowing(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.appendSSHD("Match Address 198.51.100.0/24\n  PasswordAuthentication no\n  PubkeyAuthentication no\n")
	c.check()
	c.find(t, "the Match block at /etc/ssh/sshd_config line 3")
	if strings.Contains(c.console, "do not match") {
		t.Errorf("qualified for a narrowing block:\n%s", c.console)
	}
}

// Ways in to accounts the bouncer does not gate never fail --strict:
// the summary counts them apart from the gated ones.
func TestCheckSetupSummaryUngatedApart(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.editLines("/etc/passwd", func(s string) string { return s + "backup2:x:34:34::/var/backups2:/bin/sh\n" })
	c.put("/var/backups2/.ssh/authorized_keys", edKey+"\n", 0o600)
	c.put("/home/labgrid/.ssh/authorized_keys", edKey+"\n", 0o600)
	c.check()
	last := strings.Join(strings.Fields(c.console[strings.Index(c.console, "\nsummary: ")+1:]), " ")
	if !strings.Contains(last, "1 way in that the bouncer does not see; run with --strict to fail on them") ||
		!strings.Contains(last, "1 more to accounts it does not gate") {
		t.Errorf("summary %q\n%s", last, c.console)
	}
	c = newInstalled(t, "--enforce")
	c.editLines("/etc/passwd", func(s string) string { return s + "backup2:x:34:34::/var/backups2:/bin/sh\n" })
	c.put("/var/backups2/.ssh/authorized_keys", edKey+"\n", 0o600)
	c.check()
	last = strings.Join(strings.Fields(c.console[strings.Index(c.console, "\nsummary: ")+1:]), " ")
	if strings.Contains(last, "--strict") || !strings.Contains(last, "1 way in to accounts the bouncer does not gate") {
		t.Errorf("summary %q", last)
	}
}

// manyAccounts adds n ordinary accounts u0000.. to /etc/passwd; every
// tenth is in the group lab.
func (c *csHost) manyAccounts(n int) {
	var pw, members []string
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("u%04d", i)
		pw = append(pw, fmt.Sprintf("%s:x:%d:%d::/home/%s:/bin/bash", name, 2000+i, 2000+i, name))
		if i%10 == 0 {
			members = append(members, name)
		}
	}
	c.editLines("/etc/passwd", func(s string) string { return s + strings.Join(pw, "\n") + "\n" })
	c.editLines("/etc/group", func(s string) string { return s + "lab:x:1500:" + strings.Join(members, ",") + "\n" })
}

// The per-account sshd -T runs stop when their time is spent; the
// accounts left are named as open, and the end of the summary says so.
func TestVerifyViewBudget(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.manyAccounts(30)
	c.appendSSHD("Match User u0001,u0002,u0003\n  MaxAuthTries 2\n")
	c.viewBudget = time.Nanosecond
	out, code := c.check("--strict")
	if code != 1 {
		t.Errorf("--strict: code %d", code)
	}
	f := c.find(t, "sshd -T -C: ")
	if f.level != "open" || !strings.Contains(f.text, "accounts examined within 1ns; the other") {
		t.Errorf("%+v", f)
	}
	if !strings.Contains(out, "\nnot evaluated: ") || !strings.Contains(out, "accounts sshd was not asked about") {
		t.Errorf("summary tail:\n%s", out)
	}
	if !strings.Contains(c.find(t, "password logins: off").text, "for the accounts examined") {
		t.Errorf("ok line not qualified:\n%s", out)
	}
}

// A name sshd -C cannot take is not judged by the global view in
// silence: it is open, and the end of the summary names it.
func TestVerifyAccountNameNotAskable(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.addPasswd("a,b:x:1001:1001::/home/ab:/bin/sh\n")
	out, code := c.check("--strict")
	if code != 1 {
		t.Errorf("--strict: code %d", code)
	}
	c.want(t, "open", "sshd -T -C: account a,b cannot be asked about")
	if !strings.Contains(out, "not evaluated: 1 accounts sshd was not asked about") {
		t.Errorf("summary tail:\n%s", out)
	}
}

func (c *csHost) sshdTCalls() int {
	n := 0
	for _, l := range c.calls {
		if strings.HasPrefix(l, "/usr/sbin/sshd -T -C") {
			n++
		}
	}
	return n
}

// On a host with many accounts sshd is asked once per class of
// accounts no Match block tells apart, and what one member of a class
// shows is reported for all.
func TestVerifyManyAccountsByEquivalence(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.manyAccounts(300)
	c.put("/etc/nsswitch.conf", "passwd: files systemd\ngroup: files systemd\n", 0o644)
	c.appendSSHD("Match Group lab\n  PasswordAuthentication yes\nMatch User u0007\n  PasswordAuthentication yes\n")
	for i := 0; i < 300; i += 10 {
		c.match[fmt.Sprintf("u%04d", i)] = map[string]string{"passwordauthentication": "yes"}
	}
	c.match["u0007"] = map[string]string{"passwordauthentication": "yes"}
	c.check()
	if n := c.sshdTCalls(); n > 20 {
		t.Errorf("%d sshd -T -C runs", n)
	}
	c.find(t, "sshd -T -C: ")
	for _, u := range []string{"u0000", "u0290", "u0007"} {
		if !strings.Contains(c.console, u) {
			t.Errorf("%s not reported:\n%s", u, c.console)
		}
	}
	if strings.Contains(c.console, "u0001 ") || strings.Contains(c.console, "u0001,") {
		t.Errorf("u0001 reported:\n%s", c.console)
	}

	// Groups that may come from elsewhere: every account is asked.
	c = newInstalled(t, "--enforce")
	c.manyAccounts(300)
	c.put("/etc/nsswitch.conf", "group: files sss\n", 0o644)
	c.appendSSHD("Match Group lab\n  PasswordAuthentication yes\n")
	c.check()
	if n := c.sshdTCalls(); n < 600 {
		t.Errorf("%d sshd -T -C runs with groups from sss", n)
	}
}

func TestVerifyLocalPort(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.editLines("/etc/ssh/sshd_config", func(s string) string { return strings.Replace(s, "Port 22\n", "Port 2222\n", 1) })
	c.needLPort = true
	c.appendSSHD("Match LocalPort 2223\n  PasswordAuthentication yes\n")
	c.check()
	c.noLevel(t, "error")
	if !slices.Contains(c.viewSpecs, "user=labgrid,host=example.invalid,addr=192.0.2.1,lport=2222") {
		t.Errorf("specs %q\n%s", c.viewSpecs, c.console)
	}
	c.want(t, "open", "the Match block at /etc/ssh/sshd_config line 3 (Match LocalPort 2223)")
}

func TestVerifyViewsFail(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.viewsFail = errors.New("exit status 255: something sshd rejects")
	c.check()
	var errs []string
	for _, f := range c.findings() {
		if f.level == "error" {
			errs = append(errs, f.text)
		}
	}
	if len(errs) != 1 || !strings.HasPrefix(errs[0], "sshd: this host cannot be checked: sshd -T -C failed") {
		t.Errorf("errors %q\n%s", errs, c.console)
	}
	for _, f := range []string{"password logins", "authorized_keys", "other login methods", "Match blocks"} {
		if strings.Contains(c.console, f) {
			t.Errorf("%s reported without views:\n%s", f, c.console)
		}
	}
}

func TestVerifyCommandDiffersRemoteOnly(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.conn = map[string]map[string]string{"192.0.2.1": {"authorizedprincipalscommand": "none"}}
	_, code := c.check()
	c.want(t, "error", "sshd: the bouncer does not decide certificate logins for labgrid", "from elsewhere")
	if code != 1 {
		t.Errorf("code %d", code)
	}
}

func TestVerifyRootRescueStaysInfo(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.appendSSHD("Match User root\n  AuthorizedPrincipalsCommand none\n")
	c.match["root"] = map[string]string{"authorizedprincipalscommand": "none"}
	_, code := c.check()
	c.want(t, "info", "account root is decided by a Match block")
	if code != 0 {
		t.Errorf("code %d", code)
	}
}

func TestVerifyEveryAccount(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.addPasswd("alice:x:1001:1001::/home/alice:/usr/sbin/nologin\n")
	c.put("/home/alice/.ssh/authorized_keys", edKey+"\n", 0o600)
	_, code := c.check("--strict")
	c.want(t, "open", "alice can log in with the keys in /home/alice/.ssh/authorized_keys (1 key)")
	if b := c.block(t, "alice can log in"); !strings.Contains(b, "no shell, but port forwarding (ssh -N -L) works") {
		t.Errorf("block %q", b)
	}
	if code != 1 {
		t.Errorf("--strict code %d for a gated account", code)
	}
	c.match["alice"] = map[string]string{"allowtcpforwarding": "no"}
	c.check()
	if b := c.block(t, "alice can log in"); !strings.Contains(b, "sshd forbids port forwarding for it") {
		t.Errorf("block %q", b)
	}
	c.want(t, "ok", "sshd: sshd asks the bouncer through the principals and keys commands for every account in /etc/passwd")
}

func TestVerifyUngatedOpenDoesNotFailStrict(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.addPasswd("nobody:x:65534:65534::/var/empty-nobody:/usr/sbin/nologin\n")
	c.put("/var/empty-nobody/.ssh/authorized_keys", edKey+"\n", 0o600)
	_, code := c.check("--strict")
	c.want(t, "open", "nobody can log in with the keys in /var/empty-nobody/.ssh/authorized_keys")
	if b := strings.Join(strings.Fields(c.block(t, "nobody can log in")), " "); !strings.Contains(b, "fix: nothing, if this is intended") {
		t.Errorf("block %q", b)
	}
	if code != 0 {
		t.Errorf("--strict code %d", code)
	}
}

func TestVerifyPasswordsUngated(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.prev["passwordauthentication"] = "yes"
	c.put("/etc/shadow", "root:$y$abc:19000::::::\nlabgrid:!:19000::::::\n", 0o640)
	_, code := c.check("--strict")
	c.want(t, "open", "password logins are not seen by the bouncer for accounts it does not gate: root has a password")
	c.want(t, "warn", "password logins are not seen by the bouncer; they are on for labgrid")
	if code != 0 {
		t.Errorf("--strict code %d", code)
	}
	c.prev["passwordauthentication"] = "no"
	c.check()
	c.want(t, "ok", "password logins: off for every account in /etc/passwd")
}

func TestVerifyUID0AliasFix(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.addPasswd("toor:x:0:0::/root:/bin/sh\n")
	c.check()
	b := c.block(t, "account toor has user id 0")
	if !strings.Contains(b, "vipw") || strings.Contains(b, "userdel") {
		t.Errorf("block %q", b)
	}
}

func TestVerifySSHDMastersSkipInetd(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.sshdProc(100, 1, "sshd", "/usr/sbin/sshd", "-D")
	c.sshdProc(500, 1, "sshd", "/usr/sbin/sshd", "-i")
	c.check()
	if strings.Contains(c.console, "master processes") {
		t.Errorf("sshd -i counted:\n%s", c.console)
	}
}

func TestVerifyStaleWording(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.sshdRunning(time.Now().Add(-time.Hour))
	c.check()
	if b := c.block(t, "sshd: files changed"); !strings.Contains(b, "the findings below describe the files") {
		t.Errorf("block %q", b)
	}
}

func TestCheckSetupReportsCreatedPrivsepDir(t *testing.T) {
	c := newInstalled(t)
	c.needPrivsep()
	c.check()
	c.want(t, "info", "created /run/sshd (sshd's privilege separation directory; ssh.service normally makes it at start)")
	c.check()
	for _, f := range c.findings() {
		if strings.HasPrefix(f.text, "created ") {
			t.Errorf("reported again although the directory exists:\n%s", c.console)
		}
	}
}

// Every fix that restarts the daemon or reads its log names systemd
// only where systemd runs.
func TestCheckSetupDaemonFixesWithoutSystemd(t *testing.T) {
	for _, c := range []struct {
		name, finding, systemd string
		prep                   func(c *csHost)
	}{
		{"bad config", "configuration: ", "systemctl restart labgrid-bouncer.service",
			func(c *csHost) { c.addConfig("bogus_key = 1") }},
		{"observe mode", "mode: observe", "systemctl restart labgrid-bouncer.service",
			func(c *csHost) { c.setConfig(`mode = "enforce"`, `mode = "observe"`); c.status.Mode = "observe" }},
		{"socket group unset", "command user: socket_group is not set", "systemctl restart labgrid-bouncer.service",
			func(c *csHost) { c.setConfig(`socket_group = "labgrid-bouncer"`, "") }},
		{"socket group missing", "command user: the socket group lgcheck does not exist", "systemctl restart labgrid-bouncer.service",
			func(c *csHost) { c.setConfig(`socket_group = "labgrid-bouncer"`, `socket_group = "lgcheck"`) }},
		{"daemon down", "daemon: not reachable", "systemctl restart labgrid-bouncer.service",
			func(c *csHost) { c.down = errors.New("connect: no such file or directory") }},
		{"no picture", "daemon: no current picture", "journalctl -u labgrid-bouncer",
			func(c *csHost) { c.status.Complete = false }},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, sd := range []bool{true, false} {
				h := newInstalled(t, "--enforce")
				if !sd {
					if err := os.RemoveAll(h.Root + "/run/systemd"); err != nil {
						t.Fatal(err)
					}
				}
				c.prep(h)
				h.check()
				b := h.block(t, c.finding)
				nosd := `restart "labgrid-bouncer serve" the way it was started`
				if c.systemd == "journalctl -u labgrid-bouncer" {
					nosd = `the log of "labgrid-bouncer serve"`
				}
				switch {
				case sd && !strings.Contains(b, c.systemd):
					t.Errorf("systemd: fix lacks %q:\n%s", c.systemd, b)
				case !sd && (strings.Contains(b, "systemctl") || strings.Contains(b, "journalctl")):
					t.Errorf("no systemd: fix names systemd:\n%s", b)
				case !sd && !strings.Contains(b, nosd):
					t.Errorf("no systemd: fix lacks %q:\n%s", nosd, b)
				}
			}
		})
	}
}

// Only criteria evaluated here exactly make a block sure for an
// account: a wrong "sure" would drop a later block's way in.
func TestSureFor(t *testing.T) {
	a := account{name: "labgrid", uid: 1000, gid: 1000}
	v := &verifier{e: newInstalled(t, "--enforce").env()}
	long := strings.Repeat("x", 1023) + ",labgrid"
	for _, tc := range []struct {
		crit []string
		want bool
	}{
		{[]string{"User", "labgrid"}, true},
		{[]string{"User=lab*"}, true},
		{[]string{"all"}, true},
		{[]string{"User", "*,!labgrid"}, false},
		{[]string{"User", "root"}, false},
		{[]string{"Group", "labgrid"}, false},
		{[]string{"Version", "OpenSSH_*"}, false},
		{[]string{"User", "labgrid", "Address", "10.0.0.0/8"}, false},
		{[]string{"invalid-user"}, false},
		{[]string{"User", long}, false},
		{nil, false},
	} {
		if got := v.sureFor(sshdconf.ParseCriteria(tc.crit), a); got != tc.want {
			t.Errorf("sureFor(%q) = %v, want %v", tc.crit, got, tc.want)
		}
	}
	// With a directory service, the client may send another spelling
	// of the name: only All and a User list for every name are sure.
	c := ldapHost(t, false)
	v = &verifier{e: c.env()}
	dir := account{name: "alice", uid: 1001, gid: 1001, directory: true}
	for _, tc := range []struct {
		crit []string
		a    account
		want bool
	}{
		{[]string{"User", "labgrid"}, a, false},
		{[]string{"User", "lab*"}, a, false},
		{[]string{"User", "alice"}, dir, false},
		{[]string{"User", "*"}, a, true},
		{[]string{"User", "*"}, dir, true},
		{[]string{"User", "*,!root"}, a, false},
		{[]string{"all"}, dir, true},
	} {
		if got := v.sureFor(sshdconf.ParseCriteria(tc.crit), tc.a); got != tc.want {
			t.Errorf("directory host: sureFor(%q, %s) = %v, want %v", tc.crit, tc.a.name, got, tc.want)
		}
	}
}

// A block check-setup takes as applied to every login of an account
// cuts later values off only when sshd's view of the account agrees:
// here sshd's view keeps the global PermitRootLogin, so the Address
// block's yes is still a candidate.
func TestCutoffNeedsSSHDAgreement(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.put("/etc/shadow", "root:$y$j9T$salt$hash:19000::::::\n", 0o640)
	c.appendSSHD("PasswordAuthentication yes\nPermitRootLogin prohibit-password\n" +
		"Match User root\n  PermitRootLogin no\nMatch Address 10.0.0.0/8\n  PermitRootLogin yes\n")
	c.check()
	c.want(t, "open", "password logins are not seen by the bouncer for accounts it does not gate: root", "Match Address 10.0.0.0/8")
	// With sshd agreeing, root's password is refused on every connection.
	c.match["root"] = map[string]string{"permitrootlogin": "no"}
	c.check()
	if strings.Contains(c.console, "password logins are not seen by the bouncer for accounts it does not gate: root") {
		t.Errorf("root's password reported:\n%s", c.console)
	}
}

// Connection-dependent blocks that mean the same and have the same fix
// print it once: the later ones refer to the first.
func TestVerifyConnectionBlocksCompact(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.appendSSHD("Match Address 10.0.0.0/8\n  PasswordAuthentication yes\nMatch Address 172.16.0.0/12\n  PasswordAuthentication yes\n" +
		"Match Host *.example.org\n  PubkeyAuthentication no\n")
	c.check()
	first := c.find(t, "the Match block at /etc/ssh/sshd_config line 3 (Match Address 10.0.0.0/8)")
	second := c.find(t, "the Match block at /etc/ssh/sshd_config line 5 (Match Address 172.16.0.0/12)")
	if !strings.Contains(first.rest, "fix:") || first.level != "open" || second.level != "open" {
		t.Errorf("first %+v\nsecond %+v", first, second)
	}
	if second.rest != "means: as for the Match block at /etc/ssh/sshd_config line 3 (Match Address 10.0.0.0/8) above" {
		t.Errorf("second %q", second.rest)
	}
	// Another level, or another meaning, is printed in full.
	if third := c.find(t, "the Match block at /etc/ssh/sshd_config line 7"); strings.Contains(third.rest, "as for") {
		t.Errorf("third %q", third.rest)
	}
}

func TestWrapWidth(t *testing.T) {
	long := "/" + strings.Repeat("x", 150)
	wide := strings.Repeat("ä", 60)
	for _, s := range []string{
		"a fairly long sentence that goes on and on, well past the end of one line of eighty columns",
		"path " + long + " ends",
		"name " + wide + " " + wide + " and more words after the two long ones",
	} {
		lines := wrap(s, "open  ", "      ")
		var words []string
		for _, l := range lines {
			if !utf8.ValidString(l) {
				t.Errorf("invalid UTF-8: %q", l)
			}
			f := strings.Fields(strings.TrimPrefix(l, "open  "))
			// Only a word longer than a line may make it wider.
			if utf8.RuneCountInString(l) > width && len(f) != 1 {
				t.Errorf("%d columns: %q", utf8.RuneCountInString(l), l)
			}
			words = append(words, f...)
		}
		if strings.Join(words, " ") != s {
			t.Errorf("%q: text changed: %q", s, lines)
		}
	}
	// Characters are counted, not bytes: 70 two-byte letters fit.
	if got := wrap(strings.Repeat("ä", 70), "open  ", "      "); len(got) != 1 {
		t.Errorf("%q", got)
	}
}

// hostile is a name as an exporter or a certificate could carry it: a
// line break that would start a fake line, an escape sequence and a
// bidirectional override.
const hostile = "rack-01\nok    fake line\x1b[2J‮evil"

// noHostile fails when out carries a control or a fake line.
func noHostile(t *testing.T, out string) {
	t.Helper()
	if strings.ContainsAny(out, "\x1b‮") {
		t.Errorf("control passed:\n%q", out)
	}
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "ok    fake line") {
			t.Errorf("fake line printed:\n%s", out)
		}
	}
}

func TestVerifyNamesFromOutsideFiltered(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.status.Host = hostile
	c.status.Exporters = nil
	c.status.Mode = "enforce"
	out, _ := c.check()
	noHostile(t, out)
	if !strings.Contains(out, "rack-01?ok fake line?[2J?evil") {
		t.Errorf("host name not shown filtered:\n%s", out)
	}

	c = newInstalled(t, "--enforce")
	c.status.Absent = []daemon.StatusExporter{{Name: hostile, For: "5s", CountsFor: "10s"}}
	c.status.Unproxied = []string{hostile + "/board-01/NetworkSerialPort"}
	c.status.Exporters = []string{"rack-01", hostile}
	out, _ = c.check()
	noHostile(t, out)

	c = newInstalled(t, "--enforce")
	c.status.Exporters = []string{"rack-01", hostile}
	out, _ = c.check()
	noHostile(t, out)
}
