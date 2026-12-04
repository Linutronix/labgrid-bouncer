// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

//go:build integration

// Package integration runs labgrid-bouncer against an unmodified
// labgrid 26.0.1 coordinator, exporter and client, and setup and
// remove against the stock sshd of several distributions, in
// containers. It creates and removes containers, so it runs only
// inside a disposable virtual machine that sets LB_SANDBOX=1.
package integration

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	prefix  = "lb-it-"
	netName = prefix + "net"
	image   = prefix + "labgrid:26.0.1"
	coordC  = prefix + "coord"
	rackC   = prefix + "rack-01"
	laptopC = prefix + "laptop"

	coordAddr   = "coord:20408"
	bouncerBin  = "/usr/local/sbin/labgrid-bouncer"
	bouncerLog  = "/var/log/labgrid-bouncer.log"
	sshdLog     = "/var/log/sshd.log"
	syslogFile  = "/var/log/syslog"
	exporterLog = "/var/log/exporter.log"
	coordLog    = "/var/log/coordinator.log"
	coordHold   = "/tmp/coordinator-hold"
	exportHold  = "/tmp/exporter-hold"
	cfgPath     = "/etc/labgrid-bouncer/config.toml"
	usersPath   = "/etc/labgrid-bouncer/users"
	snapshotMsg = "coordinator snapshot complete"
)

var places = []string{"board-01", "board-02"}

// accountMode is how people map to unix accounts on rack-01.
type accountMode int

const (
	sharedAccount  accountMode = iota // everyone logs in as labgrid
	perUserAccount                    // alice, bob, carol log in as themselves
)

// bouncerConfig holds the settings the subtests vary; the rest of the
// config file is fixed.
type bouncerConfig struct {
	Accounts          []string
	HonourAllowed     bool
	RequirePrincipals []string
	CoordinatorGrace  string // "" is 15s
}

func tomlList(ss []string) string {
	q := make([]string, len(ss))
	for i, s := range ss {
		q[i] = strconv.Quote(s)
	}
	return "[" + strings.Join(q, ", ") + "]"
}

func (c bouncerConfig) toml() string {
	grace := c.CoordinatorGrace
	if grace == "" {
		grace = "15s"
	}
	return fmt.Sprintf(`coordinator = %q
host = "rack-01"
users = %q
bypass_principals = ["lab-admin"]
exempt_accounts = ["root"]
require_principals = %s
accounts = %s
honour_allowed = %t
release_grace = "0s"
coordinator_grace = %q
socket_group = "labgrid-bouncer"
`, coordAddr, usersPath, tomlList(c.RequirePrincipals), tomlList(c.Accounts), c.HonourAllowed, grace)
}

type rig struct {
	dir  string // shared with every container at /shared
	mode accountMode
}

// run executes name args with a timeout and returns stdout; a failure
// carries stderr in the error.
func run(timeout time.Duration, stdin, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	if ctx.Err() != nil {
		err = fmt.Errorf("timed out after %v", timeout)
	}
	if err != nil {
		return out.String(), fmt.Errorf("%s %s: %w: %s", name,
			strings.Join(args, " "), err, strings.TrimSpace(errb.String()))
	}
	return out.String(), nil
}

// runCode runs name args with a timeout and returns stdout, stderr and
// the exit status; -1 means it did not run or timed out.
func runCode(timeout time.Duration, name string, args ...string) (stdout, stderr string, code int) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	var ee *exec.ExitError
	switch {
	case ctx.Err() != nil:
		code = -1
		errb.WriteString(fmt.Sprintf("\n(timed out after %v)", timeout))
	case errors.As(err, &ee):
		code = ee.ExitCode()
	case err != nil:
		code = -1
		errb.WriteString("\n" + err.Error())
	}
	return out.String(), errb.String(), code
}

func docker(args ...string) (string, error) {
	return run(2*time.Minute, "", "docker", args...)
}

// on runs a command in container c as root.
func on(c string, args ...string) (string, error) {
	return docker(append([]string{"exec", c}, args...)...)
}

// must(t)(f()) fails the test when f returns an error.
func must(t *testing.T) func(string, error) string {
	return func(out string, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
}

// poll calls f until it reports true or d has passed.
func poll(d time.Duration, f func() bool) bool {
	end := time.Now().Add(d)
	for {
		if f() {
			return true
		}
		if time.Now().After(end) {
			return false
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// newRig builds the product and the image, starts the topology and
// returns once the daemon has a complete picture and both places
// exist. Everything it creates is removed when t ends.
func newRig(t *testing.T) *rig {
	needSandbox(t)
	r := &rig{dir: t.TempDir()}
	if err := os.Chmod(r.dir, 0o755); err != nil {
		t.Fatal(err)
	}
	buildBinary(t, r.dir)
	t0 := time.Now()
	must(t)(run(20*time.Minute, "", "docker", "build", "-q", "-t", image, "."))
	t.Logf("image ready in %v", time.Since(t0).Round(time.Second))

	removeAll := func() {
		_, _ = docker("rm", "-f", coordC, rackC, laptopC)
		_, _ = docker("network", "rm", netName)
	}
	removeAll()
	t.Cleanup(removeAll)
	t.Cleanup(func() {
		if t.Failed() {
			r.dumpLogs(t)
		}
	})

	for name, body := range map[string]string{
		"coord-loop.sh":   coordLoop,
		"rack-setup.sh":   rackSetup,
		"laptop-setup.sh": laptopSetup,
		"console.py":      consolePy,
		"holdconsole.py":  holdConsolePy,
		"lgssh.py":        lgsshPy,
		"fwdecho.py":      fwdEchoPy,
		"delplace.py":     delPlacePy,
	} {
		if err := os.WriteFile(filepath.Join(r.dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	must(t)(docker("network", "create", netName))
	for _, c := range []struct{ name, host string }{
		{coordC, "coord"}, {rackC, "rack-01"}, {laptopC, "laptop"},
	} {
		must(t)(docker("run", "-d", "--init", "--name", c.name,
			"--hostname", c.host, "--network", netName,
			"--network-alias", c.host, "-v", r.dir+":/shared",
			image, "sleep", "infinity"))
	}
	must(t)(docker("exec", "-d", coordC, "sh", "/shared/coord-loop.sh"))
	must(t)(run(5*time.Minute, "", "docker", "exec", rackC, "sh", "/shared/rack-setup.sh"))
	must(t)(run(5*time.Minute, "", "docker", "exec", laptopC, "sh", "/shared/laptop-setup.sh"))
	if v, err := on(rackC, "sh", "-c", "ssh -V 2>&1"); err == nil {
		t.Logf("rack-01: %s", strings.TrimSpace(v))
	} else {
		t.Logf("rack-01: %v", err)
	}

	r.writeConfig(t, r.defaultConfig())
	r.startDaemon(t)
	r.waitResources(t)
	r.ensurePlaces(t)
	out := must(t)(r.lg("admin", "admin", "-v", "resources"))
	if !strings.Contains(out, "'proxy': 'rack-01'") {
		t.Fatalf("exporter does not publish proxy rack-01:\n%s", out)
	}
	return r
}

func (r *rig) dumpLogs(t *testing.T) {
	for _, args := range [][]string{{"-p", "board-01", "show"}, {"-p", "board-02", "show"}, {"-v", "resources"}} {
		out, err := r.lg("admin", "admin", args...)
		t.Logf("==== labgrid-client %s (err %v)\n%s", strings.Join(args, " "), err, out)
	}
	if dir := os.Getenv("LB_IT_LOGDIR"); dir != "" {
		for _, l := range []struct{ c, file string }{
			{rackC, bouncerLog}, {rackC, sshdLog}, {rackC, syslogFile},
			{rackC, exporterLog}, {coordC, coordLog},
			{coordC, "/var/lib/coordinator/places.yaml"},
		} {
			dst := filepath.Join(dir, l.c+"-"+filepath.Base(l.file))
			if _, err := docker("cp", l.c+":"+l.file, dst); err != nil {
				t.Logf("keeping %s %s: %v", l.c, l.file, err)
			}
		}
	}
	for _, l := range []struct{ c, file string }{
		{rackC, bouncerLog}, {rackC, sshdLog}, {rackC, syslogFile},
		{rackC, exporterLog}, {coordC, coordLog},
	} {
		out, err := on(l.c, "tail", "-n", "300", l.file)
		if err != nil {
			t.Logf("==== %s %s: %v", l.c, l.file, err)
			continue
		}
		t.Logf("==== %s %s (last 300 lines)\n%s", l.c, l.file, out)
	}
}

func (r *rig) defaultConfig() bouncerConfig {
	c := bouncerConfig{HonourAllowed: true}
	if r.mode == sharedAccount {
		c.Accounts = []string{"labgrid"}
	}
	return c
}

func (r *rig) writeConfig(t *testing.T, c bouncerConfig) {
	t.Helper()
	must(t)(run(time.Minute, c.toml(), "docker", "exec", "-i", rackC,
		"sh", "-c", "cat >"+cfgPath+".new && mv "+cfgPath+".new "+cfgPath))
}

// applyConfig writes c and restarts the daemon so it takes effect on
// both sides (check reads the file at every login, serve at start).
func (r *rig) applyConfig(t *testing.T, c bouncerConfig) {
	t.Helper()
	r.writeConfig(t, c)
	r.stopDaemon(t)
	r.startDaemon(t)
}

// setMode switches every client's ssh configuration and the accounts
// setting between the shared and the per-user account layout.
func (r *rig) setMode(t *testing.T, m accountMode) {
	t.Helper()
	r.mode = m
	for _, u := range []string{"alice", "bob", "carol", "admin"} {
		cfg := "Host rack-01\n  BatchMode yes\n  ConnectTimeout 5\n  LogLevel ERROR\n"
		switch {
		case u == "admin":
			cfg += "  User root\n"
		case m == sharedAccount:
			cfg += "  User labgrid\n"
		}
		must(t)(run(time.Minute, cfg, "docker", "exec", "-i", "-u", u, laptopC,
			"sh", "-c", "cat >$HOME/.ssh/config"))
	}
	r.applyConfig(t, r.defaultConfig())
}

// account is the unix account user lands in on rack-01.
func (r *rig) account(user string) string {
	switch {
	case user == "admin":
		return "root"
	case r.mode == sharedAccount:
		return "labgrid"
	}
	return user
}

func lineCount(c, file string) int {
	out, err := on(c, "sh", "-c", "wc -l <"+file+" 2>/dev/null || echo 0")
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(strings.TrimSpace(out))
	return n
}

// waitLog waits until file in c has a line containing substr after
// line mark.
func waitLog(c, file string, mark int, substr string, d time.Duration) bool {
	return poll(d, func() bool {
		out, err := on(c, "tail", "-n", "+"+strconv.Itoa(mark+1), file)
		return err == nil && strings.Contains(out, substr)
	})
}

func running(c, pattern string) bool {
	_, err := on(c, "pgrep", "-f", pattern)
	return err == nil
}

// startDaemon starts serve and waits for its first complete snapshot.
func (r *rig) startDaemon(t *testing.T) {
	t.Helper()
	mark := lineCount(rackC, bouncerLog)
	must(t)(docker("exec", "-d", rackC, "sh", "-c",
		"exec "+bouncerBin+" serve >>"+bouncerLog+" 2>&1"))
	if !waitLog(rackC, bouncerLog, mark, snapshotMsg, 45*time.Second) {
		t.Fatal("daemon did not reach a complete snapshot")
	}
}

func (r *rig) stopDaemon(t *testing.T) {
	t.Helper()
	_, _ = on(rackC, "pkill", "-TERM", "-f", "labgrid-bouncer serve")
	if !poll(15*time.Second, func() bool { return !running(rackC, "labgrid-bouncer serve") }) {
		t.Fatal("daemon did not stop on SIGTERM")
	}
}

// killCoordinator stops the coordinator hard, keeps it down and
// returns the time of the kill. The stock coordinator saves its places
// only every 15 s, so it is killed once places.yaml has every place's
// match: a place created or matched just before would otherwise come
// back without it. Outages are timed from the kill, not from the call.
func (r *rig) killCoordinator(t *testing.T) time.Time {
	t.Helper()
	saved := func() bool {
		out, err := on(coordC, "cat", "/var/lib/coordinator/places.yaml")
		if err != nil {
			return false
		}
		for _, p := range places {
			if !strings.Contains(out, "exporter: rack-01\n    group: "+p+"\n") {
				return false
			}
		}
		return true
	}
	if !poll(20*time.Second, saved) {
		t.Fatal("the coordinator did not save both places with their matches within 20 s")
	}
	must(t)(on(coordC, "touch", coordHold))
	killed := time.Now()
	must(t)(on(coordC, "pkill", "-KILL", "-f", "labgrid-coordinator"))
	if !poll(10*time.Second, func() bool { return !running(coordC, "labgrid-coordinator") }) {
		t.Fatal("coordinator still running")
	}
	return killed
}

// startCoordinator lets the coordinator run again and waits until the
// daemon follows it and the exporter's resources and both places are
// back.
func (r *rig) startCoordinator(t *testing.T) {
	t.Helper()
	mark := lineCount(rackC, bouncerLog)
	must(t)(on(coordC, "rm", "-f", coordHold))
	if !waitLog(rackC, bouncerLog, mark, snapshotMsg, 60*time.Second) {
		t.Fatal("daemon did not follow the restarted coordinator")
	}
	r.waitResources(t)
	r.ensurePlaces(t)
}

// restartExporter replaces the exporter process, which gives the
// coordinator fresh, unacquired resources.
func (r *rig) restartExporter(t *testing.T) {
	t.Helper()
	mark := lineCount(rackC, exporterLog)
	_, _ = on(rackC, "pkill", "-f", "labgrid-exporter")
	if !waitLog(rackC, exporterLog, mark, "exporter hostname", 30*time.Second) {
		t.Fatal("exporter did not restart")
	}
	r.waitResources(t)
}

// exporterAway stops the exporter and keeps it down until exporterBack.
func (r *rig) exporterAway(t *testing.T) {
	t.Helper()
	must(t)(on(rackC, "touch", exportHold))
	_, _ = on(rackC, "pkill", "-f", "labgrid-exporter")
	if !poll(10*time.Second, func() bool { return !running(rackC, "labgrid-exporter") }) {
		t.Fatal("exporter still running")
	}
}

// exporterBack lets the exporter run again and waits for its resources.
func (r *rig) exporterBack(t *testing.T) {
	t.Helper()
	mark := lineCount(rackC, exporterLog)
	must(t)(on(rackC, "rm", "-f", exportHold))
	if !waitLog(rackC, exporterLog, mark, "exporter hostname", 30*time.Second) {
		t.Fatal("exporter did not start again")
	}
	r.waitResources(t)
}

// lg runs labgrid-client on the laptop as unix user with holder name
// laptop/<lgName>.
func (r *rig) lg(user, lgName string, args ...string) (string, error) {
	return r.as(user, lgName, append([]string{"labgrid-client"}, args...)...)
}

func (r *rig) asArgs(user, lgName string) []string {
	return []string{"exec", "-u", user, "-w", "/home/" + user,
		"-e", "HOME=/home/" + user,
		"-e", "LG_COORDINATOR=" + coordAddr,
		"-e", "LG_HOSTNAME=laptop",
		"-e", "LG_USERNAME=" + lgName,
		laptopC}
}

// as runs a command on the laptop as unix user with labgrid name
// laptop/<lgName>.
func (r *rig) as(user, lgName string, args ...string) (string, error) {
	return run(2*time.Minute, "", "docker", append(r.asArgs(user, lgName), args...)...)
}

func (r *rig) acquire(t *testing.T, user, place string) {
	t.Helper()
	must(t)(r.lg(user, user, "-p", place, "acquire"))
}

func (r *rig) release(t *testing.T, user, place string) {
	t.Helper()
	must(t)(r.lg(user, user, "-p", place, "release"))
}

// acquireRetry acquires after a coordinator or exporter restart, when
// the coordinator may still hold stale resource state for a while.
func (r *rig) acquireRetry(t *testing.T, user, place string) {
	t.Helper()
	var err error
	if !poll(60*time.Second, func() bool {
		_, err = r.lg(user, user, "-p", place, "acquire")
		return err == nil
	}) {
		t.Fatalf("acquire %s as %s: %v", place, user, err)
	}
	r.wantHeld(t, place)
}

// placeState returns a place's matches and acquired resources as the
// stock client shows them.
func (r *rig) placeState(t *testing.T, place string) (matches, acquired []string) {
	t.Helper()
	out := must(t)(r.lg("admin", "admin", "-p", place, "show"))
	var cur *[]string
	for _, l := range strings.Split(out, "\n") {
		switch strings.TrimSpace(l) {
		case "matches:":
			cur = &matches
			continue
		case "acquired resources:":
			cur = &acquired
			continue
		}
		if cur != nil && strings.HasPrefix(l, "    ") && !strings.HasPrefix(l, "     ") {
			*cur = append(*cur, strings.TrimSpace(l))
		} else {
			cur = nil
		}
	}
	return matches, acquired
}

// wantHeld fails t unless place holds a resource of rack-01: the stock
// coordinator acquires a place with whatever resources match at that
// moment, none included.
func (r *rig) wantHeld(t *testing.T, place string) {
	t.Helper()
	m, a := r.placeState(t, place)
	if !slices.ContainsFunc(a, func(s string) bool { return strings.HasPrefix(s, "rack-01/"+place+"/") }) {
		t.Fatalf("%s acquired without a resource of rack-01: matches %q, acquired resources %q", place, m, a)
	}
}

func (r *rig) waitResources(t *testing.T) {
	t.Helper()
	var out string
	if !poll(60*time.Second, func() bool {
		out, _ = r.lg("admin", "admin", "resources")
		return strings.Contains(out, "rack-01/board-01/") &&
			strings.Contains(out, "rack-01/board-02/")
	}) {
		t.Fatalf("exporter resources did not appear:\n%s", out)
	}
}

// ensurePlaces creates the places and their matches where missing. The
// stock coordinator saves its places every 15 s and loads them at
// start, so after a restart a place may be back without its match, and
// an acquire then succeeds with no resources at all.
func (r *rig) ensurePlaces(t *testing.T) {
	t.Helper()
	out := must(t)(r.lg("admin", "admin", "places"))
	have := map[string]bool{}
	for _, l := range strings.Fields(out) {
		have[l] = true
	}
	for _, p := range places {
		if !have[p] {
			must(t)(r.lg("admin", "admin", "-p", p, "create"))
		}
		pattern := "rack-01/" + p + "/*"
		if m, _ := r.placeState(t, p); !slices.Contains(m, pattern) {
			if have[p] {
				t.Logf("LOG place %s came back without its match %s (matches %q)", p, pattern, m)
			}
			must(t)(r.lg("admin", "admin", "-p", p, "add-match", pattern))
		}
	}
}

// reset kills the test users' client processes and their leftover
// remote commands, starts the coordinator or the daemon if either is
// down (it does not rewrite the config) and releases both places.
func (r *rig) reset(t *testing.T) {
	t.Helper()
	r.killSessions()
	if !running(coordC, "labgrid-coordinator") {
		r.startCoordinator(t)
	}
	if _, err := on(rackC, "test", "-e", exportHold); err == nil {
		r.exporterBack(t)
	}
	if !running(rackC, "labgrid-bouncer serve") {
		r.startDaemon(t)
	}
	for _, p := range places {
		_, _ = r.lg("admin", "admin", "-p", p, "release", "--kick")
	}
	out := must(t)(r.lg("admin", "admin", "who"))
	for _, p := range places {
		if strings.Contains(out, p) {
			t.Fatalf("place %s still held after reset:\n%s", p, out)
		}
	}
}

// killSessions ends every client process of the test users and every
// remote command left on rack-01.
func (r *rig) killSessions() {
	for _, u := range []string{"alice", "bob", "carol", "admin"} {
		_, _ = on(laptopC, "pkill", "-KILL", "-u", u)
	}
	_, _ = on(rackC, "pkill", "-KILL", "-f", "^sleep 6[0-9][0-9][0-9]$")
}

// loginResult is one ssh login attempt.
type loginResult struct {
	ok      bool   // the command ran in the expected account
	denied  bool   // ssh exited 255 with "Permission denied" on stderr
	account string // what id -un printed
	code    int    // ssh's exit status
	detail  string // stderr
	took    time.Duration
}

func (l loginResult) String() string {
	return fmt.Sprintf("ok=%t denied=%t account=%q exit=%d took=%v stderr=%q",
		l.ok, l.denied, l.account, l.code, l.took.Round(time.Millisecond), l.detail)
}

// sshOutcome classifies one ssh run: admitted only if it exited 0 having
// printed want, refused only if sshd said "Permission denied" (exit
// 255). Anything else (timeout, reset, refused connection, key exchange
// failure) is neither, and the assertions treat it as a failure.
func sshOutcome(stdout, stderr string, code int, want string, took time.Duration) loginResult {
	res := loginResult{account: strings.TrimSpace(stdout), code: code,
		detail: strings.TrimSpace(stderr), took: took}
	res.ok = code == 0 && res.account == want
	res.denied = code == 255 && strings.Contains(stderr, "Permission denied")
	return res
}

// login runs "ssh rack-01 id -un" as user, into account (empty: the
// account from the user's ssh configuration).
func (r *rig) login(user, account string, extra ...string) loginResult {
	want := account
	args := []string{"timeout", "20", "ssh", "-n"}
	if account != "" {
		args = append(args, "-l", account)
	} else {
		want = r.account(user)
	}
	args = append(args, extra...)
	args = append(args, "rack-01", "id", "-un")
	t0 := time.Now()
	out, errOut, code := runCode(2*time.Minute, "docker", append(r.asArgs(user, user), args...)...)
	return sshOutcome(out, errOut, code, want, time.Since(t0))
}

// wantAdmitted and wantRefused are the hard login assertions.
func (r *rig) wantAdmitted(t *testing.T, what, user, account string, extra ...string) {
	t.Helper()
	if res := r.login(user, account, extra...); !res.ok {
		t.Errorf("%s: want admitted, got %v", what, res)
	}
}

func (r *rig) wantRefused(t *testing.T, what, user, account string, extra ...string) {
	t.Helper()
	if res := r.login(user, account, extra...); !res.denied {
		t.Errorf("%s: want Permission denied, got %v", what, res)
	}
}

// console runs one stock RemotePlace + SerialDriver round trip.
func (r *rig) console(user, place string) (string, error) {
	return r.as(user, user, "timeout", "60", "python3", "/shared/console.py",
		place, "hello-"+place)
}

// rawForward asks for an ssh forward to a board's ser2net port.
func (r *rig) rawForward(user string) loginResult {
	t0 := time.Now()
	out, errOut, code := runCode(2*time.Minute, "docker", append(r.asArgs(user, user),
		"timeout", "20", "ssh", "-n", "-o", "ExitOnForwardFailure=yes",
		"-L", "14000:127.0.0.1:4000", "rack-01", "true")...)
	return sshOutcome(out, errOut, code, "", time.Since(t0))
}

// remoteAlive reports whether "sleep <n>" runs on rack-01.
func remoteAlive(n int) bool {
	return running(rackC, "^sleep "+strconv.Itoa(n)+"$")
}

// session is a long-lived client process on the laptop; it is alive
// until its docker exec returns.
type session struct {
	name string
	done chan struct{}
	end  time.Time
	err  error
	mu   sync.Mutex
	out  bytes.Buffer
}

func (s *session) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.out.Write(p)
}

func (s *session) output() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.TrimSpace(s.out.String())
}

func (s *session) alive() bool {
	select {
	case <-s.done:
		return false
	default:
		return true
	}
}

// endedBy waits until the session ends or deadline passes.
func (s *session) endedBy(deadline time.Time) bool {
	select {
	case <-s.done:
		return true
	case <-time.After(time.Until(deadline)):
		return false
	}
}

func (s *session) String() string {
	if s.alive() {
		return s.name + " (alive)"
	}
	return fmt.Sprintf("%s (ended: %v; %s)", s.name, s.err, s.output())
}

// start begins a session as user; it is killed when t ends.
func (r *rig) start(t *testing.T, user, name string, args ...string) *session {
	t.Helper()
	s := &session{name: name, done: make(chan struct{})}
	cmd := exec.Command("docker", append(r.asArgs(user, user), args...)...)
	cmd.Stdout, cmd.Stderr = s, s
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() {
		s.err = cmd.Wait()
		s.end = time.Now()
		close(s.done)
	}()
	t.Cleanup(func() {
		if s.alive() {
			_, _ = on(laptopC, "pkill", "-KILL", "-u", user)
			if !s.endedBy(time.Now().Add(10 * time.Second)) {
				_ = cmd.Process.Kill()
			}
		}
	})
	return s
}

// sshSession starts "ssh rack-01 sleep <n>" as user and waits until
// the remote command runs.
func (r *rig) sshSession(t *testing.T, user string, n int, extra ...string) *session {
	t.Helper()
	args := append([]string{"ssh", "-n"}, extra...)
	args = append(args, "rack-01", "sleep "+strconv.Itoa(n))
	s := r.start(t, user, fmt.Sprintf("%s ssh sleep %d", user, n), args...)
	if !poll(20*time.Second, func() bool { return !s.alive() || remoteAlive(n) }) || !s.alive() {
		t.Fatalf("session did not start: %v", s)
	}
	return s
}

// forwardSession starts "ssh -N -L port:127.0.0.1:7000" (the echo
// service on rack-01) and waits until traffic passes.
func (r *rig) forwardSession(t *testing.T, user string, port int) *session {
	t.Helper()
	s := r.start(t, user, user+" forward", "ssh", "-n", "-N",
		"-o", "ExitOnForwardFailure=yes",
		"-L", fmt.Sprintf("%d:127.0.0.1:7000", port), "rack-01")
	var out string
	if !poll(20*time.Second, func() bool {
		if !s.alive() {
			return true
		}
		out, _ = r.as(user, user, "python3", "/shared/fwdecho.py", strconv.Itoa(port))
		return strings.Contains(out, "echo-ok")
	}) || !s.alive() {
		t.Fatalf("forward did not carry traffic: %v %s", s, out)
	}
	return s
}

// consoleSession holds a stock labgrid console open with a round trip
// every 200 ms and waits for the first round trip.
func (r *rig) consoleSession(t *testing.T, user, place string) *session {
	t.Helper()
	stamp := "/tmp/holdconsole-" + user
	_, _ = on(laptopC, "rm", "-f", stamp)
	s := r.start(t, user, user+" console", "python3", "/shared/holdconsole.py",
		place, "hello-"+place, stamp)
	if !poll(60*time.Second, func() bool {
		if !s.alive() {
			return true
		}
		_, err := on(laptopC, "test", "-s", stamp)
		return err == nil
	}) || !s.alive() {
		t.Fatalf("console did not start: %v", s)
	}
	return s
}

// The scripts below run inside the containers.

// stampFn prefixes every line with the wall-clock time, so labgrid's
// logs can be lined up with the daemon's and the test's.
const stampFn = `stamp() { while IFS= read -r l; do printf '%s %s\n' "$(date +%H:%M:%S.%3N)" "$l"; done; }`

const coordLoop = `#!/bin/sh
# Runs the stock coordinator, restarting it unless the hold file exists.
` + stampFn + `
mkdir -p /var/lib/coordinator && cd /var/lib/coordinator
while :; do
  if [ -e ` + coordHold + ` ]; then sleep 0.1; continue; fi
  PYTHONUNBUFFERED=1 labgrid-coordinator --listen 0.0.0.0:20408 2>&1 | stamp >>` + coordLog + `
  sleep 0.2
done
`

const rackSetup = `#!/bin/sh
# rack-01: the test CA and identities, accounts, sshd with the two
# check commands, two simulated boards behind ser2net on loopback, an
# echo service on loopback and the stock exporter --isolated.
set -e
exec >/var/log/rack-setup.log 2>&1

K=/shared/keys
rm -rf "$K"; mkdir -p "$K"; cd "$K"
ssh-keygen -q -t ed25519 -N '' -C test-ca -f ca
cert() { ssh-keygen -q -t ed25519 -N '' -C "$1" -f "$1"; ssh-keygen -q -s ca -I "id-$1" -n "$2" -V -5m:+12h "$1.pub"; }
cert alice alice
cert bob bob
cert admin lab-admin
cert alice-dev alice,lab-dev
ssh-keygen -q -t ed25519 -N '' -C carol -f carol
chmod 644 "$K"/*

useradd -r -U -M -d /nonexistent -s /usr/sbin/nologin labgrid-bouncer
for u in labgrid alice bob carol; do useradd -m -s /bin/sh "$u"; usermod -p '*' "$u"; done
mkdir -p /etc/labgrid-bouncer /run/sshd
install -m 644 "$K/ca.pub" /etc/ssh/user_ca.pub
printf 'carol %s\n' "$(cut -d' ' -f1,2 "$K/carol.pub")" >` + usersPath + `
chmod 644 ` + usersPath + `
cp ` + usersPath + ` /shared/users.orig
install -m 755 -o root -g root /shared/labgrid-bouncer ` + bouncerBin + `

# A minimal syslog sink: every datagram to /dev/log is appended to a
# file, so the check's log lines can be inspected.
setsid socat -u UNIX-RECV:/dev/log,perm=0666 OPEN:` + syslogFile + `,creat,append </dev/null >/var/log/syslog-sink.log 2>&1 &
n=0; while [ ! -S /dev/log ] && [ $n -lt 100 ]; do sleep 0.1; n=$((n+1)); done
[ -S /dev/log ]

ssh-keygen -A
cat >/etc/ssh/sshd_config <<'C'
Port 22
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
UsePAM no
PermitRootLogin prohibit-password
AuthorizedKeysFile none
TrustedUserCAKeys /etc/ssh/user_ca.pub
AuthorizedPrincipalsCommand ` + bouncerBin + ` check principals %u %t %k %U
AuthorizedPrincipalsCommandUser labgrid-bouncer
AuthorizedKeysCommand ` + bouncerBin + ` check keys %u %t %k %U
AuthorizedKeysCommandUser labgrid-bouncer
AllowTcpForwarding yes
Subsystem sftp /usr/lib/openssh/sftp-server
PerSourcePenalties no
MaxStartups 100
LogLevel VERBOSE
PidFile /run/sshd.pid
C
/usr/sbin/sshd -t
/usr/sbin/sshd -E ` + sshdLog + `
cp /etc/ssh/ssh_host_ed25519_key.pub /shared/hostkey.pub

for b in 1 2; do
  MARK=hello-board-0$b setsid socat PTY,link=/tmp/ttyB$b,raw,echo=0 EXEC:"/bin/sh -i",pty,setsid,ctty,stderr </dev/null >/var/log/socat-$b.log 2>&1 &
  n=0; while [ ! -e /tmp/ttyB$b ] && [ $n -lt 100 ]; do sleep 0.1; n=$((n+1)); done
  cat >/etc/ser2net-$b.yaml <<Y
connection: &con$b
  accepter: telnet(rfc2217),tcp,127.0.0.1,400$((b - 1))
  connector: serialdev,/tmp/ttyB$b,115200n81,local
  options:
    kickolduser: true
Y
  setsid ser2net -n -d -c /etc/ser2net-$b.yaml </dev/null >/var/log/ser2net-$b.log 2>&1 &
done
setsid socat TCP-LISTEN:7000,bind=127.0.0.1,fork,reuseaddr EXEC:cat </dev/null >/dev/null 2>&1 &

mkdir -p /etc/labgrid
cat >/etc/labgrid/exporter.yaml <<'Y'
board-01:
  NetworkSerialPort:
    host: 127.0.0.1
    port: 4000
    speed: 115200
board-02:
  NetworkSerialPort:
    host: 127.0.0.1
    port: 4001
    speed: 115200
Y
cat >/usr/local/sbin/exporter-loop <<'L'
#!/bin/sh
` + stampFn + `
while :; do
  while [ -e ` + exportHold + ` ]; do sleep 0.2; done
  PYTHONUNBUFFERED=1 labgrid-exporter --isolated -c ` + coordAddr + ` /etc/labgrid/exporter.yaml 2>&1 | stamp
  sleep 1
done
L
chmod 755 /usr/local/sbin/exporter-loop
setsid /usr/local/sbin/exporter-loop </dev/null >>` + exporterLog + ` 2>&1 &
echo SETUP-DONE
`

const laptopSetup = `#!/bin/sh
# laptop: one unix user per person, each with their own key, and alice
# with a second certificate that carries lab-dev.
set -e
exec >/var/log/laptop-setup.log 2>&1
K=/shared/keys
hk="rack-01 $(cut -d' ' -f1,2 /shared/hostkey.pub)"
for u in alice bob carol admin; do
  useradd -m -s /bin/sh "$u"
  d=/home/$u/.ssh
  install -d -m 700 -o "$u" -g "$u" "$d"
  install -m 600 -o "$u" -g "$u" "$K/$u" "$d/id_ed25519"
  install -m 644 -o "$u" -g "$u" "$K/$u.pub" "$d/id_ed25519.pub"
  if [ -f "$K/$u-cert.pub" ]; then
    install -m 644 -o "$u" -g "$u" "$K/$u-cert.pub" "$d/id_ed25519-cert.pub"
  fi
  echo "$hk" >"$d/known_hosts"; chown "$u:$u" "$d/known_hosts"
done
install -d -m 700 -o alice -g alice /home/alice/.ssh/dev
install -m 600 -o alice -g alice "$K/alice-dev" /home/alice/.ssh/dev/id
install -m 644 -o alice -g alice "$K/alice-dev-cert.pub" /home/alice/.ssh/dev/id-cert.pub
echo SETUP-DONE
`

const consolePy = `# One stock labgrid console round trip: RemotePlace + SerialDriver.
# argv: place, expected marker.
import re, sys, tempfile, time
from labgrid import Environment
from labgrid.protocol import ConsoleProtocol

place, marker = sys.argv[1], sys.argv[2]
env = tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False)
env.write("targets:\n  main:\n    resources:\n      RemotePlace:\n        name: %s\n"
          "    drivers:\n      SerialDriver: {}\n" % place)
env.close()
t0 = time.time()
target = Environment(env.name).get_target("main")
console = target.get_driver(ConsoleProtocol, activate=False)
target.activate(console)
console.write(b'echo "[$MARK]"\n')
console.expect(r"\n\[" + re.escape(marker) + r"\]", timeout=5)
print("got %s in %.0f ms" % (marker, (time.time() - t0) * 1000))
target.deactivate(console)
`

const holdConsolePy = `# Holds a stock labgrid console open with a round trip every 200 ms
# and exits non-zero on the first failure. argv: place, marker, stamp
# file that receives the round-trip count.
import re, sys, tempfile, time
from labgrid import Environment
from labgrid.protocol import ConsoleProtocol

place, marker, stamp = sys.argv[1], sys.argv[2], sys.argv[3]
env = tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False)
env.write("targets:\n  main:\n    resources:\n      RemotePlace:\n        name: %s\n"
          "    drivers:\n      SerialDriver: {}\n" % place)
env.close()
target = Environment(env.name).get_target("main")
console = target.get_driver(ConsoleProtocol, activate=False)
target.activate(console)
n = 0
try:
    while True:
        console.write(b'echo "[$MARK]"\n')
        console.expect(r"\n\[" + re.escape(marker) + r"\]", timeout=3)
        n += 1
        with open(stamp, "w") as f:
            f.write(str(n))
        time.sleep(0.2)
except Exception as e:
    print("console ended after %d round trips: %r" % (n, e))
    sys.exit(1)
`

const lgsshPy = `# What labgrid's own SSHConnection does to the exporter host: command,
# put_file (rsync), get_file (scp), local forward. One "op: ok|fail"
# line each; exit 0 only if all worked.
import os, socket, sys
from labgrid.util.ssh import sshmanager

host = "rack-01"
tag = os.environ.get("LG_USERNAME", "x")
res = {}
def op(name, fn):
    try:
        res[name] = (True, fn())
    except Exception as e:
        res[name] = (False, repr(e)[:200])

def cmd():
    return sshmanager.get(host).run_check("id -un")
def put():
    with open("/tmp/lgput-%s.txt" % tag, "w") as f:
        f.write("payload-%s\n" % tag)
    sshmanager.put_file(host, "/tmp/lgput-%s.txt" % tag, "lgput-%s.txt" % tag)
    return "put"
def get():
    sshmanager.get_file(host, "lgput-%s.txt" % tag, "/tmp/lgget-%s.txt" % tag)
    with open("/tmp/lgget-%s.txt" % tag) as f:
        data = f.read().strip()
    if data != "payload-%s" % tag:
        raise ValueError("got %r" % data)
    return data
def fwd():
    port = sshmanager.request_forward(host, "127.0.0.1", 7000)
    s = socket.create_connection(("127.0.0.1", port), timeout=3)
    s.settimeout(3)
    s.sendall(b"through-forward\n")
    data = s.recv(100).decode().strip()
    if data != "through-forward":
        raise ValueError("got %r" % data)
    return data

op("command", cmd)
op("put_file_rsync", put)
op("get_file_scp", get)
op("forward", fwd)
for k, (ok, d) in res.items():
    print("%s: %s %s" % (k, "ok" if ok else "fail", d))
try:
    sshmanager.close_all()
except Exception:
    pass
sys.exit(0 if all(ok for ok, _ in res.values()) else 1)
`

const fwdEchoPy = `# One line through a local forward to the echo service; prints echo-ok.
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=3)
s.settimeout(3)
s.sendall(b"ping\n")
if s.recv(100).strip() == b"ping":
    print("echo-ok")
`

const delPlacePy = `# Deletes a place with the coordinator's own DeletePlace call, through
# labgrid's generated stub. The stock client refuses to delete a held
# place; the coordinator does not. argv: coordinator, place.
import sys
import grpc
from labgrid.remote.generated import labgrid_coordinator_pb2 as pb
from labgrid.remote.generated import labgrid_coordinator_pb2_grpc as pbg

stub = pbg.CoordinatorStub(grpc.insecure_channel(sys.argv[1]))
stub.DeletePlace(pb.DeletePlaceRequest(name=sys.argv[2]), timeout=10)
print("deleted", sys.argv[2])
`
