// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/Linutronix/labgrid-bouncer/internal/config"
	"github.com/Linutronix/labgrid-bouncer/internal/daemon"
	"github.com/Linutronix/labgrid-bouncer/internal/picture"
	"github.com/Linutronix/labgrid-bouncer/internal/sessions"
)

func testCfg(t *testing.T) config.Config {
	t.Helper()
	d := t.TempDir()
	return config.Config{
		Coordinator: "127.0.0.1:1",
		Host:        "rack-01",
		StateDir:    filepath.Join(d, "state"),
		Socket:      filepath.Join(d, "run", "check.sock"),
	}
}

type running struct {
	cancel context.CancelFunc
	done   chan error
}

func start(t *testing.T, cfg config.Config) *running {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	r := &running{cancel: cancel, done: make(chan error, 1)}
	go func() { r.done <- serve(ctx, cfg, testLogger()); close(r.done) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-r.done:
		case <-time.After(2 * time.Second):
		}
	})
	return r
}

func (r *running) stop(t *testing.T) error {
	t.Helper()
	r.cancel()
	select {
	case err := <-r.done:
		return err
	case <-time.After(2 * time.Second):
		t.Fatal("serve did not stop within 2s")
		return nil
	}
}

func waitSocket(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if c, err := net.Dial("unix", path); err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("socket %s never became connectable", path)
}

// askNaming sends a request naming pid and returns the reply.
func askNaming(path string, pid int) (daemon.Reply, error) {
	var rep daemon.Reply
	start, ok := sessions.OSProcs("/proc").Start(pid)
	if !ok {
		return rep, fmt.Errorf("start time of %d unreadable", pid)
	}
	c, err := net.Dial("unix", path)
	if err != nil {
		return rep, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	req, _ := json.Marshal(daemon.Request{Names: []string{"alice"}, PID: pid, Start: start})
	if _, err := c.Write(append(req, '\n')); err != nil {
		return rep, err
	}
	err = json.NewDecoder(c).Decode(&rep)
	return rep, err
}

func ask(t *testing.T, path string) daemon.Reply {
	t.Helper()
	rep, err := askNaming(path, os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func TestServeAnswersAndStops(t *testing.T) {
	cfg := testCfg(t)
	r := start(t, cfg)
	waitSocket(t, cfg.Socket)

	fi, err := os.Stat(cfg.Socket)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o660 {
		t.Errorf("socket mode = %v, want 0660", fi.Mode().Perm())
	}
	if fi, err := os.Stat(cfg.StateDir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("state dir: %v, %v", fi, err)
	}
	rep := ask(t, cfg.Socket)
	if rep.Allow || !strings.Contains(rep.Reason, "caller is not the check") {
		t.Errorf("reply = %+v", rep)
	}
	if err := r.stop(t); err != nil {
		t.Errorf("serve returned %v", err)
	}
	if _, err := os.Lstat(cfg.Socket); !os.IsNotExist(err) {
		t.Errorf("socket still there: %v", err)
	}
}

const childEnv = "LABGRID_BOUNCER_TEST_CHILD_SOCKET"

// TestServeChildHelper is the child side of
// TestServeAnswersChildOfNamedProcess; on its own it does nothing.
func TestServeChildHelper(t *testing.T) {
	sock := os.Getenv(childEnv)
	if sock == "" {
		t.Skip("helper for another test")
	}
	rep, err := askNaming(sock, os.Getppid())
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(rep)
	fmt.Printf("REPLY %s\n", b)
}

// childCfg is a configuration whose socket a child of this test
// process may use as the check would.
func childCfg(t *testing.T) config.Config {
	t.Helper()
	u, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	g, err := user.LookupGroupId(u.Gid)
	if err != nil {
		t.Skip("primary group has no name")
	}
	// The helper's parent is this test process, not a root-owned sshd.
	old := callerUID
	callerUID = os.Getuid()
	t.Cleanup(func() { callerUID = old })
	cfg := testCfg(t)
	cfg.SocketGroup = g.Name
	return cfg
}

// childReply is the daemon's answer to a check run by a child.
func childReply(t *testing.T, socket string) daemon.Reply {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestServeChildHelper$")
	cmd.Env = append(os.Environ(), childEnv+"="+socket)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("child: %v", err)
	}
	var rep daemon.Reply
	_, line, found := strings.Cut(string(out), "REPLY ")
	if !found {
		t.Fatalf("child output %q", out)
	}
	line, _, _ = strings.Cut(line, "\n")
	if err := json.Unmarshal([]byte(line), &rep); err != nil {
		t.Fatalf("child output %q: %v", out, err)
	}
	return rep
}

func TestServeAnswersChildOfNamedProcess(t *testing.T) {
	cfg := childCfg(t)
	r := start(t, cfg)
	waitSocket(t, cfg.Socket)
	if rep := childReply(t, cfg.Socket); rep.Allow || !strings.Contains(rep.Reason, "no current picture") {
		t.Errorf("reply = %+v", rep)
	}
	_ = r.stop(t)
}

// fakeDNS makes hostname "rack-01" and answers lookups from answer.
func fakeDNS(t *testing.T, answer func(ctx context.Context) (string, error)) {
	t.Helper()
	oh, ol, ot, of := hostname, lookupCNAME, hostLookup, hostLookupFor
	hostname = func() (string, error) { return "rack-01", nil }
	lookupCNAME = func(ctx context.Context, _ string) (string, error) { return answer(ctx) }
	hostLookup = 20 * time.Millisecond
	hostLookupFor = time.Hour
	t.Cleanup(func() { hostname, lookupCNAME, hostLookup, hostLookupFor = oh, ol, ot, of })
}

// With DNS hanging, the socket is there at once and refuses as without
// a picture, naming the cause; once DNS answers, the daemon goes on.
func TestServeListensBeforeHostKnown(t *testing.T) {
	var mu sync.Mutex
	answered := false
	fakeDNS(t, func(ctx context.Context) (string, error) {
		mu.Lock()
		a := answered
		mu.Unlock()
		if a {
			return "rack-01.example.", nil
		}
		<-ctx.Done()
		return "", &net.DNSError{Err: "i/o timeout", IsTimeout: true}
	})
	cfg := childCfg(t)
	cfg.Host = ""
	r := start(t, cfg)
	waitSocket(t, cfg.Socket)
	if rep := childReply(t, cfg.Socket); rep.Allow || rep.Reason != daemon.HostPending {
		t.Fatalf("host pending: reply = %+v", rep)
	}
	mu.Lock()
	answered = true
	mu.Unlock()
	deadline := time.Now().Add(2 * time.Second)
	for {
		rep := childReply(t, cfg.Socket)
		if strings.Contains(rep.Reason, "no current picture") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("host never known: reply = %+v", rep)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := r.stop(t); err != nil {
		t.Errorf("serve returned %v", err)
	}
}

// A stop while DNS hangs is an ordinary stop.
func TestServeStopsWhileResolving(t *testing.T) {
	fakeDNS(t, func(ctx context.Context) (string, error) {
		<-ctx.Done()
		return "", ctx.Err()
	})
	cfg := testCfg(t)
	cfg.Host = ""
	r := start(t, cfg)
	waitSocket(t, cfg.Socket)
	if err := r.stop(t); err != nil {
		t.Errorf("serve returned %v", err)
	}
}

// DNS that never answers ends in the hostname, as one that says no.
func TestResolveHostGivesUp(t *testing.T) {
	fakeDNS(t, func(ctx context.Context) (string, error) {
		<-ctx.Done()
		return "", ctx.Err()
	})
	hostLookupFor = 50 * time.Millisecond
	if got := resolveHost(context.Background(), testLogger()); got != "rack-01" {
		t.Errorf("got %q", got)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := resolveHost(ctx, testLogger()); got != "" {
		t.Errorf("stopped: got %q", got)
	}
}

func TestFullName(t *testing.T) {
	notFound := &net.DNSError{Err: "no such host", IsNotFound: true}
	for _, c := range []struct {
		name, host, cname string
		err               error
		want              string
		ok                bool
	}{
		{"dotted hostname", "rack-01.lab.example", "", errors.New("not asked"), "rack-01.lab.example", true},
		{"cname", "rack-01", "rack-01.lab.example.", nil, "rack-01.lab.example", true},
		{"not found", "rack-01", "", notFound, "rack-01", true},
		{"timeout", "rack-01", "", &net.DNSError{Err: "i/o timeout", IsTimeout: true}, "rack-01", false},
		{"temporary", "rack-01", "", &net.DNSError{Err: "server misbehaving", IsTemporary: true}, "rack-01", false},
		{"no hostname", "", "", nil, "", false},
	} {
		oh, ol := hostname, lookupCNAME
		hostname = func() (string, error) { return c.host, nil }
		lookupCNAME = func(context.Context, string) (string, error) {
			if c.name == "dotted hostname" {
				t.Error("dotted hostname: DNS asked")
			}
			return c.cname, c.err
		}
		got, ok := fullName(context.Background())
		hostname, lookupCNAME = oh, ol
		if got != c.want || ok != c.ok {
			t.Errorf("%s: %q, %v; want %q, %v", c.name, got, ok, c.want, c.ok)
		}
	}
}

func TestServeReplacesStaleSocket(t *testing.T) {
	cfg := testCfg(t)
	if err := os.MkdirAll(filepath.Dir(cfg.Socket), 0o750); err != nil {
		t.Fatal(err)
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: cfg.Socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	l.SetUnlinkOnClose(false)
	_ = l.Close()

	r := start(t, cfg)
	waitSocket(t, cfg.Socket)
	if rep := ask(t, cfg.Socket); rep.Allow {
		t.Errorf("reply = %+v", rep)
	}
	if err := r.stop(t); err != nil {
		t.Errorf("serve returned %v", err)
	}
}

func TestServeRefusesRegularFile(t *testing.T) {
	cfg := testCfg(t)
	if err := os.MkdirAll(filepath.Dir(cfg.Socket), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.Socket, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := serve(context.Background(), cfg, testLogger())
	if err == nil {
		t.Fatal("expected an error")
	}
	if b, rerr := os.ReadFile(cfg.Socket); rerr != nil || string(b) != "x" {
		t.Errorf("file was touched: %q, %v", b, rerr)
	}
}

func TestServeSecondInstance(t *testing.T) {
	cfg := testCfg(t)
	r := start(t, cfg)
	waitSocket(t, cfg.Socket)

	err := serve(context.Background(), cfg, testLogger())
	if err == nil || !strings.Contains(err.Error(), "already running") {
		t.Fatalf("second serve: %v", err)
	}
	if rep := ask(t, cfg.Socket); rep.Allow || rep.Reason == "" {
		t.Errorf("first instance reply = %+v", rep)
	}
	if err := r.stop(t); err != nil {
		t.Errorf("serve returned %v", err)
	}
}

func TestServeUnknownGroup(t *testing.T) {
	cfg := testCfg(t)
	cfg.SocketGroup = "no-such-group-labgrid-bouncer"
	err := serve(context.Background(), cfg, testLogger())
	if err == nil || !strings.Contains(err.Error(), cfg.SocketGroup) {
		t.Fatalf("err = %v", err)
	}
	if _, serr := os.Lstat(cfg.Socket); !os.IsNotExist(serr) {
		t.Errorf("socket exists: %v", serr)
	}
}

func TestRunServeUsage(t *testing.T) {
	var out, errb bytes.Buffer
	missing := filepath.Join(t.TempDir(), "none.toml")
	withEUID(t, 0)
	if got := run([]string{"serve", "--config", missing}, &out, &errb); got != 78 {
		t.Errorf("missing config: exit %d, want 78", got)
	}
	if out.Len() != 0 || errb.Len() == 0 {
		t.Errorf("stdout %q stderr %q", out.String(), errb.String())
	}
	out.Reset()
	errb.Reset()
	if got := run([]string{"serve", "stray"}, &out, &errb); got != 2 {
		t.Errorf("stray arg: exit %d, want 2", got)
	}
	if out.Len() != 0 {
		t.Errorf("stdout %q", out.String())
	}
}

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func mkdirMode(t *testing.T, mode os.FileMode) string {
	t.Helper()
	d := filepath.Join(t.TempDir(), "run")
	if err := os.Mkdir(d, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(d, mode); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestServeRefusesWritableDir(t *testing.T) {
	cfg := testCfg(t)
	d := mkdirMode(t, 0o777)
	cfg.Socket = filepath.Join(d, "check.sock")
	err := serve(context.Background(), cfg, testLogger())
	if err == nil || !strings.Contains(err.Error(), d) {
		t.Fatalf("err = %v", err)
	}
	if fi, _ := os.Stat(d); fi.Mode().Perm() != 0o777 {
		t.Errorf("dir mode changed to %v", fi.Mode().Perm())
	}
	if _, err := os.Lstat(cfg.Socket); !os.IsNotExist(err) {
		t.Errorf("socket created: %v", err)
	}
}

func TestServeLeavesExistingDirAlone(t *testing.T) {
	cfg := testCfg(t)
	d := mkdirMode(t, 0o755)
	cfg.Socket = filepath.Join(d, "check.sock")
	before, _ := os.Stat(d)
	r := start(t, cfg)
	waitSocket(t, cfg.Socket)
	if err := r.stop(t); err != nil {
		t.Fatal(err)
	}
	after, _ := os.Stat(d)
	if after.Mode() != before.Mode() ||
		after.Sys().(*syscall.Stat_t).Gid != before.Sys().(*syscall.Stat_t).Gid {
		t.Errorf("dir changed: %v -> %v", before.Mode(), after.Mode())
	}
}

func TestServeCreatedDirAndGroup(t *testing.T) {
	u, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	g, err := user.LookupGroupId(u.Gid)
	if err != nil {
		t.Skip("primary group has no name")
	}
	cfg := testCfg(t)
	cfg.SocketGroup = g.Name
	r := start(t, cfg)
	waitSocket(t, cfg.Socket)
	di, _ := os.Stat(filepath.Dir(cfg.Socket))
	if di.Mode().Perm() != 0o750 {
		t.Errorf("created dir mode = %v", di.Mode().Perm())
	}
	si, _ := os.Lstat(cfg.Socket)
	if gid := strconv.Itoa(int(si.Sys().(*syscall.Stat_t).Gid)); gid != u.Gid {
		t.Errorf("socket gid = %s, want %s", gid, u.Gid)
	}
	if err := r.stop(t); err != nil {
		t.Fatal(err)
	}
	// A directory left by an earlier start passes the checks.
	r = start(t, cfg)
	waitSocket(t, cfg.Socket)
	if err := r.stop(t); err != nil {
		t.Fatal(err)
	}
}

func TestServeSocketNeverWiderThan0660(t *testing.T) {
	old := syscall.Umask(0)
	t.Cleanup(func() { syscall.Umask(old) })
	cfg := testCfg(t)
	r := start(t, cfg)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		fi, err := os.Lstat(cfg.Socket)
		if err == nil {
			if extra := fi.Mode().Perm() &^ 0o660; extra != 0 {
				t.Fatalf("socket mode %v is wider than 0660", fi.Mode().Perm())
			}
			if fi.Mode().Perm() == 0o660 {
				break
			}
		}
		time.Sleep(time.Millisecond)
	}
	fi, err := os.Lstat(cfg.Socket)
	if err != nil || fi.Mode().Perm() != 0o660 {
		t.Fatalf("final socket: %v, %v", fi, err)
	}
	_ = r.stop(t)
}

func TestServeKeepsSocketItCannotProbe(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can connect to a mode 0000 socket")
	}
	cfg := testCfg(t)
	if err := os.MkdirAll(filepath.Dir(cfg.Socket), 0o750); err != nil {
		t.Fatal(err)
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: cfg.Socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := os.Chmod(cfg.Socket, 0); err != nil {
		t.Fatal(err)
	}
	if err := serve(context.Background(), cfg, testLogger()); err == nil {
		t.Fatal("expected an error")
	}
	if _, err := os.Lstat(cfg.Socket); err != nil {
		t.Errorf("socket was removed: %v", err)
	}
}

// syncBuffer is a bytes.Buffer safe for the daemon's goroutines.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestServeWarnsWithoutSocketGroup(t *testing.T) {
	cfg := testCfg(t)
	var buf syncBuffer
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, cfg, slog.New(slog.NewTextHandler(&buf, nil))) }()
	waitSocket(t, cfg.Socket)
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	var warns []string
	for _, l := range strings.Split(buf.String(), "\n") {
		if strings.Contains(l, "level=WARN") && strings.Contains(l, "socket_group") {
			warns = append(warns, l)
		}
	}
	if len(warns) != 1 {
		t.Fatalf("want one socket_group warning, log:\n%s", buf.String())
	}
}

func TestServeInvalidConfigExits78(t *testing.T) {
	withEUID(t, 0)
	bad := filepath.Join(t.TempDir(), "bad.toml")
	if err := os.WriteFile(bad, []byte("coordinator = [\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if got := run([]string{"serve", "--config", bad}, &out, &errb); got != 78 {
		t.Errorf("exit %d, want 78 (stderr %q)", got, errb.String())
	}
	if out.Len() != 0 || !strings.Contains(errb.String(), "bad.toml") {
		t.Errorf("stdout %q stderr %q", out.String(), errb.String())
	}
}

// The unit's RuntimeDirectory is root:root 0755; the socket inside
// carries the group and mode.
func TestPrepareDirAcceptsRootOwned0755(t *testing.T) {
	d := mkdirMode(t, 0o755)
	for _, gid := range []int{-1, os.Getgid(), os.Getgid() + 1} {
		if err := prepareDir(d, gid); err != nil {
			t.Errorf("gid %d: %v", gid, err)
		}
	}
}

func TestSessionScopesWiring(t *testing.T) {
	old := lookLoginctl
	t.Cleanup(func() { lookLoginctl = old })
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	found := func() (string, error) { return "/usr/bin/loginctl", nil }

	lookLoginctl = found
	if sessionScopes(config.Config{EndSessionScope: false}, log) != nil {
		t.Error("scopes set while end_session_scope is false")
	}
	lookLoginctl = func() (string, error) { return "", errors.New("not found") }
	if sessionScopes(config.Config{EndSessionScope: true}, log) != nil {
		t.Error("scopes set without loginctl")
	}
	lookLoginctl = found
	if sessionScopes(config.Config{EndSessionScope: true}, log) == nil {
		t.Error("no scopes with loginctl found")
	}
	for _, w := range []string{"session scopes are not ended (end_session_scope = false)",
		"loginctl not found, session scopes are not ended", "session scopes are ended"} {
		if !strings.Contains(buf.String(), w) {
			t.Errorf("no %q in log:\n%s", w, buf.String())
		}
	}
}

// The follower serve builds redials within the configured grace.
func TestServeFollowerGetsCoordinatorGrace(t *testing.T) {
	cfg := config.Config{Coordinator: "coord:20408", CoordinatorGrace: config.Duration{Duration: 40 * time.Second}}
	f := newFollower(cfg, "rack-01", picture.NewStore(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if f.Grace != 40*time.Second || f.Addr != "coord:20408" || f.Name != "bouncer/rack-01" {
		t.Errorf("follower %+v", *f)
	}
}
