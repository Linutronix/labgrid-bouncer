// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

//go:build realhost

package realhost

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// rig drives the machines rig.sh boots, as root through their forwards.
type rig struct {
	t      *testing.T
	script string
	run    string // rig.sh's run directory (sockets, overlays)
	keys   string
	arch   string
	boards map[string]*board
}

const (
	rackPort   = "2230"
	laptopPort = "2231"
)

func newRig(t *testing.T) *rig {
	t.Helper()
	if os.Getenv("LB_REALHOST") != "1" {
		t.Skip("boots virtual machines; set LB_REALHOST=1 (see README.md)")
	}
	script, err := filepath.Abs("rig.sh")
	if err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(script, "env").Output()
	if err != nil {
		t.Fatalf("rig.sh env: %v", err)
	}
	r := &rig{t: t, script: script, boards: map[string]*board{}}
	for _, l := range strings.Split(string(out), "\n") {
		k, v, _ := strings.Cut(l, "=")
		switch k {
		case "RUN":
			r.run = v
		case "KEYS":
			r.keys = v
		case "LB_REALHOST_ARCH":
			r.arch = v
		}
	}
	return r
}

// rigCmd runs rig.sh with args, failing the test on error.
func (r *rig) rigCmd(timeout time.Duration, args ...string) {
	r.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, r.script, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		r.t.Fatalf("rig.sh %s: %v\n%s", strings.Join(args, " "), err, out)
	}
}

func port(host string) string {
	if host == "laptop" {
		return laptopPort
	}
	return rackPort
}

// sh runs script as root on host and returns stdout+stderr and the
// exit status (-1: ssh itself failed or timed out).
func (r *rig) sh(host string, timeout time.Duration, script string) (string, int) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ssh", "-i", filepath.Join(r.keys, "rig"), "-p", port(host),
		"-o", "UserKnownHostsFile=/dev/null", "-o", "StrictHostKeyChecking=no",
		"-o", "LogLevel=ERROR", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
		"-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=4",
		"root@127.0.0.1", "sh", "-c", shq(script))
	cmd.Env = append(os.Environ(), "LC_ALL=C.UTF-8", "LANG=C.UTF-8")
	var b bytes.Buffer
	cmd.Stdout, cmd.Stderr = &b, &b
	err := cmd.Run()
	var ee *exec.ExitError
	switch {
	case ctx.Err() != nil:
		return b.String() + "\n(timed out)", -1
	case errors.As(err, &ee):
		if ee.ExitCode() == 255 && strings.Contains(b.String(), "ssh:") {
			return b.String(), -1
		}
		return b.String(), ee.ExitCode()
	case err != nil:
		return b.String() + err.Error(), -1
	}
	return b.String(), 0
}

// must runs script on host and fails the test unless it exits 0.
func (r *rig) must(host, script string) string {
	r.t.Helper()
	out, code := r.sh(host, 5*time.Minute, script)
	if code != 0 {
		r.t.Fatalf("%s: exit %d: %s\n%s", host, code, script, out)
	}
	return out
}

// push writes content to path on host.
func (r *rig) push(host, path, mode, content string) {
	r.t.Helper()
	cmd := exec.Command("ssh", "-i", filepath.Join(r.keys, "rig"), "-p", port(host),
		"-o", "UserKnownHostsFile=/dev/null", "-o", "StrictHostKeyChecking=no",
		"-o", "LogLevel=ERROR", "-o", "BatchMode=yes", "root@127.0.0.1",
		"sh", "-c", shq("mkdir -p \"$(dirname "+path+")\" && cat >"+path+".new && chmod "+mode+" "+path+".new && mv "+path+".new "+path))
	cmd.Stdin = strings.NewReader(content)
	if out, err := cmd.CombinedOutput(); err != nil {
		r.t.Fatalf("push %s:%s: %v\n%s", host, path, err, out)
	}
}

// copyFile copies a local file to path on host.
func (r *rig) copyFile(host, local, path, mode string) {
	r.t.Helper()
	b, err := os.ReadFile(local)
	if err != nil {
		r.t.Fatal(err)
	}
	r.push(host, path, mode, string(b))
}

// as runs a command line on the laptop as unix user u, with the stock
// labgrid client on PATH.
func (r *rig) as(u string, timeout time.Duration, cmdline string) (string, int) {
	return r.sh("laptop", timeout, "as "+u+" sh -c "+shq(cmdline))
}

// lg runs labgrid-client on the laptop as user u.
func (r *rig) lg(u string, args string) (string, int) {
	return r.as(u, 2*time.Minute, "labgrid-client "+args)
}

func (r *rig) mustLg(u, args string) string {
	r.t.Helper()
	out, code := r.lg(u, args)
	if code != 0 {
		r.t.Fatalf("%s: labgrid-client %s: exit %d\n%s", u, args, code, out)
	}
	return out
}

// login tries "ssh rack-01 CMD" as u (the shared account labgrid) and
// returns the output and exit status.
func (r *rig) login(u, cmd string) (string, int) {
	return r.as(u, time.Minute, "ssh -o BatchMode=yes -o ConnectTimeout=10 rack-01 "+shq(cmd))
}

// bg starts a long-running command line as u on the laptop; it is
// stopped when the test ends.
func (r *rig) bg(u, name, cmdline string) *bgProc {
	r.t.Helper()
	r.must("laptop", "rm -f /var/tmp/trial/"+name+".log /var/tmp/trial/"+name+".exit")
	r.must("laptop", "cd /tmp && setsid sh -c "+shq("as "+u+" sh -c "+shq(cmdline)+
		" >/var/tmp/trial/"+name+".log 2>&1; echo $? >/var/tmp/trial/"+name+".exit")+
		" </dev/null >/dev/null 2>&1 & echo $! >/var/tmp/trial/"+name+".pid")
	p := &bgProc{r: r, name: name}
	r.t.Cleanup(p.stop)
	return p
}

type bgProc struct {
	r    *rig
	name string
}

// done reports whether the command has exited, and its status.
func (p *bgProc) done() (bool, string) {
	out, code := p.r.sh("laptop", 30*time.Second, "cat /var/tmp/trial/"+p.name+".exit")
	return code == 0, strings.TrimSpace(out)
}

func (p *bgProc) log() string {
	out, _ := p.r.sh("laptop", 30*time.Second, "tail -n 20 /var/tmp/trial/"+p.name+".log")
	return out
}

func (p *bgProc) stop() {
	p.r.sh("laptop", 30*time.Second, "pid=$(cat /var/tmp/trial/"+p.name+".pid 2>/dev/null) && kill -- -$pid 2>/dev/null; true")
}

// eventually polls f every interval until it returns true or timeout
// passes, and returns how long it took.
func eventually(timeout, interval time.Duration, f func() bool) (time.Duration, bool) {
	t0 := time.Now()
	for {
		if f() {
			return time.Since(t0), true
		}
		if time.Since(t0) > timeout {
			return time.Since(t0), false
		}
		time.Sleep(interval)
	}
}

func shq(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// timing logs a TIMING line.
func timing(t *testing.T, what string, d time.Duration) {
	t.Helper()
	t.Logf("TIMING %s: %v", what, d.Round(time.Millisecond))
}

// board plays the board's side of an emulated USB serial adapter: it
// answers every line it receives with "NAME says: LINE".
type board struct {
	name string
	conn net.Conn
	mu   sync.Mutex
	got  []string
}

func (r *rig) attachBoard(name string) *board {
	r.t.Helper()
	path := filepath.Join(r.run, name+".serial")
	var c net.Conn
	var err error
	if _, ok := eventually(30*time.Second, 500*time.Millisecond, func() bool {
		c, err = net.Dial("unix", path)
		return err == nil
	}); !ok {
		r.t.Fatalf("board %s: %v", name, err)
	}
	b := &board{name: name, conn: c}
	go b.serve()
	r.boards[name] = b
	return b
}

func (b *board) serve() {
	sc := bufio.NewScanner(b.conn)
	sc.Split(scanCRLF)
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l == "" {
			continue
		}
		b.mu.Lock()
		b.got = append(b.got, l)
		b.mu.Unlock()
		fmt.Fprintf(b.conn, "%s says: %s\r\n", b.name, l)
	}
}

// received reports whether the board has seen line.
func (b *board) received(line string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, g := range b.got {
		if g == line {
			return true
		}
	}
	return false
}

func scanCRLF(data []byte, atEOF bool) (int, []byte, error) {
	if i := bytes.IndexAny(data, "\r\n"); i >= 0 {
		return i + 1, data[:i], nil
	}
	if atEOF && len(data) > 0 {
		return len(data), data, nil
	}
	return 0, nil, nil
}

// serialConsole is the machine's own serial console (ttyS0 or
// ttyAMA0), reached through the chardev socket rig.sh gives QEMU.
type serialConsole struct {
	c   net.Conn
	buf bytes.Buffer
	mu  sync.Mutex
}

func (r *rig) serialConsole(host string) *serialConsole {
	r.t.Helper()
	c, err := net.Dial("unix", filepath.Join(r.run, host+".console"))
	if err != nil {
		r.t.Fatalf("serial console of %s: %v", host, err)
	}
	s := &serialConsole{c: c}
	go func() {
		b := make([]byte, 4096)
		for {
			n, err := c.Read(b)
			s.mu.Lock()
			s.buf.Write(b[:n])
			s.mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	r.t.Cleanup(func() { _ = c.Close() })
	return s
}

func (s *serialConsole) send(line string) {
	_, _ = s.c.Write([]byte(line + "\r"))
}

// expect waits until re matches the output since the last expect.
func (s *serialConsole) expect(re string, timeout time.Duration) (string, bool) {
	rx := regexp.MustCompile(re)
	var seen string
	_, ok := eventually(timeout, 200*time.Millisecond, func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		seen = s.buf.String()
		if loc := rx.FindStringIndex(seen); loc != nil {
			s.buf.Next(loc[1])
			return true
		}
		return false
	})
	return seen, ok
}

// median and p90 of a list of durations.
func stats(ds []time.Duration) (time.Duration, time.Duration) {
	if len(ds) == 0 {
		return 0, 0
	}
	s := append([]time.Duration(nil), ds...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	return s[len(s)/2], s[(len(s)*9)/10]
}
