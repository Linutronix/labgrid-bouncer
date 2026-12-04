// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package sshdconf

import (
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
)

const tcpHeader = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"

// proc adds a process to the fake /proc: comm, parent, and the inodes
// of the sockets it holds.
func (h *fakeHost) proc(t *testing.T, pid, ppid int, comm string, sockets ...string) {
	t.Helper()
	d := "/proc/" + itoa(pid)
	h.write(t, d+"/comm", comm+"\n")
	h.write(t, d+"/stat", itoa(pid)+" ("+comm+") S "+itoa(ppid)+" 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0\n")
	if err := os.MkdirAll(h.Root+d+"/fd", 0o755); err != nil {
		t.Fatal(err)
	}
	for i, s := range sockets {
		if err := os.Symlink("socket:["+s+"]", h.Root+d+"/fd/"+itoa(3+i)); err != nil {
			t.Fatal(err)
		}
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

// listen makes inode a listening TCP socket.
func (h *fakeHost) listen(t *testing.T, inode string) {
	t.Helper()
	h.write(t, "/proc/net/tcp", tcpHeader+"   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 "+inode+" 1 0 100 0 0 10 0\n")
}

func noSystemdHost(t *testing.T) *fakeHost {
	h := newHost(t, stdConf)
	h.reply[sshdBin+" -T"] = fakeReply{out: "pidfile none\n"}
	h.write(t, "/proc/1/comm", "init\n")
	return h
}

func TestRouteSystemd(t *testing.T) {
	h := systemdHost(t, "ssh.service")
	if r := FindRoute(t.Context(), h.Sys); r.Kind != RouteUnit || r.Unit != "ssh.service" {
		t.Fatalf("%+v", r)
	}
	h = systemdHost(t, "ssh.socket")
	if r := FindRoute(t.Context(), h.Sys); r.Kind != RouteSocket || r.Unit != "ssh.socket" {
		t.Fatalf("%+v", r)
	}
	h = systemdHost(t)
	if r := FindRoute(t.Context(), h.Sys); r.Kind != RouteNone {
		t.Fatalf("%+v", r)
	}
}

func TestRoutePidFile(t *testing.T) {
	h := noSystemdHost(t)
	h.reply[sshdBin+" -T"] = fakeReply{out: "pidfile /run/sshd.pid\n"}
	h.write(t, "/run/sshd.pid", "4242\n")
	h.proc(t, 4242, 1, "sshd")
	if r := FindRoute(t.Context(), h.Sys); r.Kind != RoutePID || r.PID != 4242 {
		t.Fatalf("%+v", r)
	}
}

// PidFile none: the master is the sshd process holding a listening
// TCP socket.
func TestRouteListenerWithoutPidFile(t *testing.T) {
	h := noSystemdHost(t)
	h.listen(t, "777")
	h.proc(t, 300, 1, "sshd", "777")
	h.proc(t, 301, 300, "sshd", "888")
	r := FindRoute(t.Context(), h.Sys)
	if r.Kind != RoutePID || r.PID != 300 {
		t.Fatalf("%+v", r)
	}
	if _, err := Reload(t.Context(), h.Sys); err != nil {
		t.Fatal(err)
	}
	if h.ran("kill -HUP 300") != 1 {
		t.Fatalf("%v", h.calls)
	}
}

func TestRoutePerConnection(t *testing.T) {
	h := noSystemdHost(t)
	h.listen(t, "777")
	h.proc(t, 50, 1, "inetd", "777")
	h.proc(t, 400, 50, "sshd", "999")
	if r := FindRoute(t.Context(), h.Sys); r.Kind != RoutePerConnection {
		t.Fatalf("%+v", r)
	}
	h = noSystemdHost(t)
	h.write(t, "/etc/inetd.conf", "ssh stream tcp nowait root /usr/sbin/sshd sshd -i\n")
	r := FindRoute(t.Context(), h.Sys)
	if r.Kind != RoutePerConnection {
		t.Fatalf("%+v", r)
	}
	how, err := Reload(t.Context(), h.Sys)
	if err != nil || !strings.Contains(how, "per connection") || h.ran("kill") != 0 {
		t.Fatalf("%q %v %v", how, err, h.calls)
	}
}

func TestRouteDown(t *testing.T) {
	h := noSystemdHost(t)
	r := FindRoute(t.Context(), h.Sys)
	if r.Kind != RouteDown {
		t.Fatalf("%+v", r)
	}
	for _, want := range []string{"pid file", "listening", "inetd"} {
		if !strings.Contains(r.Why, want) {
			t.Errorf("Why %q lacks %q", r.Why, want)
		}
	}
	how, err := Reload(t.Context(), h.Sys)
	if err != nil || !strings.Contains(how, "not running") {
		t.Fatalf("%q %v", how, err)
	}
}

// A HUP that fails reached no sshd: the error says so.
func TestReloadNotSent(t *testing.T) {
	h := noSystemdHost(t)
	h.reply[sshdBin+" -T"] = fakeReply{out: "pidfile /run/sshd.pid\n"}
	h.write(t, "/run/sshd.pid", "4242\n")
	h.proc(t, 4242, 1, "sshd")
	h.reply["kill -HUP 4242"] = fakeReply{err: errFail}
	_, err := Reload(t.Context(), h.Sys)
	if !errors.Is(err, ErrNotSent) {
		t.Fatalf("%v", err)
	}
	h = systemdHost(t, "ssh.service")
	h.reply[sshdBin+" -t"] = fakeReply{err: errFail}
	if _, err := Reload(t.Context(), h.Sys); !errors.Is(err, ErrNotSent) {
		t.Fatalf("%v", err)
	}
	h = systemdHost(t, "ssh.service")
	h.reply["systemctl reload ssh.service"] = fakeReply{err: errFail}
	h.reply["systemctl restart ssh.service"] = fakeReply{err: errFail}
	if _, err := Reload(t.Context(), h.Sys); err == nil || errors.Is(err, ErrNotSent) {
		t.Fatalf("a failed restart may have loaded it: %v", err)
	}
}
