// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package sshdconf

import (
	"errors"
	"strings"
	"testing"
)

var errFail = errors.New("exit status 1")

func systemdHost(t *testing.T, active ...string) *fakeHost {
	h := newHost(t, stdConf)
	h.write(t, "/run/systemd/system/.keep", "")
	for _, u := range []string{"ssh.service", "sshd.service", "ssh.socket", "sshd.socket"} {
		h.reply["systemctl is-active --quiet "+u] = fakeReply{err: errFail}
	}
	for _, u := range active {
		delete(h.reply, "systemctl is-active --quiet "+u)
	}
	return h
}

func TestReloadRefusesWhenTestFails(t *testing.T) {
	h := systemdHost(t, "ssh.service")
	h.reply[sshdBin+" -t"] = fakeReply{err: errFail}
	if _, err := Reload(t.Context(), h.Sys); err == nil {
		t.Fatal("want error")
	}
	if h.ran("systemctl") != 0 || h.ran("kill") != 0 {
		t.Fatalf("commands ran: %v", h.calls)
	}
}

func TestReloadSystemdSsh(t *testing.T) {
	h := systemdHost(t, "ssh.service", "sshd.service")
	if _, err := Reload(t.Context(), h.Sys); err != nil {
		t.Fatal(err)
	}
	if h.ran("systemctl reload ssh.service") != 1 || h.ran("systemctl reload") != 1 {
		t.Fatalf("%v", h.calls)
	}
}

func TestReloadSystemdSshd(t *testing.T) {
	h := systemdHost(t, "sshd.service")
	if _, err := Reload(t.Context(), h.Sys); err != nil {
		t.Fatal(err)
	}
	if h.ran("systemctl reload sshd.service") != 1 {
		t.Fatalf("%v", h.calls)
	}
}

func TestReloadSocketActivated(t *testing.T) {
	h := systemdHost(t, "ssh.socket")
	how, err := Reload(t.Context(), h.Sys)
	if err != nil || !strings.Contains(how, "next connection") {
		t.Fatalf("%q, %v", how, err)
	}
	for _, v := range []string{"reload", "restart", "start"} {
		if h.ran("systemctl "+v) != 0 {
			t.Fatalf("%v", h.calls)
		}
	}
}

func TestReloadFallsBackToRestart(t *testing.T) {
	h := systemdHost(t, "ssh.service")
	h.reply["systemctl reload ssh.service"] = fakeReply{err: errFail}
	if _, err := Reload(t.Context(), h.Sys); err != nil {
		t.Fatal(err)
	}
	if h.ran("systemctl restart ssh.service") != 1 || h.ran("systemctl start") != 0 {
		t.Fatalf("%v", h.calls)
	}
}

func TestReloadRestartFailsStarts(t *testing.T) {
	h := systemdHost(t, "ssh.service")
	h.reply["systemctl reload ssh.service"] = fakeReply{err: errFail}
	h.reply["systemctl restart ssh.service"] = fakeReply{err: errFail}
	stopped := false
	h.hook = func(line string) (fakeReply, bool) {
		switch line {
		case "systemctl restart ssh.service":
			stopped = true
		case "systemctl start ssh.service":
			stopped = false
		case "systemctl is-active --quiet ssh.service":
			if stopped {
				return fakeReply{err: errFail}, true
			}
			return fakeReply{}, true
		}
		return fakeReply{}, false
	}
	_, err := Reload(t.Context(), h.Sys)
	if err == nil || h.ran("systemctl start ssh.service") != 1 || !strings.Contains(err.Error(), "started again") {
		t.Fatalf("%v %v", err, h.calls)
	}
}

func TestReloadRestartFailsStillActive(t *testing.T) {
	h := systemdHost(t, "ssh.service")
	h.reply["systemctl reload ssh.service"] = fakeReply{err: errFail}
	h.reply["systemctl restart ssh.service"] = fakeReply{err: errFail}
	_, err := Reload(t.Context(), h.Sys)
	if err == nil || h.ran("systemctl start") != 0 || !strings.Contains(err.Error(), "still active") {
		t.Fatalf("%v %v", err, h.calls)
	}
}

func TestReloadNothingActive(t *testing.T) {
	h := systemdHost(t)
	if _, err := Reload(t.Context(), h.Sys); err == nil {
		t.Fatal("want error")
	}
	if ActiveUnit(t.Context(), h.Sys) != "" {
		t.Fatal("unit reported active")
	}
}

func TestReloadPidFile(t *testing.T) {
	h := newHost(t, stdConf)
	h.reply[sshdBin+" -T"] = fakeReply{out: "pidfile /run/sshd.pid\n"}
	// No pid file and no sshd process: sshd is not running.
	if how, err := Reload(t.Context(), h.Sys); err != nil || !strings.Contains(how, "not running") {
		t.Fatalf("%q %v", how, err)
	}
	if h.ran("kill") != 0 {
		t.Fatal("kill without pid")
	}
	h.write(t, "/run/sshd.pid", "4242\n")
	h.write(t, "/proc/4242/comm", "sshd\n")
	if _, err := Reload(t.Context(), h.Sys); err != nil {
		t.Fatal(err)
	}
	if h.ran("kill -HUP 4242") != 1 {
		t.Fatalf("%v", h.calls)
	}
	h.reply["kill -HUP 4242"] = fakeReply{err: errFail}
	if _, err := Reload(t.Context(), h.Sys); err == nil {
		t.Fatal("dead process must fail")
	}
}

func TestReloadPidNotSshd(t *testing.T) {
	h := newHost(t, stdConf)
	h.reply[sshdBin+" -T"] = fakeReply{out: "pidfile /run/sshd.pid\n"}
	h.write(t, "/run/sshd.pid", "4242\n")
	h.write(t, "/proc/4242/comm", "bash\n")
	how, err := Reload(t.Context(), h.Sys)
	if err != nil || !strings.Contains(how, "not running") {
		t.Fatalf("%q %v", how, err)
	}
	if h.ran("kill") != 0 {
		t.Fatal("signal sent")
	}
}

// restartHost scripts restart and start results; the unit is active
// until restart runs, then follows afterRestart/afterStart.
func restartHost(t *testing.T, restartErr, startErr error, activeAfterRestart, activeAfterStart bool) *fakeHost {
	h := systemdHost(t, "ssh.service")
	h.reply["systemctl reload ssh.service"] = fakeReply{err: errFail}
	active := true
	h.hook = func(line string) (fakeReply, bool) {
		switch line {
		case "systemctl restart ssh.service":
			active = activeAfterRestart
			return fakeReply{err: restartErr}, true
		case "systemctl start ssh.service":
			active = activeAfterStart
			return fakeReply{err: startErr}, true
		case "systemctl is-active --quiet ssh.service":
			if !active {
				return fakeReply{err: errFail}, true
			}
			return fakeReply{}, true
		}
		return fakeReply{}, false
	}
	return h
}

func TestReloadRestartOkButInactiveStarts(t *testing.T) {
	h := restartHost(t, nil, nil, false, true)
	if _, err := Reload(t.Context(), h.Sys); err != nil {
		t.Fatal(err)
	}
	if h.ran("systemctl start ssh.service") != 1 {
		t.Fatalf("%v", h.calls)
	}
}

func TestReloadRestartOkStartLeavesInactive(t *testing.T) {
	h := restartHost(t, nil, nil, false, false)
	_, err := Reload(t.Context(), h.Sys)
	if err == nil || !strings.Contains(err.Error(), "sshd is down") {
		t.Fatalf("%v", err)
	}
}

func TestReloadRestartFailsStartFails(t *testing.T) {
	h := restartHost(t, errFail, errFail, false, false)
	_, err := Reload(t.Context(), h.Sys)
	if err == nil || !strings.Contains(err.Error(), "sshd is down") {
		t.Fatalf("%v", err)
	}
}

func TestReloadStillActiveMessage(t *testing.T) {
	h := restartHost(t, errFail, nil, true, true)
	_, err := Reload(t.Context(), h.Sys)
	if err == nil || strings.Contains(err.Error(), "old configuration") || !strings.Contains(err.Error(), "still active") {
		t.Fatalf("%v", err)
	}
}

func TestReloadOrStart(t *testing.T) {
	// Reload works: no start, no warning.
	h := systemdHost(t, "ssh.service")
	how, warn, err := ReloadOrStart(t.Context(), h.Sys, "ssh.service")
	if err != nil || warn != nil || how != "reloaded ssh.service" || h.ran("systemctl start") != 0 {
		t.Fatalf("%q %v %v %v", how, warn, err, h.calls)
	}

	// Nothing active after Reload: the unit is started and Reload's
	// error comes back as the warning.
	h = systemdHost(t)
	how, warn, err = ReloadOrStart(t.Context(), h.Sys, "ssh.service")
	if err != nil || warn == nil || how != "started ssh.service again" || h.ran("systemctl start ssh.service") != 1 {
		t.Fatalf("%q %v %v %v", how, warn, err, h.calls)
	}

	// The start fails: sshd is down.
	h = systemdHost(t)
	h.reply["systemctl start ssh.service"] = fakeReply{err: errFail}
	_, _, err = ReloadOrStart(t.Context(), h.Sys, "ssh.service")
	if !errors.Is(err, ErrDown) || !strings.Contains(err.Error(), "no sshd service or socket is active") {
		t.Fatalf("%v", err)
	}

	// Still active after a failed reload: the error, no start.
	h = systemdHost(t, "ssh.service")
	h.reply["systemctl reload ssh.service"] = fakeReply{err: errFail}
	h.reply["systemctl restart ssh.service"] = fakeReply{err: errFail}
	_, _, err = ReloadOrStart(t.Context(), h.Sys, "ssh.service")
	if err == nil || errors.Is(err, ErrDown) || h.ran("systemctl start") != 0 {
		t.Fatalf("%v %v", err, h.calls)
	}

	// No unit known: plain Reload.
	h = systemdHost(t)
	if _, _, err = ReloadOrStart(t.Context(), h.Sys, ""); err == nil || h.ran("systemctl start") != 0 {
		t.Fatalf("%v %v", err, h.calls)
	}
}
