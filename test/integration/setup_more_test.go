// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package integration

import (
	"fmt"
	"strings"
	"testing"
)

// alicePassword gives alice a password, so that check-setup has a
// password login to report wherever sshd allows them.
const alicePassword = "echo 'alice:Lab-Pass-1' | chpasswd"

// Case 16: setup and remove started at the same moment. One of them
// holds the lock, the other refuses and names it by its pid; the host
// is then either set up completely or exactly as before.
func concurrentSetupRemove(t *testing.T, h *host) {
	snap0 := h.snapshot()
	h.wantM("before", stockM)
	for try := 1; ; try++ {
		out := h.must(`B=` + hostBin + `
$B setup --coordinator ` + hostCoord + ` >/tmp/c-setup.out 2>&1 & sp=$!
$B remove >/tmp/c-remove.out 2>&1 & rp=$!
wait $sp; sc=$?; wait $rp; rc=$?
echo "$sp $sc $rp $rc"`)
		var sp, sc, rp, rc int
		if _, err := fmt.Sscan(out, &sp, &sc, &rp, &rc); err != nil {
			t.Fatalf("setup and remove at once: %q: %v", out, err)
		}
		sOut, rOut := h.must("cat /tmp/c-setup.out"), h.must("cat /tmp/c-remove.out")
		t.Logf("try %d: setup pid %d exit %d:\n%s\nremove pid %d exit %d:\n%s", try, sp, sc, sOut, rp, rc, rOut)
		switch {
		case sc == 1 && rc == 0:
			// remove held the lock: setup changed nothing.
			for _, w := range []string{fmt.Sprintf("labgrid-bouncer remove (pid %d) is running", rp),
				fmt.Sprintf("kill %d", rp), "nothing was changed"} {
				if !strings.Contains(flat(sOut), w) {
					t.Errorf("setup refused by the lock: output lacks %q", w)
				}
			}
			if !strings.Contains(rOut, "not set up") {
				t.Errorf("remove on a host that was not set up:\n%s", rOut)
			}
			h.sameTree("after setup refused by remove's lock", snap0, h.snapshot())
			h.wantM("after setup refused by remove's lock", stockM)
		case sc == 0 && rc == 1:
			// setup held the lock: remove changed nothing, setup finished.
			for _, w := range []string{fmt.Sprintf("labgrid-bouncer setup (pid %d) is running", sp),
				fmt.Sprintf("kill %d", sp), "nothing was changed"} {
				if !strings.Contains(flat(rOut), w) {
					t.Errorf("remove refused by the lock: output lacks %q", w)
				}
			}
			if !strings.Contains(sOut, "set up in observe mode") {
				t.Errorf("setup that held the lock did not finish:\n%s", sOut)
			}
			if rec := h.must("cat " + hostRecord); !strings.Contains(rec, `"complete"`) {
				t.Errorf("setup record after setup held the lock: %s", rec)
			}
			h.wantBlock()
			h.wantM("after remove refused by setup's lock", stockM)
		case sc == 0 && rc == 0 && try < 10:
			// One ran after the other: no overlap this time.
			t.Logf("LOG try %d: setup and remove did not overlap", try)
			h.wantStop(0, []string{}, "remove", "--purge")
			h.sameTree("after try "+fmt.Sprint(try), snap0, h.snapshot())
			continue
		default:
			t.Fatalf("setup and remove at once: setup exit %d, remove exit %d; want exactly one refused by the lock", sc, rc)
		}
		t.Logf("LOG setup and remove at once: overlapped at try %d", try)
		break
	}
	h.wantStop(0, []string{}, "remove", "--purge")
	h.sameTree("after remove --purge", snap0, h.snapshot())
}

// Case 17: sshd started with -o options on its command line, one of
// which turns password logins on over a file that turns them off.
// setup tests and verifies with those options and check-setup judges
// sshd by them, saying where they come from.
func startOptions(t *testing.T, h *host) {
	h.write("PasswordAuthentication no\n", "/etc/ssh/sshd_config.d/30-nopw.conf", "0644")
	h.must(alicePassword)
	h.restartSSHD("-o PasswordAuthentication=yes")
	pid := h.listenerPID()
	if m := h.must("/usr/sbin/sshd -T -o PasswordAuthentication=yes | grep -i '^passwordauthentication '"); strings.TrimSpace(m) != "passwordauthentication yes" {
		t.Fatalf("sshd -T with the option: %q", m)
	}
	h.wantM("before setup", stockM)
	out := h.setupOK("--coordinator", hostCoord)
	want := "sshd: the running sshd (pid " + pid + ") was started with "
	if f := flat(out); !strings.Contains(f, want) || !strings.Contains(f, "-o PasswordAuthentication=yes; setup tests and verifies with them") {
		t.Errorf("setup does not say it tests with sshd's options (%q ... -o PasswordAuthentication=yes):\n%s", want, out)
	}
	h.wantBlock()
	h.startServe()
	cs, code := h.checkSetup("with -o PasswordAuthentication=yes")
	f := flat(cs)
	for _, w := range []string{
		"info sshd: the running sshd (pid " + pid + ") was started with ",
		"-o PasswordAuthentication=yes: every sshd -t and -T check-setup ran used them",
		"open password logins are not seen by the bouncer: alice has a password",
	} {
		if !strings.Contains(f, w) {
			t.Errorf("check-setup with -o PasswordAuthentication=yes does not report %q", w)
		}
	}
	if strings.Contains(f, "password logins: off for every account") {
		t.Error("check-setup reports password logins off although sshd's command line turns them on")
	}
	if code != 0 {
		t.Errorf("check-setup with -o PasswordAuthentication=yes: exit %d, want 0", code)
	}
	if _, code := h.cmd(nil, "check-setup", "--strict"); code != 1 {
		t.Errorf("check-setup --strict with password logins on: exit %d, want 1", code)
	}

	// The same files without the option: password logins are off.
	h.restartSSHD("")
	cs, _ = h.checkSetup("without the option")
	if f := flat(cs); !strings.Contains(f, "ok password logins: off for every account") || strings.Contains(f, "PasswordAuthentication=yes") {
		t.Errorf("check-setup with the files alone does not report password logins off")
	}
	h.wantStop(0, []string{"removed"}, "remove", "--purge")
	h.stopServe()
	h.wantM("after remove", stockM)
}

// Case 18: a Match Address block turns password logins off for some
// addresses over a global yes. The block only narrows, so it is info,
// still listed for review; password logins stay on for every other
// connection, which is open and fails --strict.
func matchAddress(t *testing.T, h *host) {
	const conf = "/etc/ssh/sshd_config.d/30-pw.conf"
	h.write("PasswordAuthentication yes\nMatch Address 127.0.0.0/8\n    PasswordAuthentication no\n", conf, "0644")
	h.must(alicePassword)
	h.reloadSSHD()
	h.wantM("before setup", stockM)
	h.setupOK("--coordinator", hostCoord)
	h.wantBlock()
	h.startServe()
	out, code := h.checkSetup("with a Match Address block")
	f := flat(out)
	for _, w := range []string{
		"info the Match block at " + conf + " line 2 (Match Address 127.0.0.0/8) sets PasswordAuthentication no: cannot be evaluated for every connection: it depends on the connection (Address)",
		"it only narrows what sshd accepts",
		"open password logins are not seen by the bouncer: alice has a password",
		"not evaluated: ",
		conf + " line 3: PasswordAuthentication no",
	} {
		if !strings.Contains(f, w) {
			t.Errorf("check-setup with a Match Address block does not report %q", w)
		}
	}
	if i, j := strings.Index(f, "not evaluated: "), strings.Index(f, conf+" line 3: PasswordAuthentication no"); i < 0 || j < i {
		t.Error("the block's setting is not listed under not evaluated:")
	}
	if code != 0 {
		t.Errorf("check-setup with a Match Address block: exit %d, want 0", code)
	}
	if out, code := h.cmd(nil, "check-setup", "--strict"); code != 1 {
		t.Errorf("check-setup --strict with password logins on outside a narrowing Match Address block: exit %d, want 1\n%s", code, out)
	}
	h.wantStop(0, []string{"removed"}, "remove", "--purge")
	h.stopServe()
	h.wantM("after remove", stockM)
}

// Case 19: setup, a plain remove, the operator edits the configuration
// setup wrote, setup again: the configuration is now the operator's,
// so the second setup keeps it and remove --purge leaves it.
func configKeptAcrossSetups(t *testing.T, h *host) {
	snap0 := h.snapshot()
	h.setupOK("--coordinator", hostCoord)
	h.wantStop(0, []string{"removed", "kept " + hostConfig}, "remove")
	h.must("echo '# edited by the operator' >>" + hostConfig)
	cfg := h.must("cat " + hostConfig)
	h.setupOK("--coordinator", hostCoord)
	if got := h.must("cat " + hostConfig); got != cfg {
		t.Errorf("the second setup changed the edited configuration:\n%s\nwas:\n%s", got, cfg)
	}
	h.wantBlock()
	h.wantM("after the second setup", stockM)
	h.wantStop(0, []string{"removed", "kept " + hostConfig + ": setup did not write it"}, "remove", "--purge")
	if got, _, code := h.sh("cat " + hostConfig); code != 0 || got != cfg {
		t.Errorf("remove --purge deleted or changed the edited configuration (exit %d):\n%s", code, got)
	}
	h.must("rm -r /etc/labgrid-bouncer")
	h.sameTree("after remove --purge and deleting the configuration by hand", snap0, h.snapshot())
	h.wantM("after remove", stockM)
}

const (
	secondConfig = "/etc/ssh/sshd_second_config"
	secondPID    = "/run/sshd-second.pid"
)

// hupTo reports whether the signals after from are exactly one HUP to
// pid, with the drop-in in state ("present" or "absent").
func (h *host) wantHUPTo(what string, from int, pid, state string) {
	h.t.Helper()
	h.wantNewHUPs(what, from, state)
	got := h.hups()
	if len(got) > from && !strings.Contains(got[len(got)-1], "-HUP_"+pid+"_") {
		h.t.Errorf("%s: %q, want the HUP sent to pid %s", what, got[len(got)-1], pid)
	}
}

// Case 20: without systemd, a second sshd master on port 2222 with its
// own -f file, which does not include the drop-in directory. setup and
// remove reload the sshd that reads the drop-in: by its pid file, and
// without one by the masters' configurations, when the one that reads
// the drop-in runs with the options setup tests with.
func twoMasters(t *testing.T, h *host) {
	h.must(`set -e
grep -v '^Include ' /etc/ssh/sshd_config >` + secondConfig + `
printf 'Port 2222\nPidFile ` + secondPID + `\n' >>` + secondConfig + `
/usr/sbin/sshd -f ` + secondConfig + ` -E /var/log/sshd-second.log
n=0; while [ ! -s ` + secondPID + ` ] && [ $n -lt 100 ]; do sleep 0.1; n=$((n+1)); done
[ -s ` + secondPID + ` ]`)
	second := strings.TrimSpace(h.must("cat " + secondPID))
	secondAlive := func(what string) {
		t.Helper()
		if now, _, _ := h.sh("cat " + secondPID); strings.TrimSpace(now) != second {
			t.Errorf("%s: the second sshd's pid is %q, was %s", what, strings.TrimSpace(now), second)
		}
		if log := h.must("cat /var/log/sshd-second.log"); strings.Contains(log, "SIGHUP") {
			t.Errorf("%s: the second sshd was reloaded:\n%s", what, log)
		}
	}
	snap0 := h.snapshot()
	main := h.listenerPID()

	// With sshd's pid file.
	n := len(h.hups())
	h.setupOK("--coordinator", hostCoord)
	h.wantHUPTo("setup, pid file", n, main, "present")
	h.wantBlock()
	h.wantM("set up beside a second sshd", stockM)
	h.startServe()
	cs, code := h.checkSetup("with a second sshd master")
	if w := "open sshd: the sshd at pid " + second + " (port 2222, configuration " + secondConfig + ") does not read the bouncer's drop-in"; !strings.Contains(flat(cs), w) || code != 0 {
		t.Errorf("check-setup with a second sshd master: exit %d, want 0 and %q", code, w)
	}
	if _, code := h.cmd(nil, "check-setup", "--strict"); code != 1 {
		t.Errorf("check-setup --strict with a second sshd master: exit %d, want 1", code)
	}
	h.stopServe()
	n = len(h.hups())
	h.wantStop(0, []string{"removed"}, "remove", "--purge")
	h.wantHUPTo("remove, pid file", n, main, "absent")
	secondAlive("after setup and remove by the pid file")
	h.sameTree("after setup and remove --purge with two masters", snap0, h.snapshot())
	h.wantM("after remove", stockM)

	// Without the pid file, the reader runs with command-line options
	// setup cannot tell for one of two masters: setup refuses.
	h.must("rm /run/sshd.pid")
	out := h.wantStop(1, []string{
		"the one that reads the drop-in (pid " + main + ") runs with other options",
		"pid " + main + ": ", "(reads the drop-in)",
		"pid " + second + ": /usr/sbin/sshd -f " + secondConfig, "(does not read the drop-in)",
		"nothing was changed",
	}, "setup", "--coordinator", hostCoord)
	t.Logf("setup with two masters, no pid file, options on the reader's command line:\n%s", out)
	h.sameTree("after the refused setup", snap0, h.snapshot())

	// The reader started with its settings in a file instead: setup and
	// remove find it among the masters.
	h.write("LogLevel DEBUG1\n", "/etc/ssh/sshd_config.d/90-loglevel.conf", "0644")
	h.must(`set -e
kill ` + main + `
n=0; while kill -0 ` + main + ` 2>/dev/null && [ $n -lt 100 ]; do sleep 0.1; n=$((n+1)); done
rm -f /run/sshd.pid
/usr/sbin/sshd -E ` + hostSSHDLog + `
n=0; while [ ! -s /run/sshd.pid ] && [ $n -lt 100 ]; do sleep 0.1; n=$((n+1)); done
[ -s /run/sshd.pid ]`)
	h.settleSSHD()
	main = h.listenerPID()
	snap1 := h.snapshot()
	h.must("rm /run/sshd.pid")
	n = len(h.hups())
	h.setupOK("--coordinator", hostCoord)
	h.wantHUPTo("setup, no pid file", n, main, "present")
	h.wantBlock()
	h.wantM("set up without a pid file", stockM)
	h.must("rm /run/sshd.pid")
	n = len(h.hups())
	h.wantStop(0, []string{"removed"}, "remove", "--purge")
	h.wantHUPTo("remove, no pid file", n, main, "absent")
	secondAlive("after setup and remove without a pid file")
	h.sameTree("after setup and remove --purge without a pid file", snap1, h.snapshot())
	h.wantM("after remove", stockM)
}

// Case 21: a Match LocalPort block, on every sshd version tested. sshd
// -T refuses a -C without lport once such a block exists, and -C with
// only a user applies no Address block: check-setup builds its views
// on both. It runs without an sshd error and reports the block.
func matchLocalPort(t *testing.T, h *host) {
	t.Logf("sshd: %s", strings.TrimSpace(h.must("ssh -V 2>&1")))
	h.write("PasswordAuthentication yes\nMatch Address *,!10.0.0.0/8\n    PasswordAuthentication no\n", "/tmp/n1.conf", "0644")
	for spec, want := range map[string]string{
		"user=root": "yes",
		"user=root,host=localhost,addr=127.0.0.1":  "no",
		"user=root,host=example.org,addr=10.1.2.3": "yes",
	} {
		out := h.must("/usr/sbin/sshd -T -f /tmp/n1.conf -C " + spec + " | grep -i '^passwordauthentication '")
		if got := strings.TrimSpace(out); got != "passwordauthentication "+want {
			t.Errorf("sshd -T -C %s: %q, want passwordauthentication %s", spec, got, want)
		}
	}
	h.write("Match LocalPort 2222\n    PasswordAuthentication yes\n", "/tmp/lport.conf", "0644")
	_, e, code := h.sh("/usr/sbin/sshd -T -f /tmp/lport.conf -C user=root")
	lportErr := strings.TrimSpace(e)
	if code == 0 {
		t.Errorf("sshd -T -C user=root with a Match LocalPort block succeeded; check-setup adds lport for a reason that no longer holds")
	}
	t.Logf("LOG sshd -T -C user=root with a Match LocalPort block: exit %d %q", code, lportErr)
	if _, e, code := h.sh("/usr/sbin/sshd -T -f /tmp/lport.conf -C user=root,lport=65535"); code != 0 {
		t.Errorf("sshd -T -C user=root,lport=65535 with a Match LocalPort block: exit %d %s", code, e)
	}

	h.setupOK("--coordinator", hostCoord)
	h.startServe()
	const conf = "/etc/ssh/sshd_config.d/30-lport.conf"
	// Off globally, on for port 2222: the block loosens.
	h.write("PasswordAuthentication no\nMatch LocalPort 2222\n    PasswordAuthentication yes\n", conf, "0644")
	h.reloadSSHD()
	out, code := h.checkSetup("with a Match LocalPort block")
	f := flat(out)
	for _, w := range []string{
		"open the Match block at " + conf + " line 2 (Match LocalPort 2222) sets PasswordAuthentication yes: cannot be evaluated for every connection: it depends on the connection (LocalPort)",
		conf + " line 3: PasswordAuthentication yes",
	} {
		if !strings.Contains(f, w) {
			t.Errorf("check-setup with a Match LocalPort block does not report %q", w)
		}
	}
	if lportErr != "" && strings.Contains(f, flat(lportErr)) {
		t.Errorf("check-setup shows sshd's error %q", lportErr)
	}
	if !strings.Contains(f, ", 0 error") || code != 0 {
		t.Errorf("check-setup with a Match LocalPort block: exit %d, want 0 and no error", code)
	}
	h.must("rm " + conf)
	h.reloadSSHD()
	h.wantStop(0, []string{"removed"}, "remove", "--purge")
	h.stopServe()
	h.wantM("after remove", stockM)
}

// Case 22: sshd runs with options under which sshd -T now fails: its
// only host key, named with -h, was deleted. Reloading it would stop
// it, so setup and remove refuse before any change.
func startOptionsFail(t *testing.T, h *host) {
	const key = "/etc/ssh/test_host_key"
	restore := func() { h.must("cp /etc/ssh/ssh_host_ed25519_key " + key + " && chmod 0600 " + key) }
	restore()
	h.restartSSHD("-h " + key)
	h.wantM("sshd with -h", stockM)
	refused := func(args ...string) {
		t.Helper()
		h.must("rm " + key)
		snap0, n := h.snapshot(), len(h.hups())
		out := h.wantStop(1, []string{"-h " + key, "and sshd -T fails with them", "nothing was changed"}, args...)
		t.Logf("%s with sshd -T failing under sshd's options:\n%s", args[0], out)
		h.wantNewHUPs(args[0]+" refused", n)
		h.sameTree(args[0]+" refused", snap0, h.snapshot())
		restore()
	}
	refused("setup", "--coordinator", hostCoord)
	h.setupOK("--coordinator", hostCoord)
	h.wantBlock()
	refused("remove")
	h.wantStop(0, []string{"removed"}, "remove", "--purge")
	h.wantM("after remove", stockM)
}
