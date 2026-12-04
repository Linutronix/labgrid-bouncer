// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package integration

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// setupBases are the distributions setup and remove are tested on
// (OpenSSH 10.0, 9.2 and 8.9). debian:12 has the OpenSSH whose sshd
// drops a principals command written after the keys command.
var setupBases = []string{"debian:13", "debian:12", "ubuntu:22.04"}

const fullBase = "debian:12"

// moreBases run only the cases that name them: ubuntu:24.04 has
// OpenSSH 9.6.
var moreBases = []string{"ubuntu:24.04"}

// TestSetup runs setup and remove against the stock sshd of each base
// image. A login matrix taken before setup must give the same answers
// after setup in observe mode and after remove.
func TestSetup(t *testing.T) {
	needSandbox(t)
	bin := buildBinary(t, t.TempDir())
	for _, base := range append(slices.Clone(setupBases), moreBases...) {
		t.Run(strings.NewReplacer(":", "-", ".", "-").Replace(base), func(t *testing.T) {
			buildHostImage(t, base)
			cases := []struct {
				name string
				all  bool
				f    func(t *testing.T, h *host)
				also []string // bases beyond fullBase (and setupBases when all)
			}{
				{"01_stock_setup_and_purge", true, stockSetupAndPurge, nil},
				{"02_previous_principals_file", false, previousFile, nil},
				{"02b_previous_file_world_writable", false, previousFileUnsafe, nil},
				{"03_previous_principals_command", false, previousCommand, nil},
				{"04_previous_keys_command", false, previousKeysCommand, nil},
				{"05_earlier_drop_in", false, earlierDropIn, nil},
				{"05b_earlier_quoted_keyword", false, earlierQuotedKeyword, nil},
				{"05c_earlier_match_all", false, earlierMatchAll, nil},
				{"06_match_block", false, matchBlock, nil},
				{"07_sshd_t_fails", true, sshdTestFails, nil},
				{"09_drop_in_edited", false, dropInEdited, nil},
				{"10_setup_killed", false, setupKilled, nil},
				{"11_no_include", false, noInclude, nil},
				{"12_dry_run", false, dryRun, nil},
				{"13_installed_by_hand", false, installedByHand, nil},
				{"14_shared_account", false, sharedAccountHost, nil},
				{"15_unsafe_config", false, unsafeConfig, nil},
				{"16_setup_and_remove_at_once", false, concurrentSetupRemove, nil},
				{"17_sshd_start_options", false, startOptions, nil},
				{"18_match_address", false, matchAddress, nil},
				{"19_config_kept_across_setups", false, configKeptAcrossSetups, nil},
				{"20_two_masters", false, twoMasters, nil},
				{"21_match_localport", false, matchLocalPort, []string{"ubuntu:24.04"}},
				{"22_start_options_fail", false, startOptionsFail, nil},
			}
			for _, c := range cases {
				run := base == fullBase || slices.Contains(c.also, base) ||
					(c.all && slices.Contains(setupBases, base))
				if !run {
					continue
				}
				t.Run(c.name, func(t *testing.T) {
					t0 := time.Now()
					c.f(t, newHost(t, base, bin))
					t.Logf("TIMING %s on %s: %v", c.name, base, time.Since(t0).Round(time.Millisecond))
				})
			}
		})
	}
}

// setupOK runs setup with args and fails the test unless it exits 0.
func (h *host) setupOK(args ...string) string {
	h.t.Helper()
	out, code := h.cmd(nil, append([]string{"setup"}, args...)...)
	if code != 0 {
		h.t.Fatalf("setup %v: exit %d\n%s", args, code, out)
	}
	return out
}

// wantStop runs a command that must exit with code and print every
// one of wants.
func (h *host) wantStop(code int, wants []string, args ...string) string {
	h.t.Helper()
	out, got := h.cmd(nil, args...)
	if got != code {
		h.t.Errorf("%v: exit %d, want %d\n%s", args, got, code, out)
	}
	for _, w := range wants {
		if !strings.Contains(out, w) {
			h.t.Errorf("%v: output lacks %q:\n%s", args, w, out)
		}
	}
	return out
}

// wantBlock checks sshd -T against the drop-in setup writes.
func (h *host) wantBlock() {
	h.t.Helper()
	m := h.effective()
	for k, v := range map[string]string{
		"authorizedprincipalscommand":     hostBin + " check principals %u %t %k %U",
		"authorizedprincipalscommanduser": "labgrid-bouncer",
		"authorizedkeyscommand":           hostBin + " check keys %u %t %k %U",
		"authorizedkeyscommanduser":       "labgrid-bouncer",
		"authorizedprincipalsfile":        "none",
	} {
		if m[k] != v {
			h.t.Errorf("sshd -T: %s is %q, want %q", k, m[k], v)
		}
	}
}

// wantHUPs checks the signals setup and remove sent so far: one per
// entry of want, "present" or "absent" for the drop-in at that moment.
func (h *host) wantHUPs(what string, want ...string) {
	h.t.Helper()
	h.wantNewHUPs(what, 0, want...)
}

// wantNewHUPs is wantHUPs for the signals after the first from.
func (h *host) wantNewHUPs(what string, from int, want ...string) {
	h.t.Helper()
	got := h.hups()
	if from > len(got) {
		from = len(got)
	}
	got = got[from:]
	ok := len(got) == len(want)
	for i := 0; ok && i < len(want); i++ {
		ok = strings.Contains(got[i], "-HUP") && strings.HasSuffix(got[i], "drop-in="+want[i])
	}
	if !ok {
		h.t.Errorf("%s: signals to sshd %q, want HUPs with the drop-in %q", what, got, want)
	}
}

// observeWithServe checks M in observe mode in the window before serve
// runs, then starts serve and checks M again; the daemon must have
// seen the certificate logins.
func (h *host) observeWithServe(rows []mrow) {
	h.t.Helper()
	h.wantM("observe mode, serve not started yet", rows)
	h.startServe()
	h.wantM("observe mode, serve running", rows)
	// The daemon journals an observe-mode login shortly after the check.
	if !poll(2*time.Second, func() bool { return h.observed() > 0 }) {
		h.t.Errorf("report counts no login attempts after logins in observe mode")
	}
}

// checkSetup runs check-setup and returns its output and exit status.
func (h *host) checkSetup(what string) (string, int) {
	h.t.Helper()
	out, code := h.cmd(nil, "check-setup")
	h.t.Logf("check-setup %s: exit %d\n%s", what, code, out)
	return out, code
}

// wantCheckSetup runs check-setup, which must exit 0 and report every
// one of wants.
func (h *host) wantCheckSetup(what string, wants ...string) {
	h.t.Helper()
	out, code := h.checkSetup(what)
	if code != 0 {
		h.t.Errorf("check-setup %s: exit %d", what, code)
	}
	for _, w := range wants {
		if !strings.Contains(flat(out), w) {
			h.t.Errorf("check-setup %s does not report %q", what, w)
		}
	}
}

// Case 1 and case 8: setup on a stock host, observe mode, remove
// --purge, and a second remove.
func stockSetupAndPurge(t *testing.T, h *host) {
	snap0 := h.snapshot()
	pid := h.listenerPID()
	h.wantM("before setup", stockM)

	out := h.setupOK("--coordinator", hostCoord)
	for _, w := range []string{"systemd is not running", "ExecStart=" + hostBin + " serve", "set up in observe mode"} {
		if !strings.Contains(out, w) {
			t.Errorf("setup output lacks %q:\n%s", w, out)
		}
	}
	h.wantBlock()
	// The documented hand installation must be what setup writes.
	b := docsCM(t)
	if got := h.must("cat " + hostDropIn); got != b.dropIn {
		t.Errorf("setup wrote a drop-in that is not the one in %s:\n%s\n%s:\n%s", cmPage, got, cmPage, b.dropIn)
	}
	if !strings.Contains(out, b.unit) {
		t.Errorf("setup printed a unit that is not the one in %s:\n%s\n%s:\n%s", cmPage, out, cmPage, b.unit)
	}
	h.wantHUPs("after setup", "present")
	h.observeWithServe(stockM)
	h.wantCheckSetup("after setup", "previous rule: answers with the login name")
	// check-setup's probe is refused, but it is not a warning.
	if log := h.must("cat " + hostServeLog); !strings.Contains(log, "socket probe from setup or check-setup refused as expected") ||
		strings.Contains(log, `level=WARN msg="socket caller refused`) {
		t.Errorf("serve's log after check-setup: want the probe at info and no refused-caller warning:\n%s", log)
	}

	h.wantStop(0, []string{"removed"}, "remove", "--purge")
	h.stopServe()
	h.wantHUPs("after remove", "present", "absent")
	if !h.accountGone() {
		t.Errorf("user or group labgrid-bouncer still exists after remove --purge")
	}
	h.sameTree("after remove --purge", snap0, h.snapshot())
	h.wantM("after remove", stockM)
	h.wantStop(0, []string{"not set up"}, "remove")
	if now := h.listenerPID(); now != pid {
		t.Logf("LOG sshd listener pid %s -> %s", pid, now)
	}
}

// Case 7: sshd -t fails once the drop-in is in place. setup undoes
// everything and never reloads sshd while the file is there.
func sshdTestFails(t *testing.T, h *host) {
	h.write(failingSSHD, "/usr/local/sbin/sshd", "0755")
	snap0 := h.snapshot()
	h.wantM("before setup", stockM)
	h.wantStop(1, []string{"test wrapper refuses it", "every change was undone"},
		"setup", "--coordinator", hostCoord)
	// The wrapper ran "sshd -t" with the drop-in in place (its message
	// is in the output), and the undo's reload went through the kill
	// wrapper once the drop-in was gone.
	// setup passes the running sshd's own options before -t.
	if calls := h.must("cat " + hostSSHDCalls); !slices.ContainsFunc(strings.Split(calls, "\n"), func(l string) bool {
		return slices.Contains(strings.Fields(l), "-t")
	}) {
		t.Errorf("setup did not run sshd -t through the wrapper:\n%s", calls)
	}
	h.wantHUPs("after the failed setup", "absent")
	h.sameTree("after the failed setup", snap0, h.snapshot())
	h.wantM("after the failed setup", stockM)
}

// principalsM is the matrix under AuthorizedPrincipalsFile
// /etc/ssh/principals/%u, where alice's file lists ops, ops2 for
// 127.0.0.1 and ops3 for another address, and bob's lists bob.
var principalsM = []mrow{
	{"alice", "alice", false},
	{"alice", "bob", false},
	{"alicebob", "bob", true},
	{"nopr", "alice", false},
	{"alice", "root", false},
	{"root", "root", false},
	{"admin", "admin", false},
	{"carol", "alice", true},
	{"unknown", "alice", false},
	{"ops", "alice", true},
	{"ops2", "alice", true},
	{"ops3", "alice", false},
}

const alicePrincipals = "/etc/ssh/principals/alice"

func (h *host) previousFileHost() {
	h.write("ops\nfrom=\"127.0.0.1\" ops2\nfrom=\"10.9.9.9\" ops3\n", alicePrincipals, "0644")
	h.write("bob\n", "/etc/ssh/principals/bob", "0644")
	h.write("AuthorizedPrincipalsFile /etc/ssh/principals/%u\n", "/etc/ssh/sshd_config.d/50-principals.conf", "0644")
	h.reloadSSHD()
}

// opsAsAlice is the row the file's mode decides.
var opsAsAlice = []mrow{{"ops", "alice", true}}

// Case 2: a previous principals file is answered by the check in
// observe mode. It answers only from a file the login account could
// read and that sshd's own rule accepts.
func previousFile(t *testing.T, h *host) {
	h.previousFileHost()
	h.wantM("before setup", principalsM)
	h.setupOK("--coordinator", hostCoord)
	if cfg := h.must("cat " + hostConfig); !strings.Contains(cfg, `previous_principals_file = "/etc/ssh/principals/%u"`) {
		t.Errorf("config lacks the previous principals file:\n%s", cfg)
	}
	h.wantBlock()
	h.observeWithServe(principalsM)
	h.wantCheckSetup("after setup", "previous rule: answers with /etc/ssh/principals/%u")

	// sshd, reading as root, would take both files; the check answers
	// only from a file alice herself could read and sshd's rule accepts.
	for _, perm := range []string{"root:labgrid-bouncer 0640", "root:root 0666"} {
		f := strings.Fields(perm)
		h.must("chown " + f[0] + " " + alicePrincipals + " && chmod " + f[1] + " " + alicePrincipals)
		h.wantM("observe mode, alice's file "+perm, []mrow{{"ops", "alice", false}})
	}
	h.must("chown root:root " + alicePrincipals + " && chmod 0644 " + alicePrincipals)
	h.wantM("observe mode, alice's file root:root 0644 again", opsAsAlice)

	h.wantStop(0, []string{"removed"}, "remove")
	h.stopServe()
	h.wantM("after remove", principalsM)
}

// Case 2, second half: a world-writable principals file. sshd refuses
// it itself, and setup will not reproduce it in observe mode.
func previousFileUnsafe(t *testing.T, h *host) {
	h.previousFileHost()
	h.must("chmod 0666 " + alicePrincipals)
	rows := with(principalsM[:9], mrow{"ops", "alice", false}, mrow{"ops2", "alice", false})
	h.wantM("before setup", rows)
	snap0 := h.snapshot()
	h.wantStop(1, []string{alicePrincipals, "observe mode cannot reproduce this"},
		"setup", "--coordinator", hostCoord)
	h.sameTree("after the refused setup", snap0, h.snapshot())
	h.wantM("after the refused setup", rows)
}

// Case 3: a previous principals command, which observe mode cannot
// run as its own user. Plain setup stops; setup --enforce needs
// systemd, which this host does not run.
func previousCommand(t *testing.T, h *host) {
	h.write("#!/bin/sh\necho \"$1\" >>/tmp/prev-principals.log\necho \"$1\"\necho ops\n",
		"/usr/local/libexec/prev-principals", "0755")
	h.must("touch /tmp/prev-principals.log && chmod 0666 /tmp/prev-principals.log")
	h.write("AuthorizedPrincipalsCommand /usr/local/libexec/prev-principals %u\nAuthorizedPrincipalsCommandUser nobody\n",
		"/etc/ssh/sshd_config.d/50-prevcmd.conf", "0644")
	h.reloadSSHD()
	rows := with(stockM, opsAsAlice...)
	h.wantM("before setup", rows)
	if n := lines(h.must("cat /tmp/prev-principals.log")); n == 0 {
		t.Errorf("the previous principals command did not run")
	}
	snap0 := h.snapshot()
	h.wantStop(1, []string{"AuthorizedPrincipalsCommand (/usr/local/libexec/prev-principals %u, run as nobody)",
		"observe mode cannot reproduce this"}, "setup", "--coordinator", hostCoord)
	h.sameTree("after the refused setup", snap0, h.snapshot())
	h.wantStop(1, []string{"systemd is not running"}, "setup", "--enforce", "--coordinator", hostCoord)
	h.sameTree("after the refused setup --enforce", snap0, h.snapshot())
	h.wantM("after the refused setups", rows)
}

func lines(s string) int { return len(strings.Fields(s)) }

// Case 4: a previous keys command is not supported.
func previousKeysCommand(t *testing.T, h *host) {
	h.write("#!/bin/sh\nexit 0\n", "/usr/local/libexec/prev-keys", "0755")
	h.write("AuthorizedKeysCommand /usr/local/libexec/prev-keys %u\nAuthorizedKeysCommandUser nobody\n",
		"/etc/ssh/sshd_config.d/50-prevkeys.conf", "0644")
	h.reloadSSHD()
	h.wantM("before setup", stockM)
	snap0 := h.snapshot()
	h.wantStop(1, []string{"already has an AuthorizedKeysCommand (/usr/local/libexec/prev-keys %u, run as nobody)"},
		"setup", "--coordinator", hostCoord)
	h.sameTree("after the refused setup", snap0, h.snapshot())
	h.wantM("after the refused setup", stockM)
}

// earlyM is the matrix under AuthorizedPrincipalsFile
// /etc/ssh/early/%u, where only alice has a file, listing alice.
var earlyM = []mrow{
	{"alice", "alice", true},
	{"alice", "bob", false},
	{"alicebob", "bob", false},
	{"nopr", "alice", false},
	{"alice", "root", false},
	{"root", "root", false},
	{"admin", "admin", false},
	{"carol", "alice", true},
	{"unknown", "alice", false},
}

const earlyConf = "/etc/ssh/sshd_config.d/00-early.conf"

func (h *host) earlyHost(line string) {
	h.write("alice\n", "/etc/ssh/early/alice", "0644")
	h.write(line+"\n", earlyConf, "0644")
	h.reloadSSHD()
	if got := h.effective()["authorizedprincipalsfile"]; got != "/etc/ssh/early/%u" {
		h.t.Fatalf("sshd does not take %q from %s: authorizedprincipalsfile %q", line, earlyConf, got)
	}
	h.wantM("before setup", earlyM)
}

// Case 5: a drop-in that sorts before the bouncer's sets the principals
// file. setup finds it before changing anything.
func earlierDropIn(t *testing.T, h *host) {
	h.earlyHost("AuthorizedPrincipalsFile /etc/ssh/early/%u")
	snap0 := h.snapshot()
	h.wantStop(1, []string{earlyConf + " line 1 sets AuthorizedPrincipalsFile at global level", "nothing was changed"},
		"setup", "--coordinator", hostCoord)
	h.sameTree("after the refused setup", snap0, h.snapshot())
	h.wantM("after the refused setup", earlyM)
}

// Case 5, second half: the keyword in quotes, which sshd reads as the
// keyword. setup reads it as sshd does and stops before any change.
func earlierQuotedKeyword(t *testing.T, h *host) {
	h.earlyHost(`"AuthorizedPrincipalsFile" /etc/ssh/early/%u`)
	snap0 := h.snapshot()
	h.wantStop(1, []string{earlyConf + " line 1 sets AuthorizedPrincipalsFile at global level", "nothing was changed"},
		"setup", "--coordinator", hostCoord)
	h.wantHUPs("after the refused setup")
	h.sameTree("after the refused setup", snap0, h.snapshot())
	h.wantM("after the refused setup", earlyM)
}

// Case 5, third part: an earlier Match All block sets the principals
// file. For the connections it matches, a Match block's value replaces
// the global one wherever it stands, so it would replace the drop-in
// for every login: setup names it and stops before any change.
func earlierMatchAll(t *testing.T, h *host) {
	h.earlyHost("Match All\n    AuthorizedPrincipalsFile /etc/ssh/early/%u")
	snap0 := h.snapshot()
	pid := h.listenerPID()
	h.wantStop(1, []string{earlyConf + " line 2 sets AuthorizedPrincipalsFile in the Match block at " +
		earlyConf + " line 1 (Match All), which matches every connection", "nothing was changed"},
		"setup", "--coordinator", hostCoord)
	h.wantHUPs("after the refused setup")
	h.sameTree("after the refused setup", snap0, h.snapshot())
	h.wantM("after the refused setup", earlyM)
	if now := h.listenerPID(); now != pid {
		t.Errorf("sshd listener pid %s -> %s after the refused setup", pid, now)
	}
}

// Case 6: a Match block gives bob its own principals file. The bouncer
// cannot decide bob's logins, and setup and check-setup say so.
func matchBlock(t *testing.T, h *host) {
	h.write("bob\n", "/etc/ssh/bob_principals", "0644")
	h.write("Match User bob\n    AuthorizedPrincipalsFile /etc/ssh/bob_principals\n",
		"/etc/ssh/sshd_config.d/60-match.conf", "0644")
	h.reloadSSHD()
	h.wantM("before setup", stockM)
	out := h.setupOK("--coordinator", hostCoord)
	if !strings.Contains(out, "NOT PROTECTED: account bob") {
		t.Errorf("setup does not say that bob is not protected:\n%s", out)
	}
	h.wantBlock()
	h.observeWithServe(stockM)
	// A Match block that hands an account the bouncer gates to another
	// rule is an error: the installation does not work as configured.
	out, code := h.checkSetup("after setup")
	if code != 1 {
		t.Errorf("check-setup with bob's Match block: exit %d, want 1", code)
	}
	for _, w := range []string{"the bouncer does not decide certificate logins for bob", "60-match.conf line 1"} {
		if !strings.Contains(strings.Join(strings.Fields(out), " "), w) {
			t.Errorf("check-setup does not report %q", w)
		}
	}
	h.wantStop(0, []string{"removed"}, "remove")
	h.stopServe()
	h.wantM("after remove", stockM)
}

// Case 9: the drop-in was edited by hand. remove changes nothing.
func dropInEdited(t *testing.T, h *host) {
	h.setupOK("--coordinator", hostCoord)
	h.startServe()
	h.must("echo '# edited by hand' >>" + hostDropIn)
	snap1 := h.snapshot()
	h.wantStop(1, []string{"was changed by hand; delete it yourself", "Nothing was changed"}, "remove")
	h.sameTree("after the refused remove", snap1, h.snapshot())
	h.wantM("after the refused remove", stockM)
	h.must("sed -i '$d' " + hostDropIn)
	h.wantStop(0, []string{"removed"}, "remove")
	h.stopServe()
	h.wantM("after remove", stockM)
}

// stopState is what setup killed after a step must leave behind.
type stopState struct {
	step                         string
	user, config, dropIn, reload bool
	// The record's flags: each step saves its own before acting.
	recUser, recConfig, recDropIn bool
}

var stopStates = []stopState{
	{step: "1"},
	{step: "2", user: true, recUser: true},
	{step: "3", user: true, config: true, recUser: true, recConfig: true},
	{step: "4", user: true, config: true, recUser: true, recConfig: true},
	{step: "5a", user: true, config: true, dropIn: true, recUser: true, recConfig: true, recDropIn: true},
	{step: "5", user: true, config: true, dropIn: true, reload: true, recUser: true, recConfig: true, recDropIn: true},
}

// exists reports whether path exists on the host.
func (h *host) exists(path string) bool {
	_, _, code := h.sh("test -e " + path)
	return code == 0
}

// wantStopState checks the host against what setup killed after
// st.step leaves; hups0 is the number of signals sshd had before.
func (h *host) wantStopState(st stopState, hups0 int) {
	h.t.Helper()
	what := "setup killed after step " + st.step
	if _, _, code := h.sh("getent passwd labgrid-bouncer"); (code == 0) != st.user {
		h.t.Errorf("%s: service user exists=%t, want %t", what, code == 0, st.user)
	}
	if got := h.exists(hostConfig); got != st.config {
		h.t.Errorf("%s: %s exists=%t, want %t", what, hostConfig, got, st.config)
	}
	if got := h.exists(hostDropIn); got != st.dropIn {
		h.t.Errorf("%s: %s exists=%t, want %t", what, hostDropIn, got, st.dropIn)
	}
	var want []string
	if st.reload {
		want = []string{"present"}
	}
	h.wantNewHUPs(what, hups0, want...)
	var rec struct {
		Status                           string
		CreatedUser, WroteConfig, DropIn bool
	}
	if err := json.Unmarshal([]byte(h.must("cat "+hostRecord)), &rec); err != nil {
		h.t.Fatalf("%s: setup record: %v", what, err)
	}
	if rec.Status != "pending" || rec.CreatedUser != st.recUser || rec.WroteConfig != st.recConfig || rec.DropIn != st.recDropIn {
		h.t.Errorf("%s: record %+v, want status pending, CreatedUser %t, WroteConfig %t, DropIn %t",
			what, rec, st.recUser, st.recConfig, st.recDropIn)
	}
}

// Case 10: setup killed after each of its steps leaves that step's
// state, logins follow M, setup refuses to run over the half-finished
// installation, and remove restores the tree; without the record
// remove takes the drop-in away.
func setupKilled(t *testing.T, h *host) {
	snap0 := h.snapshot()
	h.wantM("before setup", stockM)
	kill := func(st stopState) {
		t.Helper()
		hups0 := len(h.hups())
		out, code := h.cmd([]string{"LABGRID_BOUNCER_TEST_STOP=" + st.step}, "setup", "--coordinator", hostCoord)
		if code != 137 || !strings.Contains(out, "killing setup after step "+st.step) {
			t.Fatalf("setup with stop %s: exit %d, want 137 (SIGKILL)\n%s", st.step, code, out)
		}
		h.wantStopState(st, hups0)
		h.wantM("setup killed after step "+st.step, stockM)
	}
	for _, st := range stopStates {
		kill(st)
		h.wantStop(1, []string{"a previous setup did not finish"}, "setup", "--coordinator", hostCoord)
		hups0 := len(h.hups())
		h.wantStop(0, []string{"removed"}, "remove")
		// remove reloads sshd only when a drop-in may be in place.
		var want []string
		if st.dropIn {
			want = []string{"absent"}
		}
		h.wantNewHUPs("remove after setup was killed after step "+st.step, hups0, want...)
		h.sameTree("remove after setup was killed after step "+st.step, snap0, h.snapshot())
		h.wantM("after remove", stockM)
	}

	kill(stopStates[len(stopStates)-1])
	h.must("rm " + hostRecord)
	h.wantStop(1, []string{hostDropIn + " exists without a setup record"}, "setup", "--coordinator", hostCoord)
	hups0 := len(h.hups())
	h.wantStop(0, []string{"there is no setup record", "still on this host", "labgrid-bouncer"}, "remove")
	if h.exists(hostDropIn) {
		t.Errorf("remove without a record left the drop-in")
	}
	h.wantNewHUPs("remove without a record", hups0, "absent")
	h.wantM("after remove without a record", stockM)
	h.must("userdel labgrid-bouncer; getent group labgrid-bouncer >/dev/null && groupdel labgrid-bouncer; " +
		"rm -rf /etc/labgrid-bouncer /var/lib/labgrid-bouncer")
	h.sameTree("after remove without a record and removing the rest by hand", snap0, h.snapshot())
}

// Case 11: sshd_config does not include the drop-in directory.
func noInclude(t *testing.T, h *host) {
	h.must(`sed -i '\|^Include /etc/ssh/sshd_config.d/\*.conf|d' /etc/ssh/sshd_config`)
	h.reloadSSHD()
	snap0 := h.snapshot()
	h.wantStop(1, []string{"does not include /etc/ssh/sshd_config.d", "    Include /etc/ssh/sshd_config.d/*.conf", "nothing was changed"},
		"setup", "--coordinator", hostCoord)
	h.sameTree("after the refused setup", snap0, h.snapshot())
	h.wantM("after the refused setup", stockM)
}

// Case 12: --dry-run lists the six steps and changes nothing.
func dryRun(t *testing.T, h *host) {
	snap0 := h.snapshot()
	out := h.wantStop(0, []string{"dry run: nothing was changed"}, "setup", "--dry-run", "--coordinator", hostCoord)
	var got []string
	for _, l := range strings.Split(out, "\n") {
		if s, ok := strings.CutPrefix(l, "would: "); ok {
			got = append(got, s)
		}
	}
	want := []string{
		"create /var/lib/labgrid-bouncer (0700) if missing and write the setup record",
		"create the system group and user labgrid-bouncer if missing",
		"create /etc/labgrid-bouncer (0755) if missing and write " + hostConfig + " (mode observe)",
		"check that labgrid-bouncer can load the configuration, and print the unit for your service manager (no systemd)",
		"write " + hostDropIn + ", test it with sshd -t, verify it with sshd -T and reload sshd",
		"mark the setup record complete",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("dry run steps:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if n := len(h.hups()); n != 0 {
		t.Errorf("dry run signalled sshd %d times", n)
	}
	h.sameTree("after setup --dry-run", snap0, h.snapshot())
	h.wantM("after setup --dry-run", stockM)
}

// cmPage is the documentation page whose section on hosts under
// configuration management lists the files to deploy.
const cmPage = "docs/special-hosts.md"

// cmBlocks are the fenced blocks of that page.
type cmBlocks struct{ accounts, config, unit, dropIn string }

// docsCM parses that page, so that a test following it fails when
// the documentation drifts from what works.
func docsCM(t *testing.T) cmBlocks {
	t.Helper()
	data, err := os.ReadFile("../../" + cmPage)
	if err != nil {
		t.Fatal(err)
	}
	const heading = "\n## Hosts under configuration management\n"
	_, sec, ok := strings.Cut(string(data), heading)
	if !ok {
		t.Fatalf("%s has no section %q", cmPage, strings.TrimSpace(heading))
	}
	sec, _, _ = strings.Cut(sec, "\n## ")
	var blocks []string
	var cur []string
	indent, in := "", false
	for _, l := range strings.Split(sec, "\n") {
		trim := strings.TrimLeft(l, " ")
		switch {
		case strings.HasPrefix(trim, "```") && !in:
			in, indent, cur = true, l[:len(l)-len(trim)], nil
		case strings.HasPrefix(trim, "```"):
			in = false
			blocks = append(blocks, strings.Join(cur, "\n")+"\n")
		case in:
			cur = append(cur, strings.TrimPrefix(l, indent))
		}
	}
	var b cmBlocks
	for _, blk := range blocks {
		switch {
		case strings.Contains(blk, "useradd "):
			b.accounts = blk
		case strings.Contains(blk, "socket_group = "):
			b.config = blk
		case strings.Contains(blk, "[Service]"):
			b.unit = blk
		case strings.Contains(blk, "AuthorizedPrincipalsCommand "):
			b.dropIn = blk
		}
	}
	if b.accounts == "" || b.config == "" || b.unit == "" || b.dropIn == "" {
		t.Fatalf("%s: missing a block (accounts, config, unit, drop-in): %q", cmPage, blocks)
	}
	return b
}

// unitValue returns the value of key in a systemd unit text.
func unitValue(unit, key string) string {
	for _, l := range strings.Split(unit, "\n") {
		if v, ok := strings.CutPrefix(l, key+"="); ok {
			return v
		}
	}
	return ""
}

// Case 13: installed by hand from the documentation page on
// configuration management: the service account, the configuration,
// the drop-in, and of the unit what a host without systemd can use
// (its directories and ExecStart); check-setup accepts it.
func installedByHand(t *testing.T, h *host) {
	b := docsCM(t)
	h.wantM("before", stockM)
	h.must(b.accounts + "mkdir -m 0755 /etc/labgrid-bouncer\n")
	var cfg []string
	for _, l := range strings.Split(b.config, "\n") {
		if strings.HasPrefix(l, "coordinator = ") {
			l = "coordinator = \"" + hostCoord + "\""
		}
		cfg = append(cfg, l)
	}
	h.write(strings.Join(cfg, "\n"), hostConfig, "0644")
	h.write(b.dropIn, hostDropIn, "0644")
	h.reloadSSHD()
	h.wantBlock()
	h.wantM("installed by hand, serve not started yet", stockM)
	exec := unitValue(b.unit, "ExecStart")
	if exec != hostBin+" serve" {
		t.Fatalf("%s unit: ExecStart=%q, want %q", cmPage, exec, hostBin+" serve")
	}
	for _, d := range []struct{ key, base string }{{"RuntimeDirectory", "/run/"}, {"StateDirectory", "/var/lib/"}} {
		name, mode := unitValue(b.unit, d.key), unitValue(b.unit, d.key+"Mode")
		if name == "" || mode == "" {
			t.Fatalf("%s unit lacks %s or %sMode", cmPage, d.key, d.key)
		}
		h.must("install -d -m " + mode + " " + d.base + name)
	}
	h.startServeCmd(exec)
	h.wantM("installed by hand, serve running", stockM)
	if !poll(2*time.Second, func() bool { return h.observed() > 0 }) {
		t.Errorf("report counts no login attempts after logins in observe mode")
	}
	h.wantCheckSetup("installed by hand", "sshd: sshd asks the bouncer through the principals and keys commands for every account in /etc/passwd")
}

// labgridM: certificates into the shared account labgrid, whose
// principals file lists admin and lab.
var labgridM = []mrow{
	{"alicelab", "labgrid", true},
	{"boblab", "labgrid", true},
	{"admin", "labgrid", true},
	{"alice", "labgrid", false},
}

// Case 14: the host this project is for. Hardening and the principals
// file in drop-ins, a Match block for root, one shared account. The
// operator writes the configuration, then runs setup; in observe mode
// every certificate gets the answer it got before.
func sharedAccountHost(t *testing.T, h *host) {
	h.write("PasswordAuthentication no\nKbdInteractiveAuthentication no\n", "/etc/ssh/sshd_config.d/40-hardening.conf", "0644")
	h.write("AuthorizedPrincipalsFile /etc/ssh/auth_principals/%u\n", "/etc/ssh/sshd_config.d/55-principals.conf", "0644")
	h.write("Match User root\n    AllowTcpForwarding no\n", "/etc/ssh/sshd_config.d/99-root.conf", "0644")
	h.write("admin\nlab\n", "/etc/ssh/auth_principals/labgrid", "0644")
	h.reloadSSHD()
	h.wantM("before setup", labgridM)
	h.write(`mode = "observe"
coordinator = "`+hostCoord+`"
previous_principals_file = "/etc/ssh/auth_principals/%u"
socket_group = "labgrid-bouncer"
accounts = ["labgrid"]
bypass_principals = ["admin"]
require_principals = ["lab"]
`, hostConfig, "0644")
	h.setupOK()
	h.wantBlock()
	h.observeWithServe(labgridM)
	h.wantCheckSetup("after setup", "previous rule: answers with /etc/ssh/auth_principals/%u",
		"password logins: off for every account in /etc/passwd")
	h.wantStop(0, []string{"removed", "kept " + hostConfig + ": setup did not write it"}, "remove")
	h.stopServe()
	h.wantM("after remove", labgridM)
}

// unsafeM is the matrix while config.toml can be changed by others than
// root: the check answers no certificate login, exempt ones included,
// and only authorized_keys still lets carol in.
var unsafeM = []mrow{
	{"alice", "alice", false},
	{"alicebob", "bob", false},
	{"admin", "admin", false},
	{"carol", "alice", true},
}

// Case 15: a configuration file others than root may change. setup
// stops before any change; once installed, check-setup reports an
// error and the check refuses, in observe and in enforce mode.
func unsafeConfig(t *testing.T, h *host) {
	h.must("mkdir -p /etc/labgrid-bouncer && chmod 0755 /etc/labgrid-bouncer")
	h.write("mode = \"observe\"\ncoordinator = \""+hostCoord+"\"\n", hostConfig, "0664")
	snap0 := h.snapshot()
	h.wantStop(1, []string{hostConfig, "not writable by group or others", "nothing was changed"},
		"setup", "--coordinator", hostCoord)
	h.wantHUPs("after the refused setup")
	h.sameTree("after the refused setup", snap0, h.snapshot())
	h.wantM("after the refused setup", stockM)
	h.must("rm -rf /etc/labgrid-bouncer")

	h.setupOK("--coordinator", hostCoord)
	h.startServe()
	h.wantM("observe mode, safe configuration", stockM)

	h.must("chmod 0664 " + hostConfig)
	out, code := h.checkSetup("with a group-writable configuration")
	if code != 1 || !strings.Contains(flat(out), "error configuration files: "+hostConfig) {
		t.Errorf("check-setup with a group-writable configuration: exit %d, want 1 and an error naming %s", code, hostConfig)
	}
	mark := strings.Count(h.must("cat "+hostSyslog), "\n")
	h.wantM("observe mode, group-writable configuration", unsafeM)
	if !strings.Contains(h.must(fmt.Sprintf("tail -n +%d %s", mark+1, hostSyslog)), "check: configuration file is not safe") {
		t.Error("the check did not log why it refused")
	}
	h.must(`sed -i 's/^mode = "observe"/mode = "enforce"/' ` + hostConfig + " && chmod 0664 " + hostConfig)
	h.wantM("enforce mode, group-writable configuration", unsafeM)

	h.must(`sed -i 's/^mode = "enforce"/mode = "observe"/' ` + hostConfig + " && chmod 0644 " + hostConfig)
	h.wantM("observe mode, configuration safe again", stockM)
	h.wantStop(0, []string{"removed"}, "remove", "--purge")
	h.stopServe()
	h.wantM("after remove", stockM)
}
