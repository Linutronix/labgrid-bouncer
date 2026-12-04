// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package sshdconf

import (
	"errors"
	"os"
	"strings"
	"testing"
)

// showSSH is systemctl show for Debian's ssh.service, as systemd 257
// prints it.
const showSSH = "LoadState=loaded\n" +
	"ExecStart={ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D $SSHD_OPTS ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }\n" +
	"Environment=\n" +
	"EnvironmentFiles=/etc/default/ssh (ignore_errors=yes)\n"

const showKeys = " -p LoadState -p ExecStart -p Environment -p EnvironmentFiles "

func (h *fakeHost) unit(unit, show string) {
	h.reply["systemctl show"+showKeys+unit] = fakeReply{out: show}
}

// listener makes pid a listening sshd with the given /proc cmdline
// (NUL-separated arguments, or one title) in the given cgroup.
func (h *fakeHost) listener(t *testing.T, pid int, cgroup string, argv ...string) {
	t.Helper()
	h.listen(t, "777")
	h.proc(t, pid, 1, "sshd", "777")
	h.cmdline(t, pid, argv...)
	if cgroup != "" {
		h.write(t, "/proc/"+itoa(pid)+"/cgroup", "0::"+cgroup+"\n")
	}
}

func startOf(t *testing.T, h *fakeHost) Start {
	return StartOf(t.Context(), h.Sys, Masters(h.Sys))
}

func TestStartFromArguments(t *testing.T) {
	h := noSystemdHost(t)
	h.listener(t, 300, "", "/usr/sbin/sshd", "-D", "-o", "PasswordAuthentication yes")
	st := startOf(t, h)
	if strings.Join(st.Argv, "|") != "/usr/sbin/sshd|-D|-o|PasswordAuthentication yes" || st.From != "the running sshd (pid 300)" {
		t.Fatalf("%+v", st)
	}
}

// A title is read back only when no argument can have held a blank;
// without a unit to read, anything else is unknown.
func TestStartFromTitle(t *testing.T) {
	for title, want := range map[string]string{
		"sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups":                                      "/usr/sbin/sshd -D",
		"sshd: /usr/sbin/sshd -D -oPasswordAuthentication=yes -p 2222 [listener] 0 of 10-100 startups": "/usr/sbin/sshd -D -oPasswordAuthentication=yes -p 2222",
		"sshd: /usr/sbin/sshd -D -o PasswordAuthentication yes [listener] 0 of 10-100 startups":        "",
		"sshd: /usr/sbin/sshd -D -o PasswordAuthentication [listener] 0 of 10-100 startups":            "",
		"sshd: /usr/sbin/sshd -D -f /etc/ssh/lab config [listener] 0 of 10-100 startups":               "",
		"sshd: /usr/sbin/sshd -D -o PasswordAuthentication=yes -o AuthorizedKeysFile=.ssh/au":          "",
	} {
		h := noSystemdHost(t)
		h.listener(t, 300, "", title)
		st := startOf(t, h)
		got := strings.Join(st.Argv, " ")
		if got != want {
			t.Errorf("%q: argv %q, want %q", title, got, want)
		}
		if want == "" && (st.Argv != nil || !strings.Contains(st.Why, "pid 300")) {
			t.Errorf("%q: %+v", title, st)
		}
	}
}

// A rewritten title sends StartOf to the master's unit, whose
// $SSHD_OPTS comes from its environment file.
func TestStartFromUnit(t *testing.T) {
	h := systemdHost(t, "ssh.service")
	h.listener(t, 300, "/system.slice/ssh.service", "sshd: /usr/sbin/sshd -D -o PasswordAuthentication [listener] 0 of 10-100 startups")
	h.unit("ssh.service", showSSH)
	h.write(t, "/etc/default/ssh", "# Options to pass to sshd\nSSHD_OPTS=\"-o 'PasswordAuthentication yes'\"\n")
	if st := startOf(t, h); st.Argv != nil || !strings.Contains(st.Why, "/etc/default/ssh") {
		t.Errorf("quotes inside a value: %+v", st)
	}
	h.write(t, "/etc/default/ssh", "# Options to pass to sshd\nSSHD_OPTS=\"-o PasswordAuthentication=yes\"\n")
	st := startOf(t, h)
	if strings.Join(st.Argv, " ") != "/usr/sbin/sshd -D -o PasswordAuthentication=yes" || st.From != "ssh.service (with /etc/default/ssh)" {
		t.Fatalf("%+v", st)
	}
}

// The running title and the unit disagree: the unit changed, or sshd
// was started by hand; neither is taken.
func TestStartTitleAndUnitDisagree(t *testing.T) {
	h := systemdHost(t, "ssh.service")
	h.listener(t, 300, "/system.slice/ssh.service", "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups")
	h.unit("ssh.service", showSSH)
	h.write(t, "/etc/default/ssh", "SSHD_OPTS='-o PasswordAuthentication=yes'\n")
	if st := startOf(t, h); st.Argv != nil || !strings.Contains(st.Why, "unit changed") {
		t.Fatalf("%+v", st)
	}
	h.write(t, "/etc/default/ssh", "SSHD_OPTS=\n")
	if st := startOf(t, h); strings.Join(st.Argv, " ") != "/usr/sbin/sshd -D" {
		t.Fatalf("%+v", st)
	}
}

// Socket activation: no master runs; the socket's service says how
// sshd is started, per connection (Accept=yes) or at the first one.
func TestStartSocketActivated(t *testing.T) {
	h := systemdHost(t, "ssh.socket")
	h.reply["systemctl show -p Accept -p Triggers ssh.socket"] = fakeReply{out: "Accept=yes\nTriggers=\n"}
	h.unit("ssh@0.service", strings.Replace(showSSH, "-D $SSHD_OPTS", "-i $SSHD_OPTS", 1))
	h.write(t, "/etc/default/ssh", "SSHD_OPTS=-oPasswordAuthentication=yes\n")
	st := startOf(t, h)
	if strings.Join(st.Argv, " ") != "/usr/sbin/sshd -i -oPasswordAuthentication=yes" || !strings.HasPrefix(st.From, "ssh@0.service") {
		t.Fatalf("%+v", st)
	}

	h = systemdHost(t, "ssh.socket")
	h.reply["systemctl show -p Accept -p Triggers ssh.socket"] = fakeReply{out: "Accept=no\nTriggers=ssh.service\n"}
	h.unit("ssh.service", showSSH)
	if st := startOf(t, h); strings.Join(st.Argv, " ") != "/usr/sbin/sshd -D" || st.From != "ssh.service" {
		t.Fatalf("%+v", st)
	}
}

// sshd is down: the service that would start it is read; without
// systemd nothing tells.
func TestStartNothingRuns(t *testing.T) {
	h := systemdHost(t)
	h.reply["systemctl show -p LoadState ssh.service"] = fakeReply{out: "LoadState=loaded\n"}
	h.unit("ssh.service", showSSH)
	if st := startOf(t, h); strings.Join(st.Argv, " ") != "/usr/sbin/sshd -D" {
		t.Fatalf("%+v", st)
	}
	h = noSystemdHost(t)
	if st := startOf(t, h); st.Argv != nil || st.Why == "" {
		t.Fatalf("%+v", st)
	}
}

func TestStartUnitUnreadable(t *testing.T) {
	for name, show := range map[string]string{
		"two commands": showSSH + "ExecStart={ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D -p 2222 ; ignore_errors=no ; start_time=[n/a] }\n",
		"not loaded":   "LoadState=not-found\n",
		"quoted env":   strings.Replace(showSSH, "Environment=\n", "Environment=\"SSHD_OPTS=-o A=b\"\n", 1),
		"inner $":      strings.Replace(showSSH, "$SSHD_OPTS", "-o${X}", 1),
	} {
		h := systemdHost(t, "ssh.service")
		h.listener(t, 300, "/system.slice/ssh.service", "sshd: /usr/sbin/sshd -D -o A [listener]")
		h.unit("ssh.service", show)
		if st := startOf(t, h); st.Argv != nil || st.Why == "" {
			t.Errorf("%s: %+v", name, st)
		}
	}
}

func TestParseEnvFile(t *testing.T) {
	for text, want := range map[string]string{
		"SSHD_OPTS=":                      "",
		"# c\n\nSSHD_OPTS=-D\n":           "-D",
		`SSHD_OPTS="-o A=b -p 22"`:        "-o A=b -p 22",
		`SSHD_OPTS='-o A=b'`:              "-o A=b",
		"SSHD_OPTS=-x\nSSHD_OPTS=-o A=b":  "!",
		"export SSHD_OPTS=-D":             "!",
		`SSHD_OPTS="-o \"A b\""`:          "!",
		"SSHD_OPTS=\"-o A=b \\\n -p 22\"": "!",
		`SSHD_OPTS="$OTHER"`:              "!",
		"SSHD_OPTS=-D # comment":          "!",
		"SSHD_OPTS=-D\nOTHER=`date`":      "!",
	} {
		env := map[string]string{}
		err := ParseEnvFile([]byte(text), env)
		switch {
		case want == "!" && err == nil:
			t.Errorf("%q: read as %q", text, env["SSHD_OPTS"])
		case want != "!" && (err != nil || env["SSHD_OPTS"] != want):
			t.Errorf("%q: %q %v, want %q", text, env["SSHD_OPTS"], err, want)
		}
	}
}

func TestListenPorts(t *testing.T) {
	h := noSystemdHost(t)
	h.listener(t, 300, "", "/usr/sbin/sshd", "-D")
	if got := h.Sys.ListenPorts(300); len(got) != 1 || got[0] != 22 {
		t.Errorf("ports %v", got)
	}
	if got := h.Sys.ListenPorts(301); len(got) != 0 {
		t.Errorf("ports of another pid %v", got)
	}
}

// $SSHD_OPTS set by systemd's manager environment only, as
// systemctl set-environment does; the unit's own setting wins.
func TestStartManagerEnvironment(t *testing.T) {
	h := systemdHost(t, "ssh.service")
	h.reply["systemctl show -p LoadState ssh.service"] = fakeReply{out: "LoadState=loaded\n"}
	h.unit("ssh.service", showSSH)
	h.reply["systemctl show-environment"] = fakeReply{out: "LANG=C.UTF-8\nSSHD_OPTS=-oPasswordAuthentication=yes\n"}
	if st := startOf(t, h); strings.Join(st.Argv, " ") != "/usr/sbin/sshd -D -oPasswordAuthentication=yes" {
		t.Errorf("%+v", st)
	}
	h.write(t, "/etc/default/ssh", "SSHD_OPTS=\n")
	if st := startOf(t, h); strings.Join(st.Argv, " ") != "/usr/sbin/sshd -D" {
		t.Errorf("unit's own setting: %+v", st)
	}
	h = systemdHost(t, "ssh.service")
	h.reply["systemctl show -p LoadState ssh.service"] = fakeReply{out: "LoadState=loaded\n"}
	h.unit("ssh.service", showSSH)
	h.reply["systemctl show-environment"] = fakeReply{err: errors.New("exit status 1")}
	if st := startOf(t, h); st.Argv != nil || !strings.Contains(st.Why, "manager environment") {
		t.Errorf("unreadable: %+v", st)
	}
}

// sshd opens a relative -f, -h or -c file from its working directory:
// the running master's, or the unit's (/ unless WorkingDirectory says
// otherwise); not from the directory check-setup runs in.
func TestStartRelativeFiles(t *testing.T) {
	h := noSystemdHost(t)
	// The directory a running sshd is in now is not the one it was
	// started in: a relative file leaves its options unknown.
	h.listener(t, 300, "", "/usr/sbin/sshd", "-D", "-f", "alt_config", "-hkeys/host", "-o", "PasswordAuthentication=yes")
	if err := os.Symlink("/etc/ssh", h.Root+"/proc/300/cwd"); err != nil {
		t.Fatal(err)
	}
	if st := startOf(t, h); st.Argv != nil || !strings.Contains(st.Why, "relative path alt_config") {
		t.Errorf("relative file: %+v", st)
	}
	h = noSystemdHost(t)
	h.listener(t, 300, "", "/usr/sbin/sshd", "-D", "-f", "/etc/ssh/alt_config", "-o", "PasswordAuthentication=yes")
	if st := startOf(t, h); strings.Join(st.Argv, " ") != "/usr/sbin/sshd -D -f /etc/ssh/alt_config -o PasswordAuthentication=yes" {
		t.Errorf("absolute file: %+v", st)
	}

	h = systemdHost(t, "ssh.service")
	h.unit("ssh.service", showSSH)
	h.write(t, "/etc/default/ssh", "SSHD_OPTS=\"-f alt_config\"\n")
	if st := startOf(t, h); strings.Join(st.Argv, " ") != "/usr/sbin/sshd -D -f /alt_config" {
		t.Errorf("unit: %+v", st)
	}
	h.reply["systemctl show -p WorkingDirectory ssh.service"] = fakeReply{out: "WorkingDirectory=/\n"}
	if st := startOf(t, h); strings.Join(st.Argv, " ") != "/usr/sbin/sshd -D -f /alt_config" {
		t.Errorf("unit with WorkingDirectory=/: %+v", st)
	}
	h.reply["systemctl show -p WorkingDirectory ssh.service"] = fakeReply{out: "WorkingDirectory=/etc/ssh\n"}
	if st := startOf(t, h); st.Argv != nil || !strings.Contains(st.Why, "WorkingDirectory") {
		t.Errorf("unit with WorkingDirectory: %+v", st)
	}
	h.reply["systemctl show -p WorkingDirectory ssh.service"] = fakeReply{out: "WorkingDirectory=~\n"}
	if st := startOf(t, h); st.Argv != nil || !strings.Contains(st.Why, "WorkingDirectory") {
		t.Errorf("unit with WorkingDirectory=~: %+v", st)
	}
}
