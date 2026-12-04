// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

//go:build integration && systemd

// The rig of TestSystemd. It starts a PRIVILEGED container with
// systemd as init. Such a container sees the devices of the machine
// it runs on: its login prompt can take over that machine's console
// and its device services can disturb the display. A nested-Docker
// sandbox does not prevent this. Run it only inside a disposable
// virtual machine:
//   LB_VM=1 make integration-systemd

package integration

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// needVM skips t unless it runs inside the disposable virtual machine.
func needVM(t *testing.T) {
	t.Helper()
	if os.Getenv("LB_VM") != "1" {
		t.Skip("TestSystemd starts a privileged container with systemd as init; " +
			"run it only inside a disposable virtual machine with LB_VM=1 (see README.md)")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatal("docker CLI not found")
	}
}

func sdImage(base string) string {
	return prefix + "sd:" + strings.NewReplacer(":", "-", ".", "-").Replace(base)
}

// sdRig is the coordinator and the laptop of the labgrid topology and
// rack-01, a host image of base with systemd as init. The stock
// exporter runs beside the coordinator under the name rack-01, so
// rack-01 itself carries only what a distribution ships.
type sdRig struct {
	*rig
	base string
}

func newSDRig(t *testing.T, base, bin string) *sdRig {
	t.Helper()
	s := &sdRig{rig: &rig{dir: t.TempDir(), mode: perUserAccount}, base: base}
	if err := os.Chmod(s.dir, 0o755); err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	must(t)(run(20*time.Minute, "", "docker", "build", "-q", "-t", image, "."))
	buildHostImage(t, base)
	must(t)(run(20*time.Minute, "", "docker", "build", "-q", "-t", sdImage(base),
		"--build-arg", "BASE="+hostImage(base), "-f", "systemd.Dockerfile", "."))
	t.Logf("images for %s ready in %v", base, time.Since(t0).Round(time.Second))

	removeAll := func() {
		_, _ = docker("rm", "-f", coordC, rackC, laptopC)
		_, _ = docker("network", "rm", netName)
	}
	removeAll()
	t.Cleanup(removeAll)
	t.Cleanup(func() {
		if t.Failed() {
			s.h(t).sdDump()
			if out, err := on(coordC, "tail", "-n", "40", coordLog); err == nil {
				t.Logf("==== coordinator\n%s", out)
			}
		}
	})
	for name, body := range map[string]string{
		"coord-loop.sh":    coordLoop,
		"sd-exporter.sh":   sdExporter,
		"obs-laptop.sh":    obsLaptopSetup,
		"sd-exporter.yaml": sdExporterYAML,
	} {
		if err := os.WriteFile(filepath.Join(s.dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	must(t)(docker("network", "create", netName))
	must(t)(docker("run", "-d", "--init", "--name", coordC, "--hostname", "coord",
		"--network", netName, "--network-alias", "coord", "-v", s.dir+":/shared",
		image, "sleep", "infinity"))
	must(t)(docker("run", "-d", "--init", "--name", laptopC, "--hostname", "laptop",
		"--network", netName, "--network-alias", "laptop", "-v", s.dir+":/shared",
		image, "sleep", "infinity"))
	// systemd as PID 1 needs the privileged container and its own
	// cgroup namespace; /run must be a tmpfs it owns.
	must(t)(docker("run", "-d", "--privileged", "--cgroupns=private",
		"--tmpfs", "/run", "--tmpfs", "/run/lock",
		"--name", rackC, "--hostname", "rack-01",
		"--network", netName, "--network-alias", "rack-01", sdImage(base)))
	must(t)(docker("exec", "-d", coordC, "sh", "/shared/coord-loop.sh"))
	must(t)(docker("exec", "-d", coordC, "sh", "/shared/sd-exporter.sh"))
	must(t)(on(laptopC, "sh", "/shared/obs-laptop.sh"))

	h := s.h(t)
	var state string
	if !poll(90*time.Second, func() bool {
		state, _, _ = h.sh("systemctl is-system-running")
		state = strings.TrimSpace(state)
		return state == "running" || state == "degraded"
	}) {
		t.Fatalf("systemd did not finish booting: %q", state)
	}
	if state == "degraded" {
		out, _, _ := h.sh("systemctl --failed --no-legend --plain")
		t.Logf("LOG %s booted degraded:\n%s", base, out)
	}
	must(t)(docker("cp", bin, rackC+":"+hostBin))
	h.must("chown root:root " + hostBin + " && chmod 0755 " + hostBin)
	t.Logf("rack-01 (%s): %s; %s", base, strings.TrimSpace(h.must("ssh -V 2>&1")),
		strings.TrimSpace(h.must("systemctl --version | head -1")))
	// Refused logins must not get 127.0.0.1 penalised where sshd knows
	// PerSourcePenalties; the file sorts after the bouncer's drop-in.
	if _, _, code := h.sh("sshd -t -o PerSourcePenalties=no 2>/dev/null"); code == 0 {
		h.write("PerSourcePenalties no\n", "/etc/ssh/sshd_config.d/10-test.conf", "0644")
		c := h.cursor()
		h.must("systemctl reload ssh.service")
		h.sshdUp(c)
	}
	s.waitResources(t)
	s.ensurePlaces(t)
	return s
}

// fresh undoes what an earlier case may have left: an installation,
// held places and test processes.
func (s *sdRig) fresh(t *testing.T) {
	t.Helper()
	h := s.h(t)
	s.cleanScopes(t)
	if _, _, code := h.sh("test -e " + hostRecord); code == 0 {
		c := h.cursor()
		out, code := h.cmd(nil, "remove", "--purge")
		if code != 0 {
			t.Fatalf("cleaning up after an earlier case: remove --purge: exit %d\n%s", code, out)
		}
		s.sshdActed(t, c, out)
	}
	h.sh("rm -rf /etc/labgrid-bouncer")
}

// h is rack-01 for test t.
func (s *sdRig) h(t *testing.T) *host {
	return &host{t: t, name: rackC, base: s.base}
}

const sdExporterYAML = `board-01:
  NetworkSerialPort:
    host: 127.0.0.1
    port: 4000
    speed: 115200
board-02:
  NetworkSerialPort:
    host: 127.0.0.1
    port: 4001
    speed: 115200
`

// sdExporter runs the stock exporter on the coordinator's container
// under the name rack-01: its resources are rack-01's for the bouncer.
const sdExporter = `#!/bin/sh
while :; do
  labgrid-exporter --isolated -c ` + coordAddr + ` -n rack-01 --hostname rack-01 /shared/sd-exporter.yaml
  sleep 1
done >>` + exporterLog + ` 2>&1
`

func (h *host) sdDump() {
	for _, c := range []string{
		"systemctl --no-pager status labgrid-bouncer ssh.service ssh.socket 2>&1 | tail -n 40",
		"journalctl --no-pager -o short-precise -u labgrid-bouncer -n 120",
		"journalctl --no-pager -o short-precise -t labgrid-bouncer -n 60",
		"journalctl --no-pager -o short-precise -u ssh.service -u ssh.socket -n 60",
		"loginctl list-sessions --no-legend; ps -eo pid,ppid,user,cgroup:60,args --forest | grep -v ' \\[' | tail -n 60",
	} {
		out, errOut, _ := h.sh(c)
		h.t.Logf("==== %s: %s\n%s%s", h.name, c, out, errOut)
	}
}

// cursor is the journal's position now.
func (h *host) cursor() string {
	h.t.Helper()
	out := h.must("journalctl -q -n 1 --show-cursor -o cat --no-pager | sed -n 's/^-- cursor: //p'")
	c := strings.TrimSpace(out)
	if c == "" {
		h.t.Fatal("journalctl printed no cursor")
	}
	return c
}

// journal returns the entries after cursor that match the journalctl
// filter args, one message per line.
func (h *host) journal(cursor string, args ...string) string {
	q := make([]string, len(args))
	for i, a := range args {
		q[i] = shellQuote(a)
	}
	out, _, _ := h.sh("journalctl -q --no-pager -o cat --after-cursor=" + shellQuote(cursor) + " " + strings.Join(q, " "))
	return out
}

// waitJournal polls the journal after cursor for a line matching re
// and returns its submatches.
func (h *host) waitJournal(cursor string, re *regexp.Regexp, d time.Duration, args ...string) []string {
	var m []string
	poll(d, func() bool {
		for _, l := range strings.Split(h.journal(cursor, args...), "\n") {
			if m = re.FindStringSubmatch(l); m != nil {
				return true
			}
		}
		return false
	})
	return m
}

// show returns systemctl show's properties of unit.
func (h *host) show(unit string, props ...string) map[string]string {
	h.t.Helper()
	out := h.must("systemctl show " + unit + " -p " + strings.Join(props, ","))
	m := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			m[k] = v
		}
	}
	return m
}

// sshdUp waits until sshd announced its listener after cursor: a
// reload or restart re-executes it, and a connection before that is
// refused or meets the old configuration.
func (h *host) sshdUp(cursor string) {
	h.t.Helper()
	re := regexp.MustCompile(`Server listening on 0\.0\.0\.0 port 22`)
	if h.waitJournal(cursor, re, 15*time.Second, "-u", "ssh.service") == nil {
		h.t.Fatalf("sshd did not listen again after the reload:\n%s", h.journal(cursor, "-u", "ssh.service"))
	}
}

// checks counts the check's own log lines (sshd runs it; the daemon's
// lines carry no query) after cursor.
func (h *host) checks(cursor string) int {
	n := 0
	for _, l := range strings.Split(h.journal(cursor, "-t", "labgrid-bouncer"), "\n") {
		if strings.Contains(l, "query=") {
			n++
		}
	}
	return n
}

// bg starts script in rack-01 detached from the test.
func (h *host) bg(script string) {
	h.t.Helper()
	must(h.t)(docker("exec", "-d", h.name, "sh", "-c", script))
}

// pidOf returns the pid of the one process whose command line is
// exactly cmd, or 0.
func (h *host) pidOf(cmd string) int {
	out, _, _ := h.sh("pgrep -x -f " + shellQuote(cmd))
	f := strings.Fields(out)
	if len(f) != 1 {
		return 0
	}
	n, _ := strconv.Atoi(f[0])
	return n
}

func (h *host) alive(cmd string) bool {
	_, _, code := h.sh("pgrep -x -f " + shellQuote(cmd))
	return code == 0
}

// sshLine is the ssh command line on rack-01 for identity key into
// account running remote.
func sshLine(key, account, remote string) string {
	return strings.Join(sshArgs(key, account), " ") + " 127.0.0.1 " + shellQuote(remote)
}

// cgroupOf is the cgroup path of pid.
func (h *host) cgroupOf(pid int) string {
	out, _, _ := h.sh(fmt.Sprintf("sed -n 's/^0:://p' /proc/%d/cgroup", pid))
	return strings.TrimSpace(out)
}

// unitClean fails t when systemd logged a problem with the unit's
// directives or systemd-analyze verify objects to it.
func (h *host) unitClean() {
	h.t.Helper()
	out, errOut, code := h.sh("systemd-analyze verify /etc/systemd/system/labgrid-bouncer.service")
	all := strings.TrimSpace(out + errOut)
	h.t.Logf("LOG %s: systemd-analyze verify: exit %d, %q", h.base, code, all)
	if code != 0 || all != "" {
		h.t.Errorf("systemd-analyze verify of the unit: exit %d:\n%s", code, all)
	}
	bad := regexp.MustCompile(`labgrid-bouncer\.service.*(Unknown key|Unknown section|Failed to parse|Unknown lvalue|ignoring)`)
	j, _, _ := h.sh("journalctl -q --no-pager -o cat -b")
	for _, l := range strings.Split(j, "\n") {
		if bad.MatchString(l) {
			h.t.Errorf("systemd about the unit: %s", l)
		}
	}
}
