// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package integration

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Paths on the host images of TestSetup.
const (
	hostBin       = "/usr/local/bin/labgrid-bouncer"
	hostDropIn    = "/etc/ssh/sshd_config.d/00-labgrid-bouncer.conf"
	hostRecord    = "/var/lib/labgrid-bouncer/setup.json"
	hostConfig    = "/etc/labgrid-bouncer/config.toml"
	hostSocket    = "/run/labgrid-bouncer/check.sock"
	hostServeLog  = "/var/log/labgrid-bouncer.log"
	hostSSHDLog   = "/var/log/sshd.log"
	hostSyslog    = "/var/log/syslog"
	hostKillLog   = "/var/log/kill-wrapper.log"
	hostSSHDCalls = "/var/log/sshd-wrapper.log"
	hostTestHUPs  = "/var/log/test-hups.log"
	hostCoord     = "coord:20408"
)

// needSandbox skips t outside the disposable virtual machine.
func needSandbox(t *testing.T) {
	t.Helper()
	if os.Getenv("LB_SANDBOX") != "1" {
		t.Skip("integration test creates containers; run it only in a " +
			"disposable virtual machine with LB_SANDBOX=1 (see README.md)")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatal("docker CLI not found")
	}
}

// buildBinary builds the product, statically, into dir.
func buildBinary(t *testing.T, dir string) string {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "labgrid-bouncer")
	// teststop: setup honours LABGRID_BOUNCER_TEST_STOP only in such a
	// build (case 10 kills setup after each step).
	build := exec.Command("go", "build", "-buildvcs=false", "-tags", "teststop", "-o", out, "./cmd/labgrid-bouncer")
	build.Dir = root
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, b)
	}
	return out
}

func hostImage(base string) string {
	return prefix + "host:" + strings.NewReplacer(":", "-", ".", "-").Replace(base)
}

// buildHostImage builds host.Dockerfile on base (cached by docker).
func buildHostImage(t *testing.T, base string) {
	t.Helper()
	t0 := time.Now()
	must(t)(run(20*time.Minute, "", "docker", "build", "-q", "-t", hostImage(base),
		"--build-arg", "BASE="+base,
		"--build-arg", "UBUNTU_MIRROR="+os.Getenv("LB_UBUNTU_MIRROR"),
		"-f", "host.Dockerfile", "."))
	t.Logf("image %s ready in %v", hostImage(base), time.Since(t0).Round(time.Second))
}

// host is one running container of a host image.
type host struct {
	t    *testing.T
	name string
	base string
}

var hostSeq int

// newHost starts a fresh container of base with the product installed
// at hostBin, the syslog sink, the kill wrapper and sshd running. It
// is removed when t ends.
func newHost(t *testing.T, base, bin string) *host {
	t.Helper()
	hostSeq++
	h := &host{t: t, base: base, name: fmt.Sprintf("%shost-%d", prefix, hostSeq)}
	_, _ = docker("rm", "-f", h.name)
	must(t)(docker("run", "-d", "--init", "--name", h.name, "--hostname", "rack-01",
		hostImage(base)))
	t.Cleanup(func() {
		if t.Failed() {
			h.dumpLogs()
		}
		_, _ = docker("rm", "-f", h.name)
	})
	must(t)(docker("cp", bin, h.name+":"+hostBin))
	h.must("chown root:root " + hostBin + " && chmod 0755 " + hostBin)
	h.write(killWrapper, "/usr/local/sbin/kill", "0755")
	h.must(hostStart)
	return h
}

func (h *host) dumpLogs() {
	for _, f := range []string{hostSSHDLog, hostServeLog, hostSyslog, hostKillLog, hostSSHDCalls} {
		out, _, _ := h.sh("tail -n 120 " + f + " 2>&1")
		h.t.Logf("==== %s %s (last 120 lines)\n%s", h.name, f, out)
	}
}

// sh runs a shell script as root in the container with env (KEY=VALUE)
// and returns stdout, stderr and the exit status.
func (h *host) sh(script string, env ...string) (stdout, stderr string, code int) {
	args := []string{"exec"}
	for _, e := range env {
		args = append(args, "-e", e)
	}
	args = append(args, h.name, "sh", "-c", script)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", args...)
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &e
	err := cmd.Run()
	code = 0
	var ee *exec.ExitError
	switch {
	case ctx.Err() != nil:
		code = -2
	case errors.As(err, &ee):
		code = ee.ExitCode()
	case err != nil:
		code = -1
	}
	return o.String(), e.String(), code
}

// must runs script and fails the test unless it exits 0.
func (h *host) must(script string) string {
	h.t.Helper()
	out, errOut, code := h.sh(script)
	if code != 0 {
		h.t.Fatalf("%s: exit %d: %s\n%s%s", h.name, code, script, out, errOut)
	}
	return out
}

// write puts content into path with mode, owned by root.
func (h *host) write(content, path, mode string) {
	h.t.Helper()
	must(h.t)(run(time.Minute, content, "docker", "exec", "-i", h.name, "sh", "-c",
		"mkdir -p \"$(dirname "+path+")\" && cat >"+path+" && chown root:root "+path+" && chmod "+mode+" "+path))
}

// cmd runs labgrid-bouncer with args and env and returns its combined
// output and exit status.
func (h *host) cmd(env []string, args ...string) (string, int) {
	q := make([]string, len(args))
	for i, a := range args {
		q[i] = shellQuote(a)
	}
	out, errOut, code := h.sh(hostBin+" "+strings.Join(q, " "), env...)
	return out + errOut, code
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// snapshot describes /etc and /var/lib: every entry's type, mode,
// owner and link target, and every regular file's digest. The account
// tools' backup files are left out.
func (h *host) snapshot() string {
	h.t.Helper()
	return h.must(`find /etc /var/lib -xdev \
  ! -path /etc/passwd- ! -path /etc/group- ! -path /etc/shadow- ! -path /etc/gshadow- \
  -printf '%p %y %m %U %G %l\n' | LC_ALL=C sort
find /etc /var/lib -xdev -type f \
  ! -path /etc/passwd- ! -path /etc/group- ! -path /etc/shadow- ! -path /etc/gshadow- \
  -print0 | LC_ALL=C sort -z | xargs -0 sha256sum`)
}

// sameTree fails the test with the differing lines when now differs
// from was.
func (h *host) sameTree(what, was, now string) {
	h.t.Helper()
	if was == now {
		return
	}
	a, b := lineSet(was), lineSet(now)
	var diff []string
	for l := range a {
		if !b[l] {
			diff = append(diff, "- "+l)
		}
	}
	for l := range b {
		if !a[l] {
			diff = append(diff, "+ "+l)
		}
	}
	sort.Strings(diff)
	h.t.Errorf("%s: /etc or /var/lib changed:\n%s", what, strings.Join(diff, "\n"))
}

func lineSet(s string) map[string]bool {
	m := map[string]bool{}
	for _, l := range strings.Split(s, "\n") {
		m[l] = true
	}
	return m
}

// mrow is one login of the matrix: the identity in /keys and the
// account, and whether sshd admits it.
type mrow struct {
	key, account string
	ok           bool
}

func (r mrow) String() string {
	pr := map[string]string{
		"alice": "cert[alice]", "alicebob": "cert[alice,bob]", "nopr": "cert[]",
		"root": "cert[root]", "admin": "cert[admin]", "ops": "cert[ops]",
		"ops2": "cert[ops2]", "ops3": "cert[ops3]", "alicelab": "cert[alice,lab]",
		"boblab": "cert[bob,lab]", "carol": "plain key of carol",
		"unknown": "unknown plain key",
	}[r.key]
	return pr + " as " + r.account
}

// flat joins s's words with single spaces: findings are wrapped.
func flat(s string) string { return strings.Join(strings.Fields(s), " ") }

// stockM is the login matrix on a stock host: no principals setting,
// carol's plain key in alice's authorized_keys.
var stockM = []mrow{
	{"alice", "alice", true},
	{"alice", "bob", false},
	{"alicebob", "bob", true},
	{"nopr", "alice", false},
	{"alice", "root", false},
	{"root", "root", true},
	{"admin", "admin", true},
	{"carol", "alice", true},
	{"unknown", "alice", false},
}

// matrix runs every row as "ssh -l account 127.0.0.1 id -un" with only
// that identity, timed inside the container.
func (h *host) matrix(rows []mrow) []loginResult {
	h.t.Helper()
	var b strings.Builder
	for _, r := range rows {
		fmt.Fprintf(&b, "a=$(date +%%s%%N); out=$(timeout 20 %s 127.0.0.1 id -un 2>/tmp/matrix.err); rc=$?; "+
			"z=$(date +%%s%%N); printf 'R %%s|%%s|%%s|%%s\\n' $((z-a)) \"$rc\" \"$out\" \"$(tr '\\n' ' ' </tmp/matrix.err)\"\n",
			strings.Join(sshArgs(r.key, r.account), " "))
	}
	out := h.must(b.String())
	var res []loginResult
	for _, l := range strings.Split(out, "\n") {
		f := strings.SplitN(strings.TrimPrefix(l, "R "), "|", 4)
		if !strings.HasPrefix(l, "R ") || len(f) != 4 || len(res) >= len(rows) {
			continue
		}
		ns, _ := strconv.ParseInt(f[0], 10, 64)
		code, err := strconv.Atoi(f[1])
		if err != nil {
			code = -1
		}
		res = append(res, sshOutcome(f[2], f[3], code, rows[len(res)].account, time.Duration(ns)))
	}
	if len(res) != len(rows) {
		h.t.Fatalf("login matrix: %d results for %d rows:\n%s", len(res), len(rows), out)
	}
	return res
}

// wantRows fails t for every row that was not admitted or refused as
// it should be; a login that was neither fails with its output.
func wantRows(t *testing.T, stage string, rows []mrow, got []loginResult) {
	t.Helper()
	for i, r := range rows {
		switch g := got[i]; {
		case !g.ok && !g.denied:
			t.Errorf("%s: %v: neither admitted nor refused: %v", stage, r, g)
		case g.ok != r.ok:
			t.Errorf("%s: %v: admitted=%t, want %t (%v)", stage, r, g.ok, r.ok, g)
		}
	}
}

// wantM waits until sshd has acted on every reload sent to it and
// runs the matrix rows.
func (h *host) wantM(stage string, rows []mrow) {
	h.t.Helper()
	h.settleSSHD()
	wantRows(h.t, stage, rows, h.matrix(rows))
}

// sigHUPs is how many HUPs sshd has been sent: by setup and remove
// through the kill wrapper, and by the test itself.
func (h *host) sigHUPs() int {
	out, _, _ := h.sh("cat " + hostKillLog + " " + hostTestHUPs + " 2>/dev/null")
	return strings.Count(out, "-HUP")
}

// settleSSHD waits until sshd's log shows every HUP it was sent
// received and, after the last one, the listener on 0.0.0.0 back: only
// then does a new connection meet the reloaded configuration.
func (h *host) settleSSHD() {
	h.t.Helper()
	want := h.sigHUPs()
	var got, lastHUP, lastListen int
	if !poll(15*time.Second, func() bool {
		out, _, _ := h.sh("grep -n -e 'Received SIGHUP; restarting' -e 'Server listening on 0.0.0.0 ' " + hostSSHDLog)
		got, lastHUP, lastListen = 0, 0, 0
		for _, l := range strings.Split(out, "\n") {
			n, text, _ := strings.Cut(l, ":")
			i, _ := strconv.Atoi(n)
			switch {
			case strings.Contains(text, "Received SIGHUP; restarting"):
				got++
				lastHUP = i
			case strings.Contains(text, "Server listening"):
				lastListen = i
			}
		}
		return got == want && lastListen > lastHUP
	}) {
		h.t.Fatalf("sshd has not settled: sent %d HUPs, log shows %d received (last at line %d, listening at line %d)",
			want, got, lastHUP, lastListen)
	}
}

// reloadSSHD tests the configuration, sends sshd a HUP (the shell's
// own kill, not the wrapper) and waits until sshd has reloaded.
func (h *host) reloadSSHD() {
	h.t.Helper()
	h.must("/usr/sbin/sshd -t && echo 'test -HUP' >>" + hostTestHUPs + " && kill -HUP $(cat /run/sshd.pid)")
	h.settleSSHD()
}

// with returns rows plus extra.
func with(rows []mrow, extra ...mrow) []mrow {
	return append(append([]mrow{}, rows...), extra...)
}

// startServe starts "labgrid-bouncer serve" and waits for its socket.
func (h *host) startServe() {
	h.t.Helper()
	h.startServeCmd(hostBin + " serve")
}

// startServeCmd starts the daemon with command line cmd and waits for
// its socket.
func (h *host) startServeCmd(cmd string) {
	h.t.Helper()
	must(h.t)(docker("exec", "-d", h.name, "sh", "-c",
		"exec "+cmd+" >>"+hostServeLog+" 2>&1"))
	if !poll(15*time.Second, func() bool {
		_, _, code := h.sh("test -S " + hostSocket)
		return code == 0
	}) {
		h.t.Fatalf("serve did not create %s", hostSocket)
	}
}

func (h *host) stopServe() {
	h.t.Helper()
	// The bracket keeps the pattern from matching this shell itself.
	const pat = "'[l]abgrid-bouncer serve'"
	_, _, _ = h.sh("pkill -TERM -f " + pat)
	if !poll(15*time.Second, func() bool {
		_, _, code := h.sh("pgrep -f " + pat)
		return code != 0
	}) {
		h.t.Fatal("serve did not stop on SIGTERM")
	}
}

// effective is sshd -T as a map (first value of each key).
func (h *host) effective() map[string]string {
	h.t.Helper()
	m := map[string]string{}
	for _, l := range strings.Split(h.must("/usr/sbin/sshd -T"), "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(l), " ")
		if _, seen := m[k]; !seen && k != "" {
			m[k] = v
		}
	}
	return m
}

// hups returns the kill wrapper's log: one line per signal, with
// whether the drop-in existed at that moment.
func (h *host) hups() []string {
	out, _, _ := h.sh("cat " + hostKillLog + " 2>/dev/null")
	return strings.Fields(strings.ReplaceAll(out, " ", "_"))
}

func (h *host) listenerPID() string {
	return strings.TrimSpace(h.must("cat /run/sshd.pid"))
}

// accountGone reports whether neither the user nor the group of the
// service exists.
func (h *host) accountGone() bool {
	_, _, u := h.sh("getent passwd labgrid-bouncer")
	_, _, g := h.sh("getent group labgrid-bouncer")
	return u != 0 && g != 0
}

var loginAttempts = regexp.MustCompile(`login attempts: (\d+)`)

// observed returns the login attempts "report" counts.
func (h *host) observed() int {
	out, _ := h.cmd(nil, "report")
	m := loginAttempts.FindStringSubmatch(out)
	if m == nil {
		h.t.Logf("report:\n%s", out)
		return 0
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

// hostStart starts the syslog sink and sshd, which logs at DEBUG1 to
// hostSSHDLog. Repeated failed logins from one address must not be
// penalised where sshd knows PerSourcePenalties.
const hostStart = `set -e
setsid socat -u UNIX-RECV:/dev/log,perm=0666 OPEN:` + hostSyslog + `,creat,append </dev/null >/dev/null 2>&1 &
n=0; while [ ! -S /dev/log ] && [ $n -lt 100 ]; do sleep 0.1; n=$((n+1)); done
` + sshdStart

// sshdStart starts sshd with $opts appended to the rig's own options.
const sshdStart = `mkdir -p /run/sshd
extra=
if /usr/sbin/sshd -t -o PerSourcePenalties=no 2>/dev/null; then extra="-o PerSourcePenalties=no"; fi
/usr/sbin/sshd -o LogLevel=DEBUG1 $extra $opts -E ` + hostSSHDLog + `
n=0; while [ ! -s /run/sshd.pid ] && [ $n -lt 100 ]; do sleep 0.1; n=$((n+1)); done
[ -s /run/sshd.pid ]
`

// restartSSHD stops the sshd listener and starts it again with the
// rig's options and opts (split by the shell), and waits until it
// listens.
func (h *host) restartSSHD(opts string) {
	h.t.Helper()
	h.must(`set -e
kill $(cat /run/sshd.pid)
n=0; while [ -e /run/sshd.pid ] && [ $n -lt 100 ]; do sleep 0.1; n=$((n+1)); done
[ ! -e /run/sshd.pid ]
opts=` + shellQuote(opts) + `
` + sshdStart)
	h.settleSSHD()
}

// killWrapper records every kill (setup and remove signal sshd with
// it) and whether the bouncer's drop-in existed at that moment.
const killWrapper = `#!/bin/sh
if [ -e ` + hostDropIn + ` ]; then s=present; else s=absent; fi
echo "kill $* drop-in=$s" >>` + hostKillLog + `
for k in /usr/bin/kill /bin/kill; do [ -x "$k" ] && exec "$k" "$@"; done
exit 127
`

// failingSSHD makes "sshd -t" fail while the bouncer's drop-in
// exists; everything else goes to the real sshd.
const failingSSHD = `#!/bin/sh
echo "sshd $*" >>` + hostSSHDCalls + `
case " $* " in *" -t "*) t=1;; *) t=;; esac
if [ -n "$t" ] && [ -e ` + hostDropIn + ` ]; then
  echo "/etc/ssh/sshd_config.d/00-labgrid-bouncer.conf: test wrapper refuses it" >&2
  exit 255
fi
exec /usr/sbin/sshd "$@"
`
