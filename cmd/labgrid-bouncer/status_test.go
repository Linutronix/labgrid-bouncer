// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Linutronix/labgrid-bouncer/internal/daemon"
)

// cannedDaemon answers every request on a fresh socket with reply and
// returns the socket path and the requests it saw.
func cannedDaemon(t *testing.T, reply string) (string, <-chan string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "c.sock")
	l, err := net.Listen("unix", p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	seen := make(chan string, 10)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			line, _ := bufio.NewReader(c).ReadString('\n')
			seen <- line
			_, _ = io.WriteString(c, strings.ReplaceAll(reply, "\n", "")+"\n")
			_ = c.Close()
		}
	}()
	return p, seen
}

func statusRun(args ...string) (string, string, int) {
	var out, errb bytes.Buffer
	code := run(append([]string{"status"}, args...), &out, &errb)
	return out.String(), errb.String(), code
}

func socketCfg(t *testing.T, sock string) string {
	return writeCfg(t, "coordinator = \"127.0.0.1:1\"\nsocket = \""+sock+"\"\n")
}

const statusJSON = `{"mode":"observe","host":"rack-01.example","complete":true,
"exporters":["rack-01"],
"places":[{"Name":"board-01","Holder":"laptop/alice","Allowed":["laptop/carol"]}],
"sessions":[{"Names":["alice"],"Login":"labgrid","PID":1000,"Since":"2026-11-17T11:00:00Z","WouldEnd":""},
{"Names":["bob","bob@example"],"Login":"labgrid","PID":1001,"Since":"2026-11-17T11:05:00Z","WouldEnd":"holds no place on this host","EndsIn":"20s"},
{"Names":["carol"],"Login":"labgrid","PID":1002,"Since":"2026-11-17T11:06:00Z","EndsIn":"45s","CoordinatorLost":true}],
"unproxied":["rack-01/g/a"]}`

func TestStatusText(t *testing.T) {
	sock, seen := cannedDaemon(t, statusJSON)
	out, errb, code := statusRun("--config", socketCfg(t, sock))
	if code != 0 || errb != "" {
		t.Fatalf("code %d, stderr %q", code, errb)
	}
	want := `mode: observe
host: rack-01.example
coordinator: connected

places held on this host:
  board-01  held by laptop/alice  allowed: laptop/carol

sessions:
  alice (labgrid) pid 1000 since 2026-11-17T11:00:00Z
  bob,bob@example (labgrid) pid 1001 since 2026-11-17T11:05:00Z, would end in 20s: holds no place on this host
  carol (labgrid) pid 1002 since 2026-11-17T11:06:00Z, would end in 45s unless the coordinator returns

not protected: rack-01/g/a (the exporter does not require the proxy)
`
	if out != want {
		t.Errorf("got:\n%s\nwant:\n%s", out, want)
	}
	if got := <-seen; !strings.Contains(got, `"op":"status"`) {
		t.Errorf("request = %q", got)
	}
}

const closing = "this covers certificate logins to ordinary accounts; root and system accounts are open only if listed in accounts or exempt_accounts\n"

func decisionJSON(mode, dec string) string {
	return `{"mode":"` + mode + `","host":"h","complete":true,"exporters":[],"places":[],` +
		`"sessions":[],"unproxied":[],"decision":` + dec + `}`
}

func TestStatusUserEnforce(t *testing.T) {
	sock, seen := cannedDaemon(t, decisionJSON("enforce",
		`{"User":"alice","Allow":true,"Reason":"holds board-01","Places":["board-01"]}`))
	out, _, code := statusRun("--user", "alice", "--config", socketCfg(t, sock))
	if code != 0 || !strings.HasSuffix(out, "\nalice: admitted: holds board-01\n"+closing) {
		t.Errorf("code %d, out:\n%s", code, out)
	}
	if got := <-seen; !strings.Contains(got, `"user":"alice"`) {
		t.Errorf("request = %q", got)
	}
	sock, _ = cannedDaemon(t, decisionJSON("enforce",
		`{"User":"bob","Allow":false,"Reason":"holds no place on this host"}`))
	out, _, _ = statusRun("--user=bob", "--config", socketCfg(t, sock))
	if !strings.HasSuffix(out, "\nbob: refused: holds no place on this host\n"+closing) {
		t.Errorf("out:\n%s", out)
	}
}

func TestStatusUserObserve(t *testing.T) {
	sock, _ := cannedDaemon(t, decisionJSON("observe",
		`{"User":"bob","Allow":false,"Reason":"holds no place on this host"}`))
	out, _, _ := statusRun("--user", "bob", "--config", socketCfg(t, sock))
	want := "\nbob: would be refused in enforce mode: holds no place on this host\n" +
		"observe mode: logins currently follow the previous rule\n" + closing
	if !strings.HasSuffix(out, want) {
		t.Errorf("out:\n%s", out)
	}
	sock, _ = cannedDaemon(t, decisionJSON("observe",
		`{"User":"alice","Allow":true,"Reason":"holds board-01"}`))
	out, _, _ = statusRun("--user", "alice", "--config", socketCfg(t, sock))
	if !strings.Contains(out, "alice: would be admitted in enforce mode: holds board-01\nobserve mode:") {
		t.Errorf("out:\n%s", out)
	}
}

func TestStatusUserExempt(t *testing.T) {
	sock, seen := cannedDaemon(t, decisionJSON("enforce",
		`{"User":"admin","Allow":false,"Reason":"must not be shown"}`))
	cfg := writeCfg(t, "coordinator = \"127.0.0.1:1\"\nsocket = \""+sock+"\"\nbypass_principals = [\"admin\"]\n")
	out, _, code := statusRun("--user", "admin", "--config", cfg)
	if code != 0 || strings.Contains(out, "must not be shown") ||
		!strings.HasSuffix(out, "\nadmin: exempt principal: always admitted, the daemon is not asked\n"+closing) {
		t.Errorf("code %d, out:\n%s", code, out)
	}
	if got := <-seen; strings.Contains(got, "admin") {
		t.Errorf("the daemon was asked about an exempt principal: %q", got)
	}
}

func TestStatusLost(t *testing.T) {
	sock, _ := cannedDaemon(t, `{"mode":"enforce","host":"h","complete":false,"lost_for":"42s",`+
		`"exporters":[],"places":[],"sessions":[{"Names":["alice"],"Login":"labgrid","PID":7,`+
		`"Since":"2026-11-17T11:00:00Z","EndsIn":"18s","CoordinatorLost":true}],"unproxied":[]}`)
	out, _, _ := statusRun("--config", socketCfg(t, sock))
	for _, w := range []string{"coordinator: lost for 42s\n",
		"pid 7 since 2026-11-17T11:00:00Z, ends in 18s unless the coordinator returns\n"} {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q in:\n%s", w, out)
		}
	}
}

func TestStatusReleaseGraceEnforce(t *testing.T) {
	sock, _ := cannedDaemon(t, `{"mode":"enforce","host":"h","complete":true,"exporters":[],"places":[],`+
		`"sessions":[{"Names":["bob"],"Login":"labgrid","PID":8,"Since":"2026-11-17T11:00:00Z",`+
		`"WouldEnd":"holds no place on this host","EndsIn":"5s"}],"unproxied":[]}`)
	out, _, _ := statusRun("--config", socketCfg(t, sock))
	if !strings.Contains(out, "since 2026-11-17T11:00:00Z, ends in 5s: holds no place on this host\n") {
		t.Errorf("out:\n%s", out)
	}
}

func TestStatusLeftBehind(t *testing.T) {
	sock, _ := cannedDaemon(t, `{"mode":"enforce","host":"h","complete":true,"exporters":[],"places":[],`+
		`"sessions":[{"Names":["alice"],"Login":"labgrid","PID":1000,"Since":"2026-11-17T11:00:00Z",`+
		`"WouldEnd":"holds no place on this host","EndsIn":"5s","LeftBehind":true}],"unproxied":[]}`)
	out, _, _ := statusRun("--config", socketCfg(t, sock))
	want := "  alice (labgrid) logged out, processes left since 2026-11-17T11:00:00Z, " +
		"ends in 5s: holds no place on this host\n"
	if !strings.Contains(out, want) || strings.Contains(out, "pid 1000") {
		t.Errorf("out:\n%s", out)
	}
}

func TestStatusPermissionDenied(t *testing.T) {
	sock, _ := cannedDaemon(t, "{}")
	if err := os.Chmod(sock, 0); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() == 0 {
		t.Skip("root ignores socket permissions")
	}
	_, errb, code := statusRun("--config", socketCfg(t, sock))
	if code != 1 || !strings.Contains(errb, "permission denied on "+sock+" (status is for root)") {
		t.Errorf("code %d, stderr %q", code, errb)
	}
}

func TestStatusNotRoot(t *testing.T) {
	sock, _ := cannedDaemon(t, `{"allow":false,"reason":"caller is not the check started by the named process","mode":"enforce"}`)
	out, errb, code := statusRun("--config", socketCfg(t, sock))
	if code != 1 || out != "" || !strings.Contains(errb, "status is for root") ||
		!strings.Contains(errb, "caller is not the check") {
		t.Errorf("code %d, stdout %q, stderr %q", code, out, errb)
	}
}

func TestStatusDaemonDown(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "none.sock")
	out, errb, code := statusRun("--config", socketCfg(t, sock))
	if code != 1 || out != "" || !strings.Contains(errb, "daemon not reachable at "+sock) {
		t.Errorf("code %d, stdout %q, stderr %q", code, out, errb)
	}
}

func TestStatusUsage(t *testing.T) {
	for _, args := range [][]string{{"--bogus"}, {"--user"}, {"extra"}} {
		if _, errb, code := statusRun(args...); code != 2 || !strings.Contains(errb, "usage:") {
			t.Errorf("%v: code %d, stderr %q", args, code, errb)
		}
	}
}

func TestStatusExporterAbsent(t *testing.T) {
	sock, _ := cannedDaemon(t, `{"mode":"enforce","host":"h","complete":true,"exporters":["rack-01"],"places":[],`+
		`"absent":[{"Name":"rack-01","For":"5s","CountsFor":"10s","Forgotten":true},`+
		`{"Name":"rack-02","For":"1m0s","CountsFor":"0s"}],`+
		`"sessions":[{"Names":["alice"],"Login":"labgrid","PID":9,"Since":"2026-11-17T11:00:00Z",`+
		`"EndsIn":"10s","ExporterAbsent":["rack-01"]}],"unproxied":[]}`)
	out, _, _ := statusRun("--config", socketCfg(t, sock))
	for _, w := range []string{
		"exporter rack-01: not connected for 5s; its places count for 10s more, then it is forgotten\n",
		"exporter rack-02: not connected for 1m0s; its places no longer count\n",
		"pid 9 since 2026-11-17T11:00:00Z, exporter rack-01 not connected, ends in 10s\n",
	} {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q in:\n%s", w, out)
		}
	}
}

func TestStatusLostObservations(t *testing.T) {
	sock, _ := cannedDaemon(t, `{"mode":"observe","host":"h","complete":true,"exporters":[],"places":[],`+
		`"sessions":[],"unproxied":[],"observations_lost":3,"observations_lost_since":"2026-11-17T11:00:00Z"}`)
	out, _, _ := statusRun("--config", socketCfg(t, sock))
	w := "observations: 3 lost since 2026-11-17T11:00:00Z: the journal could not be written; see the daemon's log\n"
	if !strings.Contains(out, w) {
		t.Errorf("missing %q in:\n%s", w, out)
	}
}

// An exempt principal never depends on the daemon, so its answer comes
// from the configuration while the daemon is down, with that said.
func TestStatusExemptDaemonDown(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "none.sock")
	cfg := writeCfg(t, "coordinator = \"127.0.0.1:1\"\nsocket = \""+sock+"\"\nbypass_principals = [\"admin\"]\n")
	out, errb, code := statusRun("--config", cfg, "--user", "admin")
	if code != 1 {
		t.Errorf("code %d", code)
	}
	if !strings.Contains(out, "daemon: not reachable at "+sock) ||
		!strings.Contains(out, "admin: exempt principal: always admitted, the daemon is not asked") {
		t.Errorf("out %q err %q", out, errb)
	}
}

// A key serve rejects is named; status still answers from the rest.
func TestStatusUnknownKey(t *testing.T) {
	sock, _ := cannedDaemon(t, statusJSON)
	cfg := writeCfg(t, "coordinator = \"127.0.0.1:1\"\nsocket = \""+sock+"\"\nmode_typo = \"x\"\n")
	out, errb, code := statusRun("--config", cfg)
	if code != 0 || !strings.Contains(out, "mode: observe") {
		t.Errorf("code %d out %q err %q", code, out, errb)
	}
	if !strings.Contains(errb, "unknown keys: mode_typo") || !strings.Contains(errb, "the daemon does not start") {
		t.Errorf("stderr %q", errb)
	}
}

func TestStatusShowsSessionTableNotWritten(t *testing.T) {
	since := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for mode, want := range map[string]string{
		"enforce": "session table: not written since 2026-01-02T03:04:05Z: logins are refused until it is written, except exempt ones; see the daemon's log",
		"observe": "session table: not written since 2026-01-02T03:04:05Z: a daemon restarted now would not know the sessions recorded since; see the daemon's log",
	} {
		var b bytes.Buffer
		printStatus(&b, daemon.Status{Mode: mode, Host: "rack-01", Complete: true,
			SessionTableNotWritten: true, SessionTableNotWrittenSince: since})
		if !strings.Contains(b.String(), want+"\n") {
			t.Errorf("%s status:\n%s", mode, b.String())
		}
	}
}

// Names come from certificates and from the coordinator, which takes
// any user name a client states: nothing in them reaches the terminal
// as a control or a bidirectional override.
func TestStatusNamesSafeOnTerminal(t *testing.T) {
	var b bytes.Buffer
	evil := "mallory\x1b[2J" + string(rune(0x202e)) + "x"
	printStatus(&b, daemon.Status{Mode: "enforce", Host: "rack-01", Complete: true,
		Places:   []daemon.StatusPlace{{Name: "board-01", Holder: "laptop/" + evil, Allowed: []string{evil}}},
		Sessions: []daemon.StatusSession{{Names: []string{evil}, Login: "labgrid", PID: 7}}})
	printUser(&b, daemon.Status{Mode: "enforce", Decision: &daemon.StatusDecision{User: evil, Reason: evil}}, evil, false)
	out := b.String()
	if strings.ContainsAny(out, "\x1b"+string(rune(0x202e))) {
		t.Fatalf("unsafe output %q", out)
	}
	if !strings.Contains(out, "held by laptop/mallory?[2J?x") {
		t.Fatalf("output %q", out)
	}
}

// Each name is filtered on its own, its line breaks included: a name
// cannot end a status line and start one of its own.
func TestStatusNameLineBreaksFiltered(t *testing.T) {
	var b bytes.Buffer
	st := daemon.Status{Mode: "enforce", Host: hostile, LostFor: hostile,
		Absent:    []daemon.StatusExporter{{Name: hostile, For: hostile, CountsFor: hostile}},
		Places:    []daemon.StatusPlace{{Name: hostile, Holder: hostile, Allowed: []string{hostile, hostile}}},
		Unproxied: []string{hostile},
		Sessions: []daemon.StatusSession{
			{Names: []string{hostile, hostile}, Login: hostile, PID: 7, EndsIn: hostile, WouldEnd: hostile},
			{Names: []string{hostile}, Login: hostile, PID: 8, EndsIn: "5s", ExporterAbsent: []string{hostile, hostile}},
		}}
	printStatus(&b, st)
	printUser(&b, daemon.Status{Mode: "enforce", Decision: &daemon.StatusDecision{User: hostile, Reason: hostile}}, hostile, false)
	printUser(&b, daemon.Status{Mode: "enforce"}, hostile, true)
	out := b.String()
	noHostile(t, out)
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "ok ") {
			t.Errorf("line %q", l)
		}
	}
}

func TestStatusShowsSlowTableWrites(t *testing.T) {
	var b bytes.Buffer
	printStatus(&b, daemon.Status{Mode: "enforce", Host: "rack-01", Complete: true,
		SessionTableSlow: "640ms", LoginWait: "1s", LoginsNotRecorded: 3})
	for _, want := range []string{
		"session table: the last write took 640ms; a login whose record is not written within 1s of its arrival is refused\n",
		"session table: 3 logins refused since the daemon started because their record was not written in time; see the daemon's log\n",
	} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("no %q in:\n%s", want, b.String())
		}
	}
	b.Reset()
	printStatus(&b, daemon.Status{Mode: "observe", Host: "rack-01", Complete: true,
		SessionTableSlow: "640ms", LoginWait: "1s"})
	if !strings.Contains(b.String(), "session table: the last write took 640ms\n") {
		t.Errorf("observe:\n%s", b.String())
	}
}

func TestStatusHostPending(t *testing.T) {
	sock, _ := cannedDaemon(t, `{"mode":"enforce","host":"","complete":false,`+
		`"exporters":[],"places":[],"sessions":[],"unproxied":[]}`)
	out, _, _ := statusRun("--config", socketCfg(t, sock))
	if !strings.Contains(out, "host: not known yet (the daemon is resolving its full name") {
		t.Errorf("output:\n%s", out)
	}
}
