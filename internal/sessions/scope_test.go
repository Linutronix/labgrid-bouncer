// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package sessions

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestScopeOf(t *testing.T) {
	const scope = "/user.slice/user-1000.slice/session-11.scope"
	cases := []struct {
		name, file, path, id string
		ok                   bool
	}{
		{"v2 session scope", "0::" + scope + "\n", scope, "11", true},
		{"c id", "0::/user.slice/user-1000.slice/session-c12.scope\n",
			"/user.slice/user-1000.slice/session-c12.scope", "c12", true},
		{"v1 name=systemd among controllers",
			"12:cpu,cpuacct:/user.slice\n11:memory:/user.slice/user-1000.slice\n" +
				"1:name=systemd:" + scope + "\n0::/user.slice/user-1000.slice/session-11.scope\n",
			scope, "11", true},
		{"service", "0::/system.slice/ssh.service\n", "", "", false},
		{"user manager", "0::/user.slice/user-1000.slice/user@1000.service/app.slice/run-u1.service\n",
			"", "", false},
		{"dot dot", "0::/user.slice/user-1000.slice/session-11.scope/../session-12.scope\n", "", "", false},
		{"dot dot element", "0::/user.slice/../user.slice/user-1000.slice/session-11.scope\n", "", "", false},
		{"deleted", "0::" + scope + " (deleted)\n", "", "", false},
		{"extra element", "0::" + scope + "/sub\n", "", "", false},
		{"empty", "", "", "", false},
		{"bad id", "0::/user.slice/user-1000.slice/session-x1.scope\n", "", "", false},
		{"pure v1", "12:cpu,cpuacct:/user.slice\n1:name=systemd:" + scope + "\n", scope, "11", true},
		{"v1 without name=systemd ignored", "3:memory:" + scope + "\n", "", "", false},
		{"v1 name=systemd decides over 0::",
			"1:name=systemd:/system.slice/ssh.service\n0::" + scope + "\n", "", "", false},
	}
	for _, c := range cases {
		path, id, ok := ScopeOf([]byte(c.file))
		if path != c.path || id != c.id || ok != c.ok {
			t.Errorf("%s: got (%q, %q, %v), want (%q, %q, %v)", c.name, path, id, ok, c.path, c.id, c.ok)
		}
	}
}

const scope11 = "/user.slice/user-1000.slice/session-11.scope"

func TestStateFileKeepsScope(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.json")
	tb := openT(t, path, nil)
	tb.Add(sess(100, 1, "alice"))
	tb.SetScope(100, 1, scope11, "11")
	got := openT(t, path, nil).List()
	if len(got) != 1 || got[0].Scope != scope11 || got[0].ScopeID != "11" {
		t.Fatalf("table = %+v", got)
	}
}

func TestSetScopeChecksStart(t *testing.T) {
	tb := openT(t, filepath.Join(t.TempDir(), "s.json"), nil)
	tb.Add(sess(100, 1, "alice"))
	tb.SetScope(100, 2, scope11, "11")
	if got := tb.List(); got[0].Scope != "" {
		t.Fatalf("scope set on another process: %+v", got)
	}
}

func TestSetScopeRefusesScopeOfAnotherRecord(t *testing.T) {
	tb := openT(t, filepath.Join(t.TempDir(), "s.json"), nil)
	tb.Add(sess(100, 1, "alice"))
	tb.Add(sess(200, 2, "bob"))
	tb.SetScope(100, 1, scope11, "11")
	tb.SetScope(200, 2, scope11, "11")
	if got := tb.List(); got[1].Scope != "" {
		t.Fatalf("two records share a scope: %+v", got)
	}
	tb.LeaveBehind(100)
	tb.SetScope(200, 2, scope11, "11")
	if got := tb.List(); got[0].Scope != "" {
		t.Fatalf("record shares the scope of a left-behind one: %+v", got)
	}
}

func TestStateFileKeepsLeftBehind(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.json")
	tb := openT(t, path, nil)
	tb.Add(sess(100, 1, "alice"))
	tb.SetScope(100, 1, scope11, "11")
	tb.LeaveBehind(100)
	if len(tb.List()) != 0 {
		t.Fatalf("record still listed: %+v", tb.List())
	}
	again := openT(t, path, nil)
	left := again.Left()
	if len(left) != 1 || left[0].PID != 100 || left[0].ScopeID != "11" ||
		!reflect.DeepEqual(left[0].Names, []string{"alice"}) {
		t.Fatalf("left = %+v", left)
	}
	again.DropLeft("11")
	if l := openT(t, path, nil).Left(); len(l) != 0 {
		t.Fatalf("dropped entry persisted: %+v", l)
	}
}

func TestLeaveBehindNeedsScope(t *testing.T) {
	tb := openT(t, filepath.Join(t.TempDir(), "s.json"), nil)
	tb.Add(sess(100, 1, "alice"))
	tb.LeaveBehind(100)
	if len(tb.Left()) != 0 {
		t.Fatalf("left without a scope: %+v", tb.Left())
	}
}

func TestAddLeavesLeftBehindAlone(t *testing.T) {
	tb := openT(t, filepath.Join(t.TempDir(), "s.json"), nil)
	tb.Add(sess(100, 1, "alice"))
	tb.SetScope(100, 1, scope11, "11")
	tb.LeaveBehind(100)
	tb.Add(sess(100, 9, "bob"))
	tb.Remove(100)
	if l := tb.Left(); len(l) != 1 || l[0].Start != 1 {
		t.Fatalf("left = %+v", l)
	}
}

func TestOpenDropsInvalidScopes(t *testing.T) {
	boot := currentBootID()
	path := filepath.Join(t.TempDir(), "s.json")
	body := `{"boot_id":"` + boot + `","sessions":[{"Names":["alice"],"PID":100,"Start":1,` +
		`"Scope":"/system.slice/ssh.service","ScopeID":"3"}],` +
		`"left":[{"Names":["bob"],"PID":200,"Start":2,"Scope":"/user.slice/user-1000.slice/session-4.scope","ScopeID":"5"},` +
		`{"Names":["carol"],"PID":300,"Start":3,"Scope":"` + scope11 + `","ScopeID":"11"}]}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	tb := openT(t, path, nil)
	if l := tb.List(); len(l) != 1 || l[0].Scope != "" || l[0].ScopeID != "" {
		t.Fatalf("list = %+v", l)
	}
	if l := tb.Left(); len(l) != 1 || l[0].ScopeID != "11" {
		t.Fatalf("left = %+v", l)
	}
}

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestOSScopesOf(t *testing.T) {
	proc := t.TempDir()
	writeFile(t, filepath.Join(proc, "100", "cgroup"), "0::"+scope11+"\n")
	writeFile(t, filepath.Join(proc, "100", "sessionid"), "11")
	writeFile(t, filepath.Join(proc, "200", "cgroup"), "0::"+scope11+"\n")
	writeFile(t, filepath.Join(proc, "200", "sessionid"), "12")
	writeFile(t, filepath.Join(proc, "300", "cgroup"), "0::/user.slice/user-1000.slice/session-c3.scope\n")
	writeFile(t, filepath.Join(proc, "300", "sessionid"), "4294967295")
	writeFile(t, filepath.Join(proc, "400", "cgroup"), "0::"+scope11+"\n")
	// Where logind cannot use audit (in a container) it counts its own
	// ids while the kernel still assigns an audit session.
	writeFile(t, filepath.Join(proc, "600", "cgroup"), "0::/user.slice/user-1000.slice/session-c4.scope\n")
	writeFile(t, filepath.Join(proc, "600", "sessionid"), "3545")
	sc := OSScopes(proc, t.TempDir(), nil)
	if p, id, ok := sc.Of(100); !ok || p != scope11 || id != "11" {
		t.Errorf("Of(100) = %q %q %v", p, id, ok)
	}
	if _, _, ok := sc.Of(200); ok {
		t.Error("Of(200): a scope that is not the audit session was accepted")
	}
	if _, id, ok := sc.Of(300); !ok || id != "c3" {
		t.Errorf("Of(300) = %q %v", id, ok)
	}
	if _, id, ok := sc.Of(400); !ok || id != "11" {
		t.Errorf("Of(400) = %q %v", id, ok)
	}
	if _, _, ok := sc.Of(500); ok {
		t.Error("Of of a missing process")
	}
	if _, id, ok := sc.Of(600); !ok || id != "c4" {
		t.Errorf("Of(600) = %q %v: a scope logind named by its own counter was refused", id, ok)
	}
}

func TestOSScopesAlive(t *testing.T) {
	for _, v1 := range []bool{false, true} {
		root := t.TempDir()
		base := root
		if v1 {
			base = filepath.Join(root, "systemd")
		}
		writeFile(t, filepath.Join(base, scope11, "cgroup.procs"), "4242\n")
		empty := "/user.slice/user-1000.slice/session-12.scope"
		writeFile(t, filepath.Join(base, empty, "cgroup.procs"), "")
		sc := OSScopes(t.TempDir(), root, nil)
		if !sc.Alive(scope11) {
			t.Errorf("v1=%v: populated scope not alive", v1)
		}
		if sc.Alive(empty) {
			t.Errorf("v1=%v: empty scope alive", v1)
		}
		if sc.Alive("/user.slice/user-1000.slice/session-13.scope") {
			t.Errorf("v1=%v: missing scope alive", v1)
		}
		if sc.Alive("/user.slice/user-1000.slice/session-11.scope/../session-11.scope") {
			t.Errorf("v1=%v: path that is not a scope accepted", v1)
		}
	}
}

func TestOSScopesKill(t *testing.T) {
	var got [][]string
	run := func(ctx context.Context, name string, arg ...string) ([]byte, error) {
		if _, ok := ctx.Deadline(); !ok {
			t.Error("no time limit")
		}
		got = append(got, append([]string{name}, arg...))
		return nil, nil
	}
	sc := OSScopes(t.TempDir(), t.TempDir(), run)
	ctx := context.Background()
	if err := sc.Kill(ctx, "11", "TERM"); err != nil {
		t.Fatal(err)
	}
	if err := sc.Kill(ctx, "c12", "KILL"); err != nil {
		t.Fatal(err)
	}
	want := [][]string{
		{"loginctl", "kill-session", "11", "--signal=TERM"},
		{"loginctl", "kill-session", "c12", "--signal=KILL"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ran %v", got)
	}
	for _, bad := range [][2]string{{"-1", "TERM"}, {"11", "HUP"}, {"", "KILL"}, {"11 12", "TERM"}} {
		if err := sc.Kill(ctx, bad[0], bad[1]); err == nil {
			t.Errorf("Kill(%q, %q) accepted", bad[0], bad[1])
		}
	}
	if len(got) != 2 {
		t.Fatalf("ran %v", got)
	}
}

func TestOSScopesKillError(t *testing.T) {
	run := func(context.Context, string, ...string) ([]byte, error) {
		return []byte("Failed to kill session: No session '11' known\n"), errors.New("exit status 1")
	}
	err := OSScopes(t.TempDir(), t.TempDir(), run).Kill(context.Background(), "11", "TERM")
	if err == nil || !strings.Contains(err.Error(), "No session") {
		t.Fatalf("err = %v", err)
	}
}

func TestAddKeepsScopeOfSameProcess(t *testing.T) {
	tb := openT(t, filepath.Join(t.TempDir(), "s.json"), nil)
	tb.Add(sess(100, 1, "alice"))
	tb.SetScope(100, 1, scope11, "11")
	tb.Add(sess(100, 1, "alice"))
	if l := tb.List(); l[0].ScopeID != "11" {
		t.Fatalf("scope lost: %+v", l)
	}
}

func TestAddMovesDisplacedScopedRecord(t *testing.T) {
	tb := openT(t, filepath.Join(t.TempDir(), "s.json"), nil)
	tb.Add(sess(100, 1, "alice"))
	tb.SetScope(100, 1, scope11, "11")
	tb.Add(sess(100, 9, "bob"))
	if l := tb.Left(); len(l) != 1 || l[0].Start != 1 || l[0].ScopeID != "11" {
		t.Fatalf("left = %+v", l)
	}
	if l := tb.List(); len(l) != 1 || l[0].Start != 9 || l[0].ScopeID != "" {
		t.Fatalf("list = %+v", l)
	}
}

func TestOSScopesLeader(t *testing.T) {
	dir := t.TempDir()
	old := sessionsDir
	sessionsDir = dir
	t.Cleanup(func() { sessionsDir = old })
	writeFile(t, filepath.Join(dir, "11"), "# This is private data. Do not parse.\nUID=1000\n"+
		"USER=alice\nACTIVE=1\nSTATE=active\nLEADER=4242\nTYPE=tty\n")
	writeFile(t, filepath.Join(dir, "12"), "UID=1000\nSTATE=closing\n")
	writeFile(t, filepath.Join(dir, "13"), "LEADER=x\n")
	sc := OSScopes(t.TempDir(), t.TempDir(), nil)
	if pid, ok := sc.Leader("11"); !ok || pid != 4242 {
		t.Errorf("Leader(11) = %d %v", pid, ok)
	}
	for _, id := range []string{"12", "13", "14", "../11", ""} {
		if pid, ok := sc.Leader(id); ok {
			t.Errorf("Leader(%q) = %d", id, pid)
		}
	}
}

func TestOSScopesByLeader(t *testing.T) {
	dir := t.TempDir()
	old := sessionsDir
	sessionsDir = dir
	t.Cleanup(func() { sessionsDir = old })
	cg := t.TempDir()
	since := time.UnixMicro(1795431451000000)
	rec := func(id, uid, leader string, realtime int64) {
		writeFile(t, filepath.Join(dir, id), "UID="+uid+"\nSTATE=closing\nCLASS=user\nSCOPE=session-"+id+
			".scope\nLEADER="+leader+"\nREALTIME="+strconv.FormatInt(realtime, 10)+"\n")
		if err := os.MkdirAll(filepath.Join(cg, "user.slice", "user-"+uid+".slice", "session-"+id+".scope"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	rec("6", "1000", "782", since.UnixMicro()+200000)
	rec("7", "1000", "900", since.UnixMicro()-5000000) // older than the record
	rec("8", "1000", "950", since.UnixMicro()+1000)
	rec("9", "1000", "950", since.UnixMicro()+2000) // two with one leader
	writeFile(t, filepath.Join(dir, "10"), "UID=1000\nSCOPE=session-11.scope\nLEADER=960\nREALTIME="+
		strconv.FormatInt(since.UnixMicro(), 10)+"\n") // scope of another id
	sc := OSScopes(t.TempDir(), cg, nil)
	if path, id, ok := sc.ByLeader(782, 1000, since); !ok || id != "6" || path != "/user.slice/user-1000.slice/session-6.scope" {
		t.Errorf("ByLeader(782) = %q %q %v", path, id, ok)
	}
	// The record of another account's login (a reused pid) is not it.
	if path, id, ok := sc.ByLeader(782, 1001, since); ok {
		t.Errorf("ByLeader(782, uid 1001) = %q %q", path, id)
	}
	for _, pid := range []int{900, 950, 960, 1} {
		if path, id, ok := sc.ByLeader(pid, 1000, since); ok {
			t.Errorf("ByLeader(%d) = %q %q", pid, path, id)
		}
	}
}
