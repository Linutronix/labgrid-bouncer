// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package daemon

import (
	"context"
	"log/slog"
	"os"
	"os/user"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Linutronix/labgrid-bouncer/internal/observe"
	"github.com/Linutronix/labgrid-bouncer/internal/sessions"
)

type fakeScopes struct {
	mu      sync.Mutex
	of      map[int]string    // pid -> session id
	alive   map[string]bool   // path -> has processes
	script  map[string][]bool // path -> answers given before alive
	ofCalls []int
	kills   []string       // "id:SIG"
	leaders map[string]int // session id -> leader pid
	uids    map[string]int // session id -> uid (default: the test's own)
	onOf    func(pid int)  // runs inside Of
}

func scopeAt(id string) string { return "/user.slice/user-1000.slice/session-" + id + ".scope" }

func (f *fakeScopes) Of(pid int) (string, string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ofCalls = append(f.ofCalls, pid)
	if f.onOf != nil {
		f.onOf(pid)
	}
	id, ok := f.of[pid]
	if !ok {
		return "", "", false
	}
	return scopeAt(id), id, true
}

func (f *fakeScopes) Alive(path string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if s := f.script[path]; len(s) > 0 {
		f.script[path] = s[1:]
		return s[0]
	}
	return f.alive[path]
}

func (f *fakeScopes) Leader(id string) (int, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	pid, ok := f.leaders[id]
	return pid, ok
}

func (f *fakeScopes) ByLeader(pid, uid int, _ time.Time) (string, string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	found := ""
	for id, l := range f.leaders {
		u, ok := f.uids[id]
		if !ok {
			u = os.Getuid()
		}
		if l == pid && u == uid {
			if found != "" {
				return "", "", false
			}
			found = id
		}
	}
	return scopeAt(found), found, found != ""
}

func (f *fakeScopes) Kill(ctx context.Context, id, sig string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.kills = append(f.kills, id+":"+sig)
	return ctx.Err()
}

func (f *fakeScopes) killed() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.kills...)
}

func (f *fakeScopes) setAlive(id string, v bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.alive[scopeAt(id)] = v
}

// withScopes turns on ending session scopes with a fake in which pid
// 1000 is in session 11, whose scope has processes.
func withScopes(d *Daemon) *fakeScopes {
	fs := &fakeScopes{
		of:      map[int]string{1000: "11"},
		alive:   map[string]bool{scopeAt("11"): true},
		script:  map[string][]bool{},
		leaders: map[string]int{"11": 1000},
	}
	d.Scopes = fs
	d.Cfg.EndSessionScope = true
	return fs
}

func logTo(d *Daemon) *logBuf {
	lb := &logBuf{}
	d.Log = slog.New(slog.NewTextHandler(lb, nil))
	return lb
}

// gone ends the recorded process as the fake sees it.
func gone(fp *fakeProcs, pid int) {
	fp.mu.Lock()
	defer fp.mu.Unlock()
	delete(fp.starts, pid)
}

func revive(fp *fakeProcs, pid int, start uint64) {
	fp.mu.Lock()
	defer fp.mu.Unlock()
	fp.starts[pid] = start
}

// resolved records alice's login on pid 1000 and lets the reaper find
// its scope.
func resolved(t *testing.T, d *Daemon, ck *clock) {
	t.Helper()
	setPlaces(d, board("board-01", "laptop/alice"))
	d.Table.Add(sessions.Session{Names: []string{"alice"}, PID: 1000, Start: 77, Since: ck.Now()})
	ck.Advance(2 * time.Second)
	d.reapOnce()
	if l := d.Table.List(); len(l) != 1 || l[0].ScopeID != "11" {
		t.Fatalf("scope not resolved: %+v", l)
	}
}

// leftBehind makes alice log out leaving processes in her scope.
func leftBehind(t *testing.T, d *Daemon, fp *fakeProcs, ck *clock) {
	t.Helper()
	resolved(t, d, ck)
	gone(fp, 1000)
	d.reapOnce()
	if l := d.Table.Left(); len(l) != 1 || l[0].ScopeID != "11" {
		t.Fatalf("left = %+v", l)
	}
	if len(d.Table.List()) != 0 {
		t.Fatalf("list = %+v", d.Table.List())
	}
}

func TestScopeResolvedAfterTwoSeconds(t *testing.T) {
	d, _, ck := newDaemon(t)
	fs := withScopes(d)
	lb := logTo(d)
	setPlaces(d, board("board-01", "laptop/alice"))
	d.Table.Add(sessions.Session{Names: []string{"alice"}, PID: 1000, Start: 77, Since: ck.Now()})
	d.reapOnce()
	ck.Advance(1900 * time.Millisecond)
	d.reapOnce()
	if len(fs.ofCalls) != 0 {
		t.Fatalf("scope read before 2 s: %v", fs.ofCalls)
	}
	if l := d.Table.List(); l[0].Scope != "" {
		t.Fatalf("scope set early: %+v", l)
	}
	ck.Advance(100 * time.Millisecond)
	d.reapOnce()
	l := d.Table.List()
	if len(l) != 1 || l[0].Scope != scopeAt("11") || l[0].ScopeID != "11" {
		t.Fatalf("table = %+v", l)
	}
	n := len(fs.ofCalls)
	d.reapOnce()
	if len(fs.ofCalls) != n {
		t.Fatal("scope read again once known")
	}
	if !strings.Contains(lb.String(), "session scope found") {
		t.Fatalf("log:\n%s", lb.String())
	}
}

func TestScopeNeverFoundStaysWithout(t *testing.T) {
	d, fp, ck := newDaemon(t)
	fs := withScopes(d)
	fs.of = map[int]string{}
	setPlaces(d, board("board-01", "laptop/alice"))
	d.Table.Add(sessions.Session{Names: []string{"alice"}, PID: 1000, Start: 77, Since: ck.Now()})
	ck.Advance(5 * time.Second)
	d.reapOnce()
	if l := d.Table.List(); len(l) != 1 || l[0].Scope != "" {
		t.Fatalf("table = %+v", l)
	}
	setPlaces(d, board("board-01", ""))
	d.reapOnce()
	if got := fp.signalled(); !reflect.DeepEqual(got, []int{1000}) {
		t.Fatalf("signalled %v", got)
	}
	if len(d.Table.List()) != 0 || len(d.Table.Left()) != 0 || len(fs.killed()) != 0 {
		t.Fatalf("list %+v left %+v kills %v", d.Table.List(), d.Table.Left(), fs.killed())
	}
}

// A scope the login shares with its parent is the parent's, not the
// login's own.
func TestScopeSharedWithParentRefused(t *testing.T) {
	d, fp, ck := newDaemon(t)
	fs := withScopes(d)
	fp.parents[1000] = 900
	fs.of[900] = "11"
	setPlaces(d, board("board-01", "laptop/alice"))
	d.Table.Add(sessions.Session{Names: []string{"alice"}, PID: 1000, Start: 77, Since: ck.Now()})
	lb := logTo(d)
	ck.Advance(3 * time.Second)
	for i := 0; i < 3; i++ {
		d.reapOnce()
	}
	if l := d.Table.List(); l[0].Scope != "" {
		t.Fatalf("scope of the parent taken: %+v", l)
	}
	if n := strings.Count(lb.String(), "shares its session scope with its parent"); n != 1 ||
		strings.Count(lb.String(), "level=WARN") != 1 {
		t.Fatalf("want one warning:\n%s", lb.String())
	}
	// The process moves to its own scope.
	fs.mu.Lock()
	fs.of[1000] = "12"
	fs.leaders["12"] = 1000
	fs.mu.Unlock()
	d.reapOnce()
	if l := d.Table.List(); l[0].ScopeID != "12" {
		t.Fatalf("own scope not taken: %+v", l)
	}
}

func TestScopeSharedWithDaemonRefused(t *testing.T) {
	d, _, ck := newDaemon(t)
	fs := withScopes(d)
	fs.of[os.Getpid()] = "11"
	lb := logTo(d)
	setPlaces(d, board("board-01", "laptop/alice"))
	d.Table.Add(sessions.Session{Names: []string{"alice"}, PID: 1000, Start: 77, Since: ck.Now()})
	ck.Advance(3 * time.Second)
	d.reapOnce()
	d.reapOnce()
	if l := d.Table.List(); l[0].Scope != "" {
		t.Fatalf("scope of the daemon taken: %+v", l)
	}
	if n := strings.Count(lb.String(), "shares its session scope with the daemon"); n != 1 {
		t.Fatalf("want one warning:\n%s", lb.String())
	}
}

func TestScopeHeldByAnotherLoginRefused(t *testing.T) {
	d, _, ck := newDaemon(t)
	fs := withScopes(d)
	lb := logTo(d)
	resolved(t, d, ck)
	fs.mu.Lock()
	fs.of[1001] = "11"
	fs.leaders["11"] = 1001
	fs.mu.Unlock()
	d.Table.Add(sessions.Session{Names: []string{"alice"}, PID: 1001, Start: 78, Since: ck.Now()})
	ck.Advance(3 * time.Second)
	d.reapOnce()
	d.reapOnce()
	l := d.Table.List()
	if len(l) != 2 || l[0].ScopeID != "11" || l[1].Scope != "" {
		t.Fatalf("table = %+v", l)
	}
	if n := strings.Count(lb.String(), "shares its session scope with another login"); n != 1 {
		t.Fatalf("want one warning:\n%s", lb.String())
	}
}

// The process read by Of must still be the recorded one afterwards.
func TestScopeOfReplacedProcessNotTaken(t *testing.T) {
	d, fp, ck := newDaemon(t)
	fs := withScopes(d)
	fs.onOf = func(pid int) {
		if pid == 1000 {
			revive(fp, 1000, 99)
		}
	}
	setPlaces(d, board("board-01", "laptop/alice"))
	d.Table.Add(sessions.Session{Names: []string{"alice"}, PID: 1000, Start: 77, Since: ck.Now()})
	ck.Advance(3 * time.Second)
	d.reapOnce()
	if l := d.Table.List(); len(l) != 1 || l[0].Scope != "" {
		t.Fatalf("scope of a replaced process taken: %+v", l)
	}
}

func TestScopeLeaderMustBeRecordedProcess(t *testing.T) {
	for _, c := range []struct {
		name   string
		id     string // "": 11
		leader int    // 0: no session file
		want   string
	}{
		{"leader equal", "", 1000, "11"},
		{"leader different", "", 4321, ""},
		{"file missing", "", 0, ""},
		// For a "c" id audit cannot confirm the session, so the
		// leader alone decides.
		{"c id leader equal", "c4", 1000, "c4"},
		{"c id leader different", "c4", 4321, ""},
		{"c id file missing", "c4", 0, ""},
	} {
		d, _, ck := newDaemon(t)
		fs := withScopes(d)
		lb := logTo(d)
		id := c.id
		if id == "" {
			id = "11"
		}
		delete(fs.leaders, "11")
		fs.of[1000] = id
		fs.alive[scopeAt(id)] = true
		if c.leader != 0 {
			fs.leaders[id] = c.leader
		}
		setPlaces(d, board("board-01", "laptop/alice"))
		d.Table.Add(sessions.Session{Names: []string{"alice"}, PID: 1000, Start: 77, Since: ck.Now()})
		ck.Advance(3 * time.Second)
		d.reapOnce()
		d.reapOnce()
		if l := d.Table.List(); l[0].ScopeID != c.want {
			t.Errorf("%s: table = %+v", c.name, l)
		}
		n := strings.Count(lb.String(), "session leader is not the login's process")
		if c.want == "" && (n != 1 || !strings.Contains(lb.String(), "pid=1000") ||
			(c.leader != 0 && !strings.Contains(lb.String(), "leader=4321"))) {
			t.Errorf("%s: want one warning naming both pids:\n%s", c.name, lb.String())
		}
		if c.want != "" && n != 0 {
			t.Errorf("%s: warned:\n%s", c.name, lb.String())
		}
	}
}

// release makes alice's place free, so her login is ended.
func release(d *Daemon) { setPlaces(d, board("board-01", "")) }

// A session id can be handed out again after logind restarts, so the
// scope is signalled only while logind's record of the session still
// names the recorded leader.
func TestScopeSignalledOnlyWhileLeaderIsRecordedProcess(t *testing.T) {
	const notOurs = "session no longer belongs to the recorded login"
	for _, c := range []struct {
		name   string
		setup  func(fs *fakeScopes, fp *fakeProcs)
		signal bool
	}{
		{"leader alive", func(fs *fakeScopes, fp *fakeProcs) { revive(fp, 1000, 77) }, true},
		{"leader exited, file unchanged", func(fs *fakeScopes, fp *fakeProcs) {}, true},
		{"file names another leader", func(fs *fakeScopes, fp *fakeProcs) { fs.leaders["11"] = 4321 }, false},
		{"file gone", func(fs *fakeScopes, fp *fakeProcs) { delete(fs.leaders, "11") }, false},
		{"pid reused and now leads the scope", func(fs *fakeScopes, fp *fakeProcs) { revive(fp, 1000, 99) }, false},
		{"pid reused elsewhere", func(fs *fakeScopes, fp *fakeProcs) {
			revive(fp, 1000, 99)
			fs.of[1000] = "12"
		}, true},
	} {
		d, fp, ck := newDaemon(t)
		fs := withScopes(d)
		lb := logTo(d)
		leftBehind(t, d, fp, ck)
		c.setup(fs, fp)
		release(d)
		d.reapOnce()
		got := fs.killed()
		if c.signal && !reflect.DeepEqual(got, []string{"11:TERM"}) {
			t.Errorf("%s: kills = %v", c.name, got)
		}
		if !c.signal {
			if len(got) != 0 {
				t.Errorf("%s: kills = %v", c.name, got)
			}
			if n := strings.Count(lb.String(), notOurs); n != 1 {
				t.Errorf("%s: %d warnings:\n%s", c.name, n, lb.String())
			}
			if l := d.Table.Left(); len(l) != 0 {
				t.Errorf("%s: left = %+v", c.name, l)
			}
		}
	}
}

// The check is made again for every signal, not only the first.
func TestScopeKillRoundChecksLeaderAgain(t *testing.T) {
	d, fp, ck := newDaemon(t)
	fs := withScopes(d)
	logTo(d)
	leftBehind(t, d, fp, ck)
	release(d)
	d.reapOnce()
	if k := fs.killed(); !reflect.DeepEqual(k, []string{"11:TERM"}) {
		t.Fatalf("kills = %v", k)
	}
	fs.leaders["11"] = 4321
	ck.Advance(10 * time.Second)
	d.reapOnce()
	if k := fs.killed(); !reflect.DeepEqual(k, []string{"11:TERM"}) {
		t.Fatalf("KILL sent to a session of another login: %v", k)
	}
	if l := d.Table.Left(); len(l) != 0 {
		t.Fatalf("left = %+v", l)
	}
}

// An ended login whose process ignores TERM stays recorded however
// long it lives; its scope is ended once it is gone.
func TestScopeProcessIgnoringTermKeptUntilGone(t *testing.T) {
	d, fp, ck := newDaemon(t)
	fs := withScopes(d)
	lb := logTo(d)
	resolved(t, d, ck)
	setPlaces(d, board("board-01", ""))
	d.reapOnce()
	revive(fp, 1000, 77)
	for i := 0; i < 30; i++ {
		ck.Advance(10 * time.Second)
		d.reapOnce()
	}
	if len(d.Table.List()) != 1 || len(fs.killed()) != 0 {
		t.Fatalf("list %+v kills %v", d.Table.List(), fs.killed())
	}
	if n := strings.Count(lb.String(), "level=ERROR"); n != 1 {
		t.Fatalf("want one error:\n%s", lb.String())
	}
	gone(fp, 1000)
	d.reapOnce()
	if k := fs.killed(); !reflect.DeepEqual(k, []string{"11:TERM"}) {
		t.Fatalf("kills = %v", k)
	}
	ck.Advance(10 * time.Second)
	d.reapOnce()
	if k := fs.killed(); !reflect.DeepEqual(k, []string{"11:TERM", "11:KILL"}) {
		t.Fatalf("kills = %v", k)
	}
}

func TestScopeKillCancelledAtShutdownNotAnError(t *testing.T) {
	d, fp, ck := newDaemon(t)
	fs := withScopes(d)
	lb := logTo(d)
	leftBehind(t, d, fp, ck)
	setPlaces(d, board("board-01", ""))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	d.reap(ctx)
	if k := fs.killed(); len(k) != 1 {
		t.Fatalf("kills = %v", k)
	}
	if strings.Contains(lb.String(), "level=ERROR") {
		t.Fatalf("shutdown logged as an error:\n%s", lb.String())
	}
}

func TestScopeTermAfterProcessGone(t *testing.T) {
	d, fp, ck := newDaemon(t)
	fs := withScopes(d)
	resolved(t, d, ck)
	setPlaces(d, board("board-01", ""))
	d.reapOnce()
	if got := fp.signalled(); !reflect.DeepEqual(got, []int{1000}) {
		t.Fatalf("signalled %v", got)
	}
	// The process ignores the signal for a while.
	revive(fp, 1000, 77)
	for i := 0; i < 30; i++ {
		ck.Advance(time.Second)
		d.reapOnce()
	}
	if k := fs.killed(); len(k) != 0 {
		t.Fatalf("scope signalled while the process exists: %v", k)
	}
	if len(d.Table.List()) != 1 {
		t.Fatalf("record dropped while its process exists: %+v", d.Table.List())
	}
	gone(fp, 1000)
	d.reapOnce()
	if k := fs.killed(); !reflect.DeepEqual(k, []string{"11:TERM"}) {
		t.Fatalf("kills = %v", k)
	}
}

func TestScopeKillAfterTenSeconds(t *testing.T) {
	d, fp, ck := newDaemon(t)
	fs := withScopes(d)
	lb := logTo(d)
	resolved(t, d, ck)
	setPlaces(d, board("board-01", ""))
	d.reapOnce()
	d.reapOnce() // the fake process died at the signal
	if k := fs.killed(); !reflect.DeepEqual(k, []string{"11:TERM"}) {
		t.Fatalf("kills = %v", k)
	}
	ck.Advance(9 * time.Second)
	d.reapOnce()
	if k := fs.killed(); len(k) != 1 {
		t.Fatalf("KILL before 10 s: %v", k)
	}
	ck.Advance(time.Second)
	d.reapOnce()
	d.reapOnce()
	if k := fs.killed(); !reflect.DeepEqual(k, []string{"11:TERM", "11:KILL"}) {
		t.Fatalf("kills = %v", k)
	}
	ck.Advance(10 * time.Second)
	d.reapOnce()
	if k := fs.killed(); len(k) != 3 || k[2] != "11:KILL" {
		t.Fatalf("kills = %v", k)
	}
	if n := strings.Count(lb.String(), "level=WARN"); n != 2 {
		t.Fatalf("%d warnings:\n%s", n, lb.String())
	}
	if len(fp.signalled()) != 1 {
		t.Fatalf("signalled %v", fp.signalled())
	}
}

func TestScopeKillGivesUpAfterSix(t *testing.T) {
	d, _, ck := newDaemon(t)
	fs := withScopes(d)
	lb := logTo(d)
	resolved(t, d, ck)
	setPlaces(d, board("board-01", ""))
	d.reapOnce()
	d.reapOnce()
	for i := 0; i < 10; i++ {
		ck.Advance(10 * time.Second)
		d.reapOnce()
	}
	want := []string{"11:TERM"}
	for i := 0; i < 6; i++ {
		want = append(want, "11:KILL")
	}
	if k := fs.killed(); !reflect.DeepEqual(k, want) {
		t.Fatalf("kills = %v", k)
	}
	if len(d.Table.Left()) != 0 {
		t.Fatalf("left = %+v", d.Table.Left())
	}
	if n := strings.Count(lb.String(), "level=ERROR"); n != 1 {
		t.Fatalf("%d errors:\n%s", n, lb.String())
	}
	if n := strings.Count(lb.String(), "level=WARN"); n != 6 {
		t.Fatalf("%d warnings:\n%s", n, lb.String())
	}
}

func TestLeftBehindScopeKeptAndEnded(t *testing.T) {
	d, fp, ck := newDaemon(t)
	fs := withScopes(d)
	lb := logTo(d)
	leftBehind(t, d, fp, ck)
	if k := fs.killed(); len(k) != 0 {
		t.Fatalf("kills = %v", k)
	}
	setPlaces(d, board("board-01", ""))
	d.reapOnce()
	if k := fs.killed(); !reflect.DeepEqual(k, []string{"11:TERM"}) {
		t.Fatalf("kills = %v", k)
	}
	if len(d.Table.Left()) != 1 {
		t.Fatal("record dropped while the scope has processes")
	}
	fs.setAlive("11", false)
	ck.Advance(time.Second)
	d.reapOnce()
	if len(d.Table.Left()) != 0 {
		t.Fatalf("left = %+v", d.Table.Left())
	}
	ck.Advance(20 * time.Second)
	d.reapOnce()
	if k := fs.killed(); len(k) != 1 {
		t.Fatalf("kills = %v", k)
	}
	if len(fp.signalled()) != 0 {
		t.Fatalf("signalled %v", fp.signalled())
	}
	for _, w := range []string{"processes left in its session scope", "session ended",
		"ending session scope", "session scope is empty"} {
		if !strings.Contains(lb.String(), w) {
			t.Errorf("no %q in log:\n%s", w, lb.String())
		}
	}
}

func TestLeftBehindScopeOfHolderKept(t *testing.T) {
	d, fp, ck := newDaemon(t)
	fs := withScopes(d)
	leftBehind(t, d, fp, ck)
	for i := 0; i < 120; i++ {
		ck.Advance(time.Second)
		d.reapOnce()
	}
	if k := fs.killed(); len(k) != 0 {
		t.Fatalf("kills = %v", k)
	}
	if len(d.Table.Left()) != 1 {
		t.Fatal("left-behind record of the holder dropped")
	}
	// The holder's leftovers finish on their own.
	fs.setAlive("11", false)
	d.reapOnce()
	if len(d.Table.Left()) != 0 || len(fs.killed()) != 0 {
		t.Fatalf("left %+v kills %v", d.Table.Left(), fs.killed())
	}
}

func TestLeftBehindReleaseGrace(t *testing.T) {
	d, fp, ck := newDaemon(t)
	d.Cfg.ReleaseGrace.Duration = 5 * time.Second
	fs := withScopes(d)
	leftBehind(t, d, fp, ck)
	setPlaces(d, board("board-01", ""))
	d.reapOnce()
	ck.Advance(4 * time.Second)
	d.reapOnce()
	if k := fs.killed(); len(k) != 0 {
		t.Fatalf("ended inside the grace: %v", k)
	}
	ck.Advance(time.Second)
	d.reapOnce()
	if k := fs.killed(); !reflect.DeepEqual(k, []string{"11:TERM"}) {
		t.Fatalf("kills = %v", k)
	}
}

func TestScopeEmptyBeforeKillSendsNothing(t *testing.T) {
	d, fp, ck := newDaemon(t)
	fs := withScopes(d)
	leftBehind(t, d, fp, ck)
	setPlaces(d, board("board-01", ""))
	// Has processes when the pass looks, none just before the signal.
	fs.script[scopeAt("11")] = []bool{true, false}
	d.reapOnce()
	if k := fs.killed(); len(k) != 0 {
		t.Fatalf("kills = %v", k)
	}
	if len(d.Table.Left()) != 0 {
		t.Fatalf("left = %+v", d.Table.Left())
	}

	// Empty at the KILL step.
	d2, fp2, ck2 := newDaemon(t)
	fs2 := withScopes(d2)
	leftBehind(t, d2, fp2, ck2)
	setPlaces(d2, board("board-01", ""))
	d2.reapOnce()
	fs2.script[scopeAt("11")] = []bool{true, false}
	ck2.Advance(10 * time.Second)
	d2.reapOnce()
	if k := fs2.killed(); !reflect.DeepEqual(k, []string{"11:TERM"}) {
		t.Fatalf("kills = %v", k)
	}
	if len(d2.Table.Left()) != 0 {
		t.Fatalf("left = %+v", d2.Table.Left())
	}
}

func TestLeftBehindSurvivesPidReuse(t *testing.T) {
	d, fp, ck := newDaemon(t)
	fs := withScopes(d)
	leftBehind(t, d, fp, ck)
	revive(fp, 1000, 99)
	fs.of[1000] = "12" // bob's login is in a session of its own
	setPlaces(d, board("board-01", "laptop/alice"), board("board-02", "laptop/bob"))
	sock := startServe(t, d)
	if r := ask(t, sock, req([]string{"bob"}, 1000, 99)); !r.Allow {
		t.Fatalf("reply = %+v", r)
	}
	ck.Advance(time.Second)
	d.reapOnce()
	l, left := d.Table.List(), d.Table.Left()
	if len(l) != 1 || l[0].Start != 99 || len(left) != 1 || left[0].Start != 77 {
		t.Fatalf("list %+v left %+v", l, left)
	}
	// Releasing alice's place ends her scope, not bob's login.
	setPlaces(d, board("board-01", ""), board("board-02", "laptop/bob"))
	d.reapOnce()
	if k := fs.killed(); !reflect.DeepEqual(k, []string{"11:TERM"}) {
		t.Fatalf("kills = %v", k)
	}
	if len(fp.signalled()) != 0 || len(d.Table.List()) != 1 {
		t.Fatalf("signalled %v list %+v", fp.signalled(), d.Table.List())
	}
}

func TestNoScopesMeansProcessMethodOnly(t *testing.T) {
	d, fp, ck := newDaemon(t)
	d.Cfg.EndSessionScope = true
	setPlaces(d, board("board-01", "laptop/alice"))
	d.Table.Add(sessions.Session{Names: []string{"alice"}, PID: 1000, Start: 77, Since: ck.Now()})
	d.Table.Add(sessions.Session{Names: []string{"alice"}, PID: 1001, Start: 78, Since: ck.Now()})
	ck.Advance(5 * time.Second)
	gone(fp, 1001)
	d.reapOnce()
	if l := d.Table.List(); len(l) != 1 || l[0].PID != 1000 || l[0].Scope != "" {
		t.Fatalf("list = %+v", l)
	}
	setPlaces(d, board("board-01", ""))
	d.reapOnce()
	if got := fp.signalled(); !reflect.DeepEqual(got, []int{1000}) {
		t.Fatalf("signalled %v", got)
	}
	if len(d.Table.List()) != 0 || len(d.Table.Left()) != 0 {
		t.Fatalf("list %+v left %+v", d.Table.List(), d.Table.Left())
	}
}

func TestEndSessionScopeFalse(t *testing.T) {
	d, fp, ck := newDaemon(t)
	fs := withScopes(d)
	d.Cfg.EndSessionScope = false
	setPlaces(d, board("board-01", "laptop/alice"))
	d.Table.Add(sessions.Session{Names: []string{"alice"}, PID: 1000, Start: 77, Since: ck.Now()})
	ck.Advance(5 * time.Second)
	d.reapOnce()
	setPlaces(d, board("board-01", ""))
	d.reapOnce()
	d.reapOnce()
	if len(fs.ofCalls) != 0 || len(fs.killed()) != 0 {
		t.Fatalf("of %v kills %v", fs.ofCalls, fs.killed())
	}
	if got := fp.signalled(); !reflect.DeepEqual(got, []int{1000}) {
		t.Fatalf("signalled %v", got)
	}
	if len(d.Table.List()) != 0 || len(d.Table.Left()) != 0 {
		t.Fatalf("list %+v left %+v", d.Table.List(), d.Table.Left())
	}
}

// A left-behind record restored while ending scopes is off is dropped:
// nothing would ever look at its scope.
func TestEndSessionScopeFalseDropsLeftBehind(t *testing.T) {
	d, fp, ck := newDaemon(t)
	fs := withScopes(d)
	leftBehind(t, d, fp, ck)
	d.Cfg.EndSessionScope = false
	d.reapOnce()
	if len(d.Table.Left()) != 0 || len(fs.killed()) != 0 {
		t.Fatalf("left %+v kills %v", d.Table.Left(), fs.killed())
	}
}

func TestObserveKillsNoScope(t *testing.T) {
	d, fp, ck := newDaemon(t)
	fs := withScopes(d)
	path, _ := observing(t, d)
	leftBehind(t, d, fp, ck)
	setPlaces(d, board("board-01", ""))
	for i := 0; i < 30; i++ {
		ck.Advance(10 * time.Second)
		d.reapOnce()
	}
	if k := fs.killed(); len(k) != 0 {
		t.Fatalf("observe mode ran loginctl: %v", k)
	}
	if len(fp.signalled()) != 0 {
		t.Fatalf("observe mode signalled %v", fp.signalled())
	}
	if len(d.Table.Left()) != 0 {
		t.Fatalf("left = %+v", d.Table.Left())
	}
	var ends []observe.Entry
	for _, e := range journal(t, path) {
		if e.Event == "end" {
			ends = append(ends, e)
		}
	}
	if len(ends) != 1 || ends[0].PID != 1000 || ends[0].Would != "end" {
		t.Fatalf("end entries = %+v", ends)
	}

	// A recorded login ended in observe mode leaves no scope behind
	// to end later.
	d2, fp2, ck2 := newDaemon(t)
	fs2 := withScopes(d2)
	observing(t, d2)
	resolved(t, d2, ck2)
	setPlaces(d2, board("board-01", ""))
	for i := 0; i < 30; i++ {
		ck2.Advance(10 * time.Second)
		d2.reapOnce()
	}
	if len(fs2.killed()) != 0 || len(fp2.signalled()) != 0 ||
		len(d2.Table.List()) != 0 || len(d2.Table.Left()) != 0 {
		t.Fatalf("kills %v signalled %v list %+v left %+v", fs2.killed(),
			fp2.signalled(), d2.Table.List(), d2.Table.Left())
	}
}

func TestStatusShowsLeftBehind(t *testing.T) {
	d, fp, ck := newDaemon(t)
	d.Cfg.ReleaseGrace.Duration = 30 * time.Second
	withScopes(d)
	leftBehind(t, d, fp, ck)
	setPlaces(d, board("board-01", ""))
	d.reapOnce()
	ck.Advance(10 * time.Second)
	peerAs(d, rootPeer, true)
	sock := startServe(t, d)
	st, err := AskStatus(sock, "", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Sessions) != 1 {
		t.Fatalf("sessions = %+v", st.Sessions)
	}
	s := st.Sessions[0]
	if !s.LeftBehind || s.EndsIn != "20s" || s.WouldEnd == "" ||
		!reflect.DeepEqual(s.Names, []string{"alice"}) {
		t.Fatalf("session = %+v", s)
	}
}

// A login that logs out within the first seconds, before its scope is
// read, is found by logind's leader record, and what it left behind
// ends with the release.
func TestShortLoginLeftBehindFoundByLeader(t *testing.T) {
	d, fp, ck := newDaemon(t)
	fs := withScopes(d)
	lb := logTo(d)
	setPlaces(d, board("board-01", "laptop/alice"))
	d.Table.Add(sessions.Session{Names: []string{"alice"}, PID: 1000, Start: 77, Since: ck.Now(), Login: ownLogin(t)})
	ck.Advance(300 * time.Millisecond)
	gone(fp, 1000)
	d.reapOnce()
	if l := d.Table.Left(); len(l) != 1 || l[0].ScopeID != "11" {
		t.Fatalf("left = %+v, log:\n%s", l, lb.String())
	}
	setPlaces(d, board("board-01", ""))
	d.reapOnce()
	if k := fs.killed(); !reflect.DeepEqual(k, []string{"11:TERM"}) {
		t.Fatalf("kills = %v", k)
	}
}

// logind's record of another account's login with the same leader pid
// is not the recorded login's.
func TestShortLoginOtherAccountsRecordNotTaken(t *testing.T) {
	d, fp, ck := newDaemon(t)
	fs := withScopes(d)
	fs.uids = map[string]int{"11": os.Getuid() + 1}
	setPlaces(d, board("board-01", "laptop/alice"))
	d.Table.Add(sessions.Session{Names: []string{"alice"}, PID: 1000, Start: 77, Since: ck.Now(), Login: ownLogin(t)})
	ck.Advance(300 * time.Millisecond)
	gone(fp, 1000)
	d.reapOnce()
	if len(d.Table.Left()) != 0 || len(d.Table.List()) != 0 {
		t.Fatalf("left %+v list %+v", d.Table.Left(), d.Table.List())
	}
}

// ownLogin is the account running the test, which user lookups know.
func ownLogin(t *testing.T) string {
	t.Helper()
	u, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	return u.Username
}

// A replaced process (same pid, other start) is not the login: its
// leader record may be a later login's.
func TestShortLoginReplacedProcessNotLookedUp(t *testing.T) {
	d, fp, ck := newDaemon(t)
	withScopes(d)
	setPlaces(d, board("board-01", "laptop/alice"))
	d.Table.Add(sessions.Session{Names: []string{"alice"}, PID: 1000, Start: 77, Since: ck.Now()})
	revive(fp, 1000, 78)
	d.reapOnce()
	if len(d.Table.Left()) != 0 || len(d.Table.List()) != 0 {
		t.Fatalf("left %+v list %+v", d.Table.Left(), d.Table.List())
	}
}
