// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package daemon

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Linutronix/labgrid-bouncer/internal/sessions"
	"github.com/Linutronix/labgrid-bouncer/internal/statefile"
)

// stallTable gives d a session table whose writes block until the
// returned function is called.
func stallTable(t *testing.T, d *Daemon) func() {
	t.Helper()
	gate := make(chan struct{})
	d.Table = sessions.NewTable(filepath.Join(t.TempDir(), "s.json"), nil,
		func(string, []byte) error { <-gate; return nil })
	released := false
	release := func() {
		if !released {
			released = true
			close(gate)
		}
	}
	t.Cleanup(release)
	return release
}

// In enforce mode a login whose record is not on disk within the wait
// is refused: a killed daemon would forget it and never end it. The
// refusal holds nothing else up and the next attempt is decided
// afresh.
func TestStalledTableWriteRefusesLogin(t *testing.T) {
	d, _, _ := newDaemon(t)
	lb := &logBuf{}
	d.Log = slog.New(slog.NewTextHandler(lb, nil))
	release := stallTable(t, d)
	setPlaces(d, board("board-01", "laptop/alice"))
	sock := startCounting(t, d)
	t0 := time.Now()
	r := askC(t, d, sock, req([]string{"alice"}, 1000, 77))
	if r.Allow || r.Reason != "session record not written within 1s of the login (slow disk?)" {
		t.Fatalf("login with its record stalled: %+v", r)
	}
	// The whole wait is bounded by admitWait from the arrival; the
	// upper bound only catches a wait that does not end.
	if el := time.Since(t0); el < admitWait-50*time.Millisecond || el > admitWait+5*time.Second {
		t.Fatalf("refusal took %v", el)
	}
	if !strings.Contains(lb.String(), "session record not written") {
		t.Fatalf("no log line names the cause:\n%s", lb.String())
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		d.status("")
		d.reapOnce()
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("status or the reaper waited for the stalled write")
	}
	if st := d.status(""); st.LoginsNotRecorded != 1 || st.LoginWait != "1s" {
		t.Errorf("status: %+v", st)
	}
	if l := d.Table.List(); len(l) != 0 {
		t.Fatalf("refused login still recorded: %+v", l)
	}
	p := parsedMetrics(t, d)
	wantMetric(t, p, "labgrid_bouncer_checks_total", checks("denied", "not_recorded"), 1)
	if s := sumOf(p, "labgrid_bouncer_checks_total"); s != 1 {
		t.Errorf("checks_total sums to %v, want 1", s)
	}
	release()
	if r := askC(t, d, sock, req([]string{"alice"}, 1000, 77)); !r.Allow {
		t.Fatalf("next attempt after the disk recovered: %+v", r)
	}
	if l := d.Table.List(); len(l) != 1 || l[0].PID != 1000 {
		t.Fatalf("table = %+v", l)
	}
}

// sshd's next call for an admitted login changes nothing in its
// record, so a stall of other writes does not refuse it.
func TestSecondCallOfRecordedLoginNotHeldByOtherWrites(t *testing.T) {
	d, fp, _ := newDaemon(t)
	gate := make(chan struct{})
	var stalled atomic.Bool
	d.Table = sessions.NewTable(filepath.Join(t.TempDir(), "s.json"), nil,
		func(string, []byte) error {
			if stalled.Load() {
				<-gate
			}
			return nil
		})
	defer close(gate)
	setPlaces(d, board("board-01", "laptop/alice"), board("board-02", "laptop/bob"))
	sock := startServe(t, d)
	if r := ask(t, sock, req([]string{"alice"}, 1000, 77)); !r.Allow {
		t.Fatalf("first call: %+v", r)
	}
	stalled.Store(true)
	fp.mu.Lock()
	fp.parents[testPeerPID] = 1001
	fp.mu.Unlock()
	if r := ask(t, sock, req([]string{"bob"}, 1001, 78)); r.Allow {
		t.Fatalf("bob's record is stalled: %+v", r)
	}
	fp.mu.Lock()
	fp.parents[testPeerPID] = 1000
	fp.mu.Unlock()
	if r := ask(t, sock, req([]string{"alice"}, 1000, 77)); !r.Allow {
		t.Fatalf("second call of a recorded login: %+v", r)
	}
}

// Observe mode records without waiting and never refuses for it.
func TestObserveDoesNotWaitForTheRecord(t *testing.T) {
	d, _, _ := newDaemon(t)
	observing(t, d)
	stallTable(t, d)
	setPlaces(d, board("board-01", "laptop/alice"))
	sock := startServe(t, d)
	t0 := time.Now()
	if r := ask(t, sock, obsReq([]string{"alice"}, 1000, 77, "")); !r.Allow {
		t.Fatalf("reply = %+v", r)
	}
	if el := time.Since(t0); el > admitWait/2 {
		t.Fatalf("observe reply took %v", el)
	}
}

func TestReplyNotDeliveredIsLoggedAsSuch(t *testing.T) {
	d, _, _ := newDaemon(t)
	lb := &logBuf{}
	d.Log = slog.New(slog.NewTextHandler(lb, nil))
	setPlaces(d, board("board-01", "laptop/alice"))
	a, b := net.Pipe()
	go func() {
		_, _ = b.Write([]byte(req([]string{"alice"}, 1000, 77)))
		_ = b.Close() // the check goes away before the reply
	}()
	d.handle(context.Background(), a)
	out := lb.String()
	if strings.Contains(out, "check answered") {
		t.Fatalf("an undelivered reply was logged as answered:\n%s", out)
	}
	if !strings.Contains(out, "reply not delivered") {
		t.Fatalf("no line for the undelivered reply:\n%s", out)
	}
}

// A session table that cannot be written refuses enforce-mode logins
// with the write's error, warns once a minute and shows in status.
func TestFailingTableWriteIsVisible(t *testing.T) {
	d, _, _ := newDaemon(t)
	lb := &logBuf{}
	d.Log = slog.New(slog.NewTextHandler(lb, nil))
	d.Table = sessions.NewTable(filepath.Join(t.TempDir(), "s.json"), nil,
		func(string, []byte) error { return errors.New("no space left on device") })
	setPlaces(d, board("board-01", "laptop/alice"))
	sock := startServe(t, d)
	for i, pid := range []int{1000, 1000, 1000} {
		r := ask(t, sock, req([]string{"alice"}, pid, 77))
		if r.Allow || !strings.Contains(r.Reason, "no space left on device") {
			t.Fatalf("login %d: %+v", i, r)
		}
	}
	if n := strings.Count(lb.String(), "level=WARN msg=\"login refused: session record not written"); n != 1 {
		t.Errorf("warned %d times:\n%s", n, lb.String())
	}
	st := d.status("")
	if !st.SessionTableNotWritten || st.SessionTableNotWrittenSince.IsZero() {
		t.Errorf("status: %+v", st)
	}
	if d.FlushState(50 * time.Millisecond) {
		t.Error("FlushState reports the failed write as written")
	}
}

// A refused login whose record existed before the call (an earlier
// call of the same connection was admitted and recorded) keeps that
// record: it is on disk, and the connection may be in use.
func TestRefusalKeepsRecordFromEarlierCall(t *testing.T) {
	d, _, _ := newDaemon(t)
	gate := make(chan struct{})
	var stalled atomic.Bool
	d.Table = sessions.NewTable(filepath.Join(t.TempDir(), "s.json"), nil,
		func(string, []byte) error {
			if stalled.Load() {
				<-gate
			}
			return nil
		})
	defer close(gate)
	setPlaces(d, board("board-01", "laptop/alice"))
	sock := startServe(t, d)
	if r := ask(t, sock, req([]string{"alice"}, 1000, 77)); !r.Allow {
		t.Fatalf("first call: %+v", r)
	}
	stalled.Store(true)
	// Another key of the same connection: the record changes.
	if r := ask(t, sock, req([]string{"alice", "laptop/alice"}, 1000, 77)); r.Allow {
		t.Fatalf("changed record with a stalled write: %+v", r)
	}
	if l := d.Table.List(); len(l) != 1 || l[0].PID != 1000 {
		t.Fatalf("table = %+v", l)
	}
}

// The record of a refused login may reach the file with a write that
// was in flight; the next write removes it.
func TestRefusedRecordLeavesTheFile(t *testing.T) {
	d, _, _ := newDaemon(t)
	path := filepath.Join(t.TempDir(), "s.json")
	gate := make(chan struct{})
	real := statefile.Replacer(".s-*.tmp", nil)
	d.Table = sessions.NewTable(path, nil, func(p string, b []byte) error {
		<-gate
		return real(p, b)
	})
	setPlaces(d, board("board-01", "laptop/alice"))
	sock := startServe(t, d)
	if r := ask(t, sock, req([]string{"alice"}, 1000, 77)); r.Allow {
		t.Fatalf("reply = %+v", r)
	}
	close(gate)
	if !d.Table.Flush(5 * time.Second) {
		t.Fatal("table not written")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), `"PID":1000`) {
		t.Fatalf("refused login on disk: %s", b)
	}
}

// A record of a refused login left on disk by a daemon killed before
// the next write is harmless after a restart: a process that is gone,
// or whose pid now names another process, is dropped without a signal.
func TestLeftoverRecordOfRefusedLoginDropped(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.json")
	old := sessions.Open(path, nil)
	old.Add(sessions.Session{Names: []string{"alice"}, PID: 1000, Start: 77, Fingerprint: "SHA256:x"})
	old.Add(sessions.Session{Names: []string{"bob"}, PID: 1001, Start: 78, Fingerprint: "SHA256:y"})
	if !old.Flush(5 * time.Second) {
		t.Fatal("not written")
	}
	d, fp, _ := newDaemon(t)
	d.Table = sessions.Open(path, nil)
	fp.mu.Lock()
	fp.starts[1000] = 99 // pid reused
	delete(fp.starts, 1001)
	fp.mu.Unlock()
	setPlaces(d, board("board-01", ""))
	d.reapOnce()
	if got := fp.signalled(); len(got) != 0 {
		t.Fatalf("signalled %v", got)
	}
	if l := d.Table.List(); len(l) != 0 {
		t.Fatalf("table = %+v", l)
	}
}

// status reports a slow session table write and the logins refused for
// it.
func TestStatusShowsSlowTableWrites(t *testing.T) {
	d, _, _ := newDaemon(t)
	d.Table = sessions.NewTable(filepath.Join(t.TempDir(), "s.json"), nil,
		func(string, []byte) error { time.Sleep(slowWrite + 20*time.Millisecond); return nil })
	setPlaces(d, board("board-01", "laptop/alice"))
	sock := startServe(t, d)
	if r := ask(t, sock, req([]string{"alice"}, 1000, 77)); !r.Allow {
		t.Fatalf("reply = %+v", r)
	}
	if st := d.status(""); st.SessionTableSlow == "" || st.LoginsNotRecorded != 0 {
		t.Fatalf("status: %+v", st)
	}
}
