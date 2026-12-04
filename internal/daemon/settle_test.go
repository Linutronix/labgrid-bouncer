// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package daemon

import (
	"context"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Linutronix/labgrid-bouncer/internal/observe"
	"github.com/Linutronix/labgrid-bouncer/internal/sessions"
)

const noPlace = "holds no place on this host"

// askSoon asks in the background; the reply arrives on the channel.
func askSoon(sock, line string) <-chan Reply {
	ch := make(chan Reply, 1)
	go func() {
		r, err := askErr(sock, line)
		if err != nil {
			r.Reason = "error: " + err.Error()
		}
		ch <- r
	}()
	return ch
}

func wantPending(t *testing.T, r Reply) {
	t.Helper()
	if !r.Pending || r.Allow || r.Mode != "observe" {
		t.Fatalf("reply = %+v, want pending", r)
	}
}

func logins(t *testing.T, path string) []observe.Entry {
	t.Helper()
	var out []observe.Entry
	for _, e := range journal(t, path) {
		if e.Event == "login" {
			out = append(out, e)
		}
	}
	return out
}

func TestObserveReplyImmediateWhileAcquireInFlight(t *testing.T) {
	d, _, _ := newDaemon(t)
	path, _ := observing(t, d)
	d.soon = time.Hour // only the acquire can end the wait
	setPlaces(d, board("board-01", ""))
	sock := startServe(t, d)
	wantPending(t, ask(t, sock, obsReq([]string{"alice"}, 1000, 77, "")))
	un := waitUnsettled(t, path, 1)
	if un[0].PID != 1000 || un[0].Start != 77 || un[0].Fingerprint != "SHA256:x" ||
		un[0].Login != "labgrid" || un[0].Event != "login" {
		t.Fatalf("unsettled entry = %+v", un[0])
	}
	if es := journal(t, path); len(es) != 0 {
		t.Fatalf("an outcome journalled before settling: %+v", es)
	}
	if l := d.Table.List(); len(l) != 0 {
		t.Fatalf("recorded before settling: %+v", l)
	}
	setPlaces(d, board("board-01", "laptop/alice"))
	d.settling.Wait()
	es := journal(t, path)
	if len(es) != 1 || es[0].Would != "admit" || es[0].PID != 1000 || es[0].Start != 77 ||
		!es[0].Settles || es[0].Login != "labgrid" || len(es[0].Places) != 1 {
		t.Fatalf("journal = %+v", es)
	}
	if s := observe.Summarize(rawJournal(t, path), time.Time{}); s.Logins != 1 ||
		s.WouldAdmit != 1 || s.Unsettled != 0 {
		t.Fatalf("summary = %+v", s)
	}
	if l := d.Table.List(); len(l) != 1 || l[0].PID != 1000 || l[0].Login != "labgrid" {
		t.Fatalf("table = %+v", l)
	}
}

func TestObserveWouldDenyWhenAcquireMissesWait(t *testing.T) {
	d, _, _ := newDaemon(t)
	path, lb := observing(t, d)
	d.soon = 10 * time.Millisecond
	setPlaces(d, board("board-01", "laptop/bob"))
	sock := startServe(t, d)
	wantPending(t, ask(t, sock, obsReq([]string{"alice"}, 1000, 77, "")))
	d.settling.Wait()
	es := journal(t, path)
	if len(es) != 1 || es[0].Would != "deny" || es[0].Reason != noPlace {
		t.Fatalf("journal = %+v", es)
	}
	if l := d.Table.List(); len(l) != 0 {
		t.Fatalf("denied login recorded: %+v", l)
	}
	if !strings.Contains(lb.String(), "observation settled: would deny") {
		t.Fatalf("no denial line in\n%s", lb.String())
	}
}

// sshd's next call for a login whose first call is settling is
// decided on its own, at once; the first call's outcome is journalled.
func TestObserveSecondCallWhileSettlingDecidedAlone(t *testing.T) {
	d, _, _ := newDaemon(t)
	path, _ := observing(t, d)
	d.soon = time.Hour
	setPlaces(d, board("board-01", ""))
	sock := startServe(t, d)
	wantPending(t, ask(t, sock, obsReq([]string{"alice"}, 1000, 77, "")))
	r := ask(t, sock, obsReq([]string{"alice"}, 1000, 77, ""))
	if r.Pending || r.Allow || !strings.HasPrefix(r.Reason, noPlace) ||
		!strings.Contains(r.Reason, whileSettling) {
		t.Fatalf("second reply = %+v", r)
	}
	setPlaces(d, board("board-01", "laptop/alice"))
	d.settling.Wait()
	if es := journal(t, path); len(es) != 1 || es[0].Would != "admit" {
		t.Fatalf("journal = %+v", es)
	}
	if l := d.Table.List(); len(l) != 1 {
		t.Fatalf("table = %+v", l)
	}
}

// A crash during the wait leaves the unsettled entry: report counts it
// apart, neither admitted nor refused.
func TestObserveUnsettledEntryOutlivesTheWait(t *testing.T) {
	d, _, _ := newDaemon(t)
	path, _ := observing(t, d)
	d.soon = time.Hour
	setPlaces(d, board("board-01", ""))
	sock := startServe(t, d)
	wantPending(t, ask(t, sock, obsReq([]string{"alice"}, 1000, 77, "")))
	waitUnsettled(t, path, 1)
	// The daemon is still waiting: what a crash now would leave.
	s := observe.Summarize(rawJournal(t, path), time.Time{})
	if s.Logins != 1 || s.Unsettled != 1 || s.WouldAdmit != 0 || len(s.WouldDeny) != 0 {
		t.Fatalf("summary = %+v", s)
	}
}

// After a refused first call enforce mode has no session for the key:
// one recorded by sshd's next call meanwhile (admitted on a picture
// the waiting first call never decided on) is dropped; another key's
// record on the same connection stays.
func TestObserveRefusedFirstCallDropsLaterRecord(t *testing.T) {
	for _, tc := range []struct {
		fp   string
		kept int
	}{{"SHA256:x", 0}, {"SHA256:other", 1}} {
		d, _, _ := newDaemon(t)
		path, _ := observing(t, d)
		d.soon = time.Hour
		setPlaces(d, board("board-01", ""))
		sock := startServe(t, d)
		wantPending(t, ask(t, sock, obsReq([]string{"alice"}, 1000, 77, "")))
		d.Table.Add(sessions.Session{Names: []string{"alice"}, PID: 1000, Start: 77,
			Fingerprint: tc.fp, Login: "labgrid"})
		// Losing the picture ends the wait with a refusal no acquire
		// can change, whenever the waiting call runs.
		lose(d)
		d.settling.Wait()
		if es := journal(t, path); len(es) != 1 || es[0].Would != "deny" {
			t.Fatalf("journal = %+v", es)
		}
		if l := d.Table.List(); len(l) != tc.kept {
			t.Fatalf("%s: table = %+v, want %d records", tc.fp, l, tc.kept)
		}
	}
}

// A login journalled before (an earlier call admitted it) gets no
// unsettled entry when a later call waits: its outcome stands.
func TestObserveNoUnsettledEntryForJournalledLogin(t *testing.T) {
	d, _, _ := newDaemon(t)
	path, _ := observing(t, d)
	d.soon = 10 * time.Millisecond
	setPlaces(d, board("board-01", "laptop/alice"))
	sock := startServe(t, d)
	if r := ask(t, sock, obsReq([]string{"alice"}, 1000, 77, "")); !r.Allow {
		t.Fatalf("first reply = %+v", r)
	}
	setPlaces(d, board("board-01", ""))
	wantPending(t, ask(t, sock, obsReq([]string{"alice"}, 1000, 77, "")))
	d.settling.Wait()
	es := rawJournal(t, path)
	if len(es) != 1 || es[0].Would != "admit" {
		t.Fatalf("journal = %+v", es)
	}
}

// waitUnsettled waits until the journal holds n unsettled entries: the
// settling goroutine writes them after the reply.
func waitUnsettled(t *testing.T, path string, n int) []observe.Entry {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		var un []observe.Entry
		for _, e := range rawJournal(t, path) {
			if e.Would == "unsettled" {
				un = append(un, e)
			}
		}
		if len(un) == n {
			return un
		}
		if time.Now().After(deadline) {
			t.Fatalf("unsettled entries = %+v, want %d", un, n)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestObserveSecondCallAfterAcquireWhileSettlingOneEntry(t *testing.T) {
	d, _, _ := newDaemon(t)
	path, _ := observing(t, d)
	d.soon = time.Hour
	setPlaces(d, board("board-01", ""))
	sock := startServe(t, d)
	wantPending(t, ask(t, sock, obsReq([]string{"alice"}, 1000, 77, "")))
	setPlaces(d, board("board-01", "laptop/alice"))
	if r := ask(t, sock, obsReq([]string{"alice"}, 1000, 77, "")); !r.Allow || r.Pending {
		t.Fatalf("second reply = %+v", r)
	}
	d.settling.Wait()
	if es := journal(t, path); len(es) != 1 || es[0].Would != "admit" {
		t.Fatalf("journal = %+v", es)
	}
	if l := d.Table.List(); len(l) != 1 {
		t.Fatalf("table = %+v", l)
	}
}

func TestObserveShutdownSettlesPending(t *testing.T) {
	d, _, _ := newDaemon(t)
	path, _ := observing(t, d)
	d.soon = time.Hour
	setPlaces(d, board("board-01", ""))
	sock := filepath.Join(t.TempDir(), "c.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- d.Serve(ctx, l) }()
	wantPending(t, ask(t, sock, obsReq([]string{"alice"}, 1000, 77, "")))
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return with a settlement pending")
	}
	// Serve returned, so the settlement is done: no Wait needed.
	es := journal(t, path)
	if len(es) != 1 || es[0].Would != "deny" ||
		es[0].Reason != noPlace+" (daemon stopped before the wait ended)" {
		t.Fatalf("journal = %+v", es)
	}
	if len(d.pending) != 0 {
		t.Fatalf("pending = %v", d.pending)
	}
}

// Over the bound a login is not settled: the reply goes out at once,
// within the check's observe-mode bound, and the journal entry says
// it was decided without the wait, so that the check's log and the
// journal agree and no login waits.
func TestObserveOverBoundRepliesAtOnce(t *testing.T) {
	d, fp, _ := newDaemon(t)
	path, _ := observing(t, d)
	d.soon = time.Hour
	d.maxPending = 1
	setPlaces(d, board("board-01", ""), board("board-02", ""))
	sock := startServe(t, d)
	wantPending(t, ask(t, sock, obsReq([]string{"alice"}, 1000, 77, "")))
	fp.mu.Lock()
	fp.parents[testPeerPID] = 1001
	fp.mu.Unlock()
	select {
	case r := <-askSoon(sock, obsReq([]string{"bob"}, 1001, 78, "")):
		if r.Allow || r.Pending || !strings.Contains(r.Reason, overBound) {
			t.Fatalf("reply over the bound = %+v", r)
		}
	case <-time.After(200 * time.Millisecond):
		t.Fatal("over the bound the reply waited")
	}
	es := logins(t, path)
	if len(es) != 1 || es[0].PID != 1001 || es[0].Would != "deny" || !strings.Contains(es[0].Reason, overBound) {
		t.Fatalf("journal = %+v", es)
	}
	if l := d.Table.List(); len(l) != 0 {
		t.Fatalf("table = %+v", l)
	}
	setPlaces(d, board("board-01", "laptop/alice"), board("board-02", "laptop/bob"))
	d.settling.Wait()
	if es := logins(t, path); len(es) != 2 || es[1].PID != 1000 || es[1].Would != "admit" {
		t.Fatalf("journal = %+v", es)
	}
}

func TestEnforceStillWaitsForAcquire(t *testing.T) {
	d, _, _ := newDaemon(t)
	d.soon = time.Hour
	setPlaces(d, board("board-01", ""))
	sock := startServe(t, d)
	ch := askSoon(sock, req([]string{"alice"}, 1000, 77))
	select {
	case r := <-ch:
		t.Fatalf("enforce replied before the acquire: %+v", r)
	case <-time.After(200 * time.Millisecond):
	}
	setPlaces(d, board("board-01", "laptop/alice"))
	if r := <-ch; !r.Allow || r.Pending {
		t.Fatalf("reply = %+v", r)
	}
	if l := d.Table.List(); len(l) != 1 {
		t.Fatalf("table = %+v", l)
	}
}

func TestEnforceDeniesAfterWaitNotPending(t *testing.T) {
	d, _, _ := newDaemon(t)
	d.soon = 10 * time.Millisecond
	setPlaces(d, board("board-01", ""))
	sock := startServe(t, d)
	if r := ask(t, sock, req([]string{"alice"}, 1000, 77)); r.Allow || r.Pending || r.Reason != noPlace {
		t.Fatalf("reply = %+v", r)
	}
}

// sshd's second call for a login comes after the first was journalled
// as a denial and after an acquire landed. In enforce mode the refused
// first call (the key query) ends that attempt with this key, so there
// would be no second call: the first call's outcome stands.
func TestObserveFirstCallDecidesTheLogin(t *testing.T) {
	d, _, _ := newDaemon(t)
	path, _ := observing(t, d)
	d.soon = 10 * time.Millisecond
	setPlaces(d, board("board-01", "laptop/bob"))
	sock := startServe(t, d)
	wantPending(t, ask(t, sock, obsReq([]string{"alice"}, 1000, 77, "")))
	d.settling.Wait()
	setPlaces(d, board("board-01", "laptop/alice"))
	// Nor a session: the record follows the journalled outcome.
	if r := ask(t, sock, obsReq([]string{"alice"}, 1000, 77, "")); r.Allow {
		t.Fatalf("second reply = %+v", r)
	}
	if l := d.Table.List(); len(l) != 0 {
		t.Fatalf("recorded a login journalled as refused: %+v", l)
	}
	es := logins(t, path)
	if len(es) != 1 || es[0].Would != "deny" {
		t.Fatalf("journal = %+v", es)
	}
	if s := observe.Summarize(es, time.Time{}); s.Logins != 1 || s.WouldAdmit != 0 || len(s.WouldDeny) != 1 {
		t.Fatalf("summary = %+v", s)
	}
	// A third call adds nothing either.
	setPlaces(d, board("board-01", "laptop/bob"))
	ask(t, sock, obsReq([]string{"alice"}, 1000, 77, ""))
	d.settling.Wait()
	if es := logins(t, path); len(es) != 1 {
		t.Fatalf("journal = %+v", es)
	}
}

// A login admitted and journalled keeps its record when a later call
// waits and is refused: the record lets the release be journalled as
// an end.
func TestObserveAdmittedLoginKeepsRecordWhenLaterCallRefused(t *testing.T) {
	d, _, _ := newDaemon(t)
	observing(t, d)
	d.soon = 10 * time.Millisecond
	setPlaces(d, board("board-01", "laptop/alice"))
	sock := startServe(t, d)
	if r := ask(t, sock, obsReq([]string{"alice"}, 1000, 77, "")); !r.Allow {
		t.Fatalf("first reply = %+v", r)
	}
	setPlaces(d, board("board-01", ""))
	wantPending(t, ask(t, sock, obsReq([]string{"alice"}, 1000, 77, "")))
	d.settling.Wait()
	if l := d.Table.List(); len(l) != 1 {
		t.Fatalf("table = %+v", l)
	}
}
