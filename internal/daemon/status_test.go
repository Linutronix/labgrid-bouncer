// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package daemon

import (
	"net"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Linutronix/labgrid-bouncer/internal/observe"
	"github.com/Linutronix/labgrid-bouncer/internal/picture"
	"github.com/Linutronix/labgrid-bouncer/internal/sessions"
)

var rootPeer = Peer{PID: testPeerPID, UID: 0, GID: 0}

// switchPeer installs a PeerOf whose answer a test may change while
// the server runs; call it before startServe.
func switchPeer(d *Daemon, p Peer, known bool) func(Peer, bool) {
	var mu sync.Mutex
	d.PeerOf = func(net.Conn) (Peer, bool) {
		mu.Lock()
		defer mu.Unlock()
		return p, known
	}
	return func(np Peer, nk bool) {
		mu.Lock()
		defer mu.Unlock()
		p, known = np, nk
	}
}

func TestStatusForRootOnly(t *testing.T) {
	d, _, _ := newDaemon(t)
	setPlaces(d, board("board-01", "laptop/alice"))
	setPeer := switchPeer(d, rootPeer, true)
	sock := startServe(t, d)

	st, err := AskStatus(sock, "", time.Second)
	if err != nil || st.Host != "rack-01.example" {
		t.Fatalf("root: %+v, %v", st, err)
	}

	// A peer that passes the check caller rule is still refused.
	checkPeer := Peer{PID: testPeerPID, UID: 1500, GID: testGID}
	setPeer(checkPeer, true)
	if r := ask(t, sock, req([]string{"alice"}, 1000, 77)); !r.Allow {
		t.Fatalf("test peer is not a valid check caller: %+v", r)
	}
	// Everyone else gets the refusal any non-check caller gets.
	for name, p := range map[string]Peer{
		"check of sshd": checkPeer,
		"group member":  {PID: 1001, UID: 1500, GID: testGID},
		"outside":       {PID: testPeerPID, UID: 1500, GID: 1},
		"service user":  {PID: 1001, UID: 998, GID: testGID},
	} {
		setPeer(p, true)
		line := `{"op":"status","pid":1000,"start":77}` + "\n"
		r := ask(t, sock, line)
		if r.Allow || r.Reason != NotCheck {
			t.Errorf("%s: reply %+v", name, r)
		}
		if _, err := AskStatus(sock, "", time.Second); err == nil ||
			!strings.Contains(err.Error(), NotCheck) {
			t.Errorf("%s: AskStatus err = %v", name, err)
		}
	}
	setPeer(rootPeer, false)
	if _, err := AskStatus(sock, "", time.Second); err == nil {
		t.Error("unknown peer answered")
	}
}

func TestStatusSkipsCallerRule(t *testing.T) {
	d, fp, _ := newDaemon(t)
	setPlaces(d)
	// Not a child of anything, owned by no root process.
	delete(fp.parents, testPeerPID)
	delete(fp.uids, 1000)
	peerAs(d, rootPeer, true)
	sock := startServe(t, d)
	if _, err := AskStatus(sock, "", time.Second); err != nil {
		t.Fatalf("status refused by the caller rule: %v", err)
	}
	// A check request from the same peer still follows the rule.
	r := ask(t, sock, req([]string{"alice"}, 1000, 77))
	denyNotCheck(t, d, r)
}

func TestStatusContent(t *testing.T) {
	d, _, ck := newDaemon(t)
	d.Cfg.Mode = "observe"
	other := board("board-09", "laptop/bob")
	other.Resources = []string{"rack-02/g/Cls/r"}
	// A free place listing resources of this host is not held.
	setPlaces(d, board("board-01", "laptop/alice", "laptop/carol"), other, board("board-02", ""))
	d.Store.Apply(func(p *picture.Picture) {
		p.Resources["rack-01/g/a"] = picture.Resource{Exporter: "rack-01", Group: "g", Name: "a"}
		p.Resources["rack-01/g/b"] = picture.Resource{Exporter: "rack-01", Group: "g", Name: "b", ProxyRequired: true}
		p.Resources["rack-02/g/c"] = picture.Resource{Exporter: "rack-02", Group: "g", Name: "c"}
	})
	for pid, who := range map[int]string{1000: "alice", 1001: "bob"} {
		d.Table.Add(sessions.Session{Names: []string{who}, PID: pid,
			Start: uint64(pid - 923), Login: "labgrid", Since: ck.Now()})
	}
	peerAs(d, rootPeer, true)
	sock := startServe(t, d)

	st, err := AskStatus(sock, "", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode != "observe" || st.Host != "rack-01.example" || !st.Complete || st.LostFor != "" {
		t.Errorf("header: %+v", st)
	}
	if !reflect.DeepEqual(st.Exporters, []string{"rack-01"}) {
		t.Errorf("exporters = %v", st.Exporters)
	}
	wantPlaces := []StatusPlace{{Name: "board-01", Holder: "laptop/alice", Allowed: []string{"laptop/carol"}}}
	if !reflect.DeepEqual(st.Places, wantPlaces) {
		t.Errorf("places = %+v", st.Places)
	}
	if !reflect.DeepEqual(st.Known, []string{"rack-01", "rack-02"}) {
		t.Errorf("known = %v", st.Known)
	}
	if !reflect.DeepEqual(st.Unproxied, []string{"rack-01/g/a"}) {
		t.Errorf("unproxied = %v", st.Unproxied)
	}
	if len(st.Sessions) != 2 || st.Sessions[0].PID != 1000 || st.Sessions[0].WouldEnd != "" ||
		!st.Sessions[0].Since.Equal(ck.Now()) ||
		st.Sessions[1].PID != 1001 || st.Sessions[1].WouldEnd != "holds no place on this host" {
		t.Errorf("sessions = %+v", st.Sessions)
	}
	if st.Decision != nil {
		t.Errorf("decision without a user: %+v", st.Decision)
	}
}

func TestStatusDecisionForUser(t *testing.T) {
	d, _, _ := newDaemon(t)
	setPlaces(d, board("board-01", "laptop/alice"))
	peerAs(d, rootPeer, true)
	sock := startServe(t, d)
	st, err := AskStatus(sock, "alice", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	want := &StatusDecision{User: "alice", Allow: true, Reason: "holds board-01", Places: []string{"board-01"}}
	if !reflect.DeepEqual(st.Decision, want) {
		t.Errorf("decision = %+v", st.Decision)
	}
	st, _ = AskStatus(sock, "bob", time.Second)
	if st.Decision == nil || st.Decision.Allow || st.Decision.User != "bob" ||
		st.Decision.Reason != "holds no place on this host" {
		t.Errorf("decision = %+v", st.Decision)
	}
}

func TestStatusWhileIncomplete(t *testing.T) {
	d, _, ck := newDaemon(t)
	d.Cfg.CoordinatorGrace.Duration = time.Hour
	setPlaces(d, board("board-01", "laptop/alice"))
	addSession(d, 1000, 77, "alice")
	d.reapOnce()
	lose(d)
	d.reapOnce()
	ck.Advance(42 * time.Second)
	peerAs(d, rootPeer, true)
	sock := startServe(t, d)
	st, err := AskStatus(sock, "alice", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if st.Complete || st.LostFor != "42s" {
		t.Errorf("header: %+v", st)
	}
	if len(st.Sessions) != 1 || st.Sessions[0].WouldEnd != "" {
		t.Errorf("sessions = %+v", st.Sessions)
	}
	if st.Decision == nil || st.Decision.Allow {
		t.Errorf("decision = %+v", st.Decision)
	}
}

func TestUnknownOpDenied(t *testing.T) {
	d, _, _ := newDaemon(t)
	setPeer := switchPeer(d, rootPeer, true)
	sock := startServe(t, d)
	r := ask(t, sock, `{"op":"frobnicate"}`+"\n")
	if r.Allow || r.Reason != "unknown request" {
		t.Errorf("root: %+v", r)
	}
	// A non-root caller learns nothing about which ops exist.
	setPeer(Peer{PID: testPeerPID, UID: 1500, GID: testGID}, true)
	r = ask(t, sock, `{"op":"frobnicate"}`+"\n")
	if r.Allow || r.Reason != NotCheck {
		t.Errorf("group member: %+v", r)
	}
}

func TestStatusRecordsNothing(t *testing.T) {
	d, _, _ := newDaemon(t)
	setPlaces(d, board("board-01", "laptop/alice"))
	peerAs(d, rootPeer, true)
	sock := startServe(t, d)
	line := `{"op":"status","names":["alice"],"pid":1000,"start":77,"fingerprint":"SHA256:x"}` + "\n"
	ask(t, sock, line)
	if n := len(d.Table.List()); n != 0 {
		t.Fatalf("status request recorded %d sessions", n)
	}
}

func TestStatusSessionGraces(t *testing.T) {
	d, fp, ck := newDaemon(t)
	d.Cfg.ReleaseGrace.Duration = 30 * time.Second
	d.Cfg.CoordinatorGrace.Duration = 60 * time.Second
	setPlaces(d, board("board-01", "laptop/alice"))
	addSession(d, 1000, 77, "alice")
	addSession(d, 1001, 78, "bob")
	d.reapOnce()
	peerAs(d, rootPeer, true)
	sock := startServe(t, d)
	get := func() map[int]StatusSession {
		st, err := AskStatus(sock, "", time.Second)
		if err != nil {
			t.Fatal(err)
		}
		m := map[int]StatusSession{}
		for _, s := range st.Sessions {
			m[s.PID] = s
		}
		return m
	}
	ck.Advance(10 * time.Second)
	m := get()
	if s := m[1000]; s.EndsIn != "" || s.WouldEnd != "" || s.CoordinatorLost {
		t.Errorf("kept session: %+v", s)
	}
	if s := m[1001]; s.EndsIn != "20s" || s.WouldEnd != "holds no place on this host" || s.CoordinatorLost {
		t.Errorf("release grace: %+v", s)
	}
	// At the end of the grace the reaper and the status agree.
	ck.Advance(20 * time.Second)
	if s := get()[1001]; s.EndsIn != "0s" {
		t.Errorf("at the end: %+v", s)
	}
	d.reapOnce()
	if got := fp.signalled(); len(got) != 1 || got[0] != 1001 {
		t.Fatalf("signalled %v", got)
	}

	lose(d)
	d.reapOnce()
	ck.Advance(15 * time.Second)
	if s := get()[1000]; !s.CoordinatorLost || s.EndsIn != "45s" || s.WouldEnd != "" {
		t.Errorf("coordinator lost: %+v", s)
	}
}

// The places and the sessions in one reply come from the same moment:
// a picture that changes while status waits for the lock is the one
// its sessions are judged on.
func TestStatusConsistentView(t *testing.T) {
	d, _, ck := newDaemon(t)
	setPlaces(d, board("board-01", ""))
	d.mu.Lock()
	got := make(chan Status, 1)
	go func() { got <- d.status("") }()
	time.Sleep(50 * time.Millisecond)
	setPlaces(d, board("board-01", "laptop/alice"))
	d.Table.Add(sessions.Session{Names: []string{"alice"}, PID: 1000, Start: 77, Since: ck.Now()})
	d.mu.Unlock()
	st := <-got
	if len(st.Places) != 1 || len(st.Sessions) != 1 || st.Sessions[0].WouldEnd != "" {
		t.Errorf("places %+v sessions %+v", st.Places, st.Sessions)
	}
}

func TestStatusShowsLostObservations(t *testing.T) {
	d, _, _ := newDaemon(t)
	d.Cfg.Mode = "observe"
	d.Journal = observe.Open(filepath.Join(t.TempDir(), "missing", observe.FileName), 1<<20, nil)
	setPlaces(d, board("board-01", "laptop/alice"))
	if st := d.status(""); st.ObservationsLost != 0 {
		t.Fatalf("lost = %d before any", st.ObservationsLost)
	}
	d.appendEntry(observe.Entry{Event: "login", Would: "admit"})
	st := d.status("")
	if st.ObservationsLost != 1 || st.ObservationsLostSince.IsZero() {
		t.Fatalf("status = %+v", st)
	}
}
