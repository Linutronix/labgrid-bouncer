// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package daemon

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/Linutronix/labgrid-bouncer/internal/config"
	"github.com/Linutronix/labgrid-bouncer/internal/observe"
	"github.com/Linutronix/labgrid-bouncer/internal/picture"
	"github.com/Linutronix/labgrid-bouncer/internal/sessions"
)

// The default test peer is a child of pid 1000 and in the socket group.
const (
	testPeerPID = 5000
	testGID     = 4000
)

type fakeProcs struct {
	mu      sync.Mutex
	starts  map[int]uint64
	parents map[int]int
	uids    map[int]int // absent: unreadable
	signals []int
}

func (f *fakeProcs) Start(pid int) (uint64, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.starts[pid]
	return s, ok
}

func (f *fakeProcs) Parent(pid int) (int, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	pp, ok := f.parents[pid]
	return pp, ok
}

func (f *fakeProcs) UID(pid int) (int, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.uids[pid]
	return u, ok
}

func (f *fakeProcs) Tree(pid int) []int { return []int{pid} }

func (f *fakeProcs) Signal(pid int, _ syscall.Signal) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.signals = append(f.signals, pid)
	delete(f.starts, pid)
	return nil
}

func (f *fakeProcs) signalled() []int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]int(nil), f.signals...)
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func newDaemon(t *testing.T) (*Daemon, *fakeProcs, *clock) {
	t.Helper()
	fp := &fakeProcs{
		starts:  map[int]uint64{1000: 77, 1001: 78, testPeerPID: 5},
		parents: map[int]int{testPeerPID: 1000},
		uids:    map[int]int{1000: 0, 1001: 0},
	}
	ck := &clock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	d := &Daemon{
		Cfg: config.Config{
			Host:          "rack-01.example",
			Exporters:     []string{"rack-01"},
			HonourAllowed: true,
		},
		Store:     picture.NewStore(),
		Table:     sessions.Open(filepath.Join(t.TempDir(), "s.json"), nil),
		Procs:     fp,
		Now:       ck.Now,
		SocketGID: testGID,
		PeerOf:    func(net.Conn) (Peer, bool) { return Peer{PID: testPeerPID, UID: 1500, GID: testGID}, true },
	}
	d.Store.Apply(func(p *picture.Picture) { p.Resources["rack-01/g/r"] = rack01 })
	t.Cleanup(func() { d.Table.Flush(5 * time.Second) })
	return d, fp, ck
}

// rack01 is the resource that shows exporter rack-01 connected on
// this host.
var rack01 = picture.Resource{Exporter: "rack-01", Group: "g", Name: "r",
	Proxy: "rack-01.example", ProxyRequired: true}

// setPlaces replaces the places with a complete picture; resources
// stay as they are (newDaemon connects rack-01).
func setPlaces(d *Daemon, places ...picture.Place) {
	d.Store.Apply(func(p *picture.Picture) {
		p.Complete = true
		p.Places = map[string]picture.Place{}
		for _, pl := range places {
			if pl.Resources == nil {
				pl.Resources = []string{"rack-01/g/Cls/r"}
			}
			p.Places[pl.Name] = pl
		}
	})
}

func lose(d *Daemon) {
	d.Store.Apply(func(p *picture.Picture) { p.Complete = false })
}

func board(name, holder string, allowed ...string) picture.Place {
	return picture.Place{Name: name, Holder: holder, Allowed: allowed}
}

func startServe(t *testing.T, d *Daemon) string {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "c.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.Serve(ctx, l) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve returned %v", err)
		}
	})
	return sock
}

func ask(t *testing.T, sock, line string) Reply {
	t.Helper()
	r, err := askErr(sock, line)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// askErr is ask without testing.T, safe off the test goroutine.
func askErr(sock, line string) (Reply, error) {
	var r Reply
	c, err := net.Dial("unix", sock)
	if err != nil {
		return r, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte(line)); err != nil {
		return r, err
	}
	out, err := bufio.NewReader(c).ReadBytes('\n')
	if err != nil {
		return r, fmt.Errorf("no reply: %w", err)
	}
	if err := json.Unmarshal(out, &r); err != nil {
		return r, fmt.Errorf("bad reply %q: %w", out, err)
	}
	return r, nil
}

func req(names []string, pid int, start uint64) string {
	b, _ := json.Marshal(Request{Names: names, Fingerprint: "SHA256:x", PID: pid, Start: start})
	return string(b) + "\n"
}

func TestAllowRecordsSession(t *testing.T) {
	d, _, _ := newDaemon(t)
	setPlaces(d, board("board-01", "laptop/alice"))
	sock := startServe(t, d)
	r := ask(t, sock, req([]string{"alice"}, 1000, 77))
	if !r.Allow {
		t.Fatalf("denied: %+v", r)
	}
	l := d.Table.List()
	if len(l) != 1 || l[0].PID != 1000 || l[0].Start != 77 ||
		l[0].Fingerprint != "SHA256:x" || l[0].Since.IsZero() ||
		l[0].Names[0] != "alice" {
		t.Fatalf("table = %+v", l)
	}
}

func TestDenyReason(t *testing.T) {
	d, _, _ := newDaemon(t)
	setPlaces(d, board("board-01", "laptop/alice"))
	sock := startServe(t, d)
	r := ask(t, sock, req([]string{"bob"}, 1000, 77))
	if r.Allow || r.Reason == "" {
		t.Fatalf("reply = %+v", r)
	}
	if len(d.Table.List()) != 0 {
		t.Fatal("denied login recorded")
	}
}

func TestBadRequestsDenied(t *testing.T) {
	d, _, _ := newDaemon(t)
	setPlaces(d, board("board-01", "laptop/alice"))
	sock := startServe(t, d)
	cases := map[string]string{
		"malformed": "{nope\n",
		"empty":     "\n",
		"no names":  req(nil, 1000, 77),
		"blank":     req([]string{""}, 1000, 77),
		"pid 1":     req([]string{"alice"}, 1, 77),
		"pid 0":     req([]string{"alice"}, 0, 77),
		"negative":  req([]string{"alice"}, -5, 77),
		"start":     req([]string{"alice"}, 1000, 76),
		"no proc":   req([]string{"alice"}, 4242, 77),
		"too long":  `{"names":["` + strings.Repeat("a", 70<<10) + "\"]}\n",
		"null":      "null\n",
	}
	for name, line := range cases {
		if r := ask(t, sock, line); r.Allow || r.Reason == "" {
			t.Errorf("%s: reply = %+v", name, r)
		}
	}
	if len(d.Table.List()) != 0 {
		t.Fatal("bad request recorded")
	}
}

func TestWaitsForAcquireInFlight(t *testing.T) {
	d, _, _ := newDaemon(t)
	setPlaces(d, board("board-01", ""))
	sock := startServe(t, d)
	go func() {
		time.Sleep(100 * time.Millisecond)
		setPlaces(d, board("board-01", "laptop/alice"))
	}()
	t0 := time.Now()
	r := ask(t, sock, req([]string{"alice"}, 1000, 77))
	if !r.Allow {
		t.Fatalf("reply = %+v", r)
	}
	if el := time.Since(t0); el >= 500*time.Millisecond {
		t.Fatalf("took %v", el)
	}
	if l := d.Table.List(); len(l) != 1 || l[0].PID != 1000 {
		t.Fatalf("table = %+v", l)
	}
}

func TestDenyAfter500ms(t *testing.T) {
	d, _, _ := newDaemon(t)
	setPlaces(d, board("board-01", ""))
	sock := startServe(t, d)
	t0 := time.Now()
	r := ask(t, sock, req([]string{"alice"}, 1000, 77))
	el := time.Since(t0)
	if r.Allow || el < 450*time.Millisecond || el > 1500*time.Millisecond {
		t.Fatalf("reply = %+v after %v", r, el)
	}
}

func TestNoPictureDeniesAtOnce(t *testing.T) {
	d, _, _ := newDaemon(t)
	sock := startServe(t, d)
	t0 := time.Now()
	r := ask(t, sock, req([]string{"alice"}, 1000, 77))
	if r.Allow || time.Since(t0) > 300*time.Millisecond {
		t.Fatalf("reply = %+v after %v", r, time.Since(t0))
	}
}

func addSession(d *Daemon, pid int, start uint64, names ...string) {
	d.Table.Add(sessions.Session{Names: names, PID: pid, Start: start})
}

func TestReleaseEndsSession(t *testing.T) {
	d, fp, _ := newDaemon(t)
	setPlaces(d, board("board-01", "laptop/alice"))
	addSession(d, 1000, 77, "alice")
	d.reapOnce()
	if len(fp.signalled()) != 0 {
		t.Fatal("ended while held")
	}
	setPlaces(d, board("board-01", ""))
	d.reapOnce()
	if got := fp.signalled(); len(got) != 1 || got[0] != 1000 {
		t.Fatalf("signalled %v", got)
	}
	if len(d.Table.List()) != 0 {
		t.Fatal("record kept")
	}
}

func TestAllowedUserEndedWithHolder(t *testing.T) {
	d, fp, _ := newDaemon(t)
	setPlaces(d, board("board-01", "laptop/alice", "laptop/bob"))
	addSession(d, 1000, 77, "alice")
	addSession(d, 1001, 78, "bob")
	d.reapOnce()
	if len(fp.signalled()) != 0 {
		t.Fatal("ended while held")
	}
	setPlaces(d, board("board-01", "", "laptop/bob"))
	d.reapOnce()
	if got := fp.signalled(); len(got) != 2 {
		t.Fatalf("signalled %v", got)
	}
	if len(d.Table.List()) != 0 {
		t.Fatal("records kept")
	}
}

func TestAllowedUserLosesAccessWithHolder(t *testing.T) {
	d, fp, _ := newDaemon(t)
	setPlaces(d, board("board-01", "laptop/alice", "laptop/bob"))
	addSession(d, 1001, 78, "bob")
	setPlaces(d, board("board-01", "laptop/carol"))
	d.reapOnce()
	if got := fp.signalled(); len(got) != 1 || got[0] != 1001 {
		t.Fatalf("signalled %v", got)
	}
}

func TestOtherPlaceKeepsSession(t *testing.T) {
	d, fp, _ := newDaemon(t)
	setPlaces(d, board("board-01", "laptop/alice"), board("board-02", "laptop/alice"))
	addSession(d, 1000, 77, "alice")
	setPlaces(d, board("board-01", ""), board("board-02", "laptop/alice"))
	d.reapOnce()
	if len(fp.signalled()) != 0 || len(d.Table.List()) != 1 {
		t.Fatalf("ended: %v", fp.signalled())
	}
}

func TestHolderChangeEndsOldHolder(t *testing.T) {
	d, fp, _ := newDaemon(t)
	setPlaces(d, board("board-01", "laptop/alice"))
	addSession(d, 1000, 77, "alice")
	setPlaces(d, board("board-01", "laptop/bob"))
	d.reapOnce()
	if got := fp.signalled(); len(got) != 1 || got[0] != 1000 {
		t.Fatalf("signalled %v", got)
	}
}

func TestPlaceDeletedEndsSession(t *testing.T) {
	d, fp, _ := newDaemon(t)
	setPlaces(d, board("board-01", "laptop/alice"))
	addSession(d, 1000, 77, "alice")
	setPlaces(d)
	d.reapOnce()
	if got := fp.signalled(); len(got) != 1 || got[0] != 1000 {
		t.Fatalf("signalled %v", got)
	}
}

func TestCoordinatorLossGrace(t *testing.T) {
	d, fp, ck := newDaemon(t)
	d.Cfg.CoordinatorGrace = config.Duration{Duration: 15 * time.Second}
	setPlaces(d, board("board-01", "laptop/alice"))
	addSession(d, 1000, 77, "alice")
	d.reapOnce()
	lose(d)
	d.reapOnce()
	ck.Advance(14 * time.Second)
	d.reapOnce()
	if len(fp.signalled()) != 0 {
		t.Fatal("ended inside the grace")
	}
	ck.Advance(2 * time.Second)
	d.reapOnce()
	if got := fp.signalled(); len(got) != 1 {
		t.Fatalf("signalled %v", got)
	}
}

func TestCoordinatorRecoveryRestartsGrace(t *testing.T) {
	d, fp, ck := newDaemon(t)
	d.Cfg.CoordinatorGrace = config.Duration{Duration: 15 * time.Second}
	setPlaces(d, board("board-01", "laptop/alice"))
	addSession(d, 1000, 77, "alice")
	d.reapOnce()
	lose(d)
	d.reapOnce()
	ck.Advance(10 * time.Second)
	setPlaces(d, board("board-01", "laptop/alice"))
	d.reapOnce()
	lose(d)
	d.reapOnce()
	ck.Advance(14 * time.Second)
	d.reapOnce()
	if len(fp.signalled()) != 0 {
		t.Fatalf("ended: the clock did not restart")
	}
	ck.Advance(2 * time.Second)
	d.reapOnce()
	if len(fp.signalled()) != 1 {
		t.Fatal("not ended after the second grace")
	}
}

func TestNothingEndedBeforeFirstSnapshot(t *testing.T) {
	for _, grace := range []time.Duration{0, 15 * time.Second} {
		d, fp, ck := newDaemon(t)
		d.Cfg.CoordinatorGrace = config.Duration{Duration: grace}
		addSession(d, 1000, 77, "alice")
		for elapsed := time.Duration(0); elapsed < grace+startAllowance; elapsed += 5 * time.Second {
			d.reapOnce()
			ck.Advance(5 * time.Second)
		}
		if len(fp.signalled()) != 0 {
			t.Fatalf("grace %v: ended before the first complete snapshot", grace)
		}
	}
}

func TestRestoredSessionsWaitBoundedForFirstPicture(t *testing.T) {
	d, fp, ck := newDaemon(t)
	d.Cfg.CoordinatorGrace = config.Duration{Duration: 15 * time.Second}
	addSession(d, 1000, 77, "alice")
	d.reapOnce()
	ck.Advance(15*time.Second + 29*time.Second)
	d.reapOnce()
	if len(fp.signalled()) != 0 {
		t.Fatal("ended at grace + 29 s")
	}
	ck.Advance(2 * time.Second)
	d.reapOnce()
	if got := fp.signalled(); len(got) != 1 || got[0] != 1000 {
		t.Fatalf("signalled %v at grace + 31 s", got)
	}
}

func TestRestoredSessionsFirstPictureDecides(t *testing.T) {
	for _, tc := range []struct {
		holder string
		ended  bool
	}{{"laptop/alice", false}, {"laptop/bob", true}} {
		d, fp, ck := newDaemon(t)
		d.Cfg.CoordinatorGrace = config.Duration{Duration: 15 * time.Second}
		addSession(d, 1000, 77, "alice")
		d.reapOnce()
		ck.Advance(10 * time.Second)
		setPlaces(d, board("board-01", tc.holder))
		d.reapOnce()
		ck.Advance(time.Minute)
		d.reapOnce()
		if got := len(fp.signalled()) == 1; got != tc.ended {
			t.Fatalf("holder %s: signalled %v", tc.holder, fp.signalled())
		}
	}
}

func TestReleaseGrace(t *testing.T) {
	d, fp, ck := newDaemon(t)
	d.Cfg.ReleaseGrace = config.Duration{Duration: 5 * time.Second}
	setPlaces(d, board("board-01", "laptop/alice"))
	addSession(d, 1000, 77, "alice")
	d.reapOnce()
	setPlaces(d, board("board-01", ""))
	d.reapOnce()
	ck.Advance(4 * time.Second)
	d.reapOnce()
	if len(fp.signalled()) != 0 {
		t.Fatal("ended inside the grace")
	}
	// Re-acquire inside the grace: the timer is forgotten.
	setPlaces(d, board("board-01", "laptop/alice"))
	d.reapOnce()
	ck.Advance(10 * time.Second)
	d.reapOnce()
	if len(fp.signalled()) != 0 {
		t.Fatal("ended after re-acquire")
	}
	setPlaces(d, board("board-01", ""))
	d.reapOnce()
	ck.Advance(5 * time.Second)
	d.reapOnce()
	if len(fp.signalled()) != 1 {
		t.Fatal("not ended after the grace")
	}
}

func TestDeniedSinceDroppedForGoneSessions(t *testing.T) {
	d, _, _ := newDaemon(t)
	d.Cfg.ReleaseGrace = config.Duration{Duration: time.Hour}
	setPlaces(d, board("board-01", "laptop/alice"))
	addSession(d, 1000, 77, "alice")
	setPlaces(d, board("board-01", ""))
	d.reapOnce()
	if len(d.deniedSince) != 1 {
		t.Fatalf("deniedSince = %v", d.deniedSince)
	}
	d.Table.Remove(1000)
	d.reapOnce()
	if len(d.deniedSince) != 0 {
		t.Fatalf("deniedSince = %v", d.deniedSince)
	}
}

func TestRunReactsToStoreChange(t *testing.T) {
	d, fp, _ := newDaemon(t)
	d.tick = time.Hour // only the change notification can end it
	setPlaces(d, board("board-01", "laptop/alice"))
	addSession(d, 1000, 77, "alice")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()
	// Wait for Run's first pass so only the notification can end it.
	waitFor(t, func() bool {
		d.mu.Lock()
		defer d.mu.Unlock()
		return d.deniedSince != nil
	})
	setPlaces(d, board("board-01", ""))
	deadline := time.Now().Add(3 * time.Second)
	for len(fp.signalled()) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("session not ended")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not stop")
	}
}

func TestServeStopsOnContext(t *testing.T) {
	d, _, _ := newDaemon(t)
	l, err := net.Listen("unix", filepath.Join(t.TempDir(), "c.sock"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.Serve(ctx, l) }()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not stop")
	}
}

func TestRunTickExpiresReleaseGrace(t *testing.T) {
	d, fp, ck := newDaemon(t)
	d.tick = 5 * time.Millisecond
	d.Cfg.ReleaseGrace = config.Duration{Duration: 5 * time.Second}
	setPlaces(d, board("board-01", ""))
	addSession(d, 1000, 77, "alice")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()
	defer func() { cancel(); <-done }()
	waitFor(t, func() bool {
		d.mu.Lock()
		defer d.mu.Unlock()
		return len(d.deniedSince) == 1
	})
	if len(fp.signalled()) != 0 {
		t.Fatal("ended inside the grace")
	}
	ck.Advance(5 * time.Second) // no store change
	waitFor(t, func() bool { return len(fp.signalled()) == 1 })
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not reached")
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// With no grace, a login admitted just after the picture gained its
// holder must never be judged against an older snapshot by the reaper.
func TestAdmittedSessionNotEndedByConcurrentReaper(t *testing.T) {
	d, fp, _ := newDaemon(t)
	sock := startServe(t, d)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					d.reapOnce()
				}
			}
		}()
	}
	defer func() { close(stop); wg.Wait() }()
	for i := 0; i < 30; i++ {
		setPlaces(d, board("board-01", ""))
		type result struct {
			r   Reply
			err error
		}
		replies := make(chan result, 1)
		go func() {
			r, err := askErr(sock, req([]string{"alice"}, 1000, 77))
			replies <- result{r, err}
		}()
		time.Sleep(time.Millisecond)
		setPlaces(d, board("board-01", "laptop/alice"))
		if res := <-replies; res.err != nil || !res.r.Allow {
			t.Fatalf("iteration %d: %+v %v", i, res.r, res.err)
		}
		if got := fp.signalled(); len(got) != 0 {
			t.Fatalf("iteration %d: admitted session signalled: %v", i, got)
		}
		d.Table.Remove(1000)
	}
}

type flakyListener struct {
	net.Listener
	mu    sync.Mutex
	fails int
}

func (f *flakyListener) Accept() (net.Conn, error) {
	f.mu.Lock()
	if f.fails > 0 {
		f.fails--
		f.mu.Unlock()
		return nil, errors.New("accept: too many open files")
	}
	f.mu.Unlock()
	return f.Listener.Accept()
}

func TestServeRetriesAcceptErrors(t *testing.T) {
	d, _, _ := newDaemon(t)
	setPlaces(d, board("board-01", "laptop/alice"))
	sock := filepath.Join(t.TempDir(), "c.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.Serve(ctx, &flakyListener{Listener: l, fails: 2}) }()
	if r := ask(t, sock, req([]string{"alice"}, 1000, 77)); !r.Allow {
		t.Fatalf("reply = %+v", r)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestServeReturnsWhenListenerClosed(t *testing.T) {
	d, _, _ := newDaemon(t)
	l, err := net.Listen("unix", filepath.Join(t.TempDir(), "c.sock"))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- d.Serve(context.Background(), l) }()
	_ = l.Close()
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("err = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not return")
	}
}

func TestAdmissionCountsAsCompletePicture(t *testing.T) {
	d, fp, ck := newDaemon(t)
	d.Cfg.CoordinatorGrace = config.Duration{Duration: 15 * time.Second}
	d.reapOnce()
	ck.Advance(time.Minute) // past grace + start allowance
	setPlaces(d, board("board-01", "laptop/alice"))
	if dec, _ := d.decideAndRecord(Request{Names: []string{"alice"}, PID: 1000, Start: 77}); !dec.Allow {
		t.Fatalf("not admitted: %+v", dec)
	}
	lose(d) // before any reaper pass saw the picture complete
	d.reapOnce()
	ck.Advance(14 * time.Second)
	d.reapOnce()
	if len(fp.signalled()) != 0 {
		t.Fatalf("ended inside the coordinator grace: %v", fp.signalled())
	}
	ck.Advance(2 * time.Second)
	d.reapOnce()
	if got := fp.signalled(); len(got) != 1 || got[0] != 1000 {
		t.Fatalf("signalled %v after the grace", got)
	}
}

func peerAs(d *Daemon, p Peer, known bool) {
	d.PeerOf = func(net.Conn) (Peer, bool) { return p, known }
}

func denyNotCheck(t *testing.T, d *Daemon, r Reply) {
	t.Helper()
	if r.Allow || r.Reason != NotCheck {
		t.Fatalf("reply = %+v", r)
	}
	if len(d.Table.List()) != 0 {
		t.Fatal("refused caller recorded")
	}
}

func TestChildOfNamedProcessAdmitted(t *testing.T) {
	d, _, _ := newDaemon(t)
	setPlaces(d, board("board-01", "laptop/alice"))
	sock := startServe(t, d)
	if r := ask(t, sock, req([]string{"alice"}, 1000, 77)); !r.Allow {
		t.Fatalf("denied: %+v", r)
	}
}

func TestForeignParentDenied(t *testing.T) {
	d, _, _ := newDaemon(t)
	setPlaces(d, board("board-01", "laptop/alice"))
	sock := startServe(t, d)
	denyNotCheck(t, d, ask(t, sock, req([]string{"alice"}, 1001, 78)))
}

func TestUnknownPeerDenied(t *testing.T) {
	d, _, _ := newDaemon(t)
	setPlaces(d, board("board-01", "laptop/alice"))
	peerAs(d, Peer{}, false)
	sock := startServe(t, d)
	denyNotCheck(t, d, ask(t, sock, req([]string{"alice"}, 1000, 77)))
}

func TestWrongGroupDenied(t *testing.T) {
	d, _, _ := newDaemon(t)
	setPlaces(d, board("board-01", "laptop/alice"))
	peerAs(d, Peer{PID: testPeerPID, UID: 1500, GID: testGID + 1}, true)
	sock := startServe(t, d)
	denyNotCheck(t, d, ask(t, sock, req([]string{"alice"}, 1000, 77)))
}

func TestRootPeerAccepted(t *testing.T) {
	d, _, _ := newDaemon(t)
	setPlaces(d, board("board-01", "laptop/alice"))
	peerAs(d, Peer{PID: testPeerPID, UID: 0, GID: testGID + 1}, true)
	sock := startServe(t, d)
	if r := ask(t, sock, req([]string{"alice"}, 1000, 77)); !r.Allow {
		t.Fatalf("denied: %+v", r)
	}
}

// replacedProcs reports another start time for the peer from the
// second read on.
type replacedProcs struct {
	*fakeProcs
	mu    sync.Mutex
	reads int
}

func (r *replacedProcs) Start(pid int) (uint64, bool) {
	s, ok := r.fakeProcs.Start(pid)
	if pid == testPeerPID {
		r.mu.Lock()
		r.reads++
		if r.reads > 1 {
			s++
		}
		r.mu.Unlock()
	}
	return s, ok
}

func TestPeerReplacedDuringRequestDenied(t *testing.T) {
	d, fp, _ := newDaemon(t)
	d.Procs = &replacedProcs{fakeProcs: fp}
	setPlaces(d, board("board-01", "laptop/alice"))
	sock := startServe(t, d)
	denyNotCheck(t, d, ask(t, sock, req([]string{"alice"}, 1000, 77)))
}

func TestPeerOfUnixSocket(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "p.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	got := make(chan Peer, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			got <- Peer{}
			return
		}
		defer c.Close()
		p, _ := PeerOf(c)
		got <- p
	}()
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	want := Peer{PID: os.Getpid(), UID: os.Getuid(), GID: os.Getgid()}
	if p := <-got; p != want {
		t.Fatalf("peer = %+v, want %+v", p, want)
	}
}

func TestPeerOfNonUnixConn(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if p, ok := PeerOf(a); ok {
		t.Fatalf("peer = %+v for a pipe", p)
	}
}

func TestNamedProcessNotOwnedByRootDenied(t *testing.T) {
	d, fp, _ := newDaemon(t)
	fp.uids[1000] = 1500
	setPlaces(d, board("board-01", "laptop/alice"))
	sock := startServe(t, d)
	denyNotCheck(t, d, ask(t, sock, req([]string{"alice"}, 1000, 77)))
}

func TestNamedProcessOwnedByRootAnswered(t *testing.T) {
	d, _, _ := newDaemon(t)
	setPlaces(d, board("board-01", "laptop/alice"))
	sock := startServe(t, d)
	if r := ask(t, sock, req([]string{"alice"}, 1000, 77)); !r.Allow {
		t.Fatalf("denied: %+v", r)
	}
}

func TestNamedProcessUIDUnreadableDenied(t *testing.T) {
	d, fp, _ := newDaemon(t)
	delete(fp.uids, 1000)
	setPlaces(d, board("board-01", "laptop/alice"))
	sock := startServe(t, d)
	denyNotCheck(t, d, ask(t, sock, req([]string{"alice"}, 1000, 77)))
}

type logBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// observing makes d an observe-mode daemon with a journal in a
// temporary directory and a captured log.
func observing(t *testing.T, d *Daemon) (string, *logBuf) {
	t.Helper()
	path := filepath.Join(t.TempDir(), observe.FileName)
	lb := &logBuf{}
	d.Log = slog.New(slog.NewTextHandler(lb, nil))
	d.Cfg.Mode = "observe"
	d.Journal = observe.Open(path, 4<<20, d.Log)
	return path, lb
}

// journal returns the journal's outcomes: every entry but those
// written as unsettled when a login was taken (see rawJournal).
func journal(t *testing.T, path string) []observe.Entry {
	t.Helper()
	var out []observe.Entry
	for _, e := range rawJournal(t, path) {
		if e.Would != "unsettled" {
			out = append(out, e)
		}
	}
	return out
}

func rawJournal(t *testing.T, path string) []observe.Entry {
	t.Helper()
	es, err := observe.Read(path)
	if err != nil {
		t.Fatal(err)
	}
	return es
}

// obsReq is a request as an observe-mode check sends it.
func obsReq(names []string, pid int, start uint64, checkDeny string) string {
	b, _ := json.Marshal(Request{
		Names: names, Fingerprint: "SHA256:x", PID: pid, Start: start,
		Login: "labgrid", Observe: true, CheckDeny: checkDeny,
	})
	return string(b) + "\n"
}

func TestObserveDenyJournalledNotRecorded(t *testing.T) {
	d, _, _ := newDaemon(t)
	path, _ := observing(t, d)
	setPlaces(d, board("board-01", "laptop/bob"))
	sock := startServe(t, d)
	r := ask(t, sock, obsReq([]string{"alice"}, 1000, 77, ""))
	if r.Allow || r.Mode != "observe" {
		t.Fatalf("reply = %+v", r)
	}
	d.settling.Wait()
	if len(d.Table.List()) != 0 {
		t.Fatalf("denied login recorded: %+v", d.Table.List())
	}
	es := journal(t, path)
	if len(es) != 1 || es[0].Event != "login" || es[0].Would != "deny" ||
		es[0].Login != "labgrid" || es[0].PID != 1000 ||
		es[0].Fingerprint != "SHA256:x" || es[0].Reason != noPlace ||
		!reflect.DeepEqual(es[0].Names, []string{"alice"}) {
		t.Fatalf("journal = %+v (reply %+v)", es, r)
	}
}

func TestObserveAdmitJournalledAndRecorded(t *testing.T) {
	d, _, _ := newDaemon(t)
	path, _ := observing(t, d)
	setPlaces(d, board("board-01", "laptop/alice"))
	sock := startServe(t, d)
	r := ask(t, sock, obsReq([]string{"alice"}, 1000, 77, ""))
	if !r.Allow {
		t.Fatalf("reply = %+v", r)
	}
	l := d.Table.List()
	if len(l) != 1 || l[0].PID != 1000 || l[0].Login != "labgrid" {
		t.Fatalf("table = %+v", l)
	}
	es := journal(t, path)
	if len(es) != 1 || es[0].Would != "admit" ||
		!reflect.DeepEqual(es[0].Places, []string{"board-01"}) {
		t.Fatalf("journal = %+v", es)
	}
}

func TestObserveCheckDenySkipsRule(t *testing.T) {
	d, _, _ := newDaemon(t)
	path, _ := observing(t, d)
	setPlaces(d, board("board-01", "laptop/alice")) // the rule would admit
	sock := startServe(t, d)
	r := ask(t, sock, obsReq([]string{"alice"}, 1000, 77, "check refused"))
	if r.Allow || r.Reason != "check refused" {
		t.Fatalf("reply = %+v", r)
	}
	if len(d.Table.List()) != 0 {
		t.Fatal("check refusal recorded")
	}
	es := journal(t, path)
	if len(es) != 1 || es[0].Would != "deny" || es[0].Reason != "check refused" {
		t.Fatalf("journal = %+v", es)
	}
}

func TestObserveNoNamesJournalledAsDeny(t *testing.T) {
	d, _, _ := newDaemon(t)
	path, _ := observing(t, d)
	setPlaces(d, board("board-01", "laptop/alice"))
	sock := startServe(t, d)
	r := ask(t, sock, obsReq(nil, 1000, 77, ""))
	if r.Allow || r.Reason != "no name given" {
		t.Fatalf("reply = %+v", r)
	}
	es := journal(t, path)
	if len(es) != 1 || es[0].Would != "deny" || es[0].Reason != "no name given" {
		t.Fatalf("journal = %+v", es)
	}
}

func TestObserveSecondCallOneEntry(t *testing.T) {
	d, _, _ := newDaemon(t)
	path, _ := observing(t, d)
	setPlaces(d, board("board-01", "laptop/alice"))
	sock := startServe(t, d)
	for i := 0; i < 2; i++ {
		if r := ask(t, sock, obsReq([]string{"alice"}, 1000, 77, "")); !r.Allow {
			t.Fatalf("call %d: %+v", i, r)
		}
	}
	if es := journal(t, path); len(es) != 1 {
		t.Fatalf("journal = %+v", es)
	}
	if len(d.Table.List()) != 1 {
		t.Fatalf("table = %+v", d.Table.List())
	}
}

func TestObserveReaperEndsNobody(t *testing.T) {
	d, fp, ck := newDaemon(t)
	path, lb := observing(t, d)
	d.Cfg.ReleaseGrace = config.Duration{Duration: 5 * time.Second}
	setPlaces(d, board("board-01", "laptop/alice"))
	sock := startServe(t, d)
	if r := ask(t, sock, obsReq([]string{"alice"}, 1000, 77, "")); !r.Allow {
		t.Fatalf("reply = %+v", r)
	}
	d.reapOnce()
	setPlaces(d, board("board-01", ""))
	d.reapOnce()
	ck.Advance(4 * time.Second)
	d.reapOnce()
	if len(d.Table.List()) != 1 {
		t.Fatal("record dropped inside the grace")
	}
	ck.Advance(2 * time.Second)
	for i := 0; i < 10; i++ {
		d.reapOnce()
	}
	if got := fp.signalled(); len(got) != 0 {
		t.Fatalf("observe mode signalled %v", got)
	}
	if len(d.Table.List()) != 0 {
		t.Fatalf("record kept: %+v", d.Table.List())
	}
	var ends []observe.Entry
	for _, e := range journal(t, path) {
		if e.Event == "end" {
			ends = append(ends, e)
		}
	}
	if len(ends) != 1 || ends[0].Would != "end" || ends[0].PID != 1000 ||
		ends[0].Login != "labgrid" || ends[0].Reason == "" {
		t.Fatalf("end entries = %+v", ends)
	}
	if n := strings.Count(lb.String(), "would end session"); n != 1 {
		t.Fatalf("%d 'would end session' lines:\n%s", n, lb.String())
	}
}

func TestEnforceAfterObserveEndsOnRelease(t *testing.T) {
	d, fp, _ := newDaemon(t)
	observing(t, d)
	tablePath := filepath.Join(t.TempDir(), "s.json")
	d.Table = sessions.Open(tablePath, nil)
	setPlaces(d, board("board-01", "laptop/alice"), board("board-02", "laptop/bob"))
	sock := startServe(t, d)
	if r := ask(t, sock, obsReq([]string{"alice"}, 1000, 77, "")); !r.Allow {
		t.Fatalf("alice: %+v", r)
	}
	fp.mu.Lock()
	fp.parents[testPeerPID] = 1001 // bob's sshd is the next caller's parent
	fp.mu.Unlock()
	if r := ask(t, sock, obsReq([]string{"bob"}, 1001, 78, "")); !r.Allow {
		t.Fatalf("bob: %+v", r)
	}
	setPlaces(d, board("board-01", "laptop/alice"), board("board-02", ""))
	d.reapOnce() // bob released during observe mode
	if len(fp.signalled()) != 0 {
		t.Fatalf("observe mode signalled %v", fp.signalled())
	}
	d.Table.Flush(5 * time.Second) // as serve does when it stops

	e := &Daemon{
		Cfg:   config.Config{Host: d.Cfg.Host, Exporters: d.Cfg.Exporters, HonourAllowed: true},
		Store: d.Store, Table: sessions.Open(tablePath, nil), Procs: fp, Now: d.Now,
	}
	t.Cleanup(func() { e.Table.Flush(5 * time.Second) })
	e.reapOnce()
	if len(fp.signalled()) != 0 {
		t.Fatalf("signalled before release: %v", fp.signalled())
	}
	setPlaces(d, board("board-01", ""), board("board-02", ""))
	e.reapOnce()
	if got := fp.signalled(); !reflect.DeepEqual(got, []int{1000}) {
		t.Fatalf("signalled %v, want only alice's 1000", got)
	}
}

func TestObserveRequestToEnforceDaemon(t *testing.T) {
	d, _, _ := newDaemon(t)
	path := filepath.Join(t.TempDir(), observe.FileName)
	lb := &logBuf{}
	d.Log = slog.New(slog.NewTextHandler(lb, nil))
	d.Journal = observe.Open(path, 4<<20, d.Log)
	setPlaces(d, board("board-01", "laptop/bob"))
	sock := startServe(t, d)
	for i := 0; i < 2; i++ {
		r := ask(t, sock, obsReq([]string{"alice"}, 1000, 77, ""))
		if r.Allow || r.Mode != "enforce" {
			t.Fatalf("reply = %+v", r)
		}
	}
	if len(d.Table.List()) != 0 {
		t.Fatal("denied login recorded")
	}
	if es := journal(t, path); len(es) != 0 {
		t.Fatalf("enforce daemon journalled %+v", es)
	}
	if n := strings.Count(lb.String(), "mode mismatch: check runs in observe, daemon in enforce; restart the daemon"); n != 1 {
		t.Fatalf("%d mismatch lines in\n%s", n, lb.String())
	}
}

func TestEnforceRequestToObserveDaemon(t *testing.T) {
	d, _, _ := newDaemon(t)
	path, lb := observing(t, d)
	setPlaces(d, board("board-01", "laptop/alice"))
	sock := startServe(t, d)
	r := ask(t, sock, req([]string{"alice"}, 1000, 77))
	if !r.Allow || r.Mode != "observe" {
		t.Fatalf("reply = %+v", r)
	}
	if es := journal(t, path); len(es) != 0 {
		t.Fatalf("journalled %+v", es)
	}
	if !strings.Contains(lb.String(), "mode mismatch: check runs in enforce, daemon in observe; restart the daemon") {
		t.Fatalf("no mismatch line in\n%s", lb.String())
	}
}

func TestCheckDenyWithoutObserveIgnored(t *testing.T) {
	d, _, _ := newDaemon(t)
	setPlaces(d, board("board-01", "laptop/alice"))
	sock := startServe(t, d)
	b, _ := json.Marshal(Request{Names: []string{"alice"}, Fingerprint: "SHA256:x",
		PID: 1000, Start: 77, CheckDeny: "nope"})
	r := ask(t, sock, string(b)+"\n")
	if !r.Allow {
		t.Fatalf("reply = %+v", r)
	}
	if len(d.Table.List()) != 1 {
		t.Fatal("not recorded")
	}
}

func TestReplyCarriesMode(t *testing.T) {
	d, _, _ := newDaemon(t)
	setPlaces(d, board("board-01", "laptop/alice"))
	sock := startServe(t, d)
	if r := ask(t, sock, req([]string{"alice"}, 1000, 77)); r.Mode != "enforce" {
		t.Fatalf("mode = %q", r.Mode)
	}
	if r := ask(t, sock, req(nil, 1000, 77)); r.Mode != "enforce" {
		t.Fatalf("deny mode = %q", r.Mode)
	}
}

func TestObserveJournalledPrunedForGoneProcesses(t *testing.T) {
	d, fp, _ := newDaemon(t)
	observing(t, d)
	setPlaces(d, board("board-01", "laptop/alice"))
	sock := startServe(t, d)
	if r := ask(t, sock, obsReq([]string{"alice"}, 1000, 77, "")); !r.Allow {
		t.Fatalf("reply = %+v", r)
	}
	d.reapOnce()
	if len(d.journalled) != 1 {
		t.Fatalf("journalled = %v", d.journalled)
	}
	fp.mu.Lock()
	delete(fp.starts, 1000)
	fp.mu.Unlock()
	d.reapOnce()
	if len(d.journalled) != 0 {
		t.Fatalf("journalled = %v", d.journalled)
	}
}

func TestSlowJournalDoesNotBlockOtherWork(t *testing.T) {
	d, _, _ := newDaemon(t)
	observing(t, d)
	entered := make(chan struct{})
	release := make(chan struct{})
	var rel sync.Once
	unblock := func() { rel.Do(func() { close(release) }) }
	var once sync.Once
	d.appendFn = func(observe.Entry) {
		once.Do(func() { close(entered) })
		<-release
	}
	setPlaces(d, board("board-01", "laptop/alice"))
	sock := startServe(t, d)
	t.Cleanup(unblock) // after startServe: runs first, Serve must not wait on it
	replied := make(chan Reply, 1)
	go func() {
		r, _ := askErr(sock, obsReq([]string{"alice"}, 1000, 77, ""))
		replied <- r
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("append never called")
	}
	passed := make(chan struct{})
	go func() {
		d.reapOnce()
		d.decideAndRecord(Request{Names: []string{"alice"}, PID: 1000, Start: 77})
		close(passed)
	}()
	select {
	case <-passed:
	case <-time.After(3 * time.Second):
		t.Fatal("reaper and admission blocked behind the journal")
	}
	unblock()
	if r := <-replied; !r.Allow {
		t.Fatalf("reply = %+v", r)
	}
}

func TestSlowJournalDoesNotBlockReaperEndEntries(t *testing.T) {
	d, _, _ := newDaemon(t)
	observing(t, d)
	entered := make(chan struct{})
	release := make(chan struct{})
	d.appendFn = func(observe.Entry) { close(entered); <-release }
	setPlaces(d, board("board-01", ""))
	addSession(d, 1000, 77, "alice")
	go d.reapOnce()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("append never called")
	}
	locked := make(chan struct{})
	go func() { d.mu.Lock(); d.mu.Unlock(); close(locked) }()
	select {
	case <-locked:
	case <-time.After(3 * time.Second):
		t.Fatal("d.mu held during Append")
	}
	close(release)
}

func TestMismatchLoggedAgainAfterAMinute(t *testing.T) {
	d, _, ck := newDaemon(t)
	d.Cfg.Mode = "observe"
	lb := &logBuf{}
	d.Log = slog.New(slog.NewTextHandler(lb, nil))
	setPlaces(d, board("board-01", "laptop/alice"))
	sock := startServe(t, d)
	count := func() int { return strings.Count(lb.String(), "mode mismatch") }
	ask(t, sock, req([]string{"alice"}, 1000, 77))
	ck.Advance(59 * time.Second)
	ask(t, sock, req([]string{"alice"}, 1000, 77))
	if count() != 1 {
		t.Fatalf("%d lines inside the minute", count())
	}
	ck.Advance(2 * time.Second)
	ask(t, sock, req([]string{"alice"}, 1000, 77))
	if count() != 2 {
		t.Fatalf("%d lines after the minute", count())
	}
}

func TestObserveDaemonReapsEnforceStateFileDry(t *testing.T) {
	d, fp, _ := newDaemon(t)
	tablePath := filepath.Join(t.TempDir(), "s.json")
	enf := sessions.Open(tablePath, nil)
	enf.Add(sessions.Session{Names: []string{"alice"}, PID: 1000, Start: 77})
	enf.Add(sessions.Session{Names: []string{"bob"}, PID: 1001, Start: 78})
	enf.Add(sessions.Session{Names: []string{"carol"}, PID: 1002, Start: 79}) // gone
	enf.Flush(5 * time.Second)
	path, _ := observing(t, d)
	d.Table = sessions.Open(tablePath, nil)
	setPlaces(d, board("board-01", "laptop/alice"))
	d.reapOnce()
	if got := fp.signalled(); len(got) != 0 {
		t.Fatalf("observe daemon signalled %v", got)
	}
	if l := d.Table.List(); len(l) != 1 || l[0].PID != 1000 {
		t.Fatalf("table = %+v", l)
	}
	var ends []observe.Entry
	for _, e := range journal(t, path) {
		if e.Event == "end" {
			ends = append(ends, e)
		}
	}
	if len(ends) != 1 || ends[0].PID != 1001 {
		t.Fatalf("end entries = %+v", ends)
	}
}

// An enforce-mode allow waits (bounded) for its record to be written,
// so a daemon killed without any shutdown (SIGKILL) leaves its
// sessions on disk:
// the next daemon reads them back, ends a restored session when its
// place is released, and drops a record whose pid now names another
// process.
func TestSessionsSurviveUncleanRestart(t *testing.T) {
	d, fp, _ := newDaemon(t)
	tablePath := filepath.Join(t.TempDir(), "s.json")
	d.Table = sessions.Open(tablePath, nil)
	setPlaces(d, board("board-01", "laptop/alice"), board("board-02", "laptop/bob"))
	sock := startServe(t, d)
	if r := ask(t, sock, req([]string{"alice"}, 1000, 77)); !r.Allow {
		t.Fatalf("alice: %+v", r)
	}
	fp.mu.Lock()
	fp.parents[testPeerPID] = 1001
	fp.mu.Unlock()
	if r := ask(t, sock, req([]string{"bob"}, 1001, 78)); !r.Allow {
		t.Fatalf("bob: %+v", r)
	}
	// d is abandoned as it is: nothing is closed or flushed. While no
	// daemon runs, bob's pid is reused by another process.
	fp.mu.Lock()
	fp.starts[1001] = 999
	fp.mu.Unlock()

	store := picture.NewStore()
	store.Apply(func(p *picture.Picture) { p.Resources["rack-01/g/r"] = rack01 })
	e := &Daemon{Cfg: d.Cfg, Store: store, Table: sessions.Open(tablePath, nil), Procs: fp, Now: d.Now}
	t.Cleanup(func() { e.Table.Flush(5 * time.Second) })
	if l := e.Table.List(); len(l) != 2 {
		t.Fatalf("restored %+v", l)
	}
	e.reapOnce() // no picture yet: restored records wait
	if len(fp.signalled()) != 0 {
		t.Fatalf("signalled before any picture: %v", fp.signalled())
	}
	setPlaces(e, board("board-01", "laptop/alice"), board("board-02", ""))
	e.reapOnce()
	if len(fp.signalled()) != 0 {
		t.Fatalf("signalled while alice holds her place: %v", fp.signalled())
	}
	if l := e.Table.List(); len(l) != 1 || l[0].PID != 1000 {
		t.Fatalf("reused pid kept: %+v", l)
	}
	setPlaces(e, board("board-01", ""), board("board-02", ""))
	e.reapOnce()
	if got := fp.signalled(); !reflect.DeepEqual(got, []int{1000}) {
		t.Fatalf("signalled %v, want alice's 1000", got)
	}
}

// Until serve knows the host's name, a holder is refused as without a
// picture, and the reason says why.
func TestHostPendingRefuses(t *testing.T) {
	d, _, _ := newDaemon(t)
	d.Cfg.Host = ""
	setPlaces(d, board("board-01", "laptop/alice"))
	sock := startServe(t, d)
	if r := ask(t, sock, req([]string{"alice"}, 1000, 77)); r.Allow || r.Reason != HostPending {
		t.Fatalf("host unknown: %+v", r)
	}
	if len(d.Table.List()) != 0 {
		t.Errorf("recorded: %+v", d.Table.List())
	}
	d.SetHost("rack-01.example")
	if r := ask(t, sock, req([]string{"alice"}, 1000, 77)); !r.Allow {
		t.Fatalf("host known: %+v", r)
	}
}

// In observe mode a check while the host's name is pending is told no,
// so it admits by the previous rule; nothing is recorded and the
// journal says why the bouncer would have refused.
func TestHostPendingObserve(t *testing.T) {
	d, _, _ := newDaemon(t)
	path, _ := observing(t, d)
	d.Cfg.Host = ""
	setPlaces(d, board("board-01", "laptop/alice"))
	sock := startServe(t, d)
	r := ask(t, sock, obsReq([]string{"alice"}, 1000, 77, ""))
	if r.Allow || r.Mode != "observe" || r.Reason != HostPending || r.Pending {
		t.Fatalf("reply = %+v", r)
	}
	d.settling.Wait()
	if len(d.Table.List()) != 0 {
		t.Errorf("recorded: %+v", d.Table.List())
	}
	es := journal(t, path)
	if len(es) != 1 || es[0].Would != "deny" || es[0].Reason != HostPending {
		t.Fatalf("journal = %+v", es)
	}
}

// While the host's name is pending the follower has not started, so the
// lack of a picture says nothing: a restored record is kept however
// long the name takes, and the start bound runs from SetHost.
func TestRestoredSessionKeptWhileHostPending(t *testing.T) {
	d, fp, ck := newDaemon(t)
	d.Cfg.Host = ""
	d.Cfg.CoordinatorGrace = config.Duration{Duration: 15 * time.Second}
	addSession(d, 1000, 77, "alice")
	for i := 0; i < 20; i++ { // 100 s
		d.reapOnce()
		ck.Advance(5 * time.Second)
	}
	d.reapOnce()
	if len(fp.signalled()) != 0 {
		t.Fatalf("ended while the host's name was pending: %v", fp.signalled())
	}
	d.SetHost("rack-01.example")
	d.reapOnce()
	ck.Advance(15*time.Second + 29*time.Second)
	d.reapOnce()
	if len(fp.signalled()) != 0 {
		t.Fatal("ended at grace + 29 s after the name was known")
	}
	ck.Advance(2 * time.Second)
	d.reapOnce()
	if got := fp.signalled(); len(got) != 1 || got[0] != 1000 {
		t.Fatalf("signalled %v at grace + 31 s after the name was known", got)
	}
}

// A picture that arrives after a long pending name decides as usual.
func TestRestoredSessionAfterHostPendingPictureDecides(t *testing.T) {
	for _, tc := range []struct {
		holder string
		ended  bool
	}{{"laptop/alice", false}, {"laptop/bob", true}} {
		d, fp, ck := newDaemon(t)
		d.Cfg.Host = ""
		d.Cfg.CoordinatorGrace = config.Duration{Duration: 15 * time.Second}
		addSession(d, 1000, 77, "alice")
		d.reapOnce()
		ck.Advance(90 * time.Second)
		d.reapOnce()
		d.SetHost("rack-01.example")
		ck.Advance(10 * time.Second)
		setPlaces(d, board("board-01", tc.holder))
		d.reapOnce()
		ck.Advance(time.Minute)
		d.reapOnce()
		if got := len(fp.signalled()) == 1; got != tc.ended {
			t.Fatalf("holder %s: signalled %v", tc.holder, fp.signalled())
		}
	}
}
