// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Linutronix/labgrid-bouncer/internal/metrics"
	"github.com/Linutronix/labgrid-bouncer/internal/observe"
	"github.com/Linutronix/labgrid-bouncer/internal/picture"
	"github.com/Linutronix/labgrid-bouncer/internal/sessions"
)

var startTime = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func parsedMetrics(t *testing.T, d *Daemon) metrics.Parsed {
	t.Helper()
	text := string(d.MetricsText())
	p, err := metrics.Parse(text)
	if err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	return p
}

func wantMetric(t *testing.T, p metrics.Parsed, name string, labels map[string]string, want float64) {
	t.Helper()
	if labels == nil {
		labels = map[string]string{}
	}
	if v, ok := p.Value(name, labels); !ok || v != want {
		t.Errorf("%s%v = %v (present %v), want %v", name, labels, v, ok, want)
	}
}

func checks(outcome, reason string) map[string]string {
	return map[string]string{"outcome": outcome, "reason": reason}
}

// Before the daemon has seen the coordinator every metric is there,
// with HELP and TYPE, and says so.
func TestMetricsBeforeCoordinator(t *testing.T) {
	d, _, _ := newDaemon(t)
	d.Version, d.Started = "1.2.3", startTime
	p := parsedMetrics(t, d)
	types := map[string]string{
		"labgrid_bouncer_build_info":                                metrics.Gauge,
		"labgrid_bouncer_mode":                                      metrics.Gauge,
		"labgrid_bouncer_coordinator_connected":                     metrics.Gauge,
		"labgrid_bouncer_coordinator_last_update_timestamp_seconds": metrics.Gauge,
		"labgrid_bouncer_exporters_known":                           metrics.Gauge,
		"labgrid_bouncer_exporters_connected":                       metrics.Gauge,
		"labgrid_bouncer_places_held":                               metrics.Gauge,
		"labgrid_bouncer_sessions_open":                             metrics.Gauge,
		"labgrid_bouncer_checks_total":                              metrics.Counter,
		"labgrid_bouncer_requests_refused_total":                    metrics.Counter,
		"labgrid_bouncer_sessions_ended_total":                      metrics.Counter,
		"labgrid_bouncer_observations_lost_total":                   metrics.Counter,
		"labgrid_bouncer_state_write_failures_total":                metrics.Counter,
		"labgrid_bouncer_start_time_seconds":                        metrics.Gauge,
	}
	for name, typ := range types {
		if p.Types[name] != typ {
			t.Errorf("%s: type %q, want %q", name, p.Types[name], typ)
		}
	}
	if len(p.Types) != len(types) {
		t.Errorf("families = %v", p.Types)
	}
	wantMetric(t, p, "labgrid_bouncer_build_info",
		map[string]string{"version": "1.2.3", "goversion": runtime.Version()}, 1)
	wantMetric(t, p, "labgrid_bouncer_mode", map[string]string{"mode": "enforce"}, 1)
	wantMetric(t, p, "labgrid_bouncer_coordinator_connected", nil, 0)
	wantMetric(t, p, "labgrid_bouncer_coordinator_last_update_timestamp_seconds", nil, 0)
	wantMetric(t, p, "labgrid_bouncer_exporters_connected", nil, 0)
	wantMetric(t, p, "labgrid_bouncer_places_held", nil, 0)
	wantMetric(t, p, "labgrid_bouncer_sessions_open", nil, 0)
	wantMetric(t, p, "labgrid_bouncer_observations_lost_total", nil, 0)
	wantMetric(t, p, "labgrid_bouncer_state_write_failures_total", nil, 0)
	wantMetric(t, p, "labgrid_bouncer_start_time_seconds", nil, float64(startTime.Unix()))
	// Counters exist at zero before the first event, so a rate works
	// from the start.
	wantMetric(t, p, "labgrid_bouncer_checks_total", checks("allowed", "holds_place"), 0)
	wantMetric(t, p, "labgrid_bouncer_checks_total", checks("denied", "no_coordinator_picture"), 0)
	wantMetric(t, p, "labgrid_bouncer_sessions_ended_total", map[string]string{"reason": "no_place"}, 0)
	wantMetric(t, p, "labgrid_bouncer_sessions_ended_total", map[string]string{"reason": "coordinator_lost"}, 0)
}

func TestMetricsGauges(t *testing.T) {
	d, _, ck := newDaemon(t)
	d.Cfg.Mode = "observe"
	stamp := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	setPlaces(d, board("board-01", "laptop/alice"), board("board-02", ""),
		picture.Place{Name: "board-03", Holder: "laptop/bob", Resources: []string{"rack-02/g/Cls/r"}})
	d.Store.Apply(func(p *picture.Picture) { p.Updated = stamp })
	addSession(d, 1000, 77, "alice")
	d.reapOnce()
	ck.Advance(time.Second)
	p := parsedMetrics(t, d)
	wantMetric(t, p, "labgrid_bouncer_mode", map[string]string{"mode": "observe"}, 1)
	wantMetric(t, p, "labgrid_bouncer_coordinator_connected", nil, 1)
	wantMetric(t, p, "labgrid_bouncer_coordinator_last_update_timestamp_seconds", nil, float64(stamp.Unix()))
	wantMetric(t, p, "labgrid_bouncer_exporters_known", nil, 1)
	wantMetric(t, p, "labgrid_bouncer_exporters_connected", nil, 1)
	wantMetric(t, p, "labgrid_bouncer_places_held", nil, 1) // board-03 is not on this host
	wantMetric(t, p, "labgrid_bouncer_sessions_open", nil, 1)

	// rack-01 gone: known, not connected; the picture still complete.
	d.Store.Apply(func(p *picture.Picture) { delete(p.Resources, "rack-01/g/r") })
	d.reapOnce()
	p = parsedMetrics(t, d)
	wantMetric(t, p, "labgrid_bouncer_exporters_known", nil, 1)
	wantMetric(t, p, "labgrid_bouncer_exporters_connected", nil, 0)

	lose(d)
	p = parsedMetrics(t, d)
	wantMetric(t, p, "labgrid_bouncer_coordinator_connected", nil, 0)
	wantMetric(t, p, "labgrid_bouncer_coordinator_last_update_timestamp_seconds", nil, float64(stamp.Unix()))
	wantMetric(t, p, "labgrid_bouncer_exporters_connected", nil, 0)
}

func refusedReq(reason string) map[string]string { return map[string]string{"reason": reason} }

// sumOf adds up every series of a family.
func sumOf(p metrics.Parsed, name string) float64 {
	var sum float64
	for _, ls := range p.Samples[name] {
		v, _ := p.Value(name, ls)
		sum += v
	}
	return sum
}

// startCounting serves with the hook that tells when a reply is
// counted, so that a test reads the counters only after it.
func startCounting(t *testing.T, d *Daemon) string {
	t.Helper()
	d.handled = make(chan struct{}, 64)
	return startServe(t, d)
}

func waitHandled(t *testing.T, d *Daemon) {
	t.Helper()
	select {
	case <-d.handled:
	case <-time.After(5 * time.Second):
		t.Fatal("reply never counted")
	}
}

// askC is ask that returns once the reply is counted.
func askC(t *testing.T, d *Daemon, sock, line string) Reply {
	t.Helper()
	r := ask(t, sock, line)
	waitHandled(t, d)
	return r
}

// Each login check counts once under its outcome; requests that are
// not a login check count as refused requests.
func TestMetricsCountChecks(t *testing.T) {
	d, fp, _ := newDaemon(t)
	d.soon = 10 * time.Millisecond
	sock := startCounting(t, d)
	askC(t, d, sock, req([]string{"alice"}, 1000, 77)) // no picture yet
	setPlaces(d, board("board-01", "laptop/alice"))
	askC(t, d, sock, req([]string{"alice"}, 1000, 77))
	askC(t, d, sock, req([]string{"alice"}, 1000, 77)) // sshd's second call: not counted
	askC(t, d, sock, req([]string{"bob"}, 1000, 77))
	askC(t, d, sock, req(nil, 1000, 77))
	askC(t, d, sock, "{nope\n")
	askC(t, d, sock, req([]string{"alice"}, 1000, 76)) // sshd's check, another process
	fp.mu.Lock()
	fp.parents[testPeerPID] = 1001
	fp.mu.Unlock()
	askC(t, d, sock, req([]string{"alice"}, 1000, 77))
	p := parsedMetrics(t, d)
	wantMetric(t, p, "labgrid_bouncer_checks_total", checks("denied", "no_coordinator_picture"), 1)
	wantMetric(t, p, "labgrid_bouncer_checks_total", checks("allowed", "holds_place"), 1)
	wantMetric(t, p, "labgrid_bouncer_checks_total", checks("denied", "no_place"), 1)
	wantMetric(t, p, "labgrid_bouncer_checks_total", checks("denied", "no_name"), 1)
	wantMetric(t, p, "labgrid_bouncer_checks_total", checks("denied", "process_mismatch"), 1)
	if s := sumOf(p, "labgrid_bouncer_checks_total"); s != 5 {
		t.Errorf("checks_total sums to %v, want 5", s)
	}
	wantMetric(t, p, "labgrid_bouncer_requests_refused_total", refusedReq("bad_request"), 1)
	wantMetric(t, p, "labgrid_bouncer_requests_refused_total", refusedReq("caller_refused"), 1)
	if s := sumOf(p, "labgrid_bouncer_requests_refused_total"); s != 2 {
		t.Errorf("requests_refused_total sums to %v, want 2", s)
	}
}

// In observe mode a refusal is would_deny. A login counts once, under
// its journal outcome: a login answered pending when it settles, and a
// later call for a journalled login nowhere.
func TestMetricsCountObserveChecks(t *testing.T) {
	d, fp, _ := newDaemon(t)
	observing(t, d)
	d.soon = 10 * time.Millisecond
	setPlaces(d, board("board-01", "laptop/bob"), board("board-02", ""))
	sock := startCounting(t, d)
	wantPending(t, askC(t, d, sock, obsReq([]string{"alice"}, 1000, 77, "")))
	d.settling.Wait()
	askC(t, d, sock, obsReq([]string{"alice"}, 1000, 77, "")) // the first call was refused: not counted
	askC(t, d, sock, obsReq([]string{"bob"}, 1000, 76, ""))   // another process
	fp.mu.Lock()
	fp.parents[testPeerPID] = 1001
	fp.mu.Unlock()
	askC(t, d, sock, obsReq([]string{"bob"}, 1001, 78, "missing required principal lab"))
	p := parsedMetrics(t, d)
	wantMetric(t, p, "labgrid_bouncer_checks_total", checks("pending", "awaiting_place_change"), 0)
	wantMetric(t, p, "labgrid_bouncer_checks_total", checks("would_deny", "no_place"), 1)
	wantMetric(t, p, "labgrid_bouncer_checks_total", checks("would_deny", "earlier_call_refused"), 0)
	wantMetric(t, p, "labgrid_bouncer_checks_total", checks("would_deny", "process_mismatch"), 1)
	wantMetric(t, p, "labgrid_bouncer_checks_total", checks("would_deny", "check_refused"), 1)
	if s := sumOf(p, "labgrid_bouncer_checks_total"); s != 3 {
		t.Errorf("checks_total sums to %v, want 3", s)
	}
}

// sshd's next call while the first settles is counted as pending, never
// as a second outcome: the login counts once, as admitted, as the
// journal says.
func TestMetricsCountPendingRepeat(t *testing.T) {
	d, _, _ := newDaemon(t)
	observing(t, d)
	d.soon = time.Hour // only the acquire ends the wait
	setPlaces(d, board("board-01", ""))
	sock := startCounting(t, d)
	wantPending(t, askC(t, d, sock, obsReq([]string{"alice"}, 1000, 77, "")))
	// sshd's next call is decided on its own while the first settles.
	if r := askC(t, d, sock, obsReq([]string{"alice"}, 1000, 77, "")); r.Pending || r.Allow {
		t.Fatalf("second reply = %+v", r)
	}
	setPlaces(d, board("board-01", "laptop/alice"))
	d.settling.Wait()
	p := parsedMetrics(t, d)
	wantMetric(t, p, "labgrid_bouncer_checks_total", checks("pending", "awaiting_place_change"), 1)
	wantMetric(t, p, "labgrid_bouncer_checks_total", checks("allowed", "holds_place"), 1)
	if s := sumOf(p, "labgrid_bouncer_checks_total"); s != 2 {
		t.Errorf("checks_total sums to %v, want 2", s)
	}
	for _, o := range []string{"would_deny", "denied"} {
		if v := sumWhere(p, "labgrid_bouncer_checks_total", "outcome", o); v != 0 {
			t.Errorf("%s = %v, want 0", o, v)
		}
	}
}

// sumWhere sums the samples of name whose label has the value.
func sumWhere(p metrics.Parsed, name, label, value string) float64 {
	var sum float64
	for _, ls := range p.Samples[name] {
		if ls[label] == value {
			v, _ := p.Value(name, ls)
			sum += v
		}
	}
	return sum
}

// Over a mixed sequence the metrics show as many refusals and
// admissions as the journal, hence report.
func TestMetricsAgreeWithJournal(t *testing.T) {
	d, fp, _ := newDaemon(t)
	path, _ := observing(t, d)
	d.soon = time.Hour
	for pid := 2000; pid < 2010; pid++ {
		fp.mu.Lock()
		fp.starts[pid], fp.uids[pid] = uint64(pid), 0
		fp.mu.Unlock()
	}
	from := func(pid int) {
		fp.mu.Lock()
		fp.parents[testPeerPID] = pid
		fp.mu.Unlock()
	}
	sock := startCounting(t, d)
	login := func(name string, pid int) Reply {
		from(pid)
		return askC(t, d, sock, obsReq([]string{name}, pid, uint64(pid), ""))
	}
	setPlaces(d, board("board-01", "laptop/bob"), board("board-02", ""))
	// bob holds a place: admitted, sshd's next call too.
	login("bob", 2000)
	login("bob", 2000)
	// alice logs in before her acquire lands, sshd calls again.
	wantPending(t, login("alice", 2001))
	login("alice", 2001)
	setPlaces(d, board("board-01", "laptop/bob"), board("board-02", "laptop/alice"))
	d.settling.Wait()
	// carol holds nothing: refused after the wait, with repeats.
	d.soon = 10 * time.Millisecond
	wantPending(t, login("carol", 2002))
	login("carol", 2002)
	d.settling.Wait()
	login("carol", 2002)
	login("carol", 2002)
	// dave too, on two connections.
	wantPending(t, login("dave", 2003))
	d.settling.Wait()
	wantPending(t, login("dave", 2004))
	d.settling.Wait()

	s := observe.Summarize(rawJournal(t, path), time.Time{})
	refused := 0
	for _, c := range s.WouldDeny {
		refused += c.N
	}
	p := parsedMetrics(t, d)
	if v := sumWhere(p, "labgrid_bouncer_checks_total", "outcome", "would_deny"); int(v) != refused || refused != 3 {
		t.Errorf("would_deny %v, journal refused %d, want 3 both", v, refused)
	}
	if v := sumWhere(p, "labgrid_bouncer_checks_total", "outcome", "allowed"); int(v) != s.WouldAdmit || s.WouldAdmit != 2 {
		t.Errorf("allowed %v, journal admitted %d, want 2 both", v, s.WouldAdmit)
	}
}

// Without a journal a login still counts once in observe mode: sshd's
// repeated calls for it count nowhere, as with the journal.
func TestMetricsCountOnceWithoutJournal(t *testing.T) {
	d, fp, _ := newDaemon(t)
	d.Cfg.Mode = "observe"
	d.soon = 0
	for pid := 2000; pid < 2002; pid++ {
		fp.mu.Lock()
		fp.starts[pid], fp.uids[pid] = uint64(pid), 0
		fp.mu.Unlock()
	}
	from := func(pid int) {
		fp.mu.Lock()
		fp.parents[testPeerPID] = pid
		fp.mu.Unlock()
	}
	sock := startCounting(t, d)
	login := func(name string, pid int) Reply {
		from(pid)
		return askC(t, d, sock, obsReq([]string{name}, pid, uint64(pid), ""))
	}
	setPlaces(d, board("board-01", "laptop/bob"))
	login("bob", 2000)
	login("bob", 2000)
	login("carol", 2001)
	login("carol", 2001)
	d.settling.Wait()
	p := parsedMetrics(t, d)
	if v := sumWhere(p, "labgrid_bouncer_checks_total", "outcome", "allowed"); v != 1 {
		t.Errorf("allowed %v, want 1", v)
	}
	if v := sumWhere(p, "labgrid_bouncer_checks_total", "outcome", "would_deny"); v != 1 {
		t.Errorf("would_deny %v, want 1", v)
	}
}

// A probe the daemon confirmed as setup's, and root's own requests,
// count nowhere. A caller that only says it is a probe is a refused
// caller, in any mode.
func TestMetricsProbesAndRootNotCounted(t *testing.T) {
	d, fp, _ := newDaemon(t)
	observing(t, d)
	setupNamed := true
	d.RootNamedSelf = func(int) bool { return setupNamed }
	setPeer := switchPeer(d, Peer{PID: testPeerPID, UID: 1500, GID: testGID}, true)
	sock := startCounting(t, d)
	fp.mu.Lock()
	fp.parents[testPeerPID] = 1001 // root's setup, not the pid named
	fp.mu.Unlock()
	b, _ := json.Marshal(Request{Names: []string{"alice"}, PID: 1000, Probe: true})
	probe := string(b) + "\n"
	askC(t, d, sock, probe)
	setPeer(rootPeer, true)
	if _, err := AskStatus(sock, "", time.Second); err != nil {
		t.Fatal(err)
	}
	waitHandled(t, d)
	if _, err := AskMetrics(sock, time.Second); err != nil {
		t.Fatal(err)
	}
	waitHandled(t, d)
	p := parsedMetrics(t, d)
	if s := sumOf(p, "labgrid_bouncer_checks_total") + sumOf(p, "labgrid_bouncer_requests_refused_total"); s != 0 {
		t.Fatalf("counted %v:\n%s", s, d.MetricsText())
	}

	setPeer(Peer{PID: testPeerPID, UID: 1500, GID: testGID}, true)
	setupNamed = false // not setup: only says it is a probe
	askC(t, d, sock, probe)
	setPeer(Peer{PID: testPeerPID, UID: 1500, GID: 1}, true) // not in the socket group
	askC(t, d, sock, probe)
	askC(t, d, sock, obsReq([]string{"alice"}, 1000, 77, ""))
	p = parsedMetrics(t, d)
	if s := sumOf(p, "labgrid_bouncer_checks_total"); s != 0 {
		t.Errorf("checks_total sums to %v:\n%s", s, d.MetricsText())
	}
	wantMetric(t, p, "labgrid_bouncer_requests_refused_total", refusedReq("caller_refused"), 3)
}

// gatePeers holds every connection before the daemon looks at it until
// release is called, so a test can hang up first.
func gatePeers(d *Daemon) (release func()) {
	gate := make(chan struct{})
	d.PeerOf = func(net.Conn) (Peer, bool) {
		<-gate
		return Peer{PID: testPeerPID, UID: 1500, GID: testGID}, true
	}
	return func() { close(gate) }
}

// sendAndHangUp sends a request and closes before the reply.
func sendAndHangUp(t *testing.T, sock, line string) {
	t.Helper()
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte(line)); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
}

// An enforce-mode answer the check never read is a refusal: the check
// prints nothing without the daemon's answer.
func TestMetricsCountUndeliveredEnforce(t *testing.T) {
	d, _, _ := newDaemon(t)
	setPlaces(d, board("board-01", "laptop/alice"))
	release := gatePeers(d)
	sock := startCounting(t, d)
	sendAndHangUp(t, sock, req([]string{"alice"}, 1000, 77))
	release()
	waitHandled(t, d)
	p := parsedMetrics(t, d)
	wantMetric(t, p, "labgrid_bouncer_checks_total", checks("denied", "not_delivered"), 1)
	if s := sumOf(p, "labgrid_bouncer_checks_total"); s != 1 {
		t.Errorf("checks_total sums to %v:\n%s", s, d.MetricsText())
	}
}

// In observe mode the check answers sshd with the previous rule either
// way: an answer it missed is not counted, inline or once settled.
func TestMetricsCountUndeliveredObserve(t *testing.T) {
	d, _, _ := newDaemon(t)
	observing(t, d)
	d.soon = 10 * time.Millisecond
	setPlaces(d, board("board-01", "laptop/alice"), board("board-02", ""))
	release := gatePeers(d)
	sock := startCounting(t, d)
	sendAndHangUp(t, sock, obsReq([]string{"alice"}, 1000, 77, "")) // inline allow
	sendAndHangUp(t, sock, obsReq([]string{"bob"}, 1000, 77, ""))   // pending, then settles
	release()
	waitHandled(t, d)
	waitHandled(t, d)
	d.settling.Wait()
	p := parsedMetrics(t, d)
	if s := sumOf(p, "labgrid_bouncer_checks_total"); s != 0 {
		t.Errorf("checks_total sums to %v:\n%s", s, d.MetricsText())
	}
}

// No label value comes from a request, the picture or the host: the
// values are a fixed set whatever the names involved.
func TestMetricsLabelsFixed(t *testing.T) {
	d, _, _ := newDaemon(t)
	d.Version = "v1"
	observing(t, d)
	d.soon = 10 * time.Millisecond
	setPlaces(d, board("board-01", "laptop/alice", "laptop/carol"))
	sock := startCounting(t, d)
	askC(t, d, sock, obsReq([]string{"alice"}, 1000, 77, ""))
	askC(t, d, sock, obsReq([]string{"bob"}, 1001, 78, "custom refusal from carol"))
	askC(t, d, sock, obsReq([]string{"carol"}, 1001, 78, ""))
	d.settling.Wait()
	setPlaces(d)
	d.reapOnce()
	text := string(d.MetricsText())
	p, err := metrics.Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	allowed := map[string][]string{
		"outcome":   {"allowed", "denied", "would_deny", "pending"},
		"reason":    slices.Concat(checkReasons, endReasons, refusedReasons),
		"mode":      {"observe", "enforce"},
		"version":   {"v1"},
		"goversion": {runtime.Version()},
	}
	for name, sets := range p.Samples {
		for _, ls := range sets {
			for k, v := range ls {
				if !slices.Contains(allowed[k], v) {
					t.Errorf("%s: label %s=%q not in the fixed set", name, k, v)
				}
			}
		}
	}
	for _, s := range []string{"alice", "bob", "carol", "laptop", "board", "rack-01", "labgrid\"", "custom"} {
		if strings.Contains(text, s) {
			t.Errorf("text contains %q:\n%s", s, text)
		}
	}
}

func TestMetricsCountEndedSessions(t *testing.T) {
	d, _, ck := newDaemon(t)
	setPlaces(d, board("board-01", "laptop/alice"))
	addSession(d, 1000, 77, "alice")
	addSession(d, 1001, 78, "alice")
	d.reapOnce()
	setPlaces(d, board("board-01", ""))
	d.Table.Remove(1001)
	d.reapOnce()
	p := parsedMetrics(t, d)
	wantMetric(t, p, "labgrid_bouncer_sessions_ended_total", map[string]string{"reason": "no_place"}, 1)

	setPlaces(d, board("board-01", "laptop/alice"))
	addSession(d, 1001, 78, "alice")
	d.reapOnce()
	lose(d)
	d.reapOnce()
	ck.Advance(d.Cfg.CoordinatorGrace.Duration + time.Second)
	d.reapOnce()
	p = parsedMetrics(t, d)
	wantMetric(t, p, "labgrid_bouncer_sessions_ended_total", map[string]string{"reason": "coordinator_lost"}, 1)
	wantMetric(t, p, "labgrid_bouncer_sessions_open", nil, 0)
}

func TestMetricsWriteFailures(t *testing.T) {
	d, _, _ := newDaemon(t)
	d.Table = sessions.NewTable(filepath.Join(t.TempDir(), "s.json"), nil,
		func(string, []byte) error { return errors.New("disk full") })
	d.Journal = observe.Open(filepath.Join(t.TempDir(), "missing", "j"), 1<<20, nil)
	d.Journal.Append(observe.Entry{Event: "login"})
	d.Journal.Append(observe.Entry{Event: "login"})
	addSession(d, 1000, 77, "alice")
	d.Table.Flush(time.Second)
	p := parsedMetrics(t, d)
	wantMetric(t, p, "labgrid_bouncer_observations_lost_total", nil, 2)
	if v, _ := p.Value("labgrid_bouncer_state_write_failures_total", map[string]string{}); v < 1 {
		t.Errorf("state_write_failures_total = %v", v)
	}
}

func TestMetricsForRootOnly(t *testing.T) {
	d, _, _ := newDaemon(t)
	setPeer := switchPeer(d, rootPeer, true)
	sock := startServe(t, d)
	text, err := AskMetrics(sock, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := metrics.Parse(text); err != nil || !strings.Contains(text, "labgrid_bouncer_mode") {
		t.Fatalf("%v:\n%s", err, text)
	}
	setPeer(Peer{PID: testPeerPID, UID: 1500, GID: testGID}, true)
	if _, err := AskMetrics(sock, time.Second); err == nil || !strings.Contains(err.Error(), NotCheck) {
		t.Fatalf("group member: %v", err)
	}
}

// startWriter runs WriteMetrics into a fresh directory and returns the
// file's path and a stop function that fails the test unless the loop
// returns promptly.
func startWriter(t *testing.T, d *Daemon, every, poll time.Duration, mkdir bool) (string, func()) {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if mkdir {
		if err := os.Mkdir(root+"/m", 0o755); err != nil {
			t.Fatal(err)
		}
	}
	d.metricsRoot, d.metricsEvery, d.metricsPoll = root, every, poll
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		d.WriteMetrics(ctx, "/m/labgrid-bouncer.prom")
	}()
	stopped := false
	stop := func() {
		if stopped {
			return
		}
		stopped = true
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("WriteMetrics did not return after cancel")
		}
	}
	t.Cleanup(stop)
	return root + "/m/labgrid-bouncer.prom", stop
}

func waitFile(t *testing.T, path string, cond func(metrics.Parsed) bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		b, err := os.ReadFile(path)
		if err == nil {
			if p, perr := metrics.Parse(string(b)); perr == nil && cond(p) {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("file never matched: %v\n%s", err, b)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func value(p metrics.Parsed, name string) float64 {
	v, _ := p.Value(name, map[string]string{})
	return v
}

// A gauge change is written without waiting for the period.
func TestWriteMetricsOnGaugeChange(t *testing.T) {
	d, _, _ := newDaemon(t)
	path, _ := startWriter(t, d, time.Hour, time.Millisecond, true)
	waitFile(t, path, func(p metrics.Parsed) bool {
		return value(p, "labgrid_bouncer_coordinator_connected") == 0
	})
	setPlaces(d, board("board-01", "laptop/alice"))
	waitFile(t, path, func(p metrics.Parsed) bool {
		return value(p, "labgrid_bouncer_places_held") == 1 &&
			value(p, "labgrid_bouncer_coordinator_connected") == 1
	})
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("mode %v, %v", fi, err)
	}
}

// Counters reach the file with the period; the loop stops on cancel
// and removes the file.
func TestWriteMetricsPeriodically(t *testing.T) {
	d, _, _ := newDaemon(t)
	d.Journal = observe.Open(filepath.Join(t.TempDir(), "missing", "j"), 1<<20, nil)
	path, stop := startWriter(t, d, 5*time.Millisecond, time.Hour, true)
	waitFile(t, path, func(metrics.Parsed) bool { return true })
	d.Journal.Append(observe.Entry{Event: "login"})
	waitFile(t, path, func(p metrics.Parsed) bool {
		return value(p, "labgrid_bouncer_observations_lost_total") == 1
	})
	// A clean stop removes the file: stale values must not be scraped
	// as current. Nothing is written after it.
	stop()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("file kept after stop: %v", err)
	}
	time.Sleep(30 * time.Millisecond)
	if _, err := os.Stat(path); err == nil {
		t.Fatal("written after the loop stopped")
	}
}

// A missing directory costs only the file: admissions go on, and the
// file appears once the directory exists.
func TestWriteMetricsMissingDirectory(t *testing.T) {
	d, _, _ := newDaemon(t)
	lb := &logBuf{}
	d.Log = slog.New(slog.NewTextHandler(lb, nil))
	path, _ := startWriter(t, d, 5*time.Millisecond, time.Millisecond, false)
	setPlaces(d, board("board-01", "laptop/alice"))
	sock := startServe(t, d)
	if r := ask(t, sock, req([]string{"alice"}, 1000, 77)); !r.Allow {
		t.Fatalf("reply %+v", r)
	}
	time.Sleep(30 * time.Millisecond)
	if n := strings.Count(lb.String(), "cannot write the metrics file"); n != 1 {
		t.Fatalf("logged %d times:\n%s", n, lb.String())
	}
	if err := os.Mkdir(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	waitFile(t, path, func(p metrics.Parsed) bool {
		v, _ := p.Value("labgrid_bouncer_checks_total", checks("allowed", "holds_place"))
		return v == 1
	})
}

// A refusal while the host's name is pending and a request of another
// protocol version count under reasons of their own, so neither is
// taken for a lost coordinator or a malformed request.
func TestMetricsCountHostPendingAndVersion(t *testing.T) {
	d, _, _ := newDaemon(t)
	d.Cfg.Host = ""
	setPlaces(d, board("board-01", "laptop/alice"))
	sock := startCounting(t, d)
	askC(t, d, sock, req([]string{"alice"}, 1000, 77))
	askC(t, d, sock, `{"names":["alice"],"fingerprint":"SHA256:x","pid":1000,"start":77,"version":2}`+"\n")
	p := parsedMetrics(t, d)
	wantMetric(t, p, "labgrid_bouncer_checks_total", checks("denied", "host_unknown"), 1)
	wantMetric(t, p, "labgrid_bouncer_checks_total", checks("denied", "no_coordinator_picture"), 0)
	wantMetric(t, p, "labgrid_bouncer_requests_refused_total", refusedReq("version_mismatch"), 1)
	wantMetric(t, p, "labgrid_bouncer_requests_refused_total", refusedReq("bad_request"), 0)
}

// The reason values are a fixed, documented set: a new one is added
// here on purpose, never by a reason string reaching a label.
func TestMetricsReasonSet(t *testing.T) {
	want := map[string][]string{
		"checks": {"holds_place", "holds_place_exporter_absent", "no_place",
			"no_coordinator_picture", "host_unknown", "no_name", "check_refused",
			"earlier_call_refused", "process_mismatch", "not_recorded", "other",
			"not_delivered", "awaiting_place_change"},
		"refused": {"caller_refused", "bad_request", "version_mismatch", "other"},
		"ended":   {"no_place", "coordinator_lost"},
	}
	got := map[string][]string{"checks": checkReasons, "refused": refusedReasons, "ended": endReasons}
	for k := range want {
		if !reflect.DeepEqual(got[k], want[k]) {
			t.Errorf("%s reasons = %q, want %q", k, got[k], want[k])
		}
	}
}

// The help of the write failure counter says what a failure costs in
// each mode: enforce mode refuses a login it cannot record.
func TestMetricsStateWriteFailureHelp(t *testing.T) {
	d, _, _ := newDaemon(t)
	var help string
	for _, line := range strings.Split(string(d.MetricsText()), "\n") {
		if strings.HasPrefix(line, "# HELP labgrid_bouncer_state_write_failures_total ") {
			help = line
		}
	}
	for _, want := range []string{"enforce mode refuses", "observe mode"} {
		if !strings.Contains(help, want) {
			t.Errorf("help %q lacks %q", help, want)
		}
	}
}

// Status says which file the daemon writes its metrics to and when it
// last succeeded, so that check-setup concludes from the daemon, not
// from the directory alone.
func TestStatusReportsMetricsWrites(t *testing.T) {
	d, _, _ := newDaemon(t)
	if st := d.status(""); st.MetricsFile != "" || !st.MetricsWritten.IsZero() {
		t.Fatalf("no writer: %q %v", st.MetricsFile, st.MetricsWritten)
	}
	path, _ := startWriter(t, d, 5*time.Millisecond, time.Hour, false)
	deadline := time.Now().Add(3 * time.Second)
	for d.status("").MetricsFile == "" {
		if time.Now().After(deadline) {
			t.Fatal("metrics file never reported")
		}
		time.Sleep(time.Millisecond)
	}
	if st := d.status(""); st.MetricsFile != "/m/labgrid-bouncer.prom" || !st.MetricsWritten.IsZero() {
		t.Fatalf("directory missing: %q %v", st.MetricsFile, st.MetricsWritten)
	}
	if err := os.Mkdir(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	for d.status("").MetricsWritten.IsZero() {
		if time.Now().After(deadline) {
			t.Fatal("write never reported")
		}
		time.Sleep(time.Millisecond)
	}
}

// Status names the systemd unit the daemon runs in, from its cgroup.
func TestStatusReportsUnit(t *testing.T) {
	for _, tc := range []struct{ cgroup, unit string }{
		{"0::/system.slice/labgrid-bouncer.service\n", "labgrid-bouncer.service"},
		{"12:pids:/\n1:name=systemd:/system.slice/labgrid-bouncer.service\n", "labgrid-bouncer.service"},
		{"0::/user.slice/user-1000.slice/session-3.scope\n", ""},
		{"", ""},
	} {
		d, _, _ := newDaemon(t)
		d.cgroupFile = filepath.Join(t.TempDir(), "cgroup")
		if err := os.WriteFile(d.cgroupFile, []byte(tc.cgroup), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := d.status("").Unit; got != tc.unit {
			t.Errorf("%q: unit %q, want %q", tc.cgroup, got, tc.unit)
		}
	}
}

func reqKey(names []string, fingerprint string, pid int, start uint64) string {
	b, _ := json.Marshal(Request{Names: names, Fingerprint: fingerprint, PID: pid, Start: start})
	return string(b) + "\n"
}

// sshd asks twice for a login it admits: when the client offers the
// key and when it has proven it. In enforce mode the login is counted
// and logged once.
func TestMetricsCountEnforceLoginOnce(t *testing.T) {
	d, _, _ := newDaemon(t)
	lb := &logBuf{}
	d.Log = slog.New(slog.NewTextHandler(lb, nil))
	setPlaces(d, board("board-01", "laptop/alice"))
	sock := startCounting(t, d)
	for range 2 {
		if r := askC(t, d, sock, req([]string{"alice"}, 1000, 77)); !r.Allow {
			t.Fatalf("not allowed: %+v", r)
		}
	}
	p := parsedMetrics(t, d)
	wantMetric(t, p, "labgrid_bouncer_checks_total", checks("allowed", "holds_place"), 1)
	if n := strings.Count(lb.String(), "check answered: allowed"); n != 1 {
		t.Errorf("%d lines for one login, want 1:\n%s", n, lb.String())
	}
}

// A second answer that differs is a decision of its own: here the
// place is released between sshd's two calls.
func TestMetricsCountEnforceChangedAnswer(t *testing.T) {
	d, _, _ := newDaemon(t)
	d.soon = 10 * time.Millisecond
	lb := &logBuf{}
	d.Log = slog.New(slog.NewTextHandler(lb, nil))
	setPlaces(d, board("board-01", "laptop/alice"))
	sock := startCounting(t, d)
	askC(t, d, sock, req([]string{"alice"}, 1000, 77))
	setPlaces(d, board("board-01", ""))
	if r := askC(t, d, sock, req([]string{"alice"}, 1000, 77)); r.Allow {
		t.Fatalf("allowed without a place: %+v", r)
	}
	p := parsedMetrics(t, d)
	wantMetric(t, p, "labgrid_bouncer_checks_total", checks("allowed", "holds_place"), 1)
	wantMetric(t, p, "labgrid_bouncer_checks_total", checks("denied", "no_place"), 1)
	for _, want := range []string{"check answered: allowed", "check answered: denied"} {
		if !strings.Contains(lb.String(), want) {
			t.Errorf("no line %q:\n%s", want, lb.String())
		}
	}
}

// Another key on the same connection, and the same key on another
// connection, are logins of their own.
func TestMetricsCountEnforceOtherLogins(t *testing.T) {
	d, fp, _ := newDaemon(t)
	fp.mu.Lock()
	fp.starts[2000], fp.uids[2000] = 2000, 0
	fp.mu.Unlock()
	setPlaces(d, board("board-01", "laptop/alice"))
	sock := startCounting(t, d)
	askC(t, d, sock, reqKey([]string{"alice"}, "SHA256:x", 1000, 77))
	askC(t, d, sock, reqKey([]string{"alice"}, "SHA256:y", 1000, 77))
	fp.mu.Lock()
	fp.parents[testPeerPID] = 2000
	fp.mu.Unlock()
	askC(t, d, sock, reqKey([]string{"alice"}, "SHA256:x", 2000, 2000))
	p := parsedMetrics(t, d)
	wantMetric(t, p, "labgrid_bouncer_checks_total", checks("allowed", "holds_place"), 3)
}

// What is remembered of an answered login goes with its process.
func TestEnforceAnswerForgottenWithProcess(t *testing.T) {
	d, fp, _ := newDaemon(t)
	setPlaces(d, board("board-01", "laptop/alice"))
	sock := startCounting(t, d)
	askC(t, d, sock, req([]string{"alice"}, 1000, 77))
	d.mu.Lock()
	n := len(d.answered)
	d.mu.Unlock()
	if n != 1 {
		t.Fatalf("%d answers remembered, want 1", n)
	}
	fp.mu.Lock()
	delete(fp.starts, 1000)
	fp.mu.Unlock()
	d.reapOnce()
	d.mu.Lock()
	n = len(d.answered)
	d.mu.Unlock()
	if n != 0 {
		t.Errorf("%d answers remembered after the process is gone", n)
	}
}

// Each refused attempt is one of the client's own, so each is logged
// and counted: only the second call for an admitted login repeats.
func TestMetricsCountEnforceEachRefusal(t *testing.T) {
	d, _, _ := newDaemon(t)
	d.soon = 10 * time.Millisecond
	lb := &logBuf{}
	d.Log = slog.New(slog.NewTextHandler(lb, nil))
	setPlaces(d, board("board-01", "laptop/alice"))
	sock := startCounting(t, d)
	for range 2 {
		askC(t, d, sock, req([]string{"bob"}, 1000, 77))
		askC(t, d, sock, req([]string{"alice"}, 1000, 76)) // not the process named
	}
	p := parsedMetrics(t, d)
	wantMetric(t, p, "labgrid_bouncer_checks_total", checks("denied", "no_place"), 2)
	wantMetric(t, p, "labgrid_bouncer_checks_total", checks("denied", "process_mismatch"), 2)
	if n := strings.Count(lb.String(), "check answered: denied"); n != 4 {
		t.Errorf("%d lines for four refusals:\n%s", n, lb.String())
	}
}

// While the check and the daemon run in different modes an admitted
// login still counts once.
func TestMetricsCountOnceOnModeMismatch(t *testing.T) {
	for _, c := range []struct {
		name, daemonMode, line string
	}{
		{"daemon observes", "observe", req([]string{"alice"}, 1000, 77)},
		{"check observes", "enforce", obsReq([]string{"alice"}, 1000, 77, "")},
	} {
		d, _, _ := newDaemon(t)
		d.Cfg.Mode = c.daemonMode
		setPlaces(d, board("board-01", "laptop/alice"))
		sock := startCounting(t, d)
		for range 2 {
			if r := askC(t, d, sock, c.line); !r.Allow {
				t.Fatalf("%s: not allowed: %+v", c.name, r)
			}
		}
		if v := sumOf(parsedMetrics(t, d), "labgrid_bouncer_checks_total"); v != 1 {
			t.Errorf("%s: checks_total sums to %v, want 1", c.name, v)
		}
	}
}

// An answer the check never got is not the login's answer: the next
// call is logged and counted.
func TestMetricsCountAfterUndeliveredAnswer(t *testing.T) {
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
	sock := startCounting(t, d)
	askC(t, d, sock, req([]string{"alice"}, 1000, 77))
	p := parsedMetrics(t, d)
	wantMetric(t, p, "labgrid_bouncer_checks_total", checks("allowed", "holds_place"), 1)
	if n := strings.Count(lb.String(), "check answered: allowed"); n != 1 {
		t.Errorf("%d allowed lines, want 1:\n%s", n, lb.String())
	}
}

// A pid used again by a later process is another login.
func TestMetricsCountEnforceReusedPid(t *testing.T) {
	d, fp, _ := newDaemon(t)
	setPlaces(d, board("board-01", "laptop/alice"))
	sock := startCounting(t, d)
	askC(t, d, sock, req([]string{"alice"}, 1000, 77))
	fp.mu.Lock()
	fp.starts[1000] = 78
	fp.mu.Unlock()
	askC(t, d, sock, req([]string{"alice"}, 1000, 78))
	wantMetric(t, parsedMetrics(t, d), "labgrid_bouncer_checks_total", checks("allowed", "holds_place"), 2)
}
