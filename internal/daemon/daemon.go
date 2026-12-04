// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

// Package daemon answers the check command over a unix socket and ends
// sessions whose holder no longer qualifies.
package daemon

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Linutronix/labgrid-bouncer/internal/config"
	"github.com/Linutronix/labgrid-bouncer/internal/observe"
	"github.com/Linutronix/labgrid-bouncer/internal/picture"
	"github.com/Linutronix/labgrid-bouncer/internal/rule"
	"github.com/Linutronix/labgrid-bouncer/internal/sessions"
	"github.com/Linutronix/labgrid-bouncer/internal/statefile"
)

const (
	maxRequest   = 64 << 10
	readDeadline = 2 * time.Second
	soonWait     = 500 * time.Millisecond
	// maxSettling bounds observe-mode decisions settled after the
	// reply; beyond it a login waits before its reply, as in enforce
	// mode, so a flood costs latency and never a wrong journal entry.
	maxSettling = 128
	// stoppedEarly marks a journal reason settled at shutdown.
	stoppedEarly = " (daemon stopped before the wait ended)"
	// overBound marks an observe-mode decision over the settling bound:
	// taken at once, without the wait enforce mode would have made.
	// firstRefused answers a later observe-mode call for a key whose
	// first call was journalled as refused.
	firstRefused = "an earlier call for this key was refused, which ends the attempt in enforce mode"
	overBound    = " (decided at once, without waiting for a place change: too many logins were settling)"
	// whileSettling marks the answer to sshd's next call for a login
	// whose first call is still settling: decided on the picture now.
	whileSettling = " (decided at once: the first call for this key is still waiting for a place change)"
	// awaitingChange is the reason of a journal entry taken while a
	// place change could still admit the login.
	awaitingChange = "waiting for a place change"
	defaultTick    = time.Second
	// startAllowance is added to the coordinator grace for records
	// restored at start, so a grace of 0 still leaves time for the
	// first snapshot.
	startAllowance = 30 * time.Second
	// admitWait bounds how long an enforce-mode login waits in the
	// daemon in all, from its arrival: for an acquire in flight (at
	// most soonWait) and for its record to reach the session table
	// file. A login whose record is not there by then is refused: a
	// daemon killed afterwards would forget it and never end it. The
	// record may have to wait for a write in flight before its own.
	admitWait = time.Second
	// slowWrite is the session table write time status reports.
	slowWrite = admitWait / 4
)

// HostPending is the reason of every refusal while Cfg.Host is "".
const HostPending = "the host's name is not known yet"

// Daemon joins the picture, the rule and the session table. While
// Cfg.Host is "" and SetHost has not run, it answers as without a
// picture.
type Daemon struct {
	Cfg   config.Config
	Store *picture.Store
	Table *sessions.Table
	Procs sessions.Procs
	Log   *slog.Logger // nil discards
	Now   func() time.Time

	// PeerOf reads the connecting process; nil means the real PeerOf.
	PeerOf func(net.Conn) (Peer, bool)
	// SocketGID is the gid of socket_group, -1 when there is none.
	SocketGID int
	// CallerUID is the real uid the process named in a request must
	// have: sshd runs the check from its privileged monitor. Zero
	// (root) outside tests.
	CallerUID int
	// RootNamedSelf reports whether pid runs as root (real and
	// effective uid) under the daemon's own process name; nil reads
	// /proc/PID/status and /proc/self/status.
	RootNamedSelf func(pid int) bool
	// Journal receives what observe mode would do; nil: none.
	Journal *observe.Journal
	// Scopes ends what an ended login left in its session scope when
	// Cfg.EndSessionScope is set; nil: only the process tree is ended.
	Scopes sessions.Scopes
	// ExportersFile keeps the exporters seen for this host across
	// restarts (see LoadExporters); "" keeps them in memory only.
	ExportersFile string
	// Version and Started are reported in the metrics.
	Version string
	Started time.Time
	// appendFn replaces Journal.Append; only tests set it.
	appendFn func(observe.Entry)

	tick time.Duration // reaper interval, default 1 s
	// soon replaces soonWait and maxPending replaces maxSettling; only
	// tests set them.
	soon       time.Duration
	maxPending int
	// metricsRoot prefixes the metrics file's path and metricsEvery and
	// metricsPoll replace the write intervals; only tests set them.
	metricsRoot               string
	metricsEvery, metricsPoll time.Duration
	// cgroupFile replaces /proc/self/cgroup; only tests set it.
	cgroupFile string
	// metricsMu guards the metrics file's path and its last good write.
	metricsMu      sync.Mutex
	metricsPath    string
	metricsWritten time.Time
	// handled receives once per connection after its reply is counted;
	// only tests set it.
	handled chan struct{}
	stats   counters

	mu           sync.Mutex            // reaper pass and admission; guards state below
	deniedSince  map[procKey]time.Time // by process, so a reused pid starts afresh
	startedAt    time.Time             // first reaper pass with the host's name known
	everComplete bool
	lateHost     string // see SetHost
	lostAt       time.Time
	journalled   map[journalKey]string // observe-mode logins: their first outcome
	answered     map[journalKey]string // logins outside observe mode: their last answer
	mismatchAt   time.Time             // last mode mismatch log line
	pending      map[journalKey]bool   // logins whose decision is still settling
	// exporters are this host's exporters: since when each is absent,
	// zero while connected; expired notes listed ones whose grace ran
	// out, to log that once.
	exporters  map[string]time.Time
	expired    map[string]bool
	exportersW *statefile.Writer

	settling sync.WaitGroup // decisions settled after the reply
	probes   probeMemo      // recent probe results, for root's status

	notWrittenAt atomic.Int64 // last "not written" warning, unix nanoseconds
}

// procKey names a recorded login's process.
type procKey struct {
	pid   int
	start uint64
}

func keyOf(s sessions.Session) procKey { return procKey{s.PID, s.Start} }

// journalKey names one login: the same connection offering the same
// key again is one observation.
type journalKey struct {
	pid         int
	start       uint64
	fingerprint string
}

// mismatchEvery bounds how often a mode mismatch is logged.
const mismatchEvery = time.Minute

// warnNotWritten says, once a minute at most, that logins are refused
// because their records do not reach the session table.
func (d *Daemon) warnNotWritten(req Request, cause error) {
	now := time.Now().UnixNano()
	last := d.notWrittenAt.Load()
	if now-last < int64(mismatchEvery) || !d.notWrittenAt.CompareAndSwap(last, now) {
		return
	}
	d.log().Warn("login refused: session record not written; logins are refused while the session table cannot be written in time (once a minute at most)",
		"names", req.Names, "pid", req.PID, "cause", cause)
}

// notRecorded is the verdict for an enforce-mode login whose record did
// not reach the session table: cause is the write's error or
// statefile.ErrNotYet.
func notRecorded(cause error) verdict {
	why := "session record not written: " + cause.Error()
	if errors.Is(cause, statefile.ErrNotYet) {
		why = fmt.Sprintf("session record not written within %v of the login (slow disk?)", admitWait)
	}
	return verdict{rule.Decision{Reason: why}, reasonNotRecorded}
}

// journaling reports whether entries go anywhere.
func (d *Daemon) journaling() bool { return d.Journal != nil || d.appendFn != nil }

// appendEntry must not be called with d.mu held: the journal does file
// I/O that may stall.
func (d *Daemon) appendEntry(e observe.Entry) {
	if d.appendFn != nil {
		d.appendFn(e)
		return
	}
	if d.Journal != nil {
		d.Journal.Append(e)
	}
}

func modeName(observing bool) string {
	if observing {
		return "observe"
	}
	return "enforce"
}

func (d *Daemon) soonWait() time.Duration {
	if d.soon > 0 {
		return d.soon
	}
	return soonWait
}

func (d *Daemon) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

// SetHost gives the host's name once it is known, when Cfg.Host was
// ""; the follower and LoadExporters must not start before.
func (d *Daemon) SetHost(host string) {
	d.mu.Lock()
	d.lateHost = host
	// The follower starts dialing now: restored records wait for its
	// first picture from here, not from the daemon's start.
	if d.startedAt.IsZero() {
		d.startedAt = d.now()
	}
	d.mu.Unlock()
}

// host is Cfg.Host, or the name SetHost gave. d.mu must be held.
func (d *Daemon) host() string {
	if d.lateHost != "" {
		return d.lateHost
	}
	return d.Cfg.Host
}

func (d *Daemon) log() *slog.Logger {
	if d.Log != nil {
		return d.Log
	}
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// ruleCfg is the rule's input at now. d.mu must be held.
func (d *Daemon) ruleCfg(now time.Time) rule.Config {
	absent := map[string]bool{}
	for e := range d.absentLeft(now) {
		absent[e] = true
	}
	return rule.Config{
		Host:          d.host(),
		Exporters:     d.Cfg.Exporters,
		HonourAllowed: d.Cfg.HonourAllowed,
		Absent:        absent,
	}
}

// Serve answers one request per connection until ctx ends, then closes
// l and returns nil. Any other Accept failure is returned.
func (d *Daemon) Serve(ctx context.Context, l net.Listener) error {
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
			_ = l.Close()
		case <-stop:
		}
	}()
	var wg sync.WaitGroup
	defer wg.Wait()
	var delay time.Duration
	for {
		c, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			if delay == 0 {
				delay = 5 * time.Millisecond
			} else if delay *= 2; delay > time.Second {
				delay = time.Second
			}
			d.log().Warn("accept failed, retrying", "err", err, "delay", delay)
			select {
			case <-time.After(delay):
			case <-ctx.Done():
				return nil
			}
			continue
		}
		delay = 0
		wg.Add(1)
		go func() {
			defer wg.Done()
			d.handle(ctx, c)
		}()
	}
}

func (d *Daemon) handle(ctx context.Context, c net.Conn) {
	defer c.Close()
	arrival := time.Now()
	_ = c.SetReadDeadline(arrival.Add(readDeadline))
	rep, settle, req := d.answer(ctx, c, arrival)
	if r, ok := rep.(Reply); ok {
		r.Version = ProtocolVersion
		rep = r
	}
	_ = c.SetWriteDeadline(time.Now().Add(readDeadline))
	b, _ := json.Marshal(rep)
	_, err := c.Write(append(b, '\n'))
	if r, ok := rep.(Reply); ok {
		if err == nil && d.repeated(req, r) {
			d.log().Debug("check answered again", "names", req.Names, "pid", req.PID)
		} else {
			d.logAnswer(req, r, err)
			d.countReply(req, r, err == nil)
		}
	}
	if d.handled != nil {
		d.handled <- struct{}{}
	}
	if settle != nil {
		_ = c.Close()
		settle(err == nil)
	}
}

// repeated reports whether a delivered reply admits a login whose last
// answer was the same. sshd asks again once the client has proven the
// key, and a login is logged and counted once. A refusal is an attempt
// of its own each time, and an answer that differs from the last one
// stands on its own. Observe mode keeps its own first outcome (see
// journalled).
func (d *Daemon) repeated(req *Request, r Reply) bool {
	if req == nil || r.count != countLogin || r.code == reasonProcess ||
		(req.Observe && d.Cfg.Observe()) {
		return false
	}
	answer := "denied " + r.code
	if r.Allow {
		answer = "allowed " + r.code
	}
	k := journalKey{req.PID, req.Start, req.Fingerprint}
	d.mu.Lock()
	defer d.mu.Unlock()
	if r.Allow && d.answered[k] == answer {
		return true
	}
	if d.answered == nil {
		d.answered = map[journalKey]string{}
	}
	d.answered[k] = answer
	return false
}

// logAnswer logs a reply once its delivery is known. A login is
// answered when sshd first asks about the key, before the signature is
// proven, so an allowed answer is not a completed login.
func (d *Daemon) logAnswer(req *Request, r Reply, err error) {
	var names []string
	pid := 0
	if req != nil {
		names, pid = req.Names, req.PID
	}
	answer := "denied"
	switch {
	case r.Pending:
		answer = "pending"
	case r.Allow:
		answer = "allowed"
	}
	if err != nil {
		d.log().Warn("check reply not delivered", "answer", answer, "names", names,
			"reason", r.Reason, "pid", pid, "err", err)
		return
	}
	d.log().Info("check answered: "+answer, "names", names, "reason", r.Reason, "pid", pid)
}

// readRequest reads the request line, bounded by maxRequest and the
// read deadline. A refusal reads it too before replying: a reply
// closed before the client's write lands makes that write fail, and
// the client may never read the reply.
func readRequest(c net.Conn) ([]byte, error) {
	return bufio.NewReader(io.LimitReader(c, maxRequest+1)).ReadBytes('\n')
}

// NotCheck is the reason for a caller that is not the check sshd
// started for the process the request names. Root's own requests get
// it too when the daemon cannot read the caller's process.
const NotCheck = "caller is not the check started by the named process"

// refuseCaller denies and logs one warning; nothing is recorded.
func (d *Daemon) refuseCaller(p Peer, known bool) Reply {
	if known {
		d.log().Warn("socket caller refused", "peer_pid", p.PID, "peer_uid", p.UID)
	} else {
		d.log().Warn("socket caller refused: peer unknown")
	}
	return d.refused()
}

func (d *Daemon) refused() Reply {
	return Reply{Reason: NotCheck, Mode: modeName(d.Cfg.Observe()), code: reasonCaller, count: countRefused}
}

// probeParent reports whether parent, the parent of a caller whose
// request says it is a probe, is setup or check-setup: a root process
// other than the daemon with the daemon's own process name, the same
// process before and after the read. Only status files are read: the
// daemon holds no CAP_SYS_PTRACE, which /proc/PID/exe of a root process
// would need. Any root process so named passes; root is trusted, and
// the probe gets the same refusal either way, only logged at info.
func (d *Daemon) probeParent(parent int) bool {
	if parent <= 1 || parent == os.Getpid() {
		return false
	}
	named := d.RootNamedSelf
	if named == nil {
		named = func(pid int) bool { return rootNamedSelf("/proc", pid) }
	}
	s1, ok1 := d.Procs.Start(parent)
	if uid, ok := d.Procs.UID(parent); !ok1 || !ok || uid != 0 || !named(parent) {
		return false
	}
	s2, ok2 := d.Procs.Start(parent)
	return ok2 && s1 == s2
}

// rootNamedSelf reports whether pid's real and effective uid are 0 and
// its Name is this process's, from the status files under procRoot.
func rootNamedSelf(procRoot string, pid int) bool {
	self, ok := procStatus(filepath.Join(procRoot, "self", "status"))
	if !ok || self.name == "" {
		return false
	}
	other, ok := procStatus(filepath.Join(procRoot, strconv.Itoa(pid), "status"))
	return ok && other.name == self.name && other.uid == "0" && other.euid == "0"
}

type statusFields struct{ name, uid, euid string }

func procStatus(path string) (statusFields, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return statusFields{}, false
	}
	var f statusFields
	seenUID := false
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "Name:"); ok {
			f.name = strings.TrimSpace(v)
		}
		if v, ok := strings.CutPrefix(line, "Uid:"); ok {
			if u := strings.Fields(v); len(u) >= 2 {
				f.uid, f.euid, seenUID = u[0], u[1], true
			}
		}
	}
	return f, seenUID
}

// answer returns a Reply, or a Status for a root caller's status
// request, what to run once the reply is sent, if anything, and the
// request when one was read.
func (d *Daemon) answer(ctx context.Context, c net.Conn, arrival time.Time) (any, func(delivered bool), *Request) {
	peerOf := d.PeerOf
	if peerOf == nil {
		peerOf = PeerOf
	}
	peer, known := peerOf(c)
	if !known || (peer.UID != 0 && peer.GID != d.SocketGID) {
		line, _ := readRequest(c)
		if !known {
			d.noteRefusedProbe(line, "the connection carries no peer credentials (is the caller in another pid namespace?)")
		} else {
			d.noteRefusedProbe(line, fmt.Sprintf("the caller's primary group (gid %d) is not the socket group (gid %d)", peer.GID, d.SocketGID))
		}
		return d.refuseCaller(peer, known), nil, nil
	}
	// Read before the request so a pid reused by another process while
	// the request is in flight is noticed.
	s1, alive := d.Procs.Start(peer.PID)
	if !alive {
		line, _ := readRequest(c)
		d.noteRefusedProbe(line, fmt.Sprintf("the caller's process (pid %d) could not be read in /proc", peer.PID))
		return d.refuseCaller(peer, true), nil, nil
	}
	line, err := readRequest(c)
	if len(line) > maxRequest {
		return d.deny(reasonBadRequest, "request too long"), nil, nil
	}
	if err != nil && len(line) == 0 {
		return d.deny(reasonBadRequest, "no request"), nil, nil
	}
	var req Request
	if err := json.Unmarshal(line, &req); err != nil {
		return d.deny(reasonBadRequest, "malformed request"), nil, nil
	}
	if !Compatible(req.Version, ProtocolVersion) {
		d.log().Warn("request of another protocol version refused: restart the daemon",
			"request_version", req.Version, "daemon_version", ProtocolVersion)
		return d.deny(reasonVersion, fmt.Sprintf(
			"request speaks protocol version %d, the daemon %d: restart the daemon",
			req.Version, ProtocolVersion)), nil, &req
	}
	if req.Op != "" {
		return d.otherOp(peer, req), nil, &req
	}
	// The named process's start time is read before and after it is
	// confirmed as the peer's parent: equal reads mean the parent seen
	// is the process whose start time is recorded.
	named1, named1ok := d.Procs.Start(req.PID)
	if pp, ok := d.Procs.Parent(peer.PID); !ok || pp != req.PID {
		d.probeParentRead(req, peer, pp, ok)
		if ok && req.Probe && d.probeParent(pp) {
			d.log().Info("socket probe from setup or check-setup refused as expected",
				"peer_pid", peer.PID, "peer_uid", peer.UID, "parent_pid", pp)
			r := d.refused()
			r.count = countNone // the daemon confirmed it is setup's probe
			return r, nil, &req
		}
		return d.refuseCaller(peer, true), nil, &req
	}
	if uid, ok := d.Procs.UID(req.PID); !ok || uid != d.CallerUID {
		return d.refuseCaller(peer, true), nil, &req
	}
	if s2, ok := d.Procs.Start(peer.PID); !ok || s2 != s1 {
		return d.refuseCaller(peer, true), nil, &req
	}
	if req.PID <= 1 {
		return d.deny(reasonBadRequest, "invalid pid"), nil, &req
	}
	// The check may be unable to read its parent's start time (/proc
	// mounted with hidepid); zero means not supplied.
	named2, ok := d.Procs.Start(req.PID)
	if !ok || !named1ok || named1 != named2 || (req.Start != 0 && req.Start != named2) {
		// sshd's own check, so a login refused, not a stray request.
		r := d.deny(reasonProcess, "process is not the one named")
		r.count = countLogin
		return r, nil, &req
	}
	req.Start = named2

	rep, settle := d.admit(ctx, req, arrival)
	return rep, settle, &req
}

// admit decides a request that arrived at arrival and passed the
// caller rules. A denial an acquire in flight could change waits up to
// soonWait from arrival for the picture to change. An observe-mode check prints the previous rule whatever
// the reply says, so for it the reply goes out at once and the wait,
// the record and the journal entry follow in the returned function.
func (d *Daemon) admit(ctx context.Context, req Request, arrival time.Time) (Reply, func(delivered bool)) {
	deadline := arrival.Add(d.soonWait())
	had := d.Table.Holds(req.PID, req.Start)
	dec, ver := d.decideAndRecord(req)
	inline := func() (Reply, func(bool)) {
		got, _ := d.await(ctx, req, dec, ver, deadline)
		if got.Allow && !d.Cfg.Observe() {
			left := time.Until(arrival.Add(admitWait))
			if err := d.Table.Recorded(req.PID, req.Start, left); err != nil {
				d.warnNotWritten(req, err)
				if !had {
					d.Table.RemoveIf(req.PID, req.Start)
				}
				got = notRecorded(err)
			}
		}
		return d.finish(req, got, journalOutcome), nil
	}
	if !req.Observe || !d.Cfg.Observe() {
		return inline()
	}
	k := journalKey{req.PID, req.Start, req.Fingerprint}
	limit := d.maxPending
	if limit <= 0 {
		limit = maxSettling
	}
	d.mu.Lock()
	// The journal holds one outcome per login, and the metrics count
	// it once, under that outcome: a later call counts nowhere.
	counted := d.journalled[k] == ""
	countAs := func(r Reply) Reply {
		if !counted {
			r.count = countNone
		}
		return r
	}
	if d.pending[k] {
		// sshd's next call for a login whose first call is settling:
		// decided now, without a wait, as the first call's settled
		// outcome is the one journalled and counted.
		d.mu.Unlock()
		if !dec.Allow {
			dec.Reason += whileSettling
		}
		r := d.finish(req, dec, journalNone)
		r.count = countPending
		return r, nil
	}
	if dec.Allow || !dec.Soon {
		d.mu.Unlock()
		r, _ := inline()
		return countAs(r), nil
	}
	if len(d.pending) >= limit {
		// Waiting inline would outlast the check's bound: it would log
		// the observation as lost while the journal has it.
		d.mu.Unlock()
		dec.Reason += overBound
		return countAs(d.finish(req, dec, journalOutcome)), nil
	}
	if d.pending == nil {
		d.pending = map[journalKey]bool{}
	}
	d.pending[k] = true
	// A login journalled before (an earlier call admitted) keeps that
	// entry; only a new one is written as unsettled and then settled.
	fresh := d.journalling(req) && d.journalled[k] == ""
	d.settling.Add(1)
	d.mu.Unlock()
	pending := Reply{Reason: "decision pending: waiting for a place change",
		Mode: modeName(true), Pending: true, code: reasonAwaiting,
		count: countNone} // counted once it settles
	return pending, func(delivered bool) {
		defer d.settling.Done()
		how := journalOutcome
		if fresh {
			// Written before the wait, so that a crash during it leaves
			// a trace; the outcome settles it.
			d.appendEntry(observe.Entry{
				Time: d.now(), Event: "login", Would: "unsettled", Login: req.Login,
				Names: req.Names, KeyID: req.KeyID, Fingerprint: req.Fingerprint,
				PID: req.PID, Start: req.Start, Reason: awaitingChange,
			})
			how = journalSettles
		}
		got, stopped := d.await(ctx, req, dec, ver, deadline)
		if stopped {
			got.Reason += stoppedEarly
		}
		r := d.finish(req, got, how)
		d.mu.Lock()
		refused := d.journalled[k] == "deny"
		d.mu.Unlock()
		if refused {
			// sshd's next call may have been admitted meanwhile; in
			// enforce mode the refused first call ends the attempt.
			d.Table.DropLogin(req.PID, req.Start, req.Fingerprint)
		}
		// As inline: an observation whose answer the check missed is
		// not counted.
		d.countReply(&req, countAs(r), delivered)
		would := "would deny"
		if r.Allow {
			would = "would allow"
		}
		d.log().Info("observation settled: "+would, "names", req.Names,
			"reason", r.Reason, "pid", req.PID)
		d.mu.Lock()
		delete(d.pending, k)
		d.mu.Unlock()
	}
}

// await waits until deadline, or until ctx ends, while dec is a denial
// an acquire in flight could change, and returns the last decision;
// stopped says ctx ended the wait.
func (d *Daemon) await(ctx context.Context, req Request, dec verdict, ver uint64, deadline time.Time) (_ verdict, stopped bool) {
	for !dec.Allow && dec.Soon {
		wctx, cancel := context.WithDeadline(ctx, deadline)
		_, err := d.Store.Wait(wctx, ver)
		cancel()
		if err != nil {
			return dec, ctx.Err() != nil
		}
		dec, ver = d.decideAndRecord(req)
	}
	return dec, false
}

// journalAs says what finish writes to the journal.
type journalAs int

const (
	journalOutcome journalAs = iota // the login's first outcome
	journalSettles                  // the outcome of an unsettled entry
	journalNone                     // nothing: another call's outcome stands
)

// journalling reports whether req's outcome goes to the journal.
func (d *Daemon) journalling(req Request) bool {
	return d.Cfg.Observe() && req.Observe && d.journaling()
}

// finish journals the outcome in observe mode, notes a mode mismatch
// and builds the reply.
func (d *Daemon) finish(req Request, dec verdict, how journalAs) Reply {
	var entry *observe.Entry
	d.mu.Lock()
	// The first outcome is kept without a journal too: later calls for
	// the login are decided and counted the same either way.
	if how != journalNone && d.Cfg.Observe() && req.Observe {
		k := journalKey{req.PID, req.Start, req.Fingerprint}
		if d.journalled == nil {
			d.journalled = map[journalKey]string{}
		}
		would := "deny"
		if dec.Allow {
			would = "admit"
		}
		// In enforce mode sshd's first call for a key (the query)
		// decides: a refusal ends the attempt with that key, so a later
		// call never happens. The first settled outcome stands.
		if d.journalled[k] == "" {
			d.journalled[k] = would
			if d.journaling() {
				entry = &observe.Entry{
					Time: d.now(), Event: "login", Would: would, Login: req.Login,
					Names: req.Names, Person: dec.Matched, KeyID: req.KeyID,
					Fingerprint: req.Fingerprint, PID: req.PID,
					Start: req.Start, Reason: dec.Reason, Places: dec.Places,
					Settles: how == journalSettles,
				}
			}
		}
	}
	if req.Observe != d.Cfg.Observe() {
		if now := d.now(); d.mismatchAt.IsZero() || now.Sub(d.mismatchAt) >= mismatchEvery {
			d.mismatchAt = now
			d.log().Warn(fmt.Sprintf("mode mismatch: check runs in %s, daemon in %s; restart the daemon",
				modeName(req.Observe), modeName(d.Cfg.Observe())))
		}
	}
	d.mu.Unlock()
	if entry != nil {
		d.appendEntry(*entry)
	}
	return Reply{Allow: dec.Allow, Reason: dec.Reason, Mode: modeName(d.Cfg.Observe()), code: dec.code, count: countLogin}
}

// decideAndRecord decides on a fresh snapshot and, on allow, records
// the session, all under d.mu. The reaper holds the same lock for a
// whole pass, so its snapshot is never older than a session it sees.
func (d *Daemon) decideAndRecord(req Request) (verdict, uint64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	snap, ver := d.Store.Snapshot()
	now := d.now()
	// The reaper may not have seen this picture; without this a session
	// admitted on it would meet the start bound instead of the grace.
	if snap.Complete {
		d.everComplete = true
	}
	d.noteExporters(snap, now)
	var dec verdict
	switch {
	case req.Observe && d.Cfg.Observe() && d.journalled[journalKey{req.PID, req.Start, req.Fingerprint}] == "deny":
		// In enforce mode the refused first call ended the attempt with
		// this key: no later call, and no session, follows.
		dec = verdict{rule.Decision{Reason: firstRefused}, reasonEarlierRefuse}
	case req.Observe && req.CheckDeny != "":
		dec = verdict{rule.Decision{Reason: req.CheckDeny}, reasonCheckRefused}
	case !named(req.Names):
		dec = verdict{rule.Decision{Reason: "no name given"}, reasonNoName}
	case d.host() == "":
		dec = verdict{rule.Decision{Reason: HostPending}, reasonHostUnknown}
	default:
		dec = ruleVerdict(rule.Decide(req.Names, snap, d.ruleCfg(now)), snap.Complete)
	}
	if dec.Allow {
		d.Table.Add(sessions.Session{
			Names:       req.Names,
			PID:         req.PID,
			Start:       req.Start,
			Fingerprint: req.Fingerprint,
			Login:       req.Login,
			Person:      dec.Matched,
			KeyID:       req.KeyID,
			Since:       now,
		})
	}
	return dec, ver
}

// deny answers a request that never reached the rule; code is its
// reason label.
func (d *Daemon) deny(code, reason string) Reply {
	return Reply{Reason: reason, Mode: modeName(d.Cfg.Observe()), code: code, count: countRefused}
}

func named(names []string) bool {
	for _, n := range names {
		if n != "" {
			return true
		}
	}
	return false
}

// Run ends sessions that no longer qualify, at start, on every store
// change and on a ticker so grace periods expire. It returns nil when
// ctx ends.
func (d *Daemon) Run(ctx context.Context) error {
	tick := d.tick
	if tick <= 0 {
		tick = defaultTick
	}
	t := time.NewTicker(tick)
	defer t.Stop()
	_, last := d.Store.Snapshot()
	changed := make(chan struct{}, 1)
	go func() {
		for {
			v, err := d.Store.Wait(ctx, last)
			if err != nil {
				return
			}
			last = v
			select {
			case changed <- struct{}{}:
			default:
			}
		}
	}()
	for {
		d.reap(ctx)
		select {
		case <-ctx.Done():
			return nil
		case <-changed:
		case <-t.C:
		}
	}
}

// reapOnce is one evaluation pass of the reaper.
func (d *Daemon) reapOnce() { d.reap(context.Background()) }

func (d *Daemon) reap(ctx context.Context) {
	entries, r, todo := d.reapLocked()
	for _, e := range entries {
		d.appendEntry(e)
	}
	// loginctl may take seconds; admissions must not wait for it.
	r.Send(ctx, todo)
}

// reaper is the session reaper for this daemon's settings.
func (d *Daemon) reaper() sessions.Reaper {
	r := sessions.Reaper{Table: d.Table, Procs: d.Procs, Now: d.now, Log: d.log()}
	if d.Cfg.EndSessionScope && d.Scopes != nil {
		r.Scopes = d.Scopes
	}
	return r
}

// reapLocked runs the pass under d.mu and returns the journal entries
// and scope signals to send once the lock is released.
func (d *Daemon) reapLocked() (entries []observe.Entry, r sessions.Reaper, todo sessions.ScopeSignals) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.deniedSince == nil {
		d.deniedSince = map[procKey]time.Time{}
	}
	snap, _ := d.Store.Snapshot()
	now := d.now()
	if d.startedAt.IsZero() && d.host() != "" {
		d.startedAt = now
	}
	switch {
	case snap.Complete:
		d.everComplete = true
		d.lostAt = time.Time{}
	case d.everComplete && d.lostAt.IsZero():
		d.lostAt = now
	}
	d.noteExporters(snap, now)
	cfg := d.ruleCfg(now)
	keep := func(s sessions.Session) bool {
		if !snap.Complete {
			// Before any complete picture only restored records
			// exist; they wait a bounded time for the first one.
			return d.lossRemaining(now) > 0
		}
		if rule.Decide(s.Names, snap, cfg).Allow {
			delete(d.deniedSince, keyOf(s))
			return true
		}
		return d.releaseRemaining(keyOf(s), now, true) > 0
	}
	observing := d.Cfg.Observe()
	r = d.reaper()
	ended, todo := r.Pass(keep, observing)
	for _, s := range ended {
		d.stats.end(endReason(snap.Complete))
		if !observing {
			d.log().Info("session ended", "names", s.Names, "pid", s.PID, "scope", s.ScopeID)
			continue
		}
		reason := rule.Decide(s.Names, snap, cfg).Reason
		d.log().Info("would end session", "names", s.Names, "pid", s.PID,
			"scope", s.ScopeID, "reason", reason)
		if d.journaling() {
			entries = append(entries, observe.Entry{
				Time: now, Event: "end", Would: "end", Login: s.Login,
				Names: s.Names, Person: s.Person, KeyID: s.KeyID,
				Fingerprint: s.Fingerprint, PID: s.PID, Start: s.Start,
				Reason: reason,
			})
		}
	}
	live := map[procKey]bool{}
	for _, s := range append(d.Table.List(), d.Table.Left()...) {
		live[keyOf(s)] = true
	}
	for k := range d.deniedSince {
		if !live[k] {
			delete(d.deniedSince, k)
		}
	}
	// A login whose process is gone can never repeat.
	for k := range d.journalled {
		if start, ok := d.Procs.Start(k.pid); !ok || start != k.start {
			delete(d.journalled, k)
		}
	}
	for k := range d.answered {
		if start, ok := d.Procs.Start(k.pid); !ok || start != k.start {
			delete(d.answered, k)
		}
	}
	return entries, r, todo
}

// lossRemaining is how long a session survives without a complete
// picture. d.mu must be held.
func (d *Daemon) lossRemaining(now time.Time) time.Duration {
	g := d.Cfg.CoordinatorGrace.Duration
	from := d.lostAt
	if !d.everComplete {
		g += startAllowance
		from = d.startedAt
	}
	// Zero: no reaper pass has noted the start of the wait, or the
	// host's name is pending and no follower can bring a picture yet.
	if from.IsZero() {
		from = now
	}
	return g - now.Sub(from)
}

// releaseRemaining is how long a session the rule denies survives,
// starting the clock at the first denial. d.mu must be held; only the
// reaper records the start, readers pass record false.
func (d *Daemon) releaseRemaining(k procKey, now time.Time, record bool) time.Duration {
	since, ok := d.deniedSince[k]
	if !ok {
		since = now
		if record {
			d.deniedSince[k] = since
		}
	}
	return d.Cfg.ReleaseGrace.Duration - now.Sub(since)
}
