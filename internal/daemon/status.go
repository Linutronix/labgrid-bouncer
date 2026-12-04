// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package daemon

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	pathpkg "path"
	"slices"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/Linutronix/labgrid-bouncer/internal/rule"
)

// Status is the daemon's answer to a status request.
type Status struct {
	Version   int             `json:"version,omitempty"` // the daemon's ProtocolVersion
	Mode      string          `json:"mode"`
	Host      string          `json:"host"`
	Complete  bool            `json:"complete"` // picture
	LostFor   string          `json:"lost_for,omitempty"`
	Exporters []string        `json:"exporters"`
	Known     []string        `json:"known"`  // exporters with resources in the picture
	Places    []StatusPlace   `json:"places"` // held, on this host: labgrid gives a free place no resources
	Sessions  []StatusSession `json:"sessions"`
	Unproxied []string        `json:"unproxied"` // resource keys
	Decision  *StatusDecision `json:"decision,omitempty"`
	// Absent are this host's exporters that were connected and are not
	// now; their places count while CountsFor is not "0s".
	Absent []StatusExporter `json:"absent,omitempty"`
	// ObservationsLost counts journal entries dropped because the
	// journal could not be written, since the first such drop.
	ObservationsLost      int       `json:"observations_lost,omitempty"`
	ObservationsLostSince time.Time `json:"observations_lost_since,omitzero"`
	// SessionTableNotWritten: the last write of the session table
	// failed (since SessionTableNotWrittenSince). In enforce mode logins
	// are refused meanwhile; in observe mode a daemon restarted now would
	// not know the sessions recorded since.
	SessionTableNotWritten      bool      `json:"session_table_not_written,omitempty"`
	SessionTableNotWrittenSince time.Time `json:"session_table_not_written_since,omitzero"`
	// SessionTableSlow is how long the last write of the session table
	// took, when it took at least a quarter of LoginWait; "" otherwise.
	// LoginWait is how long an enforce-mode login waits in all, for an
	// acquire in flight and for its record. LoginsNotRecorded counts the
	// logins refused since the start because their record was not
	// written within it.
	SessionTableSlow  string `json:"session_table_slow,omitempty"`
	LoginWait         string `json:"login_wait,omitempty"`
	LoginsNotRecorded uint64 `json:"logins_not_recorded,omitempty"`
	// Probe is the result of the probe whose nonce the request named.
	Probe *StatusProbe `json:"probe,omitempty"`
	// MetricsFile is the file the daemon writes its metrics to ("": it
	// writes none), MetricsWritten when a write last succeeded.
	MetricsFile    string    `json:"metrics_file,omitempty"`
	MetricsWritten time.Time `json:"metrics_written,omitzero"`
	// Unit is the systemd service the daemon runs in, from its cgroup;
	// "" when it runs in none.
	Unit string `json:"unit,omitempty"`
}

// StatusExporter is an exporter of this host that is not connected.
type StatusExporter struct {
	Name      string
	For       string // absent for
	CountsFor string // its places still count for, "0s" when over
	// Forgotten: discovered, so it is dropped once CountsFor runs out.
	Forgotten bool `json:",omitempty"`
}

// StatusPlace is a place on this host.
type StatusPlace struct {
	Name, Holder string
	Allowed      []string
}

// StatusSession is a recorded session.
type StatusSession struct {
	Names    []string
	Login    string
	PID      int
	Since    time.Time
	WouldEnd string // reason, empty when the rule keeps it
	// EndsIn is the time left before the daemon ends the session
	// (release grace, or coordinator grace when CoordinatorLost);
	// empty when nothing is pending.
	EndsIn          string
	CoordinatorLost bool // the end waits on the coordinator's return
	// ExporterAbsent names the exporters, not connected, through which
	// alone the session's places are on this host; EndsIn is then the
	// time left unless one of them returns.
	ExporterAbsent []string `json:",omitempty"`
	// LeftBehind: the login is gone and processes it left in its
	// session scope are what is recorded.
	LeftBehind bool `json:",omitempty"`
}

// StatusDecision is the rule's decision for the name asked about.
type StatusDecision struct {
	User   string
	Allow  bool
	Reason string
	Places []string
}

// otherOp answers a request that is not a check. Only a root peer
// learns anything, not even that the operation exists: everyone else
// gets the refusal any caller that is not the check gets.
func (d *Daemon) otherOp(peer Peer, req Request) any {
	if peer.UID != 0 {
		return d.refuseCaller(peer, true)
	}
	if req.Op == "metrics" {
		return MetricsReply{Metrics: string(d.MetricsText()), Version: ProtocolVersion}
	}
	if req.Op != "status" {
		return d.deny(reasonBadRequest, "unknown request")
	}
	st := d.status(req.User)
	st.Version = ProtocolVersion
	if req.Nonce != "" {
		st.Probe = d.probes.get(d.now(), req.Nonce)
	}
	return st
}

// status reads the picture and the table under d.mu, as admission and
// the reaper change them, so that one reply is one moment. It does no
// I/O while it holds the lock.
func (d *Daemon) status(user string) Status {
	// Before d.mu: the journal's lock is held across its file I/O.
	var lost int
	var lostSince time.Time
	if d.Journal != nil {
		lost, lostSince = d.Journal.Lost()
	}
	notWrittenSince, notWritten := d.Table.WriteFailing()
	metricsFile, metricsWritten := d.metricsState()
	unit := ownUnit(d.cgroupFile)
	took := d.Table.LastWriteTook()
	d.stats.mu.Lock()
	notRecorded := d.stats.checks[[2]string{"denied", reasonNotRecorded}]
	d.stats.mu.Unlock()
	d.mu.Lock()
	defer d.mu.Unlock()
	snap, _ := d.Store.Snapshot()
	now := d.now()
	cfg := d.ruleCfg(now)
	exporters := rule.Counted(snap, cfg)
	st := Status{
		Mode:      modeName(d.Cfg.Observe()),
		Host:      d.host(),
		Complete:  snap.Complete,
		Exporters: slices.Sorted(maps.Keys(exporters)),
		Places:    []StatusPlace{},
		Sessions:  []StatusSession{},
		Unproxied: []string{},
		Known:     []string{},

		ObservationsLost:      lost,
		ObservationsLostSince: lostSince,

		SessionTableNotWritten:      notWritten,
		SessionTableNotWrittenSince: notWrittenSince,
		LoginWait:                   admitWait.String(),
		LoginsNotRecorded:           notRecorded,

		MetricsFile:    metricsFile,
		MetricsWritten: metricsWritten,
		Unit:           unit,
	}
	if took >= slowWrite {
		st.SessionTableSlow = took.Round(time.Millisecond).String()
	}
	known := map[string]bool{}
	for _, r := range snap.Resources {
		if r.Exporter != "" {
			known[r.Exporter] = true
		}
	}
	st.Known = append(st.Known, slices.Sorted(maps.Keys(known))...)
	left := d.absentLeft(now)
	for _, e := range slices.Sorted(maps.Keys(d.exporters)) {
		if since := d.exporters[e]; !since.IsZero() {
			st.Absent = append(st.Absent, StatusExporter{Name: e,
				For: now.Sub(since).Round(time.Second).String(), CountsFor: remaining(left[e]),
				Forgotten: d.discovering()})
		}
	}
	if !snap.Complete && !d.lostAt.IsZero() {
		st.LostFor = now.Sub(d.lostAt).Round(time.Second).String()
	}
	for _, name := range slices.Sorted(maps.Keys(snap.Places)) {
		pl := snap.Places[name]
		if pl.Holder != "" && rule.OnHost(pl, exporters) {
			st.Places = append(st.Places, StatusPlace{Name: name, Holder: pl.Holder, Allowed: pl.Allowed})
		}
	}
	for _, key := range slices.Sorted(maps.Keys(snap.Resources)) {
		if r := snap.Resources[key]; exporters[r.Exporter] && !r.ProxyRequired {
			st.Unproxied = append(st.Unproxied, key)
		}
	}
	recorded := d.Table.List()
	for i, s := range append(recorded, d.Table.Left()...) {
		ss := StatusSession{Names: s.Names, Login: s.Login, PID: s.PID, Since: s.Since,
			LeftBehind: i >= len(recorded)}
		if !snap.Complete {
			ss.CoordinatorLost = true
			ss.EndsIn = remaining(d.lossRemaining(now))
		} else if dec := rule.Decide(s.Names, snap, cfg); !dec.Allow {
			ss.WouldEnd = dec.Reason
			ss.EndsIn = remaining(d.releaseRemaining(procKey{s.PID, s.Start}, now, false))
		} else if len(dec.Absent) > 0 {
			var most time.Duration
			for _, e := range dec.Absent {
				most = max(most, left[e])
			}
			ss.ExporterAbsent = dec.Absent
			ss.EndsIn = remaining(most + d.Cfg.ReleaseGrace.Duration)
		}
		st.Sessions = append(st.Sessions, ss)
	}
	slices.SortStableFunc(st.Sessions, func(a, b StatusSession) int { return a.PID - b.PID })
	if user != "" {
		dec := rule.Decide([]string{user}, snap, cfg)
		st.Decision = &StatusDecision{User: user, Allow: dec.Allow, Reason: dec.Reason, Places: dec.Places}
	}
	return st
}

func remaining(r time.Duration) string {
	return max(r, 0).Round(time.Second).String()
}

// maxStatus bounds a status reply.
const maxStatus = 16 << 20

// AskStatus dials the socket and returns the daemon's status. A reply
// that is not a Status (an older daemon, or a caller that is not root)
// is an error carrying the reason.
func AskStatus(socket, user string, timeout time.Duration) (Status, error) {
	return askStatus(socket, Request{Op: "status", User: user, Version: ProtocolVersion}, timeout)
}

func askStatus(socket string, req Request, timeout time.Duration) (Status, error) {
	var st Status
	err := askRoot(socket, req, timeout, &st)
	return st, err
}

// askRoot sends a request only root is answered and decodes the reply
// into out.
func askRoot(socket string, req Request, timeout time.Duration, out any) error {
	c, err := net.DialTimeout("unix", socket, timeout)
	if err != nil {
		return err
	}
	defer c.Close()
	return askOn(c, req, timeout, out)
}

// AskStatusLabel is AskStatus as root that also returns the SELinux
// label of the daemon's listening socket, against which connect(2) is
// checked.
func AskStatusLabel(socket string, timeout time.Duration) (Status, string, error) {
	var st Status
	c, err := net.DialTimeout("unix", socket, timeout)
	if err != nil {
		return st, "", err
	}
	defer c.Close()
	label, err := peerSec(c.(*net.UnixConn))
	if err != nil {
		return st, "", err
	}
	err = askOn(c, Request{Op: "status"}, timeout, &st)
	return st, label, err
}

const soPeerSec = 31 // SO_PEERSEC, not in package syscall

func peerSec(c *net.UnixConn) (string, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return "", err
	}
	buf := make([]byte, 256)
	n := uint32(len(buf))
	var serr syscall.Errno
	if err := raw.Control(func(fd uintptr) {
		_, _, serr = syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, syscall.SOL_SOCKET, soPeerSec,
			uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)), 0)
	}); err != nil {
		return "", err
	}
	if serr != 0 {
		return "", fmt.Errorf("SO_PEERSEC: %w", serr)
	}
	return string(bytes.TrimRight(buf[:n], "\x00")), nil
}

func askOn(c net.Conn, req Request, timeout time.Duration, out any) error {
	_ = c.SetDeadline(time.Now().Add(timeout))
	b, _ := json.Marshal(req)
	line, _, err := Exchange(c, b, maxStatus)
	if err != nil {
		return err
	}
	if len(line) > maxStatus {
		return errors.New("reply too long")
	}
	// A Reply always carries "allow"; an answer to root never does.
	var probe struct {
		Allow   *bool  `json:"allow"`
		Reason  string `json:"reason"`
		Version int    `json:"version"`
	}
	if err := json.Unmarshal(line, &probe); err != nil {
		return fmt.Errorf("bad reply: %w", err)
	}
	if !Compatible(ProtocolVersion, probe.Version) {
		return &VersionError{Client: ProtocolVersion, Daemon: probe.Version}
	}
	if probe.Allow != nil {
		return errors.New(probe.Reason)
	}
	if err := json.Unmarshal(line, out); err != nil {
		return fmt.Errorf("bad reply: %w", err)
	}
	return nil
}

// ownUnit is the systemd service in the cgroup file (the daemon's own,
// /proc/self/cgroup, when path is ""), "" when it names none.
func ownUnit(path string) string {
	if path == "" {
		path = "/proc/self/cgroup"
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.SplitN(line, ":", 3)
		if len(f) != 3 || (f[1] != "" && f[1] != "name=systemd") {
			continue
		}
		if u := pathpkg.Base(f[2]); strings.HasSuffix(u, ".service") {
			return u
		}
	}
	return ""
}
