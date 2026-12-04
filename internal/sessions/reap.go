// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package sessions

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"os/user"
	"strconv"
	"syscall"
	"time"
)

const (
	// scopeAfter is how old a record must be before its scope is read:
	// sshd's per-connection process enters the login's scope only
	// after authentication.
	scopeAfter = 2 * time.Second
	scopeStep  = 10 * time.Second // between signals to one scope
	scopeKills = 6                // KILLs before giving up
)

// endState is the progress of ending one session scope.
type endState struct {
	since    time.Time // the rule ended the login
	last     time.Time // last signal sent to the scope
	termSent bool
	kills    int
	stuck    bool // reported: the process outlived the give-up time
}

// Reap ends every recorded session for which keep returns false and
// drops records whose process is gone or was replaced. Descendants get
// SIGTERM deepest first, the recorded process last. Every pid's start
// time is compared with its snapshot immediately before that pid is
// signalled; a pid that changed identity is never signalled. A session
// whose recorded process could not be signalled stays recorded. With
// dry, sessions that would be ended are returned and dropped without
// any signal.
func Reap(t *Table, p Procs, keep func(Session) bool, dry bool, log *slog.Logger) (ended []Session) {
	ended, _ = Reaper{Table: t, Procs: p, Log: log}.Pass(keep, dry)
	return ended
}

// Reaper is Reap that also ends what a login left in its logind
// session scope.
type Reaper struct {
	Table  *Table
	Procs  Procs
	Scopes Scopes // nil: scopes are not looked at, as Reap
	Now    func() time.Time
	Log    *slog.Logger
}

// ScopeSignals are the signals a Pass decided to send to scopes.
type ScopeSignals []scopeSignal

type scopeSignal struct {
	s   Session
	sig string
	at  time.Time
}

func (r Reaper) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// Pass is one evaluation as Reap describes, plus, with Scopes set: a
// record at least 2 s old gets its scope; a record whose process is
// gone while its scope has processes moves to the left-behind list,
// whose entries keep judges like any session; the scope of an ended
// login is signalled only once its recorded process is gone. The
// returned signals are sent by Send; with dry there are none.
func (r Reaper) Pass(keep func(Session) bool, dry bool) (ended []Session, todo ScopeSignals) {
	log := discard(r.Log)
	t, p := r.Table, r.Procs
	now := r.now()
	for _, s := range t.List() {
		start, alive := p.Start(s.PID)
		if !alive && r.Scopes != nil && s.ScopeID == "" {
			s = r.resolveGone(s, log)
		}
		if !alive || start != s.Start {
			if r.Scopes != nil && s.ScopeID != "" && r.Scopes.Alive(s.Scope) {
				if t.leaveBehindIf(s.PID, s.Start) {
					log.Info("sessions: login gone, processes left in its session scope",
						"pid", s.PID, "scope", s.ScopeID, "names", s.Names)
				}
				continue
			}
			log.Info("sessions: dropping stale record", "pid", s.PID,
				"alive", alive)
			t.removeIf(s.PID, s.Start)
			continue
		}
		if r.Scopes != nil && s.ScopeID == "" && now.Sub(s.Since) >= scopeAfter {
			s = r.resolve(s, log)
		}
		if st, ok := t.endingOf(s.ScopeID); ok {
			// Ended, waiting for the process to go before the scope
			// is signalled; the record stays while it lives.
			if !st.stuck && now.Sub(st.since) >= scopeStep*(scopeKills+1) {
				log.Error("sessions: ended login's process does not exit; its scope is ended once it does",
					"pid", s.PID, "scope", s.ScopeID, "names", s.Names)
				t.markStuck(s.ScopeID)
			}
			continue
		}
		if keep(s) {
			continue
		}
		if r.Scopes != nil && s.ScopeID == "" && !dry {
			// Ending it now: a younger record's scope may already
			// exist, and once the process is gone it cannot be found.
			s = r.resolve(s, log)
		}
		if dry {
			ended = append(ended, s)
			t.removeIf(s.PID, s.Start)
			continue
		}
		out, termed := endTree(p, s, log)
		switch out {
		case treeEnded:
			ended = append(ended, s)
		case treeNotSignalled:
			continue
		}
		if r.Scopes != nil && s.ScopeID != "" {
			t.markEnding(s.ScopeID, now)
			continue
		}
		// No scope will catch what ignores TERM: the tree gets KILL
		// rounds of its own.
		t.addTreeEnding(s, termed, now)
		t.removeIf(s.PID, s.Start)
	}
	if !dry {
		r.killRounds(now, log)
	}
	if r.Scopes == nil {
		for _, s := range t.Left() {
			log.Info("sessions: dropping left-behind record, session scopes are off",
				"pid", s.PID, "scope", s.ScopeID)
			t.DropLeft(s.ScopeID)
		}
		return ended, nil
	}
	for _, s := range t.Left() {
		if !r.Scopes.Alive(s.Scope) {
			log.Info("sessions: session scope is empty, dropping record",
				"pid", s.PID, "scope", s.ScopeID)
			t.DropLeft(s.ScopeID)
			continue
		}
		if !r.ownsScope(s, log) {
			t.DropLeft(s.ScopeID)
			continue
		}
		st, ok := t.endingOf(s.ScopeID)
		if !ok {
			if keep(s) {
				continue
			}
			ended = append(ended, s)
			if dry {
				t.DropLeft(s.ScopeID)
				continue
			}
			st = t.markEnding(s.ScopeID, now)
		}
		switch {
		case dry:
		case !st.termSent:
			todo = append(todo, scopeSignal{s, "TERM", now})
		case now.Sub(st.last) < scopeStep:
		case st.kills >= scopeKills:
			log.Error("sessions: session scope still has processes after KILL, giving up",
				"pid", s.PID, "scope", s.ScopeID, "names", s.Names)
			t.DropLeft(s.ScopeID)
		default:
			todo = append(todo, scopeSignal{s, "KILL", now})
		}
	}
	return ended, todo
}

// resolve looks up the scope of s and returns s as now recorded. A
// scope the process shares with its parent, with this daemon or with
// another record is not the login's own and is refused.
func (r Reaper) resolve(s Session, log *slog.Logger) Session {
	path, id, ok := r.Scopes.Of(s.PID)
	if !ok {
		return s
	}
	if st, alive := r.Procs.Start(s.PID); !alive || st != s.Start {
		return s
	}
	refuse := func(whose string) Session {
		if r.Table.firstRefusal(s) {
			log.Warn("sessions: login shares its session scope with "+whose+", not using it",
				"pid", s.PID, "scope", id)
		}
		return s
	}
	if pp, ok := r.Procs.Parent(s.PID); ok {
		if _, pid, ok := r.Scopes.Of(pp); ok && pid == id {
			return refuse("its parent")
		}
	}
	if _, own, ok := r.Scopes.Of(os.Getpid()); ok && own == id {
		return refuse("the daemon")
	}
	// An inherited audit session id can name another login's scope;
	// logind's leader of the session cannot.
	if leader, ok := r.Scopes.Leader(id); !ok || leader != s.PID {
		if r.Table.firstRefusal(s) {
			log.Warn("sessions: session leader is not the login's process, not using its scope",
				"pid", s.PID, "leader", leader, "scope", id)
		}
		return s
	}
	r.Table.SetScope(s.PID, s.Start, path, id)
	cur, ok := r.Table.get(s.PID)
	if !ok || cur.Start != s.Start {
		return s
	}
	if cur.ScopeID != id {
		return refuse("another login")
	}
	log.Info("sessions: session scope found", "pid", s.PID, "scope", id, "path", path)
	return cur
}

// loginUID is the uid of the login's account; a login whose account is
// not known is not looked up by its leader.
var loginUID = func(login string) (int, bool) {
	if login == "" {
		return 0, false
	}
	u, err := user.Lookup(login)
	if err != nil {
		return 0, false
	}
	n, err := strconv.Atoi(u.Uid)
	return n, err == nil
}

// resolveGone finds the scope of a login that ended before its scope
// was read, so that what it left there is judged like any session.
func (r Reaper) resolveGone(s Session, log *slog.Logger) Session {
	uid, ok := loginUID(s.Login)
	if !ok {
		return s
	}
	path, id, ok := r.Scopes.ByLeader(s.PID, uid, s.Since)
	if !ok {
		return s
	}
	if _, own, ok := r.Scopes.Of(os.Getpid()); ok && own == id {
		return s
	}
	r.Table.SetScope(s.PID, s.Start, path, id)
	cur, ok := r.Table.get(s.PID)
	if !ok || cur.Start != s.Start || cur.ScopeID != id {
		return s
	}
	log.Info("sessions: session scope found by its leader after the login ended",
		"pid", s.PID, "scope", id, "path", path)
	return cur
}

// ownsScope reports whether logind's session s.ScopeID still belongs
// to the recorded login: its record names s.PID as leader. Session ids
// of the "c" form can be handed out again after logind restarts, so an
// old record could otherwise end a later login. A leader that has
// exited is fine (that is how leftovers arise) unless its pid is now
// alive with another start time inside this very scope.
func (r Reaper) ownsScope(s Session, log *slog.Logger) bool {
	leader, ok := r.Scopes.Leader(s.ScopeID)
	if ok && leader == s.PID {
		st, alive := r.Procs.Start(s.PID)
		if !alive || s.Start == 0 || st == s.Start {
			return true
		}
		if _, id, in := r.Scopes.Of(s.PID); !in || id != s.ScopeID {
			return true
		}
	}
	log.Warn("sessions: session no longer belongs to the recorded login, not ending it",
		"pid", s.PID, "scope", s.ScopeID, "leader", leader, "leader_known", ok)
	return false
}

// Send sends the signals of a Pass. Each scope is read again
// immediately before its signal; an empty or gone scope gets none and
// its record is dropped.
func (r Reaper) Send(ctx context.Context, todo ScopeSignals) {
	log := discard(r.Log)
	for _, k := range todo {
		s := k.s
		if !r.Scopes.Alive(s.Scope) {
			log.Info("sessions: session scope is empty, nothing sent",
				"pid", s.PID, "scope", s.ScopeID)
			r.Table.DropLeft(s.ScopeID)
			continue
		}
		if !r.ownsScope(s, log) {
			r.Table.DropLeft(s.ScopeID)
			continue
		}
		if k.sig == "KILL" {
			st, _ := r.Table.endingOf(s.ScopeID)
			log.Warn("sessions: session scope still has processes, sending KILL",
				"pid", s.PID, "scope", s.ScopeID, "attempt", st.kills+1)
		} else {
			log.Info("sessions: ending session scope", "pid", s.PID,
				"scope", s.ScopeID, "signal", k.sig, "names", s.Names)
		}
		if err := r.Scopes.Kill(ctx, s.ScopeID, k.sig); err != nil {
			if ctx.Err() != nil {
				log.Info("sessions: stopping, session scope not signalled",
					"scope", s.ScopeID, "signal", k.sig)
				return
			}
			log.Error("sessions: cannot signal session scope", "scope", s.ScopeID,
				"signal", k.sig, "err", err)
		}
		r.Table.noteSignal(s.ScopeID, k.sig, k.at)
	}
}

type treeOutcome int

const (
	treeEnded        treeOutcome = iota // root signalled or already gone
	treeReplaced                        // root pid changed identity
	treeNotSignalled                    // signalling the root failed
)

// killRounds sends KILL, every scopeStep and at most scopeKills times,
// to processes of ended trees that are still alive with the start time
// they had when they got TERM.
func (r Reaper) killRounds(now time.Time, log *slog.Logger) {
	t, p := r.Table, r.Procs
	for _, te := range t.treeEndings() {
		alive := te.alive(p)
		switch {
		case len(alive) == 0:
			t.dropTreeEnding(te.key)
		case now.Sub(te.last) < scopeStep:
		case te.kills >= scopeKills:
			log.Error("sessions: processes of an ended login still run after KILL, giving up",
				"pid", te.key.pid, "left", alive, "names", te.names)
			t.dropTreeEnding(te.key)
		default:
			log.Warn("sessions: processes of an ended login still run, sending KILL",
				"pid", te.key.pid, "left", alive, "attempt", te.kills+1)
			for _, pid := range alive {
				// Read again right before the signal: the pid may
				// have been reused since.
				if st, ok := p.Start(pid); !ok || st != te.members[pid] {
					continue
				}
				if err := p.Signal(pid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
					log.Warn("sessions: signal failed", "pid", pid, "err", err)
				}
			}
			t.noteTreeKill(te.key, now)
		}
	}
}

// endTree signals s's tree and reports what became of the recorded
// process, and which processes, with their start times, got TERM,
// deepest first.
func endTree(p Procs, s Session, log *slog.Logger) (treeOutcome, []procStart) {
	tree := p.Tree(s.PID)
	want := map[int]uint64{}
	for _, pid := range tree {
		if st, ok := p.Start(pid); ok {
			want[pid] = st
		}
	}
	if st, ok := want[s.PID]; ok && st != s.Start {
		return treeReplaced, nil
	}
	want[s.PID] = s.Start
	rootDone := false
	var termed []procStart
	for i := len(tree) - 1; i >= 0; i-- {
		pid := tree[i]
		if !safePID(pid) {
			continue
		}
		w, known := want[pid]
		if !known {
			continue
		}
		cur, alive := p.Start(pid)
		if !alive {
			rootDone = rootDone || pid == s.PID
			continue
		}
		if cur != w {
			log.Warn("sessions: pid changed identity, not signalling",
				"pid", pid)
			continue
		}
		err := p.Signal(pid, syscall.SIGTERM)
		if err != nil && !errors.Is(err, syscall.ESRCH) {
			if pid == s.PID {
				log.Error("sessions: cannot end session", "pid", pid,
					"names", s.Names, "err", err)
				return treeNotSignalled, nil
			}
			log.Warn("sessions: signal failed", "pid", pid, "err", err)
		} else {
			termed = append(termed, procStart{pid, w})
		}
		rootDone = rootDone || pid == s.PID
	}
	if !rootDone {
		return treeReplaced, termed
	}
	return treeEnded, termed
}

type procStart struct {
	pid   int
	start uint64
}
