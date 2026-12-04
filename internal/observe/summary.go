// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package observe

import (
	"slices"
	"sort"
	"strings"
	"time"
)

// FollowWithin is how soon after a refusal an admitted attempt of the
// same user counts as following it, the bound included.
const FollowWithin = 10 * time.Minute

// Summary is what the journal says enforce mode would have done.
type Summary struct {
	From, To   time.Time // first and last entry counted; zero if none
	Logins     int       // login entries
	WouldAdmit int
	WouldDeny  []Count // by user and reason, most first
	WouldEnd   []Count
	// Users are the login attempts per user, by name.
	Users []UserLogins
	// Unsettled counts logins journalled as unsettled whose outcome
	// the journal does not hold: the daemon stopped during the wait,
	// or the wait still runs. They are neither admitted nor refused.
	Unsettled int
	// Unrecognised counts entries whose Would is none of the above.
	Unrecognised int
}

// UserLogins are one user's login attempts. Of the refused ones,
// RefusedThenAdmitted were followed by an admitted attempt of the same
// user at most FollowWithin later (the same instant included), and
// RefusedTooRecent were not, but are younger than FollowWithin, so it
// cannot be told yet; the rest were not followed. The journal does not
// say why.
type UserLogins struct {
	User string
	// Indirect: the name of some of these attempts is not a principal
	// that matched a place in that attempt itself (see userOf).
	Indirect                              bool
	Admitted, Refused                     int
	RefusedThenAdmitted, RefusedTooRecent int
	FirstRefused, LastRefused             time.Time // zero without a refusal
}

// Count is how often one user met one reason; Indirect as in
// UserLogins.
type Count struct {
	User, Reason string
	Indirect     bool
	N            int
}

// user names the person of an entry; indirect when the name is not a
// principal that matched a place in that entry.
type user struct {
	name     string
	indirect bool
}

// certKey names one certificate: its key and its principals.
func certKey(e Entry) string {
	if e.Fingerprint == "" {
		return ""
	}
	return e.Fingerprint + "\x00" + strings.Join(e.Names, "\x00")
}

// people maps each certificate that matched a place in a journalled
// login to the principal that matched most often, ties going to the
// first in the certificate. Counting rather than taking the latest
// keeps the name from changing with the order of logins.
func people(es []Entry) map[string]string {
	seen := map[string]map[string]int{}
	names := map[string][]string{}
	for _, e := range es {
		k := certKey(e)
		if k == "" || e.Person == "" || e.Event != "login" {
			continue
		}
		if seen[k] == nil {
			seen[k] = map[string]int{}
			names[k] = e.Names
		}
		seen[k][e.Person]++
	}
	m := map[string]string{}
	for k, counts := range seen {
		best := ""
		for p, n := range counts {
			switch {
			case best == "" || n > counts[best]:
				best = p
			case n == counts[best] && firstOf(names[k], p, best) == p:
				best = p
			}
		}
		m[k] = best
	}
	return m
}

// firstOf returns whichever of a and b comes first in names; a name
// not in names comes last, ties by text.
func firstOf(names []string, a, b string) string {
	ia, ib := slices.Index(names, a), slices.Index(names, b)
	switch {
	case ia >= 0 && (ib < 0 || ia < ib):
		return a
	case ib >= 0 && (ia < 0 || ib < ia):
		return b
	case a < b:
		return a
	}
	return b
}

// userOf names the person of e: the principal that matched a holder or
// an allowed entry in e; else, marked indirect, the one the same
// certificate matched elsewhere in the journal (see people), the key
// id, the first principal or the account.
func userOf(e Entry, known map[string]string) user {
	switch {
	case e.Person != "":
		return user{e.Person, false}
	case known[certKey(e)] != "":
		return user{known[certKey(e)], true}
	case e.KeyID != "":
		return user{e.KeyID, true}
	case len(e.Names) > 0 && e.Names[0] != "":
		return user{e.Names[0], true}
	}
	return user{e.Login, true}
}

// Summarize is SummarizeAt with no time of report: no refusal is too
// recent to tell.
func Summarize(es []Entry, since time.Time) Summary {
	return SummarizeAt(es, since, time.Time{})
}

// line is one count line: a user and a reason.
type line struct{ user, reason string }

// tally is one count line under way: entries, and how many of them
// were named indirectly.
type tally struct{ n, indirect int }

func (t *tally) add(u user, d int) {
	t.n += d
	if u.indirect {
		t.indirect += d
	}
}

// SummarizeAt counts the entries at or after since, as of now; a zero
// since counts all.
func SummarizeAt(es []Entry, since, now time.Time) Summary {
	var s Summary
	known := people(es)
	deny := map[line]*tally{}
	ends := map[line]*tally{}
	type login struct {
		pid   int
		start uint64
		fp    string
	}
	// Unsettled logins in the window; and logins taken before it, as
	// unsettled or refused, whose outcome then belongs before the
	// window too.
	open, before := map[login]bool{}, map[login]bool{}
	type userLog struct {
		admitted []time.Time
		refused  []time.Time
		tally
	}
	users := map[string]*userLog{}
	userLogs := func(name string) *userLog {
		if users[name] == nil {
			users[name] = &userLog{}
		}
		return users[name]
	}
	count := func(m map[line]*tally, l line, u user, d int) {
		if m[l] == nil {
			m[l] = &tally{}
		}
		m[l].add(u, d)
	}
	for _, e := range es {
		key := login{e.PID, e.Start, e.Fingerprint}
		unsettled := e.Event == "login" && e.Would == "unsettled"
		if e.Time.Before(since) {
			if unsettled || (e.Event == "login" && e.Would == "deny") {
				before[key] = true
			}
			continue
		}
		if before[key] && e.Settles && !open[key] {
			delete(before, key)
			continue
		}
		if s.From.IsZero() || e.Time.Before(s.From) {
			s.From = e.Time
		}
		if e.Time.After(s.To) {
			s.To = e.Time
		}
		switch {
		case unsettled:
			open[key] = true
		case e.Settles && open[key]:
			delete(open, key)
			s.Logins-- // counted with its unsettled entry
		}
		if e.Event == "login" {
			s.Logins++
		}
		if unsettled {
			continue
		}
		u := userOf(e, known)
		l := line{u.name, e.Reason}
		switch e.Would {
		case "admit":
			s.WouldAdmit++
			if e.Event == "login" {
				ul := userLogs(u.name)
				ul.admitted = append(ul.admitted, e.Time)
				ul.add(u, 1)
			}
		case "deny":
			count(deny, l, u, 1)
			if e.Event == "login" {
				ul := userLogs(u.name)
				ul.refused = append(ul.refused, e.Time)
				ul.add(u, 1)
			}
		case "end":
			count(ends, l, u, 1)
		default:
			s.Unrecognised++
		}
	}
	for name, l := range users {
		ul := UserLogins{User: name, Indirect: l.indirect > 0, Admitted: len(l.admitted)}
		for _, t := range l.refused {
			ul.Refused++
			if ul.FirstRefused.IsZero() || t.Before(ul.FirstRefused) {
				ul.FirstRefused = t
			}
			if t.After(ul.LastRefused) {
				ul.LastRefused = t
			}
			switch {
			case followed(t, l.admitted):
				ul.RefusedThenAdmitted++
			case !now.IsZero() && now.Before(t.Add(FollowWithin)):
				ul.RefusedTooRecent++
			}
		}
		if ul.Admitted+ul.Refused > 0 {
			s.Users = append(s.Users, ul)
		}
	}
	sort.Slice(s.Users, func(i, j int) bool { return s.Users[i].User < s.Users[j].User })
	s.Unsettled = len(open)
	s.WouldDeny = ranked(deny)
	s.WouldEnd = ranked(ends)
	return s
}

// followed reports whether an admission lies at t or after it, at most
// FollowWithin later.
func followed(t time.Time, admitted []time.Time) bool {
	for _, a := range admitted {
		if !a.Before(t) && !a.After(t.Add(FollowWithin)) {
			return true
		}
	}
	return false
}

func ranked(m map[line]*tally) []Count {
	var out []Count
	for l, t := range m {
		if t.n <= 0 {
			continue
		}
		out = append(out, Count{User: l.user, Reason: l.reason, Indirect: t.indirect > 0, N: t.n})
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.N != b.N {
			return a.N > b.N
		}
		if a.User != b.User {
			return a.User < b.User
		}
		return a.Reason < b.Reason
	})
	return out
}
