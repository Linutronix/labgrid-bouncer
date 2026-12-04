// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package observe

import (
	"fmt"
	"reflect"
	"testing"
	"time"
)

var t0 = time.Date(2026, 11, 17, 10, 0, 0, 0, time.UTC)

func login(at time.Duration, would, who, reason string) Entry {
	return Entry{Time: t0.Add(at), Event: "login", Would: would,
		Login: "labgrid", Names: []string{who}, Reason: reason}
}

func end(at time.Duration, who, reason string) Entry {
	return Entry{Time: t0.Add(at), Event: "end", Would: "end",
		Login: "labgrid", Names: []string{who}, Reason: reason}
}

func TestSummarizeCounts(t *testing.T) {
	const none = "holds no place on rack-01"
	es := []Entry{
		login(0, "admit", "alice", "holds board-01"),
		login(time.Minute, "deny", "bob", none),
		login(2*time.Minute, "deny", "carol", none),
		login(3*time.Minute, "deny", "bob", none),
		login(4*time.Minute, "deny", "carol", none),
		login(5*time.Minute, "deny", "carol", none),
		login(6*time.Minute, "deny", "bob", "place held by someone else"),
		end(7*time.Minute, "bob", "place released"),
	}
	got := Summarize(es, time.Time{})
	want := Summary{
		From: t0, To: t0.Add(7 * time.Minute),
		Logins: 7, WouldAdmit: 1,
		WouldDeny: []Count{
			{"carol", none, true, 3},
			{"bob", none, true, 2},
			{"bob", "place held by someone else", true, 1},
		},
		WouldEnd: []Count{{"bob", "place released", true, 1}},
		Users: []UserLogins{
			{User: "alice", Indirect: true, Admitted: 1},
			{User: "bob", Indirect: true, Refused: 3, FirstRefused: t0.Add(time.Minute), LastRefused: t0.Add(6 * time.Minute)},
			{User: "carol", Indirect: true, Refused: 3, FirstRefused: t0.Add(2 * time.Minute), LastRefused: t0.Add(5 * time.Minute)},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
}

func TestSummarizeSince(t *testing.T) {
	es := []Entry{
		login(0, "deny", "bob", "r"),
		login(time.Hour, "deny", "bob", "r"),
		login(2*time.Hour, "admit", "alice", "r"),
	}
	got := Summarize(es, t0.Add(time.Hour))
	if got.Logins != 2 || got.WouldAdmit != 1 || len(got.WouldDeny) != 1 ||
		got.WouldDeny[0].N != 1 {
		t.Errorf("got %+v", got)
	}
	if !got.From.Equal(t0.Add(time.Hour)) || !got.To.Equal(t0.Add(2*time.Hour)) {
		t.Errorf("period %v to %v", got.From, got.To)
	}
	if s := Summarize(es, t0.Add(3*time.Hour)); s.Logins != 0 || !s.From.IsZero() {
		t.Errorf("nothing in range: %+v", s)
	}
}

func TestSummarizeNamelessUsesLogin(t *testing.T) {
	e := Entry{Time: t0, Event: "login", Would: "deny", Login: "labgrid",
		Reason: "unknown key"}
	got := Summarize([]Entry{e}, time.Time{})
	want := []Count{{"labgrid", "unknown key", true, 1}}
	if !reflect.DeepEqual(got.WouldDeny, want) {
		t.Errorf("got %+v", got.WouldDeny)
	}
}

func TestSummarizeUnrecognised(t *testing.T) {
	es := []Entry{
		login(0, "admit", "alice", "r"),
		login(time.Minute, "maybe", "bob", "r"),
		{Time: t0, Event: "login", Login: "labgrid"},
	}
	got := Summarize(es, time.Time{})
	if got.Unrecognised != 2 || got.WouldAdmit != 1 || got.Logins != 3 {
		t.Errorf("got %+v", got)
	}
}

func unsettledAt(at time.Duration, who string, pid int) Entry {
	return Entry{Time: t0.Add(at), Event: "login", Would: "unsettled", Login: "labgrid",
		Names: []string{who}, PID: pid, Start: 9, Fingerprint: "SHA256:" + who,
		Reason: "waiting for a place change"}
}

func settles(e Entry, at time.Duration, would, reason string) Entry {
	e.Time, e.Would, e.Reason, e.Settles = t0.Add(at), would, reason, true
	return e
}

// An unsettled entry and the entry that settles it are one attempt with
// the settled outcome; one never settled is counted apart, neither
// admitted nor refused.
func TestSummarizeUnsettled(t *testing.T) {
	a := unsettledAt(0, "alice", 7)
	b := unsettledAt(time.Second, "bob", 8)
	es := []Entry{a, b, settles(a, 2*time.Second, "admit", "holds board-01")}
	s := Summarize(es, time.Time{})
	if s.Logins != 2 || s.WouldAdmit != 1 || len(s.WouldDeny) != 0 ||
		s.Unsettled != 1 || s.Unrecognised != 0 {
		t.Fatalf("summary %+v", s)
	}
	want := []UserLogins{{User: "alice", Indirect: true, Admitted: 1}}
	if !reflect.DeepEqual(s.Users, want) {
		t.Errorf("users %+v", s.Users)
	}
	// The outcome of the same pid with another start time settles
	// nothing.
	other := settles(b, 3*time.Second, "deny", "r")
	other.Start = 10
	if s := Summarize(append(es, other), time.Time{}); s.Unsettled != 1 || s.Logins != 3 {
		t.Errorf("another process settled bob's entry: %+v", s)
	}
}

// A login taken before the window and settled within it was attempted
// before the window: it is not counted.
func TestSummarizeUnsettledBeforeWindow(t *testing.T) {
	a := unsettledAt(0, "alice", 7)
	es := []Entry{a, settles(a, 2*time.Second, "deny", "r")}
	s := Summarize(es, t0.Add(time.Second))
	if s.Logins != 0 || len(s.WouldDeny) != 0 || s.Unsettled != 0 || !s.From.IsZero() {
		t.Fatalf("summary %+v", s)
	}
	// Its unsettled entry rotated away: the outcome stands alone.
	s = Summarize(es[1:], time.Time{})
	if s.Logins != 1 || len(s.WouldDeny) != 1 || s.Unsettled != 0 {
		t.Fatalf("outcome alone: %+v", s)
	}
}

// A person is the principal that matched a place, also when the
// certificate names a role first. A refusal of the same certificate
// goes to that person, marked indirect, as does every name not matched
// in its own entry: the key id, then the first principal.
func TestSummarizeKeysByMatchedPrincipal(t *testing.T) {
	cert := func(at time.Duration, would, person, keyID string, names ...string) Entry {
		return Entry{Time: t0.Add(at), Event: "login", Would: would, Login: "labgrid",
			Names: names, Person: person, KeyID: keyID, Fingerprint: "SHA256:" + keyID,
			Reason: would}
	}
	es := []Entry{
		cert(0, "deny", "", "a1", "lab-users", "alice"),
		cert(time.Minute, "admit", "alice", "a1", "lab-users", "alice"),
		cert(2*time.Minute, "admit", "bob", "b1", "lab-users", "bob"),
		cert(3*time.Minute, "deny", "", "c1", "lab-users", "carol"),
		cert(4*time.Minute, "deny", "", "", "lab-users", "dave"),
	}
	got := Summarize(es, time.Time{})
	var names []string
	for _, u := range got.Users {
		names = append(names, fmt.Sprintf("%s/%t/%d/%d", u.User, u.Indirect, u.Admitted, u.Refused))
	}
	want := []string{"alice/true/1/1", "bob/false/1/0", "c1/true/0/1", "lab-users/true/0/1"}
	if !reflect.DeepEqual(names, want) {
		t.Fatalf("users %v, want %v", names, want)
	}
	var lines []string
	for _, c := range got.WouldDeny {
		lines = append(lines, fmt.Sprintf("%s/%t", c.User, c.Indirect))
	}
	if want := []string{"alice/true", "c1/true", "lab-users/true"}; !reflect.DeepEqual(lines, want) {
		t.Fatalf("refused lines %v, want %v", lines, want)
	}
}

// A certificate whose principals matched different places at different
// times gives its refusals to the principal matched most often, ties
// to the first in the certificate, whatever the order of the logins.
func TestSummarizeCertificatePersonStable(t *testing.T) {
	mk := func(at time.Duration, would, person string) Entry {
		return Entry{Time: t0.Add(at), Event: "login", Would: would, Login: "labgrid",
			Names: []string{"bob", "alice"}, Person: person, Fingerprint: "SHA256:k", Reason: would}
	}
	refusal := mk(time.Hour, "deny", "")
	for _, tc := range []struct {
		matched []string
		want    string
	}{
		{[]string{"alice", "alice", "bob"}, "alice"},
		{[]string{"bob", "alice", "alice"}, "alice"},
		{[]string{"alice", "bob"}, "bob"},
		{[]string{"bob", "alice"}, "bob"},
	} {
		var es []Entry
		for i, p := range tc.matched {
			es = append(es, mk(time.Duration(i)*time.Minute, "admit", p))
		}
		got := Summarize(append(es, refusal), time.Time{}).WouldDeny
		if len(got) != 1 || got[0].User != tc.want || !got[0].Indirect {
			t.Errorf("matched %v: refusal named %+v, want %s", tc.matched, got, tc.want)
		}
	}
}

// A refusal is followed when the same user is admitted at the same
// instant or up to FollowWithin later, the bound included; one not
// followed and younger than FollowWithin at the time of the report is
// too recent to tell.
func TestSummarizeRefusedThenAdmitted(t *testing.T) {
	es := []Entry{
		login(0, "deny", "bob", "r"),
		login(0, "admit", "bob", "r"), // the same instant
		login(time.Hour, "deny", "bob", "r"),
		login(time.Hour+FollowWithin, "admit", "bob", "r"), // the bound
		login(2*time.Hour, "deny", "bob", "r"),
		login(2*time.Hour+FollowWithin+time.Second, "admit", "bob", "r"), // past it
		login(3*time.Hour, "deny", "bob", "r"),                           // not followed
		login(4*time.Hour, "deny", "bob", "r"),                           // too recent
		login(4*time.Hour, "deny", "carol", "r"),
	}
	now := t0.Add(4*time.Hour + FollowWithin - time.Second)
	got := SummarizeAt(es, time.Time{}, now)
	type res struct{ admitted, refused, followed, recent int }
	want := map[string]res{"bob": {3, 5, 2, 1}, "carol": {0, 1, 0, 1}}
	for _, u := range got.Users {
		if g := (res{u.Admitted, u.Refused, u.RefusedThenAdmitted, u.RefusedTooRecent}); g != want[u.User] {
			t.Errorf("%s: %+v, want %+v", u.User, g, want[u.User])
		}
	}
	// At the bound itself the last refusals can be told.
	got = SummarizeAt(es, time.Time{}, t0.Add(4*time.Hour+FollowWithin))
	for _, u := range got.Users {
		if u.RefusedTooRecent != 0 {
			t.Errorf("%s: %d too recent at the bound", u.User, u.RefusedTooRecent)
		}
	}
}
