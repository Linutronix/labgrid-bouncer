// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Linutronix/labgrid-bouncer/internal/config"
	"github.com/Linutronix/labgrid-bouncer/internal/daemon"
	"github.com/Linutronix/labgrid-bouncer/internal/observe"
	"github.com/Linutronix/labgrid-bouncer/internal/termtext"
)

const reportUsage = "usage: labgrid-bouncer report [--since 24h] [--config path]"

// now and reportStatus are replaced in tests.
var (
	now          = time.Now
	reportStatus = func(socket string) (daemon.Status, error) {
		return daemon.AskStatus(socket, "", 2*time.Second)
	}
)

// parseSince accepts a Go duration or one with a leading day count
// (7d, 1d12h), a day being 24h. The result is always positive.
func parseSince(v string) (time.Duration, bool) {
	var days time.Duration
	rest := v
	if i := strings.IndexByte(v, 'd'); i > 0 {
		n, err := strconv.ParseUint(v[:i], 10, 32)
		if err != nil {
			return 0, false
		}
		days = time.Duration(n) * 24 * time.Hour
		if rest = v[i+1:]; rest == "" {
			return days, days > 0
		}
		if rest[0] < '0' || rest[0] > '9' {
			return 0, false
		}
	}
	d, err := time.ParseDuration(rest)
	if err != nil && !(rest == "" && days > 0) {
		return 0, false
	}
	d += days
	return d, d > 0
}

// runReport tells an administrator what enforce mode would have done
// with the logins observe mode journaled. The journal is root-only.
func runReport(args []string, stdout, stderr io.Writer) int {
	cfgPath := config.DefaultPath
	sinceArg := "24h"
	for i := 0; i < len(args); i++ {
		a := args[i]
		val := func() (string, bool) {
			if k, v, ok := strings.Cut(a, "="); ok && strings.HasPrefix(k, "--") {
				return v, true
			}
			if i+1 == len(args) {
				return "", false
			}
			i++
			return args[i], true
		}
		switch {
		case a == "--config" || strings.HasPrefix(a, "--config="):
			v, ok := val()
			if !ok {
				fmt.Fprintln(stderr, reportUsage)
				return 2
			}
			cfgPath = v
		case a == "--since" || strings.HasPrefix(a, "--since="):
			v, _ := val()
			if _, ok := parseSince(v); !ok {
				fmt.Fprintf(stderr, "invalid --since %q: use a duration such as 90m, 24h or 7d\n", v)
				return 2
			}
			sinceArg = v
		default:
			fmt.Fprintln(stderr, reportUsage)
			return 2
		}
	}
	since, _ := parseSince(sinceArg)
	cfg, ok := loadForReading("report", cfgPath, stderr)
	if !ok {
		return 1
	}
	path := filepath.Join(cfg.StateDir, observe.FileName)
	es, err := observe.Read(path)
	if errors.Is(err, observe.ErrRotating) {
		fmt.Fprintf(stderr, "labgrid-bouncer: report: warning: %v\n", err)
		err = nil
	}
	if err != nil {
		hint := ""
		if errors.Is(err, fs.ErrPermission) {
			hint = " (run as root)"
		}
		fmt.Fprintf(stderr, "labgrid-bouncer: report: %v%s\n", err, hint)
		return 1
	}
	_, errCur := os.Stat(path)
	_, errOld := os.Stat(path + ".1")
	if errCur != nil && errOld != nil && len(es) == 0 {
		fmt.Fprintf(stdout, "no observation journal at %s: observe mode has not recorded anything on this host\n", path)
		return 0
	}
	at := now()
	cutoff := at.Add(-since)
	s := observe.SummarizeAt(es, cutoff, at)
	if s.From.IsZero() {
		fmt.Fprintf(stdout, "no observations in the last %s (journal %s)\n", sinceArg, path)
		return 0
	}
	const stamp = "2006-01-02T15:04:05Z"
	refused, ended := 0, 0
	for _, c := range s.WouldDeny {
		refused += c.N
	}
	for _, c := range s.WouldEnd {
		ended += c.N
	}
	fmt.Fprintf(stdout, "covers %s to %s (asked for the last %s, now %s)\n",
		s.From.UTC().Format(stamp), s.To.UTC().Format(stamp), sinceArg,
		at.UTC().Format(stamp))
	// Rotation drops the oldest entries; a journal whose first entry
	// is after the cutoff and has a rotated file lost some.
	if errOld == nil {
		first := es[0].Time
		for _, e := range es {
			if e.Time.Before(first) {
				first = e.Time
			}
		}
		if first.After(cutoff) {
			fmt.Fprintf(stdout, "the journal starts at %s; earlier logins are not covered\n",
				first.UTC().Format(stamp))
		}
	}
	fmt.Fprintf(stdout, "login attempts: %d\n", s.Logins)
	fmt.Fprintf(stdout, "would be admitted: %d\n", s.WouldAdmit)
	fmt.Fprintf(stdout, "would be refused: %d\n", refused)
	if s.Unsettled > 0 {
		fmt.Fprintf(stdout, "unsettled: %d (taken while waiting for a place change and never decided: the daemon stopped during the wait, or the wait still runs; neither admitted nor refused)\n", s.Unsettled)
	}
	fmt.Fprintf(stdout, "would be ended: %d\n", ended)
	if s.Unrecognised > 0 {
		fmt.Fprintf(stdout, "unrecognised entries: %d\n", s.Unrecognised)
	}
	// Only the running daemon counts what it could not journal.
	if st, err := reportStatus(cfg.Socket); err == nil && st.ObservationsLost > 0 {
		fmt.Fprintf(stdout, "observations lost while the daemon ran: %d since %s (the journal could not be written); those logins are not counted here\n",
			st.ObservationsLost, st.ObservationsLostSince.UTC().Format(stamp))
	}
	byUser(stdout, s.Users)
	followedBy(stdout, s.Users)
	counts(stdout, "refused, by user and reason:", s.WouldDeny)
	counts(stdout, "ended, by user and reason:", s.WouldEnd)
	fmt.Fprint(stdout, `
notes:
  counts are login attempts, not people.
  a user is the principal that matched a place holder or an allowed
  entry. a * in the column before the user marks a user named, for
  some of the line's attempts, by something else: the principal the
  same certificate matched most often elsewhere in the journal (ties:
  the first in the certificate, so the name does not change with the
  order of logins), else the certificate's key id, its first
  principal or the account. a refusal matches nothing, so its line
  always carries the mark.
  only certificate logins are seen, not logins by authorized_keys,
  passwords or Match blocks. certificates the previous rule accepts
  are counted as admitted, including a few sshd refuses afterwards
  for another reason (validity, from= option, no signature).
  switching to enforce ends nobody at once: it applies to new logins
  and to recorded sessions when their place is released.
  a user with refused attempts only would lose access in enforce
  mode. for a user with both, the journal shows how many refusals
  the same user followed with an admitted attempt at most 10 minutes
  later, not why; a refusal younger than that is too recent to tell.
  logins while the daemon was down are missing; the check logs
  "check: observation lost" for each. logins the running daemon
  could not write to the journal are missing too: status shows how
  many since it started ("observations: N lost").
`)
	return 0
}

// label is a user's name in the report, safe on a terminal.
func label(name string) string { return termtext.Line(name) }

// mark is the column before a user's name: "*" when the name is not a
// principal that matched a place in every attempt. It stands apart
// from the name, as a key id or an account may end in any character.
func mark(indirect bool) string {
	if indirect {
		return "*"
	}
	return " "
}

// cols is how many columns fmt pads s to: it counts runes.
func cols(s string) int { return utf8.RuneCountInString(s) }

func counts(w io.Writer, title string, cs []observe.Count) {
	if len(cs) == 0 {
		return
	}
	uw, nw := 0, 0
	for _, c := range cs {
		uw, nw = max(uw, cols(label(c.User))), max(nw, len(strconv.Itoa(c.N)))
	}
	fmt.Fprintf(w, "\n%s\n", title)
	for _, c := range cs {
		fmt.Fprintf(w, "  %s %-*s  %*d  %s\n", mark(c.Indirect), uw, label(c.User), nw, c.N, termtext.Line(c.Reason))
	}
}

// byUser shows each user's admitted next to refused attempts.
func byUser(w io.Writer, us []observe.UserLogins) {
	if len(us) == 0 {
		return
	}
	uw := len("user")
	for _, u := range us {
		uw = max(uw, cols(label(u.User)))
	}
	fmt.Fprintf(w, "\nlogin attempts by user:\n")
	fmt.Fprintf(w, "    %-*s  admitted  refused  last refused\n", uw, "user")
	for _, u := range us {
		line := fmt.Sprintf("  %s %-*s  %8d  %7d", mark(u.Indirect), uw, label(u.User), u.Admitted, u.Refused)
		if !u.LastRefused.IsZero() {
			line += "  " + u.LastRefused.UTC().Format("2006-01-02T15:04:05Z")
		}
		fmt.Fprintln(w, line)
	}
}

// followedBy says, for users with refused and admitted attempts, how
// many refusals an admission of the same user followed soon after;
// the journal does not say why.
func followedBy(w io.Writer, us []observe.UserLogins) {
	var both []observe.UserLogins
	uw := 0
	for _, u := range us {
		if u.Admitted > 0 && u.Refused > 0 {
			both = append(both, u)
			uw = max(uw, cols(label(u.User)))
		}
	}
	if len(both) == 0 {
		return
	}
	fmt.Fprintf(w, "\nrefused attempts of users also admitted:\n")
	for _, u := range both {
		line := fmt.Sprintf("  %s %-*s  %d followed by an admitted attempt within %s, %d not",
			mark(u.Indirect), uw, label(u.User), u.RefusedThenAdmitted, shortDuration(observe.FollowWithin),
			u.Refused-u.RefusedThenAdmitted-u.RefusedTooRecent)
		if u.RefusedTooRecent > 0 {
			line += fmt.Sprintf(", %d too recent to tell", u.RefusedTooRecent)
		}
		fmt.Fprintln(w, line)
	}
}

// shortDuration prints whole minutes as "10m" rather than "10m0s".
func shortDuration(d time.Duration) string {
	if d%time.Minute == 0 {
		return strconv.Itoa(int(d/time.Minute)) + "m"
	}
	return d.String()
}
