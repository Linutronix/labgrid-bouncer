// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/Linutronix/labgrid-bouncer/internal/config"
	"github.com/Linutronix/labgrid-bouncer/internal/daemon"
	"github.com/Linutronix/labgrid-bouncer/internal/termtext"
)

const statusUsage = "usage: labgrid-bouncer status [--user NAME] [--config path]"

// statusTimeout bounds the whole exchange with the daemon.
const statusTimeout = 5 * time.Second

// runStatus asks the running daemon what it knows. The daemon answers
// root only, so the command has no state of its own to read.
func runStatus(args []string, stdout, stderr io.Writer) int {
	cfgPath := config.DefaultPath
	user := ""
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
				fmt.Fprintln(stderr, statusUsage)
				return 2
			}
			cfgPath = v
		case a == "--user" || strings.HasPrefix(a, "--user="):
			v, ok := val()
			if !ok || v == "" {
				fmt.Fprintln(stderr, statusUsage)
				return 2
			}
			user = v
		default:
			fmt.Fprintln(stderr, statusUsage)
			return 2
		}
	}
	cfg, ok := loadForReading("status", cfgPath, stderr)
	if !ok {
		return 1
	}
	exempt := user != "" && slices.Contains(cfg.BypassPrincipals, user)
	ask := user
	if exempt {
		ask = "" // exempt principals never depend on the daemon
	}
	st, err := daemon.AskStatus(cfg.Socket, ask, statusTimeout)
	if err != nil && exempt && isNoDaemon(err) {
		fmt.Fprintf(stdout, "daemon: not reachable at %s\n", cfg.Socket)
		printUser(stdout, st, user, exempt)
		return 1
	}
	if err != nil {
		var ve *daemon.VersionError
		if errors.Is(err, fs.ErrPermission) {
			fmt.Fprintf(stderr, "labgrid-bouncer: permission denied on %s (status is for root)\n", cfg.Socket)
		} else if errors.As(err, &ve) {
			fmt.Fprintf(stderr, "labgrid-bouncer: %v\n", err)
		} else if isNoDaemon(err) {
			fmt.Fprintf(stderr, "labgrid-bouncer: daemon not reachable at %s\n", cfg.Socket)
		} else {
			fmt.Fprintf(stderr, "labgrid-bouncer: status is for root: %v\n", err)
		}
		return 1
	}
	printStatus(stdout, st)
	if user != "" {
		printUser(stdout, st, user, exempt)
	}
	return 0
}

// loadForReading loads the configuration for a command that only
// reads: a key the daemon rejects is named in a warning, and the rest
// of the file is used.
func loadForReading(cmd, path string, stderr io.Writer) (config.Config, bool) {
	cfg, err := config.Load(path)
	if err == nil {
		return cfg, true
	}
	cfg, _, lerr := config.LoadLenient(path)
	if lerr != nil {
		fmt.Fprintf(stderr, "labgrid-bouncer: %s: %v\n", cmd, err)
		return config.Config{}, false
	}
	fmt.Fprintf(stderr, "labgrid-bouncer: %s: warning: %v; the daemon does not start with this file\n", cmd, err)
	return cfg, true
}

// isNoDaemon reports whether the socket could not be opened.
func isNoDaemon(err error) bool {
	var op *net.OpError
	return errors.As(err, &op) && op.Op == "dial"
}

// printStatus shows names from the coordinator and from certificates:
// each goes through termtext.Line on its own, so that a line break in
// a name cannot start a line, and the Writer catches the rest.
func printStatus(w io.Writer, st daemon.Status) {
	w = termtext.Writer{W: w}
	l, j := termtext.Line, termtext.Join
	host := l(st.Host)
	if st.Host == "" {
		host = "not known yet (the daemon is resolving its full name; until then it refuses as without a picture)"
	}
	fmt.Fprintf(w, "mode: %s\nhost: %s\n", l(st.Mode), host)
	switch {
	case st.Complete:
		fmt.Fprintln(w, "coordinator: connected")
	case st.LostFor != "":
		fmt.Fprintf(w, "coordinator: lost for %s\n", l(st.LostFor))
	default:
		fmt.Fprintln(w, "coordinator: no picture yet")
	}
	if st.ObservationsLost > 0 {
		fmt.Fprintf(w, "observations: %d lost since %s: the journal could not be written; see the daemon's log\n",
			st.ObservationsLost, st.ObservationsLostSince.UTC().Format("2006-01-02T15:04:05Z"))
	}
	if st.SessionTableNotWritten {
		means := "logins are refused until it is written, except exempt ones"
		if st.Mode == "observe" {
			means = "a daemon restarted now would not know the sessions recorded since"
		}
		fmt.Fprintf(w, "session table: not written since %s: %s; see the daemon's log\n",
			st.SessionTableNotWrittenSince.UTC().Format("2006-01-02T15:04:05Z"), means)
	}
	if st.SessionTableSlow != "" {
		line := "session table: the last write took " + l(st.SessionTableSlow)
		if st.Mode != "observe" {
			line += "; a login whose record is not written within " + l(st.LoginWait) +
				" of its arrival is refused"
		}
		fmt.Fprintln(w, line)
	}
	if st.LoginsNotRecorded > 0 {
		fmt.Fprintf(w, "session table: %d logins refused since the daemon started because their record was not written in time; see the daemon's log\n",
			st.LoginsNotRecorded)
	}
	for _, e := range st.Absent {
		fmt.Fprintf(w, "exporter %s: not connected for %s; ", l(e.Name), l(e.For))
		switch {
		case e.CountsFor == "0s":
			fmt.Fprintln(w, "its places no longer count")
		case e.Forgotten:
			fmt.Fprintf(w, "its places count for %s more, then it is forgotten\n", l(e.CountsFor))
		default:
			fmt.Fprintf(w, "its places count for %s more\n", l(e.CountsFor))
		}
	}
	if len(st.Places) > 0 {
		fmt.Fprintln(w, "\nplaces held on this host:")
	}
	for _, p := range st.Places {
		line := "  " + l(p.Name) + "  held by " + l(p.Holder)
		if len(p.Allowed) > 0 {
			line += "  allowed: " + j(p.Allowed, ", ")
		}
		fmt.Fprintln(w, line)
	}
	if len(st.Sessions) > 0 {
		fmt.Fprintln(w, "\nsessions:")
	}
	for _, s := range st.Sessions {
		where := fmt.Sprintf("pid %d", s.PID)
		if s.LeftBehind {
			where = "logged out, processes left"
		}
		fmt.Fprintf(w, "  %s (%s) %s since %s", j(s.Names, ","),
			l(s.Login), where, s.Since.UTC().Format("2006-01-02T15:04:05Z"))
		verb := "ends"
		if st.Mode == "observe" {
			verb = "would end"
		}
		switch {
		case s.CoordinatorLost:
			fmt.Fprintf(w, ", %s in %s unless the coordinator returns", verb, l(s.EndsIn))
		case len(s.ExporterAbsent) > 0:
			fmt.Fprintf(w, ", exporter %s not connected, %s in %s",
				j(s.ExporterAbsent, ", "), verb, l(s.EndsIn))
		case s.EndsIn != "":
			fmt.Fprintf(w, ", %s in %s: %s", verb, l(s.EndsIn), l(s.WouldEnd))
		}
		fmt.Fprintln(w)
	}
	if len(st.Unproxied) > 0 {
		fmt.Fprintln(w)
	}
	for _, k := range st.Unproxied {
		fmt.Fprintf(w, "not protected: %s (the exporter does not require the proxy)\n", l(k))
	}
}

// printUser explains one name. Exempt keys cannot be named here and
// are not mentioned.
func printUser(w io.Writer, st daemon.Status, user string, exempt bool) {
	w = termtext.Writer{W: w}
	l := termtext.Line
	fmt.Fprintln(w)
	switch d := st.Decision; {
	case exempt:
		fmt.Fprintf(w, "%s: exempt principal: always admitted, the daemon is not asked\n", l(user))
	case d == nil:
		fmt.Fprintf(w, "%s: the daemon gave no decision\n", l(user))
	default:
		verdict := "refused"
		if d.Allow {
			verdict = "admitted"
		}
		if st.Mode == "observe" {
			fmt.Fprintf(w, "%s: would be %s in enforce mode: %s\n", l(d.User), verdict, l(d.Reason))
			fmt.Fprintln(w, "observe mode: logins currently follow the previous rule")
		} else {
			fmt.Fprintf(w, "%s: %s: %s\n", l(d.User), verdict, l(d.Reason))
		}
	}
	fmt.Fprintln(w, "this covers certificate logins to ordinary accounts; root and system accounts are open only if listed in accounts or exempt_accounts")
}
