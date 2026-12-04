// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package sshdconf

import (
	"fmt"
	"slices"
	"strings"
)

// MasterUse is a listening sshd and whether the configuration it was
// started with reads the bouncer's drop-in.
type MasterUse struct {
	Master
	// Known: its configuration could be read; ReadsDropIn is then
	// whether a global-level Include reads the drop-in.
	Known       bool
	ReadsDropIn bool
	Why         string // when not Known
}

// Describe is the master's line for a message: pid, command line and
// what it reads.
func (m MasterUse) Describe() string {
	argv := strings.Join(m.Argv, " ")
	if argv == "" {
		argv = "(command line unknown)"
	}
	what := "does not read the drop-in"
	switch {
	case !m.Known:
		what = "unknown whether it reads the drop-in: " + m.Why
	case m.ReadsDropIn:
		what = "reads the drop-in"
	}
	return fmt.Sprintf("pid %d: %s (%s)", m.PID, argv, what)
}

// chooseMaster picks, among several listening sshd processes, the one
// to reload: the only one whose configuration reads the drop-in, when
// that configuration and its options are the ones s tests with.
func (s Sys) chooseMaster(pids []int, pidFile string) Route {
	known := Masters(s)
	var uses []MasterUse
	for _, pid := range pids {
		u := MasterUse{Master: Master{PID: pid}}
		if i := slices.IndexFunc(known, func(m Master) bool { return m.PID == pid }); i >= 0 {
			u.Master = known[i]
		}
		uses = append(uses, s.masterUse(u))
	}
	why := fmt.Sprintf("systemd is not running; %s; %d sshd processes listen (pids %v)", pidFile, len(pids), pids)
	reader := -1
	for i, u := range uses {
		switch {
		case !u.Known:
			return Route{Kind: RouteNone, Masters: uses, Why: why + ": it is unknown which of them read the drop-in"}
		case u.ReadsDropIn && reader >= 0:
			return Route{Kind: RouteNone, Masters: uses, Why: why + ": more than one reads the drop-in"}
		case u.ReadsDropIn:
			reader = i
		}
	}
	if reader < 0 {
		return Route{Kind: RouteNone, Masters: uses, Why: why + ": none of them reads the drop-in"}
	}
	ms, _ := s.WithCmdline(uses[reader].Argv)
	if ms.Config != s.Config || !slices.Equal(ms.Args, s.Args) {
		return Route{Kind: RouteNone, Masters: uses, Why: fmt.Sprintf("%s: the one that reads the drop-in (pid %d) runs with other options than %s is tested with",
			why, uses[reader].PID, s.ConfigPath())}
	}
	return Route{Kind: RoutePID, PID: uses[reader].PID}
}

// MasterUses says, for each listening sshd, whether the configuration
// it was started with reads the drop-in.
func (s Sys) MasterUses(ms []Master) []MasterUse {
	var out []MasterUse
	for _, m := range ms {
		out = append(out, s.masterUse(MasterUse{Master: m}))
	}
	return out
}

func (s Sys) masterUse(u MasterUse) MasterUse {
	if len(u.Argv) == 0 {
		u.Why = "its command line cannot be read"
		return u
	}
	ms, _ := s.WithCmdline(u.Argv)
	f, err := ReadFiles(ms)
	switch {
	case err != nil:
		u.Why = ms.ConfigPath() + " cannot be read"
	case f.DropIn < 0 && len(f.Problems) > 0:
		u.Why = "parts of its configuration cannot be read: " + f.Problems[0].Where
	default:
		u.Known, u.ReadsDropIn = true, f.DropIn >= 0
	}
	return u
}
