// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package sshdconf

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

var (
	services = []string{"ssh.service", "sshd.service"}
	sockets  = []string{"ssh.socket", "sshd.socket"}
)

func (s Sys) systemd() bool {
	_, err := os.Stat(s.path("/run/systemd/system"))
	return err == nil
}

func (s Sys) active(ctx context.Context, unit string) bool {
	_, err := s.run(ctx, "systemctl", "is-active", "--quiet", unit)
	return err == nil
}

// ActiveUnit names the sshd service or socket unit that is active
// ("" without systemd or when none is). Services come first.
func ActiveUnit(ctx context.Context, s Sys) string {
	if !s.systemd() {
		return ""
	}
	for _, u := range append(append([]string{}, services...), sockets...) {
		if s.active(ctx, u) {
			return u
		}
	}
	return ""
}

// Reload makes sshd read its configuration. It runs Test itself and
// does nothing but return the error when that fails.
//
// The way is FindRoute's. With systemd the first active of
// ssh.service and sshd.service is reloaded; if that fails it is
// restarted (open sessions survive); if it is not active after that
// it is started once more, and the error says in which state sshd was
// left. When only a socket unit is active nothing is run: the next
// connection reads the new configuration. Without systemd the sshd
// master gets a HUP; an sshd run per connection, or none running at
// all, needs nothing. An error that wraps ErrNotSent means that no
// reload reached sshd.
func Reload(ctx context.Context, s Sys) (how string, err error) {
	if err := Test(ctx, s); err != nil {
		return "", fmt.Errorf("%w (%w)", err, ErrNotSent)
	}
	r := FindRoute(ctx, s)
	switch r.Kind {
	case RouteNone:
		return "", fmt.Errorf("sshdconf: no way to make sshd read its configuration: %s (%w)", r.Why, ErrNotSent)
	case RouteSocket, RoutePerConnection, RouteDown:
		return r.Describe(), nil
	case RoutePID:
		return s.hup(ctx, r.PID)
	}
	unit := r.Unit
	if _, rerr := s.run(ctx, "systemctl", "reload", unit); rerr == nil {
		return "reloaded " + unit, nil
	}
	_, err = s.run(ctx, "systemctl", "restart", unit)
	if s.active(ctx, unit) {
		if err == nil {
			return "restarted " + unit, nil
		}
		return "", fmt.Errorf("sshdconf: reload and restart of %s failed; it is still active: %w", unit, err)
	}
	if _, serr := s.run(ctx, "systemctl", "start", unit); serr != nil {
		return "", fmt.Errorf("sshdconf: %s is stopped and start failed; sshd is down: %w", unit, serr)
	}
	if !s.active(ctx, unit) {
		return "", fmt.Errorf("sshdconf: %s is not active after start; sshd is down", unit)
	}
	if err == nil {
		return "started " + unit + " (it was stopped after restart)", nil
	}
	return "", fmt.Errorf("sshdconf: restart of %s failed; it was started again and is active: %w", unit, ErrStartedAgain)
}

// ErrNotSent, wrapped in Reload's error, means that sshd was not asked
// to read its configuration: it still runs with what it had.
var ErrNotSent = errors.New("sshd was not reloaded")

// ErrStartedAgain, wrapped in Reload's error, means that a fresh sshd
// runs: it read the configuration as it was at that start.
var ErrStartedAgain = errors.New("a fresh sshd was started")

func (s Sys) hup(ctx context.Context, pid int) (string, error) {
	if _, err := s.run(ctx, "kill", "-HUP", strconv.Itoa(pid)); err != nil {
		return "", fmt.Errorf("sshdconf: HUP to sshd (pid %d): %w (%w)", pid, err, ErrNotSent)
	}
	return fmt.Sprintf("sent HUP to sshd (pid %d)", pid), nil
}

// Route kinds: how sshd is made to read its configuration.
const (
	RouteUnit          = "unit"           // systemctl reload Unit
	RouteSocket        = "socket"         // socket-activated: nothing to do
	RoutePID           = "pid"            // HUP to PID, the master
	RoutePerConnection = "per-connection" // inetd style: nothing to do
	RouteDown          = "down"           // no sshd runs: nothing to do
	RouteNone          = "none"           // sshd runs and cannot be reached
)

// Route is how this host's sshd reads a changed configuration.
type Route struct {
	Kind string
	Unit string // RouteUnit, RouteSocket
	PID  int    // RoutePID
	// Why says what was looked for (RouteNone, RouteDown).
	Why string
	// Masters are the listening sshd processes none of which could be
	// chosen (RouteNone without systemd).
	Masters []MasterUse
}

// Describe says what the route means for a changed configuration.
func (r Route) Describe() string {
	switch r.Kind {
	case RouteUnit:
		return "reload " + r.Unit
	case RouteSocket:
		return r.Unit + " is active and its service is not: the next connection reads the new configuration"
	case RoutePID:
		return fmt.Sprintf("HUP to the sshd master (pid %d)", r.PID)
	case RoutePerConnection:
		return "sshd runs per connection (inetd style): each connection reads the new configuration"
	case RouteDown:
		return "sshd is not running: it reads the configuration when it starts"
	}
	return "no way to reach sshd: " + r.Why
}

// FindRoute decides how sshd is reloaded on this host. With systemd:
// the active sshd service, else the active socket, else none. Without
// systemd: the pid in sshd's pid file when an sshd runs under it,
// else an sshd process holding a listening TCP socket (the master),
// else per connection when sshd processes run without a master or
// inetd or xinetd names sshd, else down.
func FindRoute(ctx context.Context, s Sys) Route {
	if s.systemd() {
		unit := ActiveUnit(ctx, s)
		switch {
		case unit == "":
			return Route{Kind: RouteNone, Why: "no sshd service or socket is active under systemd (" +
				strings.Join(append(append([]string{}, services...), sockets...), ", ") + ")"}
		case strings.HasSuffix(unit, ".socket"):
			return Route{Kind: RouteSocket, Unit: unit}
		}
		return Route{Kind: RouteUnit, Unit: unit}
	}
	var looked []string
	pid, why := s.pidFromFile(ctx)
	if pid > 0 {
		return Route{Kind: RoutePID, PID: pid}
	}
	looked = append(looked, "sshd's pid file ("+why+")")
	masters, others := s.sshdProcs()
	if len(masters) == 1 {
		return Route{Kind: RoutePID, PID: masters[0]}
	}
	if len(masters) > 1 {
		return s.chooseMaster(masters, looked[0])
	}
	looked = append(looked, "an sshd process listening on a TCP port (none)")
	if others > 0 {
		return Route{Kind: RoutePerConnection}
	}
	if s.inetdSSHD() {
		return Route{Kind: RoutePerConnection}
	}
	looked = append(looked, "an sshd entry in /etc/inetd.conf or /etc/xinetd.d (none)")
	return Route{Kind: RouteDown, Why: "systemd is not running; looked for " + strings.Join(looked, ", ")}
}

// pidFromFile returns the pid in the file sshd -T names when an sshd
// runs under it, else 0 and what was found.
func (s Sys) pidFromFile(ctx context.Context) (int, string) {
	m, err := Effective(ctx, s, "")
	if err != nil {
		return 0, "sshd -T failed: " + err.Error()
	}
	pf := m["pidfile"]
	if pf == "" || pf == "none" {
		return 0, "PidFile none"
	}
	data, err := os.ReadFile(s.path(pf))
	if err != nil {
		return 0, pf + " cannot be read"
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 0 {
		return 0, "bad pid in " + pf
	}
	comm, err := os.ReadFile(s.path("/proc/" + strconv.Itoa(pid) + "/comm"))
	if err != nil || strings.TrimSpace(string(comm)) != "sshd" {
		return 0, fmt.Sprintf("no sshd runs under pid %d from %s", pid, pf)
	}
	return pid, ""
}

// sshdProcs lists sshd processes holding a listening TCP socket
// (masters) and counts the other sshd processes whose parent is not
// sshd (per-connection servers, or sessions left by a master that is
// gone).
func (s Sys) sshdProcs() (masters []int, others int) {
	listen := s.listeningInodes()
	ents, err := os.ReadDir(s.path("/proc"))
	if err != nil {
		return nil, 0
	}
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 || s.comm(pid) != "sshd" {
			continue
		}
		if s.holdsListener(pid, listen) {
			masters = append(masters, pid)
		} else if s.comm(s.ppid(pid)) != "sshd" {
			others++
		}
	}
	return masters, others
}

func (s Sys) comm(pid int) string {
	b, err := os.ReadFile(s.path("/proc/" + strconv.Itoa(pid) + "/comm"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func (s Sys) ppid(pid int) int {
	b, err := os.ReadFile(s.path("/proc/" + strconv.Itoa(pid) + "/stat"))
	if err != nil {
		return 0
	}
	i := bytes.LastIndexByte(b, ')')
	if i < 0 {
		return 0
	}
	f := strings.Fields(string(b[i+1:]))
	if len(f) < 2 {
		return 0
	}
	n, _ := strconv.Atoi(f[1])
	return n
}

// listeningInodes are the inodes of listening TCP sockets.
func (s Sys) listeningInodes() map[string]bool {
	out := map[string]bool{}
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		data, err := os.ReadFile(s.path(f))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n")[1:] {
			fl := strings.Fields(line)
			if len(fl) > 9 && fl[3] == "0A" {
				out[fl[9]] = true
			}
		}
	}
	return out
}

// ListenPorts are the TCP ports pid listens on, as far as /proc
// shows; none when the socket table or its descriptors cannot be read.
func (s Sys) ListenPorts(pid int) []int {
	port := map[string]int{}
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		data, err := os.ReadFile(s.path(f))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n")[1:] {
			fl := strings.Fields(line)
			if len(fl) <= 9 || fl[3] != "0A" {
				continue
			}
			if _, hex, ok := strings.Cut(fl[1], ":"); ok {
				if p, err := strconv.ParseInt(hex, 16, 32); err == nil {
					port[fl[9]] = int(p)
				}
			}
		}
	}
	dir := s.path("/proc/" + strconv.Itoa(pid) + "/fd")
	ents, _ := os.ReadDir(dir)
	var out []int
	for _, e := range ents {
		l, err := os.Readlink(dir + "/" + e.Name())
		if err != nil {
			continue
		}
		in, ok := strings.CutPrefix(l, "socket:[")
		if p, held := port[strings.TrimSuffix(in, "]")]; ok && held && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	slices.Sort(out)
	return out
}

func (s Sys) holdsListener(pid int, listen map[string]bool) bool {
	dir := s.path("/proc/" + strconv.Itoa(pid) + "/fd")
	ents, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, e := range ents {
		l, err := os.Readlink(dir + "/" + e.Name())
		if err != nil {
			continue
		}
		if in, ok := strings.CutPrefix(l, "socket:["); ok && listen[strings.TrimSuffix(in, "]")] {
			return true
		}
	}
	return false
}

// inetdSSHD reports whether inetd or xinetd is configured to run sshd.
func (s Sys) inetdSSHD() bool {
	files := []string{s.path("/etc/inetd.conf")}
	if more, err := filepath.Glob(s.path("/etc/xinetd.d/*")); err == nil {
		files = append(files, more...)
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			if l := strings.TrimSpace(line); !strings.HasPrefix(l, "#") && strings.Contains(l, "sshd") {
				return true
			}
		}
	}
	return false
}

// ErrDown means that sshd is not running and could not be started.
var ErrDown = errors.New("sshdconf: sshd is down")

// ReloadOrStart is Reload followed, under systemd, by a start of unit
// when no sshd unit is active afterwards: a fresh start reads the
// configuration as it is now. warn is Reload's error when that start
// made up for it; a failed start returns an error wrapping ErrDown.
func ReloadOrStart(ctx context.Context, s Sys, unit string) (how string, warn, err error) {
	how, err = Reload(ctx, s)
	if unit == "" || !s.systemd() || ActiveUnit(ctx, s) != "" {
		return how, nil, err
	}
	if _, serr := s.run(ctx, "systemctl", "start", unit); serr != nil {
		return "", nil, fmt.Errorf("%w: %w", ErrDown, errors.Join(err, fmt.Errorf("start of %s failed: %w", unit, serr)))
	}
	return "started " + unit + " again", err, nil
}
