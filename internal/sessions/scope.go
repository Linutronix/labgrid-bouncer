// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package sessions

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// scopePath is the only cgroup a login's processes are ended by:
// a logind session scope directly under a user slice.
var scopePath = regexp.MustCompile(`^/user\.slice/user-[0-9]+\.slice/session-(c?[0-9]+)\.scope$`)

var scopeIDForm = regexp.MustCompile(`^c?[0-9]+$`)

// scopeIDOf returns the session id of a session scope path.
func scopeIDOf(path string) (string, bool) {
	m := scopePath.FindStringSubmatch(path)
	if m == nil {
		return "", false
	}
	return m[1], true
}

// ScopeOf parses the content of /proc/PID/cgroup. It returns the
// cgroup path and the session id only for a path that is exactly
// /user.slice/user-<digits>.slice/session-<id>.scope with <id> digits
// or "c" plus digits. The "name=systemd" line decides where there is
// one (cgroup v1 or hybrid), the "0::" line otherwise.
func ScopeOf(cgroupFile []byte) (path, id string, ok bool) {
	var unified, named string
	haveUnified, haveNamed := false, false
	for _, line := range strings.Split(string(cgroupFile), "\n") {
		f := strings.SplitN(line, ":", 3)
		if len(f) != 3 {
			continue
		}
		switch {
		case f[0] == "0" && f[1] == "" && !haveUnified:
			unified, haveUnified = f[2], true
		case !haveNamed && hasController(f[1], "name=systemd"):
			named, haveNamed = f[2], true
		}
	}
	p := unified
	if haveNamed {
		p = named
	} else if !haveUnified {
		return "", "", false
	}
	id, ok = scopeIDOf(p)
	if !ok {
		return "", "", false
	}
	return p, id, true
}

func hasController(list, name string) bool {
	for _, c := range strings.Split(list, ",") {
		if c == name {
			return true
		}
	}
	return false
}

// validScope reports whether path is a session scope whose id is id.
func validScope(path, id string) bool {
	got, ok := scopeIDOf(path)
	return ok && got == id
}

// RunFunc runs a command and returns its combined output.
type RunFunc func(ctx context.Context, name string, arg ...string) ([]byte, error)

// Scopes is the view of logind session scopes that the reaper needs.
type Scopes interface {
	Of(pid int) (path, id string, ok bool) // reads /proc/PID/cgroup
	Alive(path string) bool                // cgroup.procs is not empty
	// Leader reads LEADER= from logind's record of session id.
	Leader(id string) (pid int, ok bool)
	// ByLeader finds the one session of uid whose record names pid
	// as leader and was created at or after since (less 1 s).
	ByLeader(pid, uid int, since time.Time) (path, id string, ok bool)
	// Kill runs "loginctl kill-session <id> --signal=<sig>" with a
	// limit of 5 s. sig is "TERM" or "KILL".
	Kill(ctx context.Context, id, sig string) error
}

// sessionsDir holds logind's session records; replaced in tests.
var sessionsDir = "/run/systemd/sessions"

// killLimit bounds one loginctl run.
const killLimit = 5 * time.Second

// noAuditSession is /proc/PID/sessionid of a process outside any
// audit session.
const noAuditSession = "4294967295"

type osScopes struct {
	proc, cgroup string
	run          RunFunc
}

// OSScopes reads processes under procRoot and scopes under cgroupRoot,
// or under cgroupRoot/systemd when that directory exists (cgroup v1
// or hybrid, where the name=systemd hierarchy holds the scopes). It
// never writes under cgroupRoot.
func OSScopes(procRoot, cgroupRoot string, run RunFunc) Scopes {
	root := cgroupRoot
	if fi, err := os.Stat(filepath.Join(cgroupRoot, "systemd")); err == nil && fi.IsDir() {
		root = filepath.Join(cgroupRoot, "systemd")
	}
	return osScopes{proc: procRoot, cgroup: root, run: run}
}

// Of also requires the audit session id, where the process has one,
// to be the scope's id when that id is numeric: logind then named the
// session after it. A "c" id is logind's own counter (audit unusable,
// as in a container, or the id taken); there the leader check decides.
func (o osScopes) Of(pid int) (string, string, bool) {
	b, err := os.ReadFile(filepath.Join(o.proc, strconv.Itoa(pid), "cgroup"))
	if err != nil {
		return "", "", false
	}
	path, id, ok := ScopeOf(b)
	if !ok {
		return "", "", false
	}
	if s, err := os.ReadFile(filepath.Join(o.proc, strconv.Itoa(pid), "sessionid")); err == nil {
		if sid := strings.TrimSpace(string(s)); sid != noAuditSession && !strings.HasPrefix(id, "c") && sid != id {
			return "", "", false
		}
	}
	return path, id, true
}

func (o osScopes) Alive(path string) bool {
	if _, ok := scopeIDOf(path); !ok {
		return false
	}
	b, err := os.ReadFile(filepath.Join(o.cgroup, path, "cgroup.procs"))
	return err == nil && len(bytes.TrimSpace(b)) > 0
}

func (o osScopes) Leader(id string) (int, bool) {
	if !scopeIDForm.MatchString(id) {
		return 0, false
	}
	b, err := os.ReadFile(filepath.Join(sessionsDir, id))
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "LEADER="); ok {
			pid, err := strconv.Atoi(v)
			return pid, err == nil && pid > 0
		}
	}
	return 0, false
}

// ByLeader serves a login that ended before its scope was read: logind
// keeps the record, leader included, while the scope has processes. A
// record older than the login, of another account, or a second one
// with the same leader (a reused pid), is not taken.
func (o osScopes) ByLeader(pid, uid int, since time.Time) (string, string, bool) {
	ents, err := os.ReadDir(sessionsDir)
	if err != nil {
		return "", "", false
	}
	var path, id string
	for _, e := range ents {
		if !e.Type().IsRegular() || !scopeIDForm.MatchString(e.Name()) {
			continue
		}
		b, err := os.ReadFile(filepath.Join(sessionsDir, e.Name()))
		if err != nil {
			continue
		}
		f := map[string]string{}
		for _, line := range strings.Split(string(b), "\n") {
			if k, v, ok := strings.Cut(line, "="); ok {
				f[k] = v
			}
		}
		if f["LEADER"] != strconv.Itoa(pid) {
			continue
		}
		rt, err := strconv.ParseInt(f["REALTIME"], 10, 64)
		if err != nil || time.UnixMicro(rt).Before(since.Add(-time.Second)) {
			continue
		}
		if f["UID"] != strconv.Itoa(uid) {
			continue
		}
		p := fmt.Sprintf("/user.slice/user-%d.slice/%s", uid, f["SCOPE"])
		if !validScope(p, e.Name()) {
			continue
		}
		if id != "" {
			return "", "", false
		}
		path, id = p, e.Name()
	}
	if id == "" {
		return "", "", false
	}
	if fi, err := os.Stat(filepath.Join(o.cgroup, path)); err != nil || !fi.IsDir() {
		return "", "", false
	}
	return path, id, true
}

func (o osScopes) Kill(ctx context.Context, id, sig string) error {
	if !scopeIDForm.MatchString(id) {
		return fmt.Errorf("invalid session id %q", id)
	}
	if sig != "TERM" && sig != "KILL" {
		return fmt.Errorf("invalid signal %q", sig)
	}
	ctx, cancel := context.WithTimeout(ctx, killLimit)
	defer cancel()
	out, err := o.run(ctx, "loginctl", "kill-session", id, "--signal="+sig)
	if err != nil {
		if msg := strings.TrimSpace(string(out)); msg != "" {
			return fmt.Errorf("loginctl kill-session %s: %w: %s", id, err, msg)
		}
		return fmt.Errorf("loginctl kill-session %s: %w", id, err)
	}
	return nil
}
