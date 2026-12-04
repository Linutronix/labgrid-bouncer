// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

// Package check decides one sshd login. Its return value is the
// whole answer: sshd admits the login only if the output authorises
// the presented certificate or key.
package check

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/Linutronix/labgrid-bouncer/internal/config"
	"github.com/Linutronix/labgrid-bouncer/internal/daemon"
	"github.com/Linutronix/labgrid-bouncer/internal/identity"
	"github.com/Linutronix/labgrid-bouncer/internal/rule"
)

const (
	defaultTimeout = 2 * time.Second
	// observeTimeout bounds asking the daemon in observe mode: the
	// previous rule decides the login, the daemon's view is only noted.
	observeTimeout = 300 * time.Millisecond
	maxReply       = 64 << 10
)

// Env is everything Run needs from the process around it.
type Env struct {
	Cfg     config.Config
	Users   *identity.Users                               // may be nil: no plain key has a name
	PPID    int                                           // sshd per-connection process
	PStart  uint64                                        // its start time, 0 if unknown
	Dial    func(timeout time.Duration) (net.Conn, error) // to the daemon socket
	UID     int                                           // login account's user id; -1 unknown
	Timeout time.Duration                                 // dial and exchange; 0: 2 s, observe 300 ms
	Log     *slog.Logger                                  // never stdout; may be nil

	// Stat reports a path's owner, group and mode, following links;
	// nil means os.Stat.
	Stat func(path string) (uid, gid uint32, mode fs.FileMode, err error)
	// Groups gives the login account's group ids as far as they are
	// known; nil: none known.
	Groups func(login string, uid int) []uint32
	// ACL reports whether a path carries a POSIX access ACL; nil
	// reads the extended attribute.
	ACL func(path string) (bool, error)

	// UnknownKeys are config keys the loader did not recognise.
	UnknownKeys []string
}

// Run decides one login. mode is "principals" or "keys". The result
// is what sshd reads: principals one per line, or one authorized_keys
// line; empty means not admitted. Run itself never writes to stdout.
// In observe mode the result is the previous rule's, whatever the
// bouncer would decide.
func Run(mode, login, keyType, key string, e Env) (stdout string) {
	if e.Cfg.Observe() {
		return observe(mode, login, keyType, key, e)
	}
	t := e.Timeout
	if t <= 0 {
		t = defaultTimeout
	}
	log := logger(e)
	out, fp, why, judged := decide(mode, login, keyType, key, e, log, time.Now().Add(t))
	decision := "deny"
	switch {
	case out != "":
		decision = "admit"
	case !judged:
		decision = "none"
	}
	log.Info("check", "mode", "enforce", "query", mode, "login", login, "fingerprint", fp,
		"decision", decision, "why", why)
	return out
}

// RunPrevious answers in observe mode with the previous rule alone and
// tells the daemon nothing: for a configuration that cannot be read.
func RunPrevious(mode, login string, e Env) string {
	if mode != "principals" {
		return ""
	}
	return previous(login, e)
}

// observe answers with the previous rule and tells the daemon what
// enforce mode would have done. Nothing after the previous rule is
// known may change or withhold the answer.
func observe(mode, login, keyType, key string, e Env) (out string) {
	log := logger(e)
	if mode != "principals" {
		// sshd still reads authorized_keys files beside "".
		log.Info("check", "mode", "observe", "query", mode, "login", login,
			"decision", "none", "why", "only certificates are observed")
		return ""
	}
	out = previous(login, e)
	defer func() {
		if r := recover(); r != nil {
			log.Error("check: panic while observing", "panic", fmt.Sprint(r))
		}
	}()
	t := observeTimeout
	if e.Timeout > 0 && e.Timeout < t {
		t = e.Timeout
	}
	fp, decision, why := observed(login, keyType, key, out, e, log, time.Now().Add(t))
	log.Info("check", "mode", "observe", "query", mode, "login", login, "fingerprint", fp,
		"decision", decision, "why", why)
	return out
}

// observed works out what enforce mode would have decided for a login
// answered with out, telling the daemon when sshd will accept it.
func observed(login, keyType, key, out string, e Env, log *slog.Logger, deadline time.Time) (fp, decision, why string) {
	p, err := identity.Parse(keyType, key)
	if err != nil {
		return "", "none", "unparseable key: " + err.Error()
	}
	fp = p.Fingerprint
	if !p.IsCert {
		return fp, "none", "plain key in principals mode"
	}
	if !admits(out, p.Principals) {
		return fp, "none", "the previous rule does not admit this certificate"
	}
	v := judge("principals", login, p, e)
	if v.exempt != "" {
		return fp, "exempt", v.why
	}
	rep, err := ask(e, deadline, daemon.Request{
		Names: v.names, Fingerprint: fp, PID: e.PPID, Start: e.PStart,
		Login: login, Observe: true, CheckDeny: v.deny, KeyID: p.KeyID,
		Version: daemon.ProtocolVersion,
	})
	if err != nil {
		log.Warn("check: observation lost", "login", login, "err", err)
		return fp, "unknown", "observation lost: daemon: " + err.Error()
	}
	if err := versionOf(rep); err != nil {
		log.Warn("check: "+err.Error(), "login", login)
		return fp, "unknown", "observation lost: " + err.Error()
	}
	if rep.Mode != "observe" {
		log.Warn(fmt.Sprintf("check: mode mismatch: check runs in observe, daemon in %s; restart the daemon",
			modeOf(rep)))
	}
	switch {
	case v.deny != "":
		return fp, "deny", v.deny
	case rep.Pending:
		// The daemon logs and journals the outcome once it is known.
		return fp, "pending", "daemon decides after waiting for a place change"
	case rep.Allow:
		return fp, "admit", "daemon allows: " + rep.Reason
	default:
		return fp, "deny", "daemon denies: " + rep.Reason
	}
}

// versionOf says whether the reply's protocol version is one this
// check understands.
func versionOf(rep daemon.Reply) error {
	if daemon.Compatible(daemon.ProtocolVersion, rep.Version) {
		return nil
	}
	return &daemon.VersionError{Client: daemon.ProtocolVersion, Daemon: rep.Version}
}

func modeOf(rep daemon.Reply) string {
	if rep.Mode == "" {
		return "unknown mode"
	}
	return rep.Mode
}

// verdict is the check's own part of a decision, everything before
// the daemon is asked.
type verdict struct {
	exempt string   // the answer for an exempt principal or key
	why    string   // why exempt
	deny   string   // the check's own refusal; "" lets the daemon decide
	names  []string // the person's names to ask about
}

// judge applies the check's own rules in enforce mode's order.
func judge(mode, login string, p identity.Presented, e Env) (v verdict) {
	if p.IsCert {
		// A required principal is a role, never a person's name.
		for _, n := range p.Principals {
			if printable(n) && !slices.Contains(e.Cfg.RequirePrincipals, n) {
				v.names = append(v.names, n)
			}
		}
	} else if e.Users != nil {
		if n, ok := e.Users.Name(p.Fingerprint); ok {
			v.names = []string{n}
		}
	}
	if mode != "principals" && mode != "keys" {
		v.deny = "unknown mode"
		return v
	}
	if p.IsCert && mode == "keys" {
		v.deny = "certificate in keys mode"
		return v
	}
	if !p.IsCert && mode == "principals" {
		v.deny = "plain key in principals mode"
		return v
	}
	if p.IsCert {
		if len(p.Principals) == 0 {
			v.deny = "certificate has no principals"
			return v
		}
		for _, n := range p.Principals {
			if !printable(n) {
				v.deny = "certificate principal not printable"
				return v
			}
		}
	}

	exemptOut, why := "", ""
	if mode == "principals" {
		for _, n := range p.Principals {
			if slices.Contains(e.Cfg.BypassPrincipals, n) {
				exemptOut, why = lines(p.Principals), "exempt principal "+n
				break
			}
		}
	} else if slices.Contains(e.Cfg.BypassKeys, p.Fingerprint) {
		exemptOut, why = p.Line+"\n", "exempt key"
	}
	exempt := exemptOut != ""

	listed := slices.Contains(e.Cfg.Accounts, login)
	if !listed && privileged(login, e.UID) &&
		!(exempt && slices.Contains(e.Cfg.ExemptAccounts, login)) {
		if e.UID < 0 {
			v.deny = fmt.Sprintf("account %s: user id unknown and not listed in accounts", login)
		} else {
			v.deny = fmt.Sprintf("account %s is privileged and not listed in accounts", login)
		}
		return v
	}
	if exempt {
		v.exempt, v.why = exemptOut, why
		return v
	}

	// An unknown key may be a misspelt restriction; honouring the rest
	// of the file could loosen access, so only exemptions remain.
	if len(e.UnknownKeys) > 0 {
		v.deny = "config has unknown keys: " + strings.Join(e.UnknownKeys, ",")
		return v
	}
	if p.IsCert {
		for _, r := range e.Cfg.RequirePrincipals {
			if !slices.Contains(p.Principals, r) {
				v.deny = "missing required principal " + r
				return v
			}
		}
	}
	if len(v.names) == 0 {
		v.deny = "no name for key"
		return v
	}
	if !(listed || ownAccount(login, v.names)) {
		v.deny = fmt.Sprintf("account %s not permitted for %s",
			login, strings.Join(v.names, ","))
	}
	return v
}

// decide answers the login in enforce mode; deadline bounds reaching
// and asking the daemon together. judged is false for a keys query
// with nobody to judge, which is no refusal of a person: sshd sends
// one beside every certificate login, and for keys it accepts from
// authorized_keys files itself.
func decide(mode, login, keyType, key string, e Env, log *slog.Logger, deadline time.Time) (out, fp, why string, judged bool) {
	p, err := identity.Parse(keyType, key)
	if err != nil {
		return "", "", "unparseable key: " + err.Error(), true
	}
	fp = p.Fingerprint
	v := judge(mode, login, p, e)
	if v.exempt != "" {
		return v.exempt, fp, v.why, true
	}
	if mode == "keys" && p.IsCert {
		return "", fp, "certificate in keys mode", false
	}
	if mode == "keys" && len(v.names) == 0 {
		return "", fp, "no name for key", false
	}
	if v.deny != "" {
		return "", fp, v.deny, true
	}
	rep, err := ask(e, deadline, daemon.Request{
		Names: v.names, Fingerprint: fp, PID: e.PPID, Start: e.PStart,
		Login: login, Version: daemon.ProtocolVersion,
	})
	if err != nil {
		return "", fp, "daemon: " + err.Error(), true
	}
	if err := versionOf(rep); err != nil {
		// What the daemon's fields mean is not known: refuse.
		log.Warn("check: "+err.Error(), "login", login)
		return "", fp, err.Error(), true
	}
	if rep.Mode == "observe" {
		log.Warn("check: mode mismatch: check runs in enforce, daemon in observe; restart the daemon")
	}
	if !rep.Allow {
		return "", fp, "daemon denied: " + rep.Reason, true
	}
	if mode == "principals" {
		return lines(p.Principals), fp, "daemon allowed: " + rep.Reason, true
	}
	return p.Line + "\n", fp, "daemon allowed: " + rep.Reason, true
}

func lines(ss []string) string {
	var b bytes.Buffer
	for _, s := range ss {
		b.WriteString(s)
		b.WriteByte('\n')
	}
	return b.String()
}

// ownAccount reports whether login is the user part of one of the
// person's names. Empty never matches.
func ownAccount(login string, names []string) bool {
	if login == "" {
		return false
	}
	for _, n := range names {
		if rule.UserPart(n) == login {
			return true
		}
	}
	return false
}

// printable reports whether s can be one line of sshd output. sshd
// reads a principals line as options up to the last blank and cuts it
// at "#", so blanks and "#" are refused too.
func printable(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r == ' ' || r == '#' || unicode.IsControl(r) || r == unicode.ReplacementChar {
			return false
		}
	}
	return true
}

// ask connects and runs one request/reply exchange, all before
// deadline.
func ask(e Env, deadline time.Time, req daemon.Request) (daemon.Reply, error) {
	var rep daemon.Reply
	if e.Dial == nil {
		return rep, errors.New("no dialer")
	}
	left := time.Until(deadline)
	if left <= 0 {
		return rep, errors.New("time limit reached before dialling")
	}
	conn, err := e.Dial(left)
	if err != nil {
		return rep, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(deadline); err != nil {
		return rep, err
	}
	b, err := json.Marshal(req)
	if err != nil {
		return rep, err
	}
	line, extra, err := daemon.Exchange(conn, b, maxReply)
	if err != nil {
		return rep, err
	}
	if extra {
		return rep, errors.New("data after reply line")
	}
	if len(line) > maxReply {
		return rep, errors.New("reply too long")
	}
	line = bytes.TrimSuffix(line, []byte("\n"))
	if len(bytes.TrimSpace(line)) == 0 || bytes.TrimSpace(line)[0] != '{' {
		return rep, errors.New("reply is not a JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	if err := dec.Decode(&rep); err != nil {
		return daemon.Reply{}, fmt.Errorf("bad reply: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return daemon.Reply{}, errors.New("trailing data after reply")
	}
	return rep, nil
}

func logger(e Env) *slog.Logger {
	if e.Log == nil {
		return slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return e.Log
}
