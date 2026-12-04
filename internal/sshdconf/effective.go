// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package sshdconf

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// SSHD returns the server binary: "sshd" from PATH, else
// /usr/sbin/sshd. With a Root only Root/usr/sbin/sshd is considered.
func SSHD(s Sys) (string, error) {
	if s.Root == "" {
		if p, err := exec.LookPath("sshd"); err == nil {
			return p, nil
		}
	}
	const fallback = "/usr/sbin/sshd"
	if _, err := os.Stat(s.path(fallback)); err != nil {
		return "", fmt.Errorf("sshdconf: sshd not found in PATH or %s", fallback)
	}
	return fallback, nil
}

// Conn is a connection sshd -T -C describes. LPort 0 leaves lport
// out; sshd then fails on a "Match LocalPort" block.
type Conn struct {
	User, Host, Addr string
	LPort            int
}

// EffectiveAt is sshd's view for one connection: keys in lower case.
func EffectiveAt(ctx context.Context, s Sys, c Conn) (map[string]string, error) {
	for _, f := range []string{c.User, c.Host, c.Addr} {
		if f == "" || strings.ContainsAny(f, ",=") || strings.IndexFunc(f, unicode.IsSpace) >= 0 {
			return nil, fmt.Errorf("sshdconf: %q cannot be passed to sshd -C", f)
		}
	}
	spec := "user=" + c.User + ",host=" + c.Host + ",addr=" + c.Addr
	if c.LPort > 0 {
		spec += fmt.Sprintf(",lport=%d", c.LPort)
	}
	return effective(ctx, s, "-T", "-C", spec)
}

// Effective is sshd's own view: keys in lower case. user "" asks
// for the global view, the one no Match block but "Match all" changes;
// otherwise with "-C user=<user>,host=localhost,addr=127.0.0.1".
func Effective(ctx context.Context, s Sys, user string) (map[string]string, error) {
	if user == "" {
		args := []string{"-T"}
		if p, ok := unmatchedLPort(s); ok {
			args = append(args, "-C", fmt.Sprintf("lport=%d", p))
		}
		return effective(ctx, s, args...)
	}
	if strings.ContainsAny(user, ",=") || strings.IndexFunc(user, unicode.IsSpace) >= 0 {
		return nil, fmt.Errorf("sshdconf: user name %q cannot be passed to sshd -C", user)
	}
	return effective(ctx, s, "-T", "-C", "user="+user+",host=localhost,addr=127.0.0.1")
}

// AccountView is sshd's view for user when the connection matches no
// Match criterion but User and Group: "-C user=<user>" names no host,
// address, local address or routing domain, which sshd -T then takes
// as matching no Match criterion on them (servconf.c match_cfg_line,
// ci->test).
func AccountView(ctx context.Context, s Sys, user string) (map[string]string, error) {
	if user == "" || strings.ContainsAny(user, ",=") || strings.IndexFunc(user, unicode.IsSpace) >= 0 {
		return nil, fmt.Errorf("sshdconf: user name %q cannot be passed to sshd -C", user)
	}
	spec := "user=" + user
	if p, ok := unmatchedLPort(s); ok {
		spec += fmt.Sprintf(",lport=%d", p)
	}
	return effective(ctx, s, "-T", "-C", spec)
}

// unmatchedLPort is a local port no "Match LocalPort" names, when the
// files have such a block: sshd -T stops when one exists and -C has
// no lport, and LocalPort takes a single port. ok is false when no
// block names a local port.
func unmatchedLPort(s Sys) (port int, ok bool) {
	f, err := ReadFiles(s)
	if err != nil {
		return 0, false
	}
	named := map[int]bool{}
	for _, m := range f.Blocks {
		for _, c := range ParseCriteria(m.Criteria) {
			if c.Key == "localport" {
				n, _ := strconv.Atoi(c.Arg)
				named[n] = true
				ok = true
			}
		}
	}
	for port = 65535; named[port]; port-- {
	}
	return port, ok
}

func effective(ctx context.Context, s Sys, args ...string) (map[string]string, error) {
	bin, err := SSHD(s)
	if err != nil {
		return nil, err
	}
	out, err := s.runSSHD(ctx, bin, args...)
	if err != nil {
		return nil, fmt.Errorf("sshdconf: sshd -T: %w", err)
	}
	return parseEffective(out)
}

// parseEffective reads sshd -T output. sshd prints list settings
// (AllowUsers, DenyUsers, AllowGroups, DenyGroups, Port, HostKey,
// ListenAddress, AcceptEnv, SetEnv, Subsystem) one entry per line; the
// entries are kept in order, joined by a blank.
func parseEffective(out []byte) (map[string]string, error) {
	m := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		k, v, _ := strings.Cut(line, " ")
		k, v = strings.ToLower(k), strings.TrimSpace(v)
		if old, seen := m[k]; seen {
			v = old + " " + v
		}
		m[k] = v
	}
	return m, sc.Err()
}

// Test runs "sshd -t".
func Test(ctx context.Context, s Sys) error {
	bin, err := SSHD(s)
	if err != nil {
		return err
	}
	if _, err := s.runSSHD(ctx, bin, "-t"); err != nil {
		return fmt.Errorf("sshdconf: sshd -t: %w", err)
	}
	return nil
}

var privsepMissing = regexp.MustCompile(`Missing privilege separation directory: (/\S+)`)

// runSSHD runs sshd in test mode. Its privilege separation directory
// under /run is made by the sshd unit at start, so a socket-activated
// sshd whose service has not started yet fails every -t and -T; the
// directory is created as sshd's own init scripts do and sshd run
// once more. Only /run/sshd and /var/run/sshd are ever created; for
// any other path sshd's error is returned as it is.
func (s Sys) runSSHD(ctx context.Context, bin string, args ...string) ([]byte, error) {
	var pre []string
	if s.Config != "" {
		pre = append(pre, "-f", s.Config)
	}
	args = append(append(pre, s.Args...), args...)
	out, err := s.run(ctx, bin, args...)
	if err == nil {
		return out, nil
	}
	m := privsepMissing.FindStringSubmatch(err.Error())
	if m == nil {
		return out, err
	}
	dir := m[1]
	if dir != "/run/sshd" && dir != "/var/run/sshd" {
		return out, err
	}
	if merr := os.Mkdir(s.path(dir), 0o755); merr != nil {
		return out, err
	}
	if s.OnCreate != nil {
		s.OnCreate(dir)
	}
	if merr := os.Chmod(s.path(dir), 0o755); merr != nil {
		return out, err
	}
	return s.run(ctx, bin, args...)
}

// Problem is one difference between sshd's view and the block.
type Problem struct {
	User string // "" for the global view
	Text string
}

func (b Block) expected() [][2]string {
	return [][2]string{
		{"authorizedprincipalscommand", b.command("principals")},
		{"authorizedprincipalscommanduser", b.User},
		{"authorizedkeyscommand", b.command("keys")},
		{"authorizedkeyscommanduser", b.User},
		{"authorizedprincipalsfile", "none"},
	}
}

// ViewConns are the connections an account's view is taken for: one
// from this host and one from elsewhere, so that a Match Address
// block for either is seen. ViewNames name them in findings.
var (
	ViewConns = [2]Conn{
		{Host: "localhost", Addr: "127.0.0.1"},
		{Host: "example.invalid", Addr: "192.0.2.1"},
	}
	ViewNames = [2]string{"from this host", "from elsewhere"}
)

// Port is the first port in sshd's view m, 22 when it names none:
// sshd -T -C needs lport whenever a block uses LocalPort.
func Port(m map[string]string) int {
	if f := strings.Fields(m["port"]); len(f) > 0 {
		if n, err := strconv.Atoi(f[0]); err == nil && n > 0 {
			return n
		}
	}
	return 22
}

// Verify compares sshd's global view, and its view for every user in
// users and each of ViewConns, with b. It returns one problem per
// difference; a difference only in a user's view names that user (a
// Match block), and the connection when only one shows it.
func Verify(ctx context.Context, s Sys, b Block, users []string) ([]Problem, error) {
	global, err := Effective(ctx, s, "")
	if err != nil {
		return nil, err
	}
	var probs []Problem
	globalOK := map[string]bool{}
	for _, e := range b.expected() {
		if got := global[e[0]]; got != e[1] {
			probs = append(probs, Problem{Text: fmt.Sprintf("%s is %q, want %q", e[0], got, e[1])})
		} else {
			globalOK[e[0]] = true
		}
	}
	for _, u := range users {
		var views [2]map[string]string
		for i, c := range ViewConns {
			c.User, c.LPort = u, Port(global)
			if views[i], err = EffectiveAt(ctx, s, c); err != nil {
				return nil, err
			}
		}
		for _, e := range b.expected() {
			if !globalOK[e[0]] {
				continue
			}
			lo, re := views[0][e[0]], views[1][e[0]]
			var text string
			switch {
			case lo == e[1] && re == e[1]:
				continue
			case lo == re:
				text = fmt.Sprintf("%s is %q for this user, want %q (a Match block overrides it)", e[0], lo, e[1])
			case lo != e[1] && re != e[1]:
				text = fmt.Sprintf("%s is %q for this user %s and %q %s, want %q (a Match block overrides it)", e[0], lo, ViewNames[0], re, ViewNames[1], e[1])
			case lo != e[1]:
				text = fmt.Sprintf("%s is %q for this user %s, want %q (a Match block overrides it)", e[0], lo, ViewNames[0], e[1])
			default:
				text = fmt.Sprintf("%s is %q for this user %s, want %q (a Match block overrides it)", e[0], re, ViewNames[1], e[1])
			}
			probs = append(probs, Problem{User: u, Text: text})
		}
	}
	return probs, nil
}

// Previous is what is in force without the bouncer; sshd's "none"
// is "".
type Previous struct {
	PrincipalsFile, PrincipalsCommand, PrincipalsCommandUser string
	KeysCommand, KeysCommandUser                             string
}

// ReadPrevious must be called while the drop-in is absent.
func ReadPrevious(ctx context.Context, s Sys) (Previous, error) {
	if _, err := os.Lstat(s.dropIn()); err == nil {
		return Previous{}, ErrExists
	}
	m, err := Effective(ctx, s, "")
	if err != nil {
		return Previous{}, err
	}
	get := func(k string) string {
		if v := m[k]; v != "none" {
			return v
		}
		return ""
	}
	return Previous{
		PrincipalsFile:        get("authorizedprincipalsfile"),
		PrincipalsCommand:     get("authorizedprincipalscommand"),
		PrincipalsCommandUser: get("authorizedprincipalscommanduser"),
		KeysCommand:           get("authorizedkeyscommand"),
		KeysCommandUser:       get("authorizedkeyscommanduser"),
	}, nil
}
