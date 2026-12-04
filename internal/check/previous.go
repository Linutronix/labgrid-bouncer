// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package check

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/Linutronix/labgrid-bouncer/internal/config"
)

// maxPrevious bounds a previous principals file; a longer one counts
// as unreadable.
const maxPrevious = 64 << 10

// previous returns what sshd must read so that a certificate is
// judged as before the bouncer was installed (design section 10).
func previous(login string, e Env) string {
	log := logger(e)
	pattern := e.Cfg.PreviousPrincipalsFile
	// Without a valid previous file, any unrecognised setting may be a
	// slip in its name; answering by sshd's default could admit logins
	// the host's real rule refused.
	if (pattern == "" || !config.ValidPreviousFile(pattern)) && len(e.UnknownKeys) > 0 {
		log.Error("check: previous rule unknown: unrecognised setting " + e.UnknownKeys[0])
		return ""
	}
	if pattern == "" {
		// sshd's own rule: the login name must be a principal.
		if !printable(login) {
			return ""
		}
		return login + "\n"
	}
	// Answering with the login name here would be a different rule.
	if !config.ValidPreviousFile(pattern) {
		log.Error("check: previous rule unknown", "previous_principals_file", pattern)
		return ""
	}
	path, ok := expandFile(pattern, login, e.UID)
	if !ok {
		log.Error("check: previous principals file cannot be named",
			"previous_principals_file", pattern, "login", login, "uid", e.UID)
		return ""
	}
	if e.UID < 0 {
		// sshd reads the file as the account; who that is is unknown.
		log.Error("check: previous principals file: the account's user id is unknown", "login", login)
		return ""
	}
	b, err := readPrevious(path, login, e)
	if err != nil {
		log.Error("check: previous principals file", "err", err)
		return ""
	}
	return string(b)
}

// expandFile replaces %u, %U and %% in a principals file pattern;
// ok is false when %U is needed and the id is unknown, or when the
// login contains "/" or is "." or "..".
func expandFile(pattern, login string, uid int) (path string, ok bool) {
	var b strings.Builder
	for i := 0; i < len(pattern); i++ {
		if pattern[i] != '%' {
			b.WriteByte(pattern[i])
			continue
		}
		if i++; i == len(pattern) {
			return "", false
		}
		switch pattern[i] {
		case '%':
			b.WriteByte('%')
		case 'u':
			if strings.Contains(login, "/") || login == "." || login == ".." {
				return "", false
			}
			b.WriteString(login)
		case 'U':
			if uid < 0 {
				return "", false
			}
			b.WriteString(strconv.Itoa(uid))
		default:
			return "", false
		}
	}
	return b.String(), true
}

// readPrevious reads the file at path under sshd's safety rule, made
// at least as strict as any sshd's: the file and every directory up
// to "/" owned by root or the account, none writable by group or
// others; and only when the account (e.UID >= 0) could read it,
// through every directory the lookup passes, links included.
func readPrevious(path, login string, e Env) ([]byte, error) {
	real, err := usable(path, login, e)
	if err != nil {
		return nil, err
	}
	// O_NONBLOCK: a FIFO put in place after the check above must not
	// hang the login.
	f, err := os.OpenFile(real, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil {
		return nil, err
	} else if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", real)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxPrevious+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxPrevious {
		return nil, fmt.Errorf("%s is longer than %d bytes", real, maxPrevious)
	}
	return b, nil
}

// PreviousFileUsable applies the rule by which the check answers
// with the previous principals file at path for the account login
// with id e.UID and groups e.Groups: nil when it will, else why not.
// The file's size is not checked.
func PreviousFileUsable(path, login string, e Env) error {
	if e.UID < 0 {
		return fmt.Errorf("%s: the user id of account %s is unknown", path, login)
	}
	_, err := usable(path, login, e)
	return err
}

func usable(path, login string, e Env) (string, error) {
	real, dirs, err := walk(path)
	if err != nil {
		return "", err
	}
	// sshd checks the resolved path: a link may leave a safe tree.
	if err := safePath(real, e); err != nil {
		return "", err
	}
	if err := openTo(real, dirs, login, e); err != nil {
		return "", err
	}
	return real, nil
}

// walk resolves the absolute path as the kernel does and returns the
// final path and every directory a component was looked up in.
func walk(path string) (string, []string, error) {
	if !filepath.IsAbs(path) {
		return "", nil, fmt.Errorf("%s is not an absolute path", path)
	}
	var dirs []string
	cur, rest, links := "/", strings.Split(path, "/"), 0
	for len(rest) > 0 {
		c := rest[0]
		rest = rest[1:]
		if c == "" {
			continue
		}
		if !slices.Contains(dirs, cur) {
			dirs = append(dirs, cur)
		}
		switch c {
		case ".":
			continue
		case "..":
			cur = filepath.Dir(cur)
			continue
		}
		next := filepath.Join(cur, c)
		fi, err := os.Lstat(next)
		if err != nil {
			return "", nil, err
		}
		if fi.Mode()&fs.ModeSymlink == 0 {
			cur = next
			continue
		}
		if links++; links > 40 {
			return "", nil, fmt.Errorf("%s: too many links", path)
		}
		t, err := os.Readlink(next)
		if err != nil {
			return "", nil, err
		}
		if strings.HasPrefix(t, "/") {
			cur = "/"
		}
		rest = append(strings.Split(t, "/"), rest...)
	}
	return cur, dirs, nil
}

// safePath checks the absolute path p and every directory above it.
// With an unknown account id only root counts as a safe owner.
func safePath(p string, e Env) error {
	if !filepath.IsAbs(p) {
		return fmt.Errorf("%s is not an absolute path", p)
	}
	stat := statOf(e)
	for q := p; ; q = filepath.Dir(q) {
		uid, _, mode, err := stat(q)
		if err != nil {
			return err
		}
		switch {
		case q == p && !mode.IsRegular():
			return fmt.Errorf("%s is not a regular file", q)
		case q != p && !mode.IsDir():
			return fmt.Errorf("%s is not a directory", q)
		case uid != 0 && (e.UID < 0 || int64(uid) != int64(e.UID)):
			return fmt.Errorf("%s is owned by user id %d", q, uid)
		case mode.Perm()&0o022 != 0:
			return fmt.Errorf("%s is writable by group or others", q)
		}
		if q == "/" {
			return nil
		}
	}
}

// openTo checks that the account e.UID could read file and search
// every one of dirs. An access ACL can grant or deny beyond the mode
// bits, so a path carrying one is refused.
func openTo(file string, dirs []string, login string, e Env) error {
	if e.UID == 0 {
		return nil
	}
	var gids []uint32
	if e.Groups != nil {
		gids = e.Groups(login, e.UID)
	}
	acl := e.ACL
	if acl == nil {
		acl = hasACL
	}
	stat := statOf(e)
	for _, q := range append(slices.Clone(dirs), file) {
		uid, gid, mode, err := stat(q)
		if err != nil {
			return err
		}
		need := fs.FileMode(1) // search
		if q == file {
			need = 4 // read
		}
		if !allowed(e.UID, gids, uid, gid, mode, need) {
			return fmt.Errorf("account %d cannot read %s (mode %v)", e.UID, q, mode.Perm())
		}
		if has, err := acl(q); err != nil {
			return fmt.Errorf("%s: reading its access ACL: %w", q, err)
		} else if has {
			return fmt.Errorf("%s carries an access ACL", q)
		}
	}
	return nil
}

// allowed applies the kernel's permission rule for the account uid:
// the owner bits for the owner, else the group bits for a member,
// else the other bits. gids may miss groups (other sources than the
// files), so a non-member needs the group bits as well.
func allowed(uid int, gids []uint32, fuid, fgid uint32, mode, need fs.FileMode) bool {
	perm := mode.Perm()
	switch {
	case int64(fuid) == int64(uid):
		return perm&(need<<6) != 0
	case slices.Contains(gids, fgid):
		return perm&(need<<3) != 0
	default:
		return perm&(need<<3) != 0 && perm&need != 0
	}
}

func statOf(e Env) func(string) (uint32, uint32, fs.FileMode, error) {
	if e.Stat == nil {
		return osStat
	}
	return e.Stat
}

// hasACL is Env.ACL's default.
func hasACL(path string) (bool, error) {
	_, err := syscall.Getxattr(path, "system.posix_acl_access", nil)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, syscall.ENODATA), errors.Is(err, syscall.ENOTSUP):
		return false, nil
	default:
		return false, err
	}
}

// osStat is Env.Stat's default.
func osStat(path string) (uint32, uint32, fs.FileMode, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return 0, 0, 0, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, 0, errors.New(path + ": owner unknown")
	}
	return st.Uid, st.Gid, fi.Mode(), nil
}

// admits reports whether sshd, reading out as a principals list,
// would find one of principals in it. Per line, as OpenSSH's
// auth_process_principals and auth_check_principals_line do: stop at
// a NUL, drop leading blanks, cut at the first "#", skip an empty
// line, trim trailing blanks (not CR); the name follows the last
// space, else the last tab, and further blanks; it must equal a
// principal exactly. It decides only what is observed, never the
// answer.
func admits(out string, principals []string) bool {
	for _, line := range strings.Split(out, "\n") {
		if i := strings.IndexByte(line, 0); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimLeft(line, " \t")
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimRight(line, " \t")
		if line == "" {
			continue
		}
		name := line
		i := strings.LastIndexByte(line, ' ')
		if i < 0 {
			i = strings.LastIndexByte(line, '\t')
		}
		if i >= 0 {
			name = strings.TrimLeft(line[i:], " \t")
			if !optionsShape(line) {
				continue
			}
		}
		if name != "" && slices.Contains(principals, name) {
			return true
		}
	}
	return false
}

// sshd's key options, from auth-options.c; flags other than these two
// also take a "no-" prefix.
var (
	optionFlags  = []string{"restrict", "cert-authority", "port-forwarding", "agent-forwarding", "x11-forwarding", "pty", "user-rc", "touch-required", "verify-required"}
	optionValues = []string{"command", "principals", "from", "expiry-time", "environment", "permitopen", "permitlisten", "tunnel"}
)

// optionsShape reports whether the options leading s, up to the
// first blank outside quotes, have a shape sshd's sshauthopt_parse
// accepts: known names, comma-separated, values in double quotes.
// The values themselves are not checked, so a line sshd refuses for a
// bad value still counts as admitting; anything else that might be
// refused counts as not admitting.
func optionsShape(s string) bool {
	for len(s) > 0 && s[0] != ' ' && s[0] != '\t' {
		if s[0] == ',' { // an empty token, as sshauthopt_parse allows
			if s = s[1:]; s == "" {
				return false
			}
			continue
		}
		n := strings.IndexAny(s, "=, \t")
		if n < 0 {
			n = len(s)
		}
		name := strings.ToLower(s[:n])
		s = s[n:]
		if strings.HasPrefix(s, "=") {
			if !slices.Contains(optionValues, name) || !strings.HasPrefix(s, `="`) {
				return false
			}
			end := -1
			for i := 2; i < len(s); i++ {
				if s[i] == '\\' && i+1 < len(s) && s[i+1] == '"' {
					i++
				} else if s[i] == '"' {
					end = i
					break
				}
			}
			if end < 0 {
				return false
			}
			s = s[end+1:]
		} else {
			flag := strings.TrimPrefix(name, "no-")
			if !slices.Contains(optionFlags, flag) ||
				(flag != name && (flag == "restrict" || flag == "cert-authority")) {
				return false
			}
		}
		if s == "" || s[0] == ' ' || s[0] == '\t' {
			return true
		}
		if s[0] != ',' {
			return false
		}
		if s = s[1:]; s == "" {
			return false
		}
	}
	return true
}
