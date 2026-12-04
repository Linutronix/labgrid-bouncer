// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package sshdconf

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Match is a Match block as sshd reads it. A block ends with the file
// it is in.
type Match struct {
	File     string // host path
	Line     int
	Criteria []string
	// Parent is the block an Include was in when it read this block's
	// file: sshd applies this block only where both match.
	Parent *Match
}

// Where names the block and the blocks it is nested in.
func (m *Match) Where() string {
	w := fmt.Sprintf("%s line %d (Match %s)", m.File, m.Line, strings.Join(m.Criteria, " "))
	if m.Parent != nil {
		w += ", within " + m.Parent.Where()
	}
	return w
}

// Setting is one keyword line other than Match and Include.
type Setting struct {
	Seq     int    // position in reading order
	File    string // host path
	Line    int
	Keyword string // lower case
	Args    []string
	Match   *Match // nil at global level
}

// ReadProblem is a place in sshd's files that could not be read or
// understood; the settings there are unknown.
type ReadProblem struct {
	Seq         int
	Where, What string
}

// Files is sshd's configuration as sshd reads it.
type Files struct {
	Settings []Setting
	Blocks   []*Match
	Read     []string // host paths of the files read, in order
	// Dirs are the directories of every Include argument (or, for a
	// wildcard directory, of what it matched): a file removed or
	// renamed there changes only the directory. sshd_config's own
	// directory is not one, unless an Include names it: other tools
	// rewrite files there, and sshd_config is in Read.
	Dirs     []string
	Problems []ReadProblem
	// DropIn is the Seq at which a global-level Include reads the
	// drop-in (or would read it, were it there); -1 when none does.
	DropIn int
}

const maxDepth = 16 // SERVCONF_MAX_DEPTH

// ReadFiles reads sshd_config and every file it includes, in sshd's
// order (servconf.c): Include globs sorted, relative paths under
// /etc/ssh, no "~" expansion, wildcards skipping dotfiles. An
// included file starts in the block its Include was in. The error is
// only for an unreadable sshd_config.
func ReadFiles(s Sys) (Files, error) {
	f := Files{DropIn: -1}
	if _, err := os.ReadFile(s.path(s.ConfigPath())); err != nil {
		return f, err
	}
	seq := 0
	problem := func(where, what string) {
		f.Problems = append(f.Problems, ReadProblem{seq, where, what})
		seq++
	}
	dropIn := filepath.Join(DropInDir, DropInName)
	dir := func(d string) {
		if !slices.Contains(f.Dirs, d) {
			f.Dirs = append(f.Dirs, d)
		}
	}
	var walk func(host string, outer *Match, depth int)
	walk = func(host string, outer *Match, depth int) {
		if depth > maxDepth {
			problem(host, "Include nested too deeply")
			return
		}
		data, err := os.ReadFile(s.path(host))
		if err != nil {
			var pe *fs.PathError
			if errors.As(err, &pe) {
				err = pe.Err
			}
			problem(host, "cannot be read ("+err.Error()+")")
			return
		}
		f.Read = append(f.Read, host)
		cur := outer
		for i, raw := range strings.Split(string(data), "\n") {
			at := fmt.Sprintf("%s line %d", host, i+1)
			kw, args, err := SplitLine(raw)
			if err != nil {
				problem(at, err.Error())
				continue
			}
			switch kw {
			case "":
			case "match":
				cur = &Match{File: host, Line: i + 1, Criteria: args, Parent: outer}
				f.Blocks = append(f.Blocks, cur)
			case "include":
				for _, arg := range args {
					if strings.HasPrefix(arg, "~") {
						problem(at, "Include "+arg+": sshd does not expand ~")
						continue
					}
					if !filepath.IsAbs(arg) {
						arg = "/etc/ssh/" + arg
					}
					if d := filepath.Dir(arg); !strings.ContainsAny(d, "*?[") {
						dir(d)
					}
					found, err := glob(s.Root, arg)
					if err != nil {
						problem(at, "Include "+arg+": "+err.Error())
						continue
					}
					slices.Sort(found)
					here := f.DropIn < 0 && cur == nil && globMatch(arg, dropIn)
					for _, file := range found {
						host := strings.TrimPrefix(file, s.Root)
						dir(filepath.Dir(host))
						if here && host >= dropIn {
							f.DropIn, here = seq, false
						}
						walk(host, cur, depth+1)
					}
					if here {
						f.DropIn = seq
					}
				}
			default:
				f.Settings = append(f.Settings, Setting{seq, host, i + 1, kw, args, cur})
				seq++
			}
		}
	}
	walk(s.ConfigPath(), nil, 0)
	return f, nil
}

// Included reports whether sshd reads the drop-in at global level,
// that is through an Include outside every Match block. Whether
// something else wins over the drop-in is Verify's business.
func Included(s Sys) (bool, error) {
	f, err := ReadFiles(s)
	return f.DropIn >= 0, err
}

var errQuote = errors.New("invalid quotes")

const configSpace = " \t\r\n"

// strdelim is OpenSSH's strdelim (misc.c): the next token of s ends
// at a blank, a quote or one "="; a quote starts a quoted part that
// joins the token. ok false is its NULL (an unmatched quote).
func strdelim(s *string, null *bool) (tok string, ok bool) {
	if *null {
		return "", false
	}
	old := *s
	i := strings.IndexAny(old, configSpace+`"=`)
	if i < 0 {
		*null = true
		return old, true
	}
	if old[i] == '"' {
		buf := old[:i] + old[i+1:]
		j := strings.IndexByte(buf[i:], '"')
		if j < 0 {
			return "", false
		}
		j += i
		*s = strings.TrimLeft(buf[j+1:], configSpace)
		return buf[:j], true
	}
	eq := old[i] == '='
	rest := strings.TrimLeft(old[i+1:], configSpace)
	if !eq && strings.HasPrefix(rest, "=") {
		rest = strings.TrimLeft(rest[1:], configSpace)
	}
	*s = rest
	return old[:i], true
}

// argvSplit is OpenSSH's argv_split (misc.c) with comments ending
// the line: blanks separate arguments, quotes are removed, a
// backslash escapes a quote, a backslash or (outside quotes) a blank,
// and a "#" that starts an argument ends the line.
func argvSplit(s string) ([]string, error) {
	var args []string
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' || s[i] == '\t' {
			continue
		}
		if s[i] == '#' {
			break
		}
		var arg []byte
		var quote byte
		for ; i < len(s); i++ {
			c := s[i]
			if c == '\\' && i+1 < len(s) && (s[i+1] == '\'' || s[i+1] == '"' || s[i+1] == '\\' || (quote == 0 && s[i+1] == ' ')) {
				i++
				arg = append(arg, s[i])
			} else if quote == 0 && (c == ' ' || c == '\t') {
				break
			} else if quote == 0 && (c == '"' || c == '\'') {
				quote = c
			} else if quote != 0 && c == quote {
				quote = 0
			} else {
				arg = append(arg, c)
			}
		}
		if quote != 0 {
			return nil, errQuote
		}
		args = append(args, string(arg))
	}
	return args, nil
}

// SplitLine splits a configuration line as sshd's
// process_server_config_line does: trailing blanks and form feeds
// go, the keyword (lower case) comes from strdelim, the arguments
// from argv_split. A line sshd ignores gives "".
func SplitLine(line string) (keyword string, args []string, err error) {
	line = strings.TrimRight(line, configSpace+"\f")
	if line == "" {
		return "", nil, nil
	}
	str, null := line, false
	kw, ok := strdelim(&str, &null)
	if ok && kw == "" {
		kw, ok = strdelim(&str, &null)
	}
	if !ok || kw == "" || kw[0] == '#' {
		return "", nil, nil
	}
	if null || str == "" {
		return "", nil, fmt.Errorf("no argument after keyword %q", kw)
	}
	args, err = argvSplit(str)
	if err != nil {
		return "", nil, err
	}
	return strings.ToLower(kw), args, nil
}

// glob is glob(3) as sshd calls it, without GLOB_PERIOD: unlike
// filepath.Glob, a wildcard does not match a leading dot. pat is a
// host path; the results carry root.
func glob(root, pat string) ([]string, error) {
	found, err := filepath.Glob(root + pat)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, f := range found {
		if !hidden(pat, strings.TrimPrefix(f, root)) {
			out = append(out, f)
		}
	}
	return out, nil
}

// globMatch reports whether glob(root, pat) would return host.
func globMatch(pat, host string) bool {
	ok, err := filepath.Match(pat, host)
	return err == nil && ok && !hidden(pat, host)
}

// hidden reports a dotfile component matched by a wildcard.
func hidden(pat, host string) bool {
	pc, fc := strings.Split(pat, "/"), strings.Split(host, "/")
	for i := range fc {
		if i < len(pc) && strings.ContainsAny(pc[i], "*?[") && !strings.HasPrefix(pc[i], ".") &&
			strings.HasPrefix(fc[i], ".") {
			return true
		}
	}
	return false
}
