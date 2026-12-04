// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package sshdconf

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// ConfigPath is the file sshd reads first: -f's, else sshd_config.
func (s Sys) ConfigPath() string {
	if s.Config != "" {
		return s.Config
	}
	return sshdConfig
}

// Master is a running sshd that accepts connections, with its command
// line. setproctitle replaces the arguments with one title that joins
// them with blanks ("sshd: ARGV [listener] ..."): Argv is then read
// from the title, Title is set, and Argv is nil (Why says why) when
// the title cannot be split back into the arguments with certainty.
type Master struct {
	PID   int
	Argv  []string
	Title bool
	Why   string
}

// Masters lists the sshd processes that accept connections. A process
// holding a listening TCP socket is one. Where the socket table cannot
// be read, the title decides: before OpenSSH 9.8 a session's processes
// are also called sshd ("sshd: alice [priv]", "sshd: alice@pts/0") and
// outlive a restart of the master as children of pid 1; a master's
// title is "sshd: COMMAND [listener] ..." or its plain command line.
func Masters(s Sys) []Master {
	listen := s.listeningInodes()
	ents, err := os.ReadDir(s.path("/proc"))
	if err != nil {
		return nil
	}
	var out []Master
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 || s.comm(pid) != "sshd" {
			continue
		}
		m, listener := s.title(pid)
		switch {
		case len(listen) > 0 && !s.holdsListener(pid, listen):
			continue
		case len(listen) == 0 && !listener:
			continue
		}
		out = append(out, m)
	}
	slices.SortFunc(out, func(a, b Master) int { return a.PID - b.PID })
	return out
}

// title returns the process's command line and whether it is a
// listener's: a session title, a child of sshd and sshd -i are not.
func (s Sys) title(pid int) (Master, bool) {
	m := Master{PID: pid}
	b, err := os.ReadFile(s.path("/proc/" + strconv.Itoa(pid) + "/cmdline"))
	if err != nil {
		m.Why = "its command line cannot be read"
		return m, false
	}
	argv := strings.Split(strings.TrimRight(string(b), "\x00"), "\x00")
	if t, ok := strings.CutPrefix(strings.Join(argv, " "), "sshd: "); ok {
		m.Title = true
		cmd, _, listener := strings.Cut(t, " [listener]")
		if !listener {
			m.Why = fmt.Sprintf("its process title %q holds no complete command line", t)
			return m, false
		}
		if words := strings.Fields(cmd); Unambiguous(words) {
			m.Argv = words
		} else {
			m.Why = fmt.Sprintf("its process title %q cannot be split back into arguments with certainty", cmd)
		}
		s.resolveFiles(&m)
		return m, true
	}
	m.Argv = argv
	if c := s.comm(s.ppid(pid)); c == "sshd" || c == "sshd-session" || slices.Contains(argv[1:], "-i") {
		return m, false
	}
	s.resolveFiles(&m)
	return m, len(argv) > 0 && argv[0] != ""
}

// resolveFiles leaves the master's command line unknown when it names
// a relative file: sshd opened it from the directory it was started
// in, and /proc shows only the directory it is in now, which sshd
// changes (to /, where a reload then reads the path).
func (s Sys) resolveFiles(m *Master) {
	if m.Argv == nil || relativeFile(m.Argv) == "" {
		return
	}
	m.Why = fmt.Sprintf("its command line names the relative path %s, which sshd read from the directory it was started in; that directory cannot be told", relativeFile(m.Argv))
	m.Argv = nil
}

// fileOpts are sshd's options whose argument is a file sshd opens
// from its working directory.
const fileOpts = "fhc"

// mapFiles returns argv with f applied to the argument of every
// option in fileOpts.
func mapFiles(argv []string, f func(string) string) []string {
	out := slices.Clone(argv)
	for i := 1; i < len(out); i++ {
		a := out[i]
		if len(a) < 2 || a[0] != '-' {
			continue
		}
		for j := 1; j < len(a); j++ {
			c := a[j]
			if strings.IndexByte(sshdArgOpts, c) < 0 {
				continue
			}
			if !strings.ContainsRune(fileOpts, rune(c)) {
				if j+1 == len(a) {
					i++
				}
				break
			}
			if val := a[j+1:]; val != "" {
				out[i] = a[:j+1] + f(val)
			} else if i+1 < len(out) {
				i++
				out[i] = f(out[i])
			}
			break
		}
	}
	return out
}

// relativeFile is the first file argument of argv that is not an
// absolute path, "" when there is none.
func relativeFile(argv []string) string {
	rel := ""
	mapFiles(argv, func(v string) string {
		if rel == "" && !filepath.IsAbs(v) {
			rel = v
		}
		return v
	})
	return rel
}

// inDir returns argv with its relative file arguments taken from dir.
func inDir(argv []string, dir string) []string {
	return mapFiles(argv, func(v string) string {
		if filepath.IsAbs(v) {
			return v
		}
		return filepath.Join(dir, v)
	})
}

// Unambiguous reports whether words, an sshd command line whose
// arguments were joined with blanks, can only have been these
// arguments: a valid sshd command line with no word left over and
// every -o value in the KEYWORD=VALUE form. An argument that held a
// blank leaves a word over, or an -o value without its "=".
func Unambiguous(words []string) bool {
	if len(words) == 0 || strings.HasPrefix(words[0], "-") {
		return false
	}
	for i := 1; i < len(words); i++ {
		a := words[i]
		if len(a) < 2 || a[0] != '-' {
			return false
		}
		for j := 1; j < len(a); j++ {
			c := a[j]
			if strings.IndexByte(sshdArgOpts, c) < 0 {
				if strings.IndexByte(sshdFlagOpts, c) < 0 {
					return false
				}
				continue
			}
			val := a[j+1:]
			if val == "" {
				if i+1 >= len(words) {
					return false
				}
				i++
				val = words[i]
			}
			if c == 'o' && !strings.Contains(val, "=") {
				return false
			}
			break
		}
	}
	return true
}

// sshd's options that take an argument, and those that do not
// (sshd.c getopt string).
const (
	sshdArgOpts  = "CEbcfghkopu"
	sshdFlagOpts = "46DGQRTdeiqrtV"
)

// WithCmdline returns s set up to run sshd -t and -T as the master
// started with argv runs: -f becomes Config; -o, -p, -4, -6, -h, -c,
// -g and -u change settings and are passed along; -D, -d, -e, -i, -q,
// -E, -b, -k, -r and -R do not. Everything else is returned in extra.
func (s Sys) WithCmdline(argv []string) (out Sys, extra []string) {
	out = s
	out.Config, out.Args = "", nil
	for i := 1; i < len(argv); i++ {
		a := argv[i]
		if len(a) < 2 || a[0] != '-' {
			extra = append(extra, a)
			continue
		}
		for j := 1; j < len(a); j++ {
			c := a[j]
			if strings.IndexByte(sshdArgOpts, c) < 0 {
				switch c {
				case '4', '6':
					out.Args = append(out.Args, "-"+string(c))
				case 'D', 'd', 'e', 'i', 'q', 'r', 'R':
				default:
					extra = append(extra, "-"+string(c))
				}
				continue
			}
			val := a[j+1:]
			if val == "" {
				if i+1 >= len(argv) {
					extra = append(extra, "-"+string(c))
					break
				}
				i++
				val = argv[i]
			}
			switch c {
			case 'f':
				out.Config = val
			case 'o', 'p', 'h', 'c', 'g', 'u':
				out.Args = append(out.Args, "-"+string(c), val)
			case 'E', 'b', 'k':
			default:
				extra = append(extra, "-"+string(c), val)
			}
			break
		}
	}
	return out, extra
}
