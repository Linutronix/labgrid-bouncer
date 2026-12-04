// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package sshdconf

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Start is how the sshd that serves connections is started.
type Start struct {
	// Argv is its command line; nil when it could not be told.
	Argv []string
	// From names where Argv was read, as the subject of a sentence.
	From string
	// Why says why Argv could not be told.
	Why string
}

// StartOf finds the command line of the sshd that serves connections:
// the one running master's, when /proc holds its arguments as given;
// otherwise the ExecStart of the systemd unit that starts it (the
// master's own unit, else the active socket's service, else the sshd
// service that would start), with $VAR taken from the unit's
// environment; otherwise the master's process title, when it can be
// split back into the arguments with certainty. Anything less certain
// is not guessed: Argv is nil and Why says what was found.
func StartOf(ctx context.Context, s Sys, masters []Master) Start {
	if len(masters) > 1 {
		return Start{Why: fmt.Sprintf("%d sshd processes listen", len(masters))}
	}
	if len(masters) == 1 {
		m := masters[0]
		running := fmt.Sprintf("the running sshd (pid %d)", m.PID)
		if m.Argv != nil && !m.Title {
			return Start{Argv: m.Argv, From: running}
		}
		var why []string
		if m.Why != "" {
			why = append(why, running+": "+m.Why)
		}
		if unit := s.unitOf(m.PID); unit != "" && s.systemd() {
			st, err := s.unitStart(ctx, unit)
			switch {
			case err != nil:
				why = append(why, unit+": "+err.Error())
			case m.Argv != nil && !sameStart(s, m.Argv, st.Argv):
				return Start{Why: fmt.Sprintf("%s shows %q, but %s starts %q: it was started otherwise, or the unit changed since",
					running, strings.Join(m.Argv, " "), unit, strings.Join(st.Argv, " "))}
			default:
				return st
			}
		}
		if m.Argv != nil {
			return Start{Argv: m.Argv, From: running}
		}
		return Start{Why: strings.Join(why, "; ")}
	}
	if !s.systemd() {
		return Start{Why: "no sshd is running and systemd is not either, so nothing tells how sshd is started"}
	}
	unit, err := s.startUnit(ctx)
	if err != nil {
		return Start{Why: "no sshd is running; " + err.Error()}
	}
	st, err := s.unitStart(ctx, unit)
	if err != nil {
		return Start{Why: "no sshd is running; " + unit + ": " + err.Error()}
	}
	return st
}

// sameStart reports whether two command lines set sshd up alike.
func sameStart(s Sys, a, b []string) bool {
	sa, ea := s.WithCmdline(a)
	sb, eb := s.WithCmdline(b)
	return sa.Config == sb.Config && slices.Equal(sa.Args, sb.Args) && slices.Equal(ea, eb)
}

// unitOf is the systemd service whose cgroup holds pid, "" when none.
func (s Sys) unitOf(pid int) string {
	data, err := os.ReadFile(s.path("/proc/" + strconv.Itoa(pid) + "/cgroup"))
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(string(data), "\n") {
		f := strings.SplitN(l, ":", 3)
		if len(f) != 3 || (f[0] != "0" && f[1] != "name=systemd") {
			continue
		}
		if u := f[2][strings.LastIndexByte(f[2], '/')+1:]; strings.HasSuffix(u, ".service") {
			return u
		}
	}
	return ""
}

// startUnit is the service that starts sshd when no sshd runs: the
// one an active socket starts (per connection with Accept=yes), an
// active service, or else the first sshd service systemd has.
func (s Sys) startUnit(ctx context.Context) (string, error) {
	for _, u := range sockets {
		if !s.active(ctx, u) {
			continue
		}
		p, err := s.show(ctx, u, "Accept", "Triggers")
		if err != nil {
			return "", fmt.Errorf("%s is active: %w", u, err)
		}
		if p.get("Accept") == "yes" {
			return strings.TrimSuffix(u, ".socket") + "@0.service", nil
		}
		for _, t := range strings.Fields(p.get("Triggers")) {
			if strings.HasSuffix(t, ".service") {
				return t, nil
			}
		}
		return "", fmt.Errorf("%s is active and starts no service systemd names", u)
	}
	for _, u := range services {
		if s.active(ctx, u) {
			return u, nil
		}
	}
	for _, u := range services {
		if p, err := s.show(ctx, u, "LoadState"); err == nil && p.get("LoadState") == "loaded" {
			return u, nil
		}
	}
	return "", errors.New("systemd has no sshd service (" + strings.Join(services, ", ") + ")")
}

type props map[string][]string

func (p props) get(k string) string {
	if v := p[k]; len(v) > 0 {
		return v[0]
	}
	return ""
}

func (s Sys) show(ctx context.Context, unit string, keys ...string) (props, error) {
	args := []string{"show"}
	for _, k := range keys {
		args = append(args, "-p", k)
	}
	out, err := s.run(ctx, "systemctl", append(args, unit)...)
	if err != nil {
		return nil, fmt.Errorf("systemctl show failed: %w", err)
	}
	p := props{}
	for _, l := range strings.Split(string(out), "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			p[k] = append(p[k], v)
		}
	}
	return p, nil
}

var execArgv = regexp.MustCompile(`argv\[\]=(.*?) ; ignore_errors=`)

// unitStart reads sshd's command line from the unit's ExecStart, as
// systemctl show prints it (arguments joined with blanks), with $VAR
// and ${VAR} expanded from Environment and EnvironmentFiles.
func (s Sys) unitStart(ctx context.Context, unit string) (Start, error) {
	p, err := s.show(ctx, unit, "LoadState", "ExecStart", "Environment", "EnvironmentFiles")
	if err != nil {
		return Start{}, err
	}
	if st := p.get("LoadState"); st != "loaded" {
		return Start{}, fmt.Errorf("the unit is %s", st)
	}
	execs := execArgv.FindAllStringSubmatch(strings.Join(p["ExecStart"], "\n"), -1)
	if len(execs) != 1 {
		return Start{}, fmt.Errorf("%d ExecStart command lines", len(execs))
	}
	env, files, err := s.unitEnv(p)
	if err != nil {
		return Start{}, err
	}
	if err := s.managerEnv(ctx, execs[0][1], env); err != nil {
		return Start{}, err
	}
	var argv []string
	for _, w := range strings.Fields(execs[0][1]) {
		name, braced := "", false
		switch {
		case strings.HasPrefix(w, "${") && strings.HasSuffix(w, "}"):
			name, braced = w[2:len(w)-1], true
		case strings.HasPrefix(w, "$"):
			name = w[1:]
		case strings.Contains(w, "$"):
			return Start{}, fmt.Errorf("ExecStart argument %q cannot be expanded with certainty", w)
		default:
			argv = append(argv, w)
			continue
		}
		if !envName.MatchString(name) {
			return Start{}, fmt.Errorf("ExecStart argument %q cannot be expanded with certainty", w)
		}
		if braced {
			argv = append(argv, env[name])
			continue
		}
		argv = append(argv, strings.Fields(env[name])...)
	}
	if !Unambiguous(argv) {
		return Start{}, fmt.Errorf("ExecStart %q cannot be split into arguments with certainty", strings.Join(argv, " "))
	}
	if rel := relativeFile(argv); rel != "" {
		dir, err := s.workingDir(ctx, unit)
		if err != nil {
			return Start{}, fmt.Errorf("the command line names the relative path %s: %w", rel, err)
		}
		argv = inDir(argv, dir)
	}
	from := unit
	if len(files) > 0 {
		from += " (with " + strings.Join(files, ", ") + ")"
	}
	return Start{Argv: argv, From: from}, nil
}

// workingDir is the directory a relative file of the unit's command
// is read from: /, where systemd starts it by default and where a
// reload reads it. Another WorkingDirectory makes the first start and
// a reload read different files.
func (s Sys) workingDir(ctx context.Context, unit string) (string, error) {
	p, err := s.show(ctx, unit, "WorkingDirectory")
	if err != nil {
		return "", err
	}
	if d := strings.TrimLeft(p.get("WorkingDirectory"), "-!"); d != "" && filepath.Clean(d) != "/" {
		return "", fmt.Errorf("its WorkingDirectory is %s, so the file it read at start and the one a reload reads may differ", p.get("WorkingDirectory"))
	}
	return "/", nil
}

var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

var envRef = regexp.MustCompile(`\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?`)

// managerEnv adds to env what systemd's manager environment
// (systemctl set-environment, DefaultEnvironment=) gives a variable
// the command line names and the unit itself does not set: the unit's
// own settings win over it.
func (s Sys) managerEnv(ctx context.Context, cmdline string, env map[string]string) error {
	var need []string
	for _, m := range envRef.FindAllStringSubmatch(cmdline, -1) {
		if _, ok := env[m[1]]; !ok {
			need = append(need, m[1])
		}
	}
	if len(need) == 0 {
		return nil
	}
	out, err := s.run(ctx, "systemctl", "show-environment")
	if err != nil {
		return fmt.Errorf("systemd's manager environment cannot be read for %s: %w", strings.Join(need, ", "), err)
	}
	mgr := map[string]string{}
	for _, l := range strings.Split(string(out), "\n") {
		k, v, ok := strings.Cut(l, "=")
		if !ok || !slices.Contains(need, k) {
			continue
		}
		if strings.ContainsAny(v, "\"'\\$`") {
			return fmt.Errorf("systemd's manager environment sets %s to a value that cannot be read with certainty", k)
		}
		mgr[k] = v
	}
	for k, v := range mgr {
		env[k] = v
	}
	return nil
}

// unitEnv is the environment systemd gives the unit's command:
// Environment, then each EnvironmentFiles file in order, a later
// assignment winning. It returns the files read.
func (s Sys) unitEnv(p props) (map[string]string, []string, error) {
	env := map[string]string{}
	for _, l := range p["Environment"] {
		for _, a := range strings.Fields(l) {
			k, v, ok := strings.Cut(a, "=")
			if !ok || !envName.MatchString(k) || strings.ContainsAny(v, `"'\$`) {
				return nil, nil, fmt.Errorf("Environment %q cannot be read with certainty", l)
			}
			env[k] = v
		}
	}
	var files []string
	for _, l := range p["EnvironmentFiles"] {
		if l == "" {
			continue
		}
		path, opt, _ := strings.Cut(l, " (")
		ignore := strings.HasPrefix(opt, "ignore_errors=yes")
		data, err := os.ReadFile(s.path(path))
		if err != nil {
			if ignore && errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return nil, nil, fmt.Errorf("cannot read %s: %w", path, err)
		}
		if err := ParseEnvFile(data, env); err != nil {
			return nil, nil, fmt.Errorf("%s: %w", path, err)
		}
		files = append(files, path)
	}
	return env, files, nil
}

// ParseEnvFile reads the assignments of an environment file into env:
// blank and comment lines, and KEY=VALUE where VALUE is plain (no
// blank, quote, backslash or $) or wholly in double or single quotes
// with none of those inside. Anything else (export, continued lines,
// escapes, expansion) is an error: systemd and a shell read such a
// line differently, and its value cannot be told with certainty.
func ParseEnvFile(data []byte, env map[string]string) error {
	for i, raw := range strings.Split(string(data), "\n") {
		l := strings.TrimSpace(raw)
		if l == "" || l[0] == '#' || l[0] == ';' {
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok || !envName.MatchString(k) {
			return fmt.Errorf("line %d cannot be read with certainty", i+1)
		}
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
			if strings.ContainsAny(v, "\"'\\$`") {
				return fmt.Errorf("line %d cannot be read with certainty", i+1)
			}
		} else if strings.ContainsAny(v, " \t\"'\\$`;#") {
			return fmt.Errorf("line %d cannot be read with certainty", i+1)
		}
		env[k] = v
	}
	return nil
}
