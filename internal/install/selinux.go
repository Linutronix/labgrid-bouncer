// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"bytes"
	_ "embed"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Linutronix/labgrid-bouncer/internal/daemon"
	"github.com/Linutronix/labgrid-bouncer/internal/sshdconf"
)

// SELinuxModule is the policy module that lets sshd's check reach the
// daemon's socket on the RHEL family's targeted policy. Its source is
// SELinuxCIL; setup never loads it itself.
const SELinuxModule = "labgrid_bouncer"

// SELinuxCIL is the module, printed by "labgrid-bouncer selinux-module".
//
//go:embed labgrid_bouncer.cil
var SELinuxCIL string

// SELinuxModuleVersion is SELinuxCIL's version; the module declares
// the type labgrid_bouncer_vN_t for it.
const SELinuxModuleVersion = 1

// SELinuxLoadFix loads SELinuxCIL; semodule comes with policycoreutils.
const SELinuxLoadFix = "labgrid-bouncer selinux-module > " + SELinuxModule + ".cil; semodule -i " + SELinuxModule + ".cil"

// SELinuxSocketContext is the label the daemon gives its listening
// socket; sshd's check may connect to nothing else of the daemon's.
const SELinuxSocketContext = "system_u:system_r:labgrid_bouncer_sock_t:s0"

// SELinuxRunDir is the directory the module labels for the socket.
const SELinuxRunDir = "/run/labgrid-bouncer"

const (
	selinuxRunType = "labgrid_bouncer_run_t"
	// Defined by the RHEL family's targeted policy only; systemd
	// runs a unit whose binary is bin_t in it, and the module names
	// it.
	selinuxServiceType = "unconfined_service_t"
)

// SELinux is what setup and check-setup ask the kernel. Contexts are
// full ("user:role:type:level").
type SELinux interface {
	Enforcing() bool
	// Valid reports whether the loaded policy accepts the context.
	Valid(context string) bool
	// Create is the context the policy gives an object of class
	// created by scon from tcon; for "process", the domain scon
	// runs in after executing a file labelled tcon.
	Create(scon, tcon, class string) (string, error)
	// Allowed reports whether the policy grants scon perm on tcon.
	Allowed(scon, tcon, class, perm string) (bool, error)
	FileContext(path string) (string, error)
	ProcContext(pid int) (string, error)
	// PeerContext is the context of the socket listening at path,
	// against which connect(2) is checked.
	PeerContext(path string) (string, error)
}

// HostSELinux reads selinuxfs, /proc and extended attributes below
// s.Root.
func HostSELinux(s sshdconf.Sys) SELinux { return hostSELinux{root: s.Root} }

// SELinuxProblem says why sshd's check could not reach the daemon.
type SELinuxProblem struct {
	// Foreign: the policy is not the RHEL family's targeted policy,
	// for which the module is written.
	Foreign bool
	// Missing: the module is not loaded.
	Missing bool
	// Domain is the type the check runs in; Denied lists what the
	// policy refuses on the way, as "TYPE may not PERM CLASS TYPE".
	Domain string
	Denied []string
	// Denials are Denied by the step of the way each was met on, for
	// Remedies; Path is the way asked about.
	Denials []SELinuxDenial
	Path    SELinuxPath
}

// SELinuxDenial is one permission the policy refuses on the check's
// way: Source may not Perm Class Target (types), at Step.
type SELinuxDenial struct {
	Step                        SELinuxStep
	Source, Perm, Class, Target string
	// File is the type of the executed file, for the exec steps.
	File string
}

// SELinuxStep is a step on the check's way to the daemon.
type SELinuxStep int

const (
	StepSession  SELinuxStep = iota // sshd executes sshd-session
	StepBinary                      // the check's binary is executed
	StepSocket                      // the check uses a socket of its own
	StepDir                         // it looks up the socket's directory
	StepSockFile                    // it writes to the socket file
	StepDaemon                      // it connects to the daemon's socket
)

// Remedies says, for a problem with the module loaded, what to do
// about each denied object, in the order of the way; nil for a Foreign
// or Missing problem, whose remedy is the policy or the module itself.
func (p *SELinuxProblem) Remedies() []string {
	if p.Foreign || p.Missing {
		return nil
	}
	const load = "the loaded module lacks a rule sshd's check needs (it is another version than this binary's?): load this binary's module: " + SELinuxLoadFix
	var out []string
	add := func(s string) {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	for _, d := range p.Denials {
		switch d.Step {
		case StepSession:
			add(fmt.Sprintf("sshd-session (%s) is labelled %s, which %s may not execute as it needs: restore its label (restorecon -v %s), or reinstall OpenSSH's server package",
				p.Path.Session, d.File, d.Source, p.Path.Session))
		case StepBinary:
			add(fmt.Sprintf("the binary %s is labelled %s, which %s may not execute in its own domain; the module is written for a binary labelled bin_t, the label of /usr/bin and /usr/local/bin: restore its label (restorecon -v %s), and for a binary elsewhere label its path first (semanage fcontext -a -t bin_t %s)",
				p.Path.Binary, d.File, d.Source, p.Path.Binary, p.Path.Binary))
		case StepSocket:
			add(fmt.Sprintf("sshd's check runs in %s, a domain the module does not cover (it lets sshd_t connect): see which domain sshd runs in (ps -eZ | grep sshd) and restore the labels of OpenSSH's files with restorecon -v",
				d.Source))
		case StepDir, StepSockFile:
			if d.Target == selinuxRunType {
				add(load)
				continue
			}
			add(fmt.Sprintf("the socket's directory or file is labelled %s, not %s, which the module gives %s: keep the socket there, relabel it (restorecon -Rv %s) and restart the daemon",
				d.Target, selinuxRunType, SELinuxRunDir, SELinuxRunDir))
		case StepDaemon:
			if d.Target == contextType(SELinuxSocketContext) {
				add(load)
				continue
			}
			add(fmt.Sprintf("the daemon's listening socket is labelled %s, not %s: the daemon gives it that label when it starts under systemd with the module loaded; restart the daemon",
				d.Target, contextType(SELinuxSocketContext)))
		}
	}
	return out
}

func (p *SELinuxProblem) String() string {
	why := "sshd's check runs in " + p.Domain + ", and SELinux refuses it what it needs: " + strings.Join(p.Denied, "; ")
	switch {
	case p.Foreign:
		return "the policy is not the RHEL family's targeted policy (it has no " + selinuxServiceType + "), for which the module " + SELinuxModule + " is written"
	case p.Missing:
		return "the SELinux module " + SELinuxModule + " is not loaded: " + why
	}
	return why
}

// SELinuxPath is how a check gets from sshd to the daemon.
type SELinuxPath struct {
	// SSHD are the running sshd listeners; without one, the domain
	// systemd (pid 1) gives SSHDBinary is used.
	SSHD       []int
	SSHDBinary string
	// Session is sshd-session, which sshd executes for a connection
	// and which runs the check; "" when sshd runs it itself.
	Session string
	Binary  string
	// Socket is the running daemon's; "" asks about the labels the
	// module (or, without it, the policy) will give.
	Socket string
}

// SELinuxReach reports what keeps the check on path p from reaching
// the daemon's socket; nil when the policy allows every step. On a
// policy the module is not written for, what cannot be read is a
// Foreign problem, not an error, as it was before the module existed.
func SELinuxReach(se SELinux, p SELinuxPath) (*SELinuxProblem, error) {
	prob, err := reach(se, p)
	if err != nil && !se.Valid("system_u:system_r:"+selinuxServiceType+":s0") {
		return &SELinuxProblem{Foreign: true}, nil
	}
	return prob, err
}

func reach(se SELinux, p SELinuxPath) (*SELinuxProblem, error) {
	module := SELinuxModuleLoaded(se)
	bin, err := se.FileContext(p.Binary)
	if err != nil {
		return nil, err
	}
	var dir, sock, daemon string
	switch {
	case p.Socket != "":
		if dir, err = se.FileContext(filepath.Dir(p.Socket)); err != nil {
			return nil, err
		}
		if sock, err = se.FileContext(p.Socket); err != nil {
			return nil, err
		}
		if daemon, err = se.PeerContext(p.Socket); err != nil {
			return nil, err
		}
	case module:
		dir = "system_u:object_r:" + selinuxRunType + ":s0"
		sock, daemon = dir, SELinuxSocketContext
	default:
		dir = "system_u:object_r:var_run_t:s0"
		sock = dir
		init, err := se.ProcContext(1)
		if err != nil {
			return nil, err
		}
		if daemon, err = se.Create(init, bin, "process"); err != nil {
			return nil, err
		}
	}
	masters, err := sshdContexts(se, p)
	if err != nil {
		return nil, err
	}
	for _, master := range masters {
		w := &walk{se: se}
		domain := master
		if p.Session != "" {
			session, err := se.FileContext(p.Session)
			if err != nil {
				return nil, err
			}
			domain = w.exec(StepSession, domain, session)
		}
		domain = w.exec(StepBinary, domain, bin)
		for _, perm := range []string{"create", "connect", "write", "read"} {
			w.need(StepSocket, domain, domain, "unix_stream_socket", perm)
		}
		w.need(StepDir, domain, dir, "dir", "search")
		w.need(StepSockFile, domain, sock, "sock_file", "write")
		w.need(StepDaemon, domain, daemon, "unix_stream_socket", "connectto")
		if w.err != nil {
			return nil, w.err
		}
		if len(w.denied) > 0 {
			return &SELinuxProblem{
				Foreign: !se.Valid("system_u:system_r:" + selinuxServiceType + ":s0"),
				Missing: !module,
				Domain:  contextType(domain),
				Denied:  w.denied,
				Denials: w.denials,
				Path:    p,
			}, nil
		}
	}
	return nil, nil
}

// sshdContexts are the running listeners' contexts, or the one pid 1
// gives a started sshd.
func sshdContexts(se SELinux, p SELinuxPath) ([]string, error) {
	var out []string
	for _, pid := range p.SSHD {
		c, err := se.ProcContext(pid)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	if len(out) > 0 {
		return out, nil
	}
	init, err := se.ProcContext(1)
	if err != nil {
		return nil, err
	}
	sshd, err := se.FileContext(p.SSHDBinary)
	if err != nil {
		return nil, fmt.Errorf("no running sshd, and %w", err)
	}
	c, err := se.Create(init, sshd, "process")
	if err != nil {
		return nil, err
	}
	return []string{c}, nil
}

// walk collects the permissions the policy refuses on a check's way;
// the first error ends it.
type walk struct {
	se      SELinux
	denied  []string
	denials []SELinuxDenial
	err     error
	file    string // the type of the file being executed
}

func (w *walk) need(step SELinuxStep, s, t, class, perm string) {
	if w.err != nil {
		return
	}
	ok, err := w.se.Allowed(s, t, class, perm)
	if err != nil {
		w.err = err
		return
	}
	if !ok {
		w.denied = append(w.denied, fmt.Sprintf("%s may not %s %s %s", contextType(s), perm, class, contextType(t)))
		w.denials = append(w.denials, SELinuxDenial{Step: step, Source: contextType(s), Perm: perm,
			Class: class, Target: contextType(t), File: w.file})
	}
}

// exec is the domain after domain executes file, needing what execve
// checks: without a transition execute_no_trans and the file's
// opening, with one the transition and the new domain's entrypoint.
func (w *walk) exec(step SELinuxStep, domain, file string) string {
	if w.err != nil {
		return domain
	}
	w.file = contextType(file)
	defer func() { w.file = "" }()
	next, err := w.se.Create(domain, file, "process")
	if err != nil {
		w.err = err
		return domain
	}
	w.need(step, domain, file, "file", "execute")
	if next == domain {
		for _, perm := range []string{"execute_no_trans", "read", "open"} {
			w.need(step, domain, file, "file", perm)
		}
		return next
	}
	w.need(step, domain, next, "process", "transition")
	w.need(step, next, file, "file", "entrypoint")
	return next
}

// SELinuxModuleLoaded reports whether some version of the module is
// loaded.
func SELinuxModuleLoaded(se SELinux) bool {
	return se.Valid("system_u:object_r:" + selinuxRunType + ":s0")
}

// SELinuxModuleCurrent reports whether the loaded module is the
// version this binary carries.
func SELinuxModuleCurrent(se SELinux) bool {
	return se.Valid(fmt.Sprintf("system_u:object_r:labgrid_bouncer_v%d_t:s0", SELinuxModuleVersion))
}

func contextType(ctx string) string {
	f := strings.SplitN(ctx, ":", 4)
	if len(f) < 3 {
		return ctx
	}
	return f[2]
}

type hostSELinux struct {
	root string
	// tx replaces transact; only tests set it.
	tx func(name, req string) ([]byte, error)
}

func (h hostSELinux) fs(name string) string { return h.root + "/sys/fs/selinux/" + name }

func (h hostSELinux) Enforcing() bool { return SELinuxEnforcing(sshdconf.Sys{Root: h.root}) }

// transact is selinuxfs's request and answer on one open file.
func (h hostSELinux) transact(name, req string) ([]byte, error) {
	if h.tx != nil {
		return h.tx(name, req)
	}
	f, err := os.OpenFile(h.fs(name), os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if _, err := f.Write([]byte(req)); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := f.Read(buf)
	if err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf[:n], "\x00\n"), nil
}

func (h hostSELinux) Valid(ctx string) bool {
	_, err := h.transact("context", ctx+"\x00")
	return err == nil
}

func (h hostSELinux) class(class string) (string, error) {
	b, err := os.ReadFile(h.fs("class/" + class + "/index"))
	if err != nil {
		return "", fmt.Errorf("SELinux class %s: %w", class, err)
	}
	return strings.TrimSpace(string(b)), nil
}

func (h hostSELinux) Create(scon, tcon, class string) (string, error) {
	n, err := h.class(class)
	if err != nil {
		return "", err
	}
	b, err := h.transact("create", scon+" "+tcon+" "+n)
	if err != nil {
		return "", fmt.Errorf("SELinux: context for %s created by %s from %s: %w", class, scon, tcon, err)
	}
	return string(b), nil
}

func (h hostSELinux) Allowed(scon, tcon, class, perm string) (bool, error) {
	n, err := h.class(class)
	if err != nil {
		return false, err
	}
	pb, err := os.ReadFile(h.fs("class/" + class + "/perms/" + perm))
	if err != nil {
		return false, fmt.Errorf("SELinux permission %s %s: %w", class, perm, err)
	}
	bit, err := strconv.Atoi(strings.TrimSpace(string(pb)))
	if err != nil || bit < 1 || bit > 32 {
		return false, fmt.Errorf("SELinux permission %s %s: index %q", class, perm, pb)
	}
	b, err := h.transact("access", scon+" "+tcon+" "+n)
	if err != nil {
		return false, fmt.Errorf("SELinux: access of %s to %s: %w", scon, tcon, err)
	}
	return accessGrants(string(b), uint32(1)<<(bit-1))
}

// accessGrants reads selinuxfs's access answer, "allowed decided
// auditallow auditdeny seqno flags" in hex but seqno. A permissive
// domain (flags bit 0) is refused nothing.
func accessGrants(answer string, perm uint32) (bool, error) {
	f := strings.Fields(answer)
	if len(f) < 6 {
		return false, fmt.Errorf("SELinux access answer %q", answer)
	}
	allowed, err1 := strconv.ParseUint(f[0], 16, 32)
	flags, err2 := strconv.ParseUint(f[5], 16, 32)
	if err1 != nil || err2 != nil {
		return false, fmt.Errorf("SELinux access answer %q", answer)
	}
	return uint32(allowed)&perm != 0 || flags&1 != 0, nil
}

func (h hostSELinux) FileContext(path string) (string, error) {
	buf := make([]byte, 256)
	n, err := syscall.Getxattr(h.root+path, "security.selinux", buf)
	if err != nil {
		return "", fmt.Errorf("SELinux context of %s: %w", path, err)
	}
	return string(bytes.TrimRight(buf[:n], "\x00")), nil
}

func (h hostSELinux) ProcContext(pid int) (string, error) {
	b, err := os.ReadFile(h.root + "/proc/" + strconv.Itoa(pid) + "/attr/current")
	if err != nil {
		return "", fmt.Errorf("SELinux context of process %d: %w", pid, err)
	}
	return string(bytes.TrimRight(b, "\x00\n")), nil
}

func (h hostSELinux) PeerContext(path string) (string, error) {
	_, label, err := daemon.AskStatusLabel(h.root+path, 5*time.Second)
	if err != nil {
		return "", fmt.Errorf("SELinux context of the daemon's socket: %w", err)
	}
	return label, nil
}
