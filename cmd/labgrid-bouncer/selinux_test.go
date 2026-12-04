// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/Linutronix/labgrid-bouncer/internal/daemon"
	"github.com/Linutronix/labgrid-bouncer/internal/install"
)

// seHost is an enforcing host's policy as the module meets it: sshd
// in sshd_t, the binary bin_t, units of bin_t binaries in
// unconfined_service_t, which, with the module loaded, labels its
// socket labgrid_bouncer_sock_t.
type seHost struct {
	rhel   bool // the policy has unconfined_service_t
	module bool // labgrid_bouncer is loaded
	old    bool // ... in another version than the binary's
	// sockType labels the running daemon's directory and socket; ""
	// is what the module gives them (var_run_t without it).
	sockType string
	// peerType labels the daemon's listening socket; "": what the
	// daemon gives it.
	peerType string
	noSSHD   bool   // /usr/sbin/sshd has no label
	binType  string // the binary's type; "": bin_t
}

func seCtx(t string) string { return "system_u:object_r:" + t + ":s0" }

func seType(ctx string) string {
	f := strings.SplitN(ctx, ":", 4)
	return f[2]
}

func (f *seHost) Enforcing() bool { return true }

func (f *seHost) Valid(ctx string) bool {
	t := seType(ctx)
	switch {
	case t == "unconfined_service_t":
		return f.rhel
	case t == "labgrid_bouncer_v1_t":
		return f.module && !f.old
	case strings.HasPrefix(t, "labgrid_bouncer_"):
		return f.module
	}
	return true
}

func (f *seHost) Create(scon, tcon, class string) (string, error) {
	if class == "process" && seType(scon) == "init_t" {
		switch seType(tcon) {
		case "bin_t":
			return "system_u:system_r:unconfined_service_t:s0", nil
		case "sshd_exec_t":
			return "system_u:system_r:sshd_t:s0-s0:c0.c1023", nil
		}
	}
	return scon, nil
}

func (f *seHost) Allowed(scon, tcon, class, perm string) (bool, error) {
	rule := seType(scon) + " " + seType(tcon) + " " + class
	switch rule {
	case "sshd_t bin_t file", "sshd_t sshd_t unix_stream_socket",
		"sshd_t var_run_t dir", "sshd_t labgrid_bouncer_run_t dir":
		return true, nil
	case "sshd_t labgrid_bouncer_run_t sock_file":
		return f.module && perm == "write", nil
	case "sshd_t labgrid_bouncer_sock_t unix_stream_socket":
		return f.module && perm == "connectto", nil
	}
	return false, nil
}

func (f *seHost) FileContext(p string) (string, error) {
	switch p {
	case testBin:
		if f.binType != "" {
			return seCtx(f.binType), nil
		}
		return seCtx("bin_t"), nil
	case "/usr/sbin/sshd":
		if !f.noSSHD {
			return seCtx("sshd_exec_t"), nil
		}
	case "/run/labgrid-bouncer", "/run/labgrid-bouncer/check.sock":
		switch {
		case f.sockType != "":
			return seCtx(f.sockType), nil
		case f.module:
			return seCtx("labgrid_bouncer_run_t"), nil
		}
		return seCtx("var_run_t"), nil
	}
	return "", errors.New("no context for " + p)
}

func (f *seHost) ProcContext(pid int) (string, error) {
	if pid == 1 {
		return "system_u:system_r:init_t:s0", nil
	}
	return "system_u:system_r:sshd_t:s0-s0:c0.c1023", nil
}

func (f *seHost) PeerContext(string) (string, error) {
	t := f.peerType
	switch {
	case t != "":
	case f.module:
		t = "labgrid_bouncer_sock_t"
	default:
		t = "unconfined_service_t"
	}
	return "system_u:system_r:" + t + ":s0", nil
}

// withSELinux makes h an enforcing host with a running sshd master.
func (h *fakeSetup) withSELinux(se *seHost) {
	h.se = se
	h.put("/proc/914/comm", "sshd\n", 0o644)
	h.put("/proc/914/cmdline", "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups\x00", 0o644)
}

const seMissing = "SELinux is enforcing and the SELinux module labgrid_bouncer is not loaded"

func TestSetupSELinuxModuleMissingStops(t *testing.T) {
	for _, args := range [][]string{{coord}, {coord, "--enforce"}} {
		h := newSetupHost(t)
		h.withSELinux(&seHost{rhel: true})
		msg := h.refused(t, args...)
		for _, want := range []string{seMissing, "every certificate login it gates is refused",
			"load the module (semodule comes with policycoreutils): labgrid-bouncer selinux-module > labgrid_bouncer.cil; semodule -i labgrid_bouncer.cil; then run setup again"} {
			if !strings.Contains(msg, want) {
				t.Errorf("%q: message lacks %q:\n%s", args, want, msg)
			}
		}
	}
}

func TestSetupSELinuxWithModule(t *testing.T) {
	for _, args := range [][]string{{coord}, {coord, "--enforce"}} {
		h := newSetupHost(t)
		h.withSELinux(&seHost{rhel: true, module: true})
		out, errb, code := h.setup(args...)
		if code != 0 {
			t.Fatalf("%q: code %d\n%s\n%s", args, code, out, errb)
		}
		if strings.Contains(out+errb, "not supported") {
			t.Errorf("%q: output:\n%s%s", args, out, errb)
		}
	}
}

// The policy allows it, but the running daemon's socket did not get
// the module's label: setup undoes its steps before sshd uses the
// drop-in.
func TestSetupSELinuxSocketLabelRollsBack(t *testing.T) {
	h := newSetupHost(t)
	h.withSELinux(&seHost{rhel: true, module: true, sockType: "var_run_t"})
	before := h.tree()
	out, errb, code := h.setup(coord, "--enforce")
	h.rolledBack(t, before, out, errb, code)
	if !strings.Contains(errb, "sshd's check runs in sshd_t, and SELinux refuses it what it needs: sshd_t may not write sock_file var_run_t") {
		t.Errorf("stderr:\n%s", errb)
	}
	if h.index("sshd ", true) >= 0 {
		t.Error("sshd ran with the drop-in")
	}
}

// A daemon that could not label its socket (it runs in a domain the
// module does not name) is not opened to sshd by the module.
func TestSetupSELinuxDaemonSocketRollsBack(t *testing.T) {
	h := newSetupHost(t)
	h.withSELinux(&seHost{rhel: true, module: true, peerType: "unconfined_service_t"})
	before := h.tree()
	out, errb, code := h.setup(coord)
	h.rolledBack(t, before, out, errb, code)
	if !strings.Contains(errb, "sshd_t may not connectto unix_stream_socket unconfined_service_t") {
		t.Errorf("stderr:\n%s", errb)
	}
}

// Without a running sshd (socket activation), the domain is the one
// systemd gives sshd's binary; without its label setup cannot tell.
func TestSetupSELinuxNoSSHD(t *testing.T) {
	h := newSetupHost(t)
	h.se = &seHost{rhel: true, module: true}
	if _, errb, code := h.setup(coord); code != 0 {
		t.Fatalf("code %d\n%s", code, errb)
	}
	h = newSetupHost(t)
	h.se = &seHost{rhel: true, module: true, noSSHD: true}
	msg := h.refused(t, coord)
	if !strings.Contains(msg, "SELinux is enforcing, and setup cannot tell whether its policy lets sshd's check reach the daemon: no running sshd, and no context for /usr/sbin/sshd") {
		t.Errorf("message:\n%s", msg)
	}
}

// A policy that lets sshd_t reach the daemon without the module (a
// site's own rules, or sshd_t permissive) is not stopped.
func TestSetupSELinuxAllowedWithoutModule(t *testing.T) {
	h := newSetupHost(t)
	h.withSELinux(&seHost{rhel: true})
	h.se = allowAll{h.se}
	if out, errb, code := h.setup(coord, "--enforce"); code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
}

type allowAll struct{ install.SELinux }

func (allowAll) Allowed(string, string, string, string) (bool, error) { return true, nil }

// Another policy than the RHEL family's (Debian's reference policy):
// as before the module existed.
func TestSetupSELinuxForeignPolicy(t *testing.T) {
	h := newSetupHost(t)
	h.withSELinux(&seHost{})
	if msg := h.refused(t, coord, "--enforce"); !strings.Contains(msg, selinuxUnsupported+": the policy is not the RHEL family's targeted policy") {
		t.Errorf("message:\n%s", msg)
	}
	out, errb, code := h.setup(coord)
	if code != 0 || !strings.Contains(errb, selinuxObserveLost) {
		t.Errorf("code %d\n%s\n%s", code, out, errb)
	}
}

func TestVerifySELinuxModule(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.withSELinux(&seHost{rhel: true, module: true})
	c.check()
	c.want(t, "ok", "SELinux: enforcing; its policy lets sshd's check reach the daemon's socket (module labgrid_bouncer)")
}

func TestVerifySELinuxDaemonDown(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.withSELinux(&seHost{rhel: true, module: true})
	c.down = errors.New("dial unix: no such file")
	c.check()
	c.want(t, "info", "SELinux: enforcing; its policy lets sshd's check reach the daemon's socket (module labgrid_bouncer), as far as the policy alone shows")
}

func TestVerifySELinuxModuleMissing(t *testing.T) {
	for _, mode := range []string{"observe", "enforce"} {
		c := newInstalled(t)
		if mode == "enforce" {
			c = newInstalled(t, "--enforce")
		}
		c.withSELinux(&seHost{rhel: true})
		c.check()
		level := map[string]string{"observe": "warn", "enforce": "error"}[mode]
		c.want(t, level, seMissing)
		if b := c.block(t, seMissing); !strings.Contains(b, "load the module: labgrid-bouncer selinux-module > labgrid_bouncer.cil; semodule -i labgrid_bouncer.cil; then systemctl restart labgrid-bouncer.service") {
			t.Errorf("%s: %s", mode, b)
		}
	}
}

func TestVerifySELinuxSocketLabel(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.withSELinux(&seHost{rhel: true, module: true, sockType: "var_run_t"})
	c.check()
	c.want(t, "error", "SELinux is enforcing and sshd's check runs in sshd_t, and SELinux refuses it what it needs", "sshd_t may not write sock_file var_run_t")
	if b := c.block(t, "SELinux is enforcing and sshd's"); !strings.Contains(b, "restorecon -Rv /run/labgrid-bouncer") ||
		strings.Contains(b, "semodule") {
		t.Error(b)
	}
}

func TestVerifySELinuxModuleVersion(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.withSELinux(&seHost{rhel: true, module: true, old: true})
	c.check()
	c.want(t, "warn", "SELinux: the loaded module labgrid_bouncer is not the version this binary carries (1)")
	if b := c.block(t, "SELinux: the loaded module"); !strings.Contains(b, "semodule -i labgrid_bouncer.cil; then systemctl restart") {
		t.Error(b)
	}
	c = newInstalled(t, "--enforce")
	c.withSELinux(&seHost{rhel: true, module: true})
	c.check()
	if strings.Contains(c.console, "the loaded module") {
		t.Error(c.console)
	}
}

func TestSELinuxModuleCommand(t *testing.T) {
	var out, errb strings.Builder
	if code := run([]string{"selinux-module"}, &out, &errb); code != 0 || out.String() != install.SELinuxCIL {
		t.Errorf("code %d\n%s", code, errb.String())
	}
	if code := run([]string{"selinux-module", "x"}, &out, &errb); code != 2 {
		t.Errorf("extra argument: code %d", code)
	}
}

func TestVerifySELinuxForeignPolicy(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.withSELinux(&seHost{})
	c.check()
	c.want(t, "error", selinuxUnsupported)
}

func TestRemoveSELinuxModuleKept(t *testing.T) {
	h := newSetupHost(t)
	h.withSELinux(&seHost{rhel: true, module: true})
	h.installed(t)
	out, errb, code := h.remove()
	if code != 0 || !strings.Contains(out, "kept the SELinux module: setup did not load it; semodule -r labgrid_bouncer removes it when it was loaded from labgrid_bouncer.cil, as setup says (semodule names a module after the file it was loaded from)") {
		t.Errorf("code %d\n%s\n%s", code, out, errb)
	}
	h2 := newSetupHost(t)
	h2.installed(t)
	if out, _, _ := h2.remove(); strings.Contains(out, "SELinux") {
		t.Errorf("without SELinux:\n%s", out)
	}
}

// With the module loaded, a binary sshd's domain may not execute is
// named with its label and what to do; loading the module again would
// change nothing.
func TestSetupSELinuxBinaryLabelStops(t *testing.T) {
	h := newSetupHost(t)
	h.withSELinux(&seHost{rhel: true, module: true, binType: "user_home_t"})
	msg := h.refused(t, coord)
	for _, want := range []string{"sshd_t may not execute file user_home_t",
		"the binary " + testBin + " is labelled user_home_t",
		"semanage fcontext -a -t bin_t " + testBin, "then run setup again"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message lacks %q:\n%s", want, msg)
		}
	}
	if strings.Contains(msg, "load the module") || strings.Contains(msg, "semodule") {
		t.Errorf("message says to load the module:\n%s", msg)
	}
}

func TestVerifySELinuxBinaryLabel(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.withSELinux(&seHost{rhel: true, module: true, binType: "user_home_t"})
	c.check()
	b := c.block(t, "SELinux is enforcing and sshd's")
	if !strings.Contains(b, "the binary "+testBin+" is labelled user_home_t") ||
		!strings.Contains(b, "restorecon -v "+testBin) ||
		strings.Contains(b, "/run/labgrid-bouncer") || strings.Contains(b, "semodule") {
		t.Error(b)
	}
}

// The probe runs in check-setup's own domain: on an enforcing host its
// ok line says so, next to the SELinux finding about sshd's domain.
func TestVerifySELinuxProbeDomain(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.withSELinux(&seHost{rhel: true})
	c.check()
	c.want(t, "ok", "check as labgrid-bouncer: runs, reads the configuration and reaches the socket as the service user from check-setup's own domain; whether sshd's domain may reach it is judged separately below")
	c = newInstalled(t, "--enforce")
	c.check()
	if strings.Contains(c.console, "check-setup's own domain") {
		t.Errorf("not enforcing:\n%s", c.console)
	}
}

// A daemon of another protocol version runs: the SELinux finding asks
// about its socket and never says it is not running.
func TestVerifySELinuxDaemonOtherVersion(t *testing.T) {
	c := newInstalled(t, "--enforce")
	c.withSELinux(&seHost{rhel: true, module: true})
	c.down = &daemon.VersionError{Client: daemon.ProtocolVersion, Daemon: 2}
	c.check()
	if strings.Contains(c.console, "not running") {
		t.Errorf("output:\n%s", c.console)
	}
	c.want(t, "ok", "SELinux: enforcing; its policy lets sshd's check reach the daemon's socket (module labgrid_bouncer)")
}
