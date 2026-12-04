// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Linutronix/labgrid-bouncer/internal/sshdconf"
)

// fakeSE is a policy in miniature: the types it defines, the rules
// "STYPE TTYPE CLASS PERM" it allows and the transitions
// "STYPE TTYPE CLASS" it makes.
type fakeSE struct {
	types map[string]bool
	allow map[string]bool
	trans map[string]string
	files map[string]string
	procs map[int]string
	peers map[string]string
}

func ctxOf(t string) string  { return "system_u:object_r:" + t + ":s0" }
func procOf(t string) string { return "system_u:system_r:" + t + ":s0-s0:c0.c1023" }

// rhelSE is the RHEL family's policy as the check meets it: sshd and
// sshd-session in sshd_t, the binary bin_t, units of bin_t binaries in
// unconfined_service_t; with the module, the daemon's socket in
// labgrid_bouncer_sock_t.
func rhelSE(module bool) *fakeSE {
	f := &fakeSE{
		types: map[string]bool{"unconfined_service_t": true, "sshd_t": true, "bin_t": true,
			"var_run_t": true, "init_t": true, "sshd_exec_t": true},
		allow: map[string]bool{},
		trans: map[string]string{
			"init_t bin_t process":       "unconfined_service_t",
			"init_t sshd_exec_t process": "sshd_t",
		},
		files: map[string]string{
			"/usr/bin/labgrid-bouncer":          ctxOf("bin_t"),
			"/usr/libexec/openssh/sshd-session": ctxOf("bin_t"),
			"/usr/sbin/sshd":                    ctxOf("sshd_exec_t"),
		},
		procs: map[int]string{1: procOf("init_t"), 900: procOf("sshd_t")},
		peers: map[string]string{},
	}
	for _, r := range []string{
		"sshd_t bin_t file execute", "sshd_t bin_t file execute_no_trans",
		"sshd_t bin_t file read", "sshd_t bin_t file open",
		"sshd_t sshd_t unix_stream_socket create", "sshd_t sshd_t unix_stream_socket connect",
		"sshd_t sshd_t unix_stream_socket write", "sshd_t sshd_t unix_stream_socket read",
		"sshd_t var_run_t dir search", "sshd_t labgrid_bouncer_run_t dir search",
	} {
		f.allow[r] = true
	}
	if module {
		f.types["labgrid_bouncer_run_t"] = true
		f.types["labgrid_bouncer_sock_t"] = true
		f.types["labgrid_bouncer_v1_t"] = true
		f.allow["sshd_t labgrid_bouncer_run_t sock_file write"] = true
		f.allow["sshd_t labgrid_bouncer_sock_t unix_stream_socket connectto"] = true
		f.files["/run/labgrid-bouncer"] = ctxOf("labgrid_bouncer_run_t")
		f.files[seSock] = ctxOf("labgrid_bouncer_run_t")
		f.peers[seSock] = SELinuxSocketContext
	} else {
		f.files["/run/labgrid-bouncer"] = ctxOf("var_run_t")
		f.files[seSock] = ctxOf("var_run_t")
		f.peers[seSock] = "system_u:system_r:unconfined_service_t:s0"
	}
	return f
}

func (f *fakeSE) Enforcing() bool { return true }
func (f *fakeSE) Valid(ctx string) bool {
	return f.types[contextType(ctx)]
}
func (f *fakeSE) Create(scon, tcon, class string) (string, error) {
	if t, ok := f.trans[contextType(scon)+" "+contextType(tcon)+" "+class]; ok {
		return procOf(t), nil
	}
	return scon, nil
}
func (f *fakeSE) Allowed(scon, tcon, class, perm string) (bool, error) {
	return f.allow[contextType(scon)+" "+contextType(tcon)+" "+class+" "+perm], nil
}
func (f *fakeSE) FileContext(p string) (string, error) {
	if c, ok := f.files[p]; ok {
		return c, nil
	}
	return "", errors.New("no such file " + p)
}
func (f *fakeSE) ProcContext(pid int) (string, error) {
	if c, ok := f.procs[pid]; ok {
		return c, nil
	}
	return "", errors.New("no such process")
}
func (f *fakeSE) PeerContext(p string) (string, error) {
	if c, ok := f.peers[p]; ok {
		return c, nil
	}
	return "", errors.New("connection refused")
}

const (
	seBin  = "/usr/bin/labgrid-bouncer"
	seSock = "/run/labgrid-bouncer/check.sock"
)

func sePath(socket string) SELinuxPath {
	return SELinuxPath{SSHD: []int{900}, SSHDBinary: "/usr/sbin/sshd",
		Session: "/usr/libexec/openssh/sshd-session", Binary: seBin, Socket: socket}
}

func TestSELinuxReachWithModule(t *testing.T) {
	for _, socket := range []string{"", seSock} {
		p, err := SELinuxReach(rhelSE(true), sePath(socket))
		if err != nil || p != nil {
			t.Errorf("socket %q: %v, %v", socket, p, err)
		}
	}
}

func TestSELinuxReachModuleMissing(t *testing.T) {
	for _, socket := range []string{"", seSock} {
		p, err := SELinuxReach(rhelSE(false), sePath(socket))
		if err != nil || p == nil || !p.Missing || p.Foreign {
			t.Fatalf("socket %q: %+v, %v", socket, p, err)
		}
		want := "the SELinux module labgrid_bouncer is not loaded: sshd's check runs in sshd_t, and SELinux refuses it what it needs: " +
			"sshd_t may not write sock_file var_run_t; sshd_t may not connectto unix_stream_socket unconfined_service_t"
		if p.String() != want {
			t.Errorf("socket %q:\n%s\nwant\n%s", socket, p, want)
		}
	}
}

// A policy that already lets sshd_t in (here: sshd_t permissive, which
// the kernel's answer carries) needs no module.
func TestSELinuxReachAllowedWithoutModule(t *testing.T) {
	f := rhelSE(false)
	f.allow["sshd_t var_run_t sock_file write"] = true
	f.allow["sshd_t unconfined_service_t unix_stream_socket connectto"] = true
	for _, socket := range []string{"", seSock} {
		if p, err := SELinuxReach(f, sePath(socket)); err != nil || p != nil {
			t.Errorf("socket %q: %+v, %v", socket, p, err)
		}
	}
}

// Debian's reference policy has no unconfined_service_t; the module
// does not load there.
func TestSELinuxReachForeignPolicy(t *testing.T) {
	f := rhelSE(false)
	delete(f.types, "unconfined_service_t")
	p, err := SELinuxReach(f, sePath(seSock))
	if err != nil || p == nil || !p.Foreign || len(p.Denied) == 0 {
		t.Fatalf("%+v, %v", p, err)
	}
	// What cannot be read there is not an error either.
	delete(f.files, seBin)
	p, err = SELinuxReach(f, sePath(seSock))
	if err != nil || p == nil || !p.Foreign || p.String() != "the policy is not the RHEL family's targeted policy (it has no unconfined_service_t), for which the module labgrid_bouncer is written" {
		t.Fatalf("%+v, %v", p, err)
	}
}

// The module is loaded but the socket kept the label it had before
// (a daemon started before the module was loaded, or a socket
// outside /run/labgrid-bouncer).
func TestSELinuxReachSocketLabel(t *testing.T) {
	f := rhelSE(true)
	f.files[seSock] = ctxOf("var_run_t")
	if p, err := SELinuxReach(f, sePath("")); err != nil || p != nil {
		t.Errorf("policy alone: %v, %v", p, err)
	}
	p, err := SELinuxReach(f, sePath(seSock))
	if err != nil || p == nil || p.Missing {
		t.Fatalf("%+v, %v", p, err)
	}
	want := "sshd_t may not write sock_file var_run_t"
	if len(p.Denied) != 1 || p.Denied[0] != want || p.Domain != "sshd_t" {
		t.Errorf("%+v, want %q", p, want)
	}
}

// A daemon whose socket did not get the module's type (it runs in a
// domain the module does not name) is not reachable.
func TestSELinuxReachDaemonSocket(t *testing.T) {
	f := rhelSE(true)
	f.peers[seSock] = "system_u:system_r:unconfined_service_t:s0"
	p, err := SELinuxReach(f, sePath(seSock))
	if err != nil || p == nil || len(p.Denied) != 1 || p.Denied[0] != "sshd_t may not connectto unix_stream_socket unconfined_service_t" {
		t.Fatalf("%+v, %v", p, err)
	}
}

// Each exec on the way may change the domain: sshd-session first, then
// the check; each needs its transition and entrypoint.
func TestSELinuxReachTransitions(t *testing.T) {
	f := rhelSE(true)
	f.types["sess_exec_t"] = true
	f.files["/usr/libexec/openssh/sshd-session"] = ctxOf("sess_exec_t")
	f.trans["sshd_t sess_exec_t process"] = "sess_t"
	f.allow["sshd_t sess_exec_t file execute"] = true
	f.allow["sshd_t sess_t process transition"] = true
	p, err := SELinuxReach(f, sePath(seSock))
	if err != nil || p == nil || p.Domain != "sess_t" {
		t.Fatalf("%+v, %v", p, err)
	}
	want := []string{
		"sess_t may not entrypoint file sess_exec_t",
		"sess_t may not execute file bin_t",
		"sess_t may not execute_no_trans file bin_t",
		"sess_t may not read file bin_t",
		"sess_t may not open file bin_t",
		"sess_t may not create unix_stream_socket sess_t",
		"sess_t may not connect unix_stream_socket sess_t",
		"sess_t may not write unix_stream_socket sess_t",
		"sess_t may not read unix_stream_socket sess_t",
		"sess_t may not search dir labgrid_bouncer_run_t",
		"sess_t may not write sock_file labgrid_bouncer_run_t",
		"sess_t may not connectto unix_stream_socket labgrid_bouncer_sock_t",
	}
	if strings.Join(p.Denied, "|") != strings.Join(want, "|") {
		t.Errorf("denied\n%q\nwant\n%q", p.Denied, want)
	}
	// Without sshd-session (OpenSSH before 9.8) sshd runs the check.
	path := sePath(seSock)
	path.Session = ""
	if p, err := SELinuxReach(f, path); err != nil || p != nil {
		t.Errorf("no sshd-session: %+v, %v", p, err)
	}
}

// Every sshd that accepts connections is asked; one that the policy
// refuses is enough.
func TestSELinuxReachEveryMaster(t *testing.T) {
	f := rhelSE(true)
	f.types["other_sshd_t"] = true
	f.procs[901] = procOf("other_sshd_t")
	path := sePath(seSock)
	path.SSHD = []int{900, 901}
	p, err := SELinuxReach(f, path)
	if err != nil || p == nil || p.Domain != "other_sshd_t" {
		t.Fatalf("%+v, %v", p, err)
	}
}

// Without a running listener (socket activation), the domain is the
// one pid 1 gives sshd's binary.
func TestSELinuxReachNoListener(t *testing.T) {
	f := rhelSE(true)
	path := sePath(seSock)
	path.SSHD = nil
	if p, err := SELinuxReach(f, path); err != nil || p != nil {
		t.Errorf("%+v, %v", p, err)
	}
	delete(f.files, "/usr/sbin/sshd")
	if _, err := SELinuxReach(f, path); err == nil || !strings.Contains(err.Error(), "no running sshd") {
		t.Errorf("no sshd binary: %v", err)
	}
}

func TestSELinuxReachUnknown(t *testing.T) {
	f := rhelSE(true)
	delete(f.peers, seSock)
	if _, err := SELinuxReach(f, sePath(seSock)); err == nil {
		t.Error("daemon not listening: no error")
	}
	path := sePath("")
	path.Binary = "/usr/local/bin/missing"
	if _, err := SELinuxReach(rhelSE(true), path); err == nil {
		t.Error("binary without context: no error")
	}
}

func TestSELinuxModuleVersion(t *testing.T) {
	f := rhelSE(true)
	if !SELinuxModuleLoaded(f) || !SELinuxModuleCurrent(f) {
		t.Error("current module not seen")
	}
	delete(f.types, "labgrid_bouncer_v1_t")
	if !SELinuxModuleLoaded(f) || SELinuxModuleCurrent(f) {
		t.Error("another version not told apart")
	}
}

// The embedded module declares the version and names the types and
// the path the code expects.
func TestSELinuxCIL(t *testing.T) {
	for _, want := range []string{
		fmt.Sprintf("(type labgrid_bouncer_v%d_t)", SELinuxModuleVersion),
		fmt.Sprintf("version %d,", SELinuxModuleVersion),
		"(type " + selinuxRunType + ")",
		"(type " + contextType(SELinuxSocketContext) + ")",
		"(roletype system_r " + contextType(SELinuxSocketContext) + ")",
		`(filecon "/var` + SELinuxRunDir + `(/.*)?"`,
		"(allow sshd_t labgrid_bouncer_run_t (sock_file (write)))",
		"(allow sshd_t labgrid_bouncer_sock_t (unix_stream_socket (connectto)))",
	} {
		if !strings.Contains(SELinuxCIL, want) {
			t.Errorf("module lacks %q", want)
		}
	}
	// No rule may name a type of other services as its target.
	rule := regexp.MustCompile(`(?m)^\(allow \S+ (\S+) `)
	for _, m := range rule.FindAllStringSubmatch(SELinuxCIL, -1) {
		if !strings.HasPrefix(m[1], "labgrid_bouncer_") {
			t.Errorf("rule on %s", m[1])
		}
	}
	if strings.Count(SELinuxCIL, "(") != strings.Count(SELinuxCIL, ")") {
		t.Error("unbalanced parentheses")
	}
}

func TestAccessGrants(t *testing.T) {
	for _, c := range []struct {
		answer string
		perm   uint32
		want   bool
		err    bool
	}{
		{"ffffffff ffffffff 0 fffffffe 1 0", 2, true, false},
		{"5 ffffffff 0 ffffffff 7 0", 2, false, false},
		{"5 ffffffff 0 ffffffff 7 0", 4, true, false},
		{"0 ffffffff 0 ffffffff 7 1", 2, true, false},
		{"0 ffffffff", 2, false, true},
		{"zz ffffffff 0 0 7 0", 2, false, true},
	} {
		got, err := accessGrants(c.answer, c.perm)
		if got != c.want || (err != nil) != c.err {
			t.Errorf("%q perm %x: %v, %v", c.answer, c.perm, got, err)
		}
	}
}

// fakeSelinuxfs is a selinuxfs tree with the class and permission
// files the kernel has, and a transaction recorder.
func fakeSelinuxfs(t *testing.T, answers map[string]string) (hostSELinux, *[]string) {
	t.Helper()
	root := t.TempDir()
	put := func(p, s string) {
		p = filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	put("sys/fs/selinux/enforce", "1")
	put("sys/fs/selinux/class/process/index", "2\n")
	put("sys/fs/selinux/class/sock_file/index", "13\n")
	put("sys/fs/selinux/class/sock_file/perms/write", "3\n")
	put("sys/fs/selinux/class/sock_file/perms/bad", "40\n")
	put("proc/1/attr/current", "system_u:system_r:init_t:s0\x00")
	var reqs []string
	h := HostSELinux(sshdconf.Sys{Root: root}).(hostSELinux)
	h.tx = func(name, req string) ([]byte, error) {
		reqs = append(reqs, name+": "+req)
		a, ok := answers[name]
		if !ok {
			return nil, errors.New("invalid argument")
		}
		return []byte(a), nil
	}
	return h, &reqs
}

func TestHostSELinux(t *testing.T) {
	h, reqs := fakeSelinuxfs(t, map[string]string{
		"access": "4 ffffffff 0 ffffffff 3 0",
		"create": "system_u:system_r:sshd_t:s0",
	})
	if !h.Enforcing() {
		t.Error("not enforcing")
	}
	ok, err := h.Allowed("a:b:sshd_t:s0", "a:b:x_t:s0", "sock_file", "write")
	if err != nil || !ok {
		t.Errorf("write: %v, %v", ok, err)
	}
	if _, err := h.Allowed("a:b:sshd_t:s0", "a:b:x_t:s0", "sock_file", "bad"); err == nil {
		t.Error("permission index 40: no error")
	}
	if _, err := h.Allowed("a:b:sshd_t:s0", "a:b:x_t:s0", "nosuch", "write"); err == nil {
		t.Error("unknown class: no error")
	}
	c, err := h.Create("system_u:system_r:init_t:s0", "system_u:object_r:sshd_exec_t:s0", "process")
	if err != nil || c != "system_u:system_r:sshd_t:s0" {
		t.Errorf("create: %q, %v", c, err)
	}
	if h.Valid("system_u:object_r:x_t:s0") {
		t.Error("context the kernel refused counts as valid")
	}
	if c, err := h.ProcContext(1); err != nil || c != "system_u:system_r:init_t:s0" {
		t.Errorf("pid 1: %q, %v", c, err)
	}
	if _, err := h.ProcContext(2); err == nil {
		t.Error("missing process: no error")
	}
	want := []string{
		"access: a:b:sshd_t:s0 a:b:x_t:s0 13",
		"create: system_u:system_r:init_t:s0 system_u:object_r:sshd_exec_t:s0 2",
		"context: system_u:object_r:x_t:s0\x00",
	}
	if strings.Join(*reqs, "|") != strings.Join(want, "|") {
		t.Errorf("requests %q, want %q", *reqs, want)
	}
	// Bit 3 is 4; an answer without it refuses.
	h2, _ := fakeSelinuxfs(t, map[string]string{"access": "3 ffffffff 0 ffffffff 3 0"})
	if ok, err := h2.Allowed("a:b:c_t:s0", "a:b:d_t:s0", "sock_file", "write"); err != nil || ok {
		t.Errorf("without the bit: %v, %v", ok, err)
	}
}

// With the module loaded, what is left denied names its object and
// what to do about that one, never "load the module" again.
func TestSELinuxRemedies(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  func(f *fakeSE)
		want []string
		not  string
	}{
		{"binary label", func(f *fakeSE) {
			f.types["user_home_t"] = true
			f.files[seBin] = ctxOf("user_home_t")
		}, []string{"the binary /usr/bin/labgrid-bouncer is labelled user_home_t", "semanage fcontext -a -t bin_t /usr/bin/labgrid-bouncer", "restorecon -v /usr/bin/labgrid-bouncer"}, "semodule"},
		{"sshd-session label", func(f *fakeSE) {
			f.types["etc_t"] = true
			f.files["/usr/libexec/openssh/sshd-session"] = ctxOf("etc_t")
		}, []string{"sshd-session (/usr/libexec/openssh/sshd-session) is labelled etc_t", "restorecon -v /usr/libexec/openssh/sshd-session"}, "semodule"},
		{"socket file label", func(f *fakeSE) {
			f.files[seSock] = ctxOf("var_run_t")
		}, []string{"labelled var_run_t, not labgrid_bouncer_run_t", "restorecon -Rv /run/labgrid-bouncer", "restart the daemon"}, "semodule"},
		{"daemon's socket label", func(f *fakeSE) {
			f.peers[seSock] = "system_u:system_r:unconfined_service_t:s0"
		}, []string{"the daemon's listening socket is labelled unconfined_service_t, not labgrid_bouncer_sock_t", "restart the daemon"}, "semodule"},
		{"rule missing from the module", func(f *fakeSE) {
			delete(f.allow, "sshd_t labgrid_bouncer_sock_t unix_stream_socket connectto")
		}, []string{"the loaded module lacks a rule", SELinuxLoadFix}, "restorecon"},
	} {
		f := rhelSE(true)
		tc.set(f)
		p, err := SELinuxReach(f, sePath(seSock))
		if err != nil || p == nil || p.Missing {
			t.Fatalf("%s: %+v, %v", tc.name, p, err)
		}
		got := strings.Join(p.Remedies(), "\n")
		for _, w := range tc.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: remedies lack %q:\n%s", tc.name, w, got)
			}
		}
		if strings.Contains(got, tc.not) {
			t.Errorf("%s: remedies have %q:\n%s", tc.name, tc.not, got)
		}
	}
}
