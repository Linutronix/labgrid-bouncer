// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Linutronix/labgrid-bouncer/internal/config"
	"github.com/Linutronix/labgrid-bouncer/internal/daemon"
	"github.com/Linutronix/labgrid-bouncer/internal/install"
	"github.com/Linutronix/labgrid-bouncer/internal/sshdconf"
)

const (
	testBin    = "/usr/local/bin/labgrid-bouncer"
	dropInPath = sshdconf.DropInDir + "/" + sshdconf.DropInName
	svcLine    = "labgrid-bouncer:x:998:998::/nonexistent:/usr/sbin/nologin\n"
	svcGroup   = "labgrid-bouncer:x:998:\n"
)

// fakeSetup is a host under a temp root: sshd, systemd and the user
// tools are simulated by Run, the daemon by Ask.
type fakeSetup struct {
	t    *testing.T
	Root string

	mu     sync.Mutex
	calls  []string
	withIn []bool // whether the drop-in was in place at each call
	// masterRuns are the sshd command lines that carried a running
	// master's options; calls has them without.
	masterRuns []string

	prev   map[string]string            // sshd -T without the drop-in
	match  map[string]map[string]string // per-user overrides
	broken bool                         // sshd drops the principals command
	tFails func(dropIn bool) bool
	// privsep, when set, is the host path of a directory sshd needs:
	// until it exists sshd -t and -T fail as on a socket-activated
	// host whose service has not started.
	privsep string
	active  map[string]bool

	reloadFails, restartFails bool
	reloadsOK                 int  // reloads that succeed before reloadFails applies
	restartKeepsActive        bool // a failed restart leaves the unit running
	startFails                int
	probeFail                 string          // stderr of a failing probe
	probeHangs                bool            // the probe runs until stopped
	acl                       map[string]bool // host path -> carries an ACL

	enabled, silent bool
	running         bool              // labgrid-bouncer.service
	owner           map[string]uint32 // host path -> uid
	vars            map[string]string
	euid            int
	saves, failSave int
	onFailSave      func() // runs as the failing save fails
	stopped         string
	status          *daemon.Status                    // nil: a complete picture in the file's mode
	statusHook      func(daemon.Status) daemon.Status // changes each answer
	// probeResult answers for the daemon what it read of the probe
	// with nonce; nil: the probe was identified.
	probeResult func(nonce string) (daemon.StatusProbe, bool)
	probeNonces []string // nonces the daemon was asked about
	shown       string   // output of the systemctl command being run
	// optsFail, when set, is sshd's error for any run that carries
	// the running master's options.
	optsFail string
	se       install.SELinux // nil: the fake root's (none)
}

func newSetupHost(t *testing.T) *fakeSetup {
	t.Helper()
	h := &fakeSetup{
		t:    t,
		Root: t.TempDir(),
		prev: map[string]string{
			"authorizedprincipalsfile":        "none",
			"authorizedprincipalscommand":     "none",
			"authorizedprincipalscommanduser": "none",
			"authorizedkeyscommand":           "none",
			"authorizedkeyscommanduser":       "none",
			"authorizedkeysfile":              ".ssh/authorized_keys",
			"strictmodes":                     "yes",
			"pidfile":                         "/run/sshd.pid",
		},
		match:  map[string]map[string]string{},
		active: map[string]bool{"ssh.service": true},
		owner:  map[string]uint32{},
		vars:   map[string]string{},
		acl:    map[string]bool{},
	}
	if err := os.Chmod(h.Root, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"sshd", "groupadd", "useradd", "userdel", "groupdel"} {
		h.put("/usr/sbin/"+tool, "", 0o755)
	}
	h.put("/usr/bin/setpriv", "", 0o755)
	h.put(testBin, "binary", 0o755)
	h.put("/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nPort 22\n", 0o644)
	h.put("/etc/passwd", "root:x:0:0:root:/root:/bin/sh\nlabgrid:x:1000:1000::/home/labgrid:/bin/sh\n", 0o644)
	h.put("/etc/group", "root:x:0:\nlabgrid:x:1000:\n", 0o644)
	for _, d := range []string{sshdconf.DropInDir, "/run/systemd/system", "/etc/systemd/system", "/var/lib"} {
		h.mkdir(d)
	}
	return h
}

func (h *fakeSetup) mkdir(p string) {
	h.t.Helper()
	for d := p; d != "/"; d = filepath.Dir(d) {
		if err := os.MkdirAll(h.Root+d, 0o755); err != nil {
			h.t.Fatal(err)
		}
	}
	for d := p; d != "/"; d = filepath.Dir(d) {
		if err := os.Chmod(h.Root+d, 0o755); err != nil {
			h.t.Fatal(err)
		}
	}
}

func (h *fakeSetup) put(p, content string, mode fs.FileMode) {
	h.t.Helper()
	h.mkdir(filepath.Dir(p))
	if err := os.WriteFile(h.Root+p, []byte(content), mode); err != nil {
		h.t.Fatal(err)
	}
	if err := os.Chmod(h.Root+p, mode); err != nil {
		h.t.Fatal(err)
	}
}

// fakeSSHDLine is the fake sshd's own reading of a line, kept apart
// from setup's: quotes go, " #" starts a comment, the keyword ends
// at a blank or "=", and one "=" may stand between blanks.
func fakeSSHDLine(line string) (key, value string) {
	line = strings.ReplaceAll(line, `"`, "")
	if i := strings.Index(line, " #"); i >= 0 {
		line = line[:i]
	}
	f := strings.FieldsFunc(line, func(r rune) bool { return r == ' ' || r == '\t' || r == '=' })
	if len(f) == 0 || strings.HasPrefix(f[0], "#") {
		return "", ""
	}
	k := strings.ToLower(f[0])
	rest := strings.TrimSpace(strings.TrimLeft(line, " \t")[len(f[0]):])
	return k, strings.TrimSpace(strings.TrimPrefix(rest, "="))
}

func (h *fakeSetup) host(full string) string {
	if p := strings.TrimPrefix(full, h.Root); p != "" {
		return p
	}
	return "/"
}

func (h *fakeSetup) exists(p string) bool {
	_, err := os.Lstat(h.Root + p)
	return err == nil
}

func (h *fakeSetup) read(p string) string {
	b, _ := os.ReadFile(h.Root + p)
	return string(b)
}

func (h *fakeSetup) editLines(p string, f func(string) string) {
	if err := os.WriteFile(h.Root+p, []byte(f(h.read(p))), 0o644); err != nil {
		h.t.Fatal(err)
	}
}

// effective is sshd -T: global lines of sshd_config and the included
// files in byte order, first value wins, until the first Match; then
// h.prev for what no file sets; then the per-user overrides.
func (h *fakeSetup) effective(user string) string {
	m := map[string]string{}
	var scan func(p string) bool
	scan = func(p string) bool {
		for _, line := range strings.Split(h.read(p), "\n") {
			k, v := fakeSSHDLine(line)
			switch k {
			case "":
				continue
			case "match":
				return false
			case "include":
				for _, pat := range strings.Fields(v) {
					if !strings.HasPrefix(pat, "/") {
						pat = "/etc/ssh/" + pat
					}
					files, _ := filepath.Glob(h.Root + pat)
					sort.Strings(files)
					for _, f := range files {
						scan(strings.TrimPrefix(f, h.Root))
					}
				}
				continue
			}
			if _, ok := m[k]; !ok {
				m[k] = v
			}
		}
		return true
	}
	scan("/etc/ssh/sshd_config")
	for k, v := range h.prev {
		if _, ok := m[k]; !ok {
			m[k] = v
		}
	}
	if h.broken && h.exists(dropInPath) {
		m["authorizedprincipalscommand"] = "none"
	}
	for k, v := range h.match[user] {
		m[k] = v
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&b, "%s %s\n", k, m[k])
	}
	return b.String()
}

var errExit = errors.New("exit status 1")

func (h *fakeSetup) run(ctx context.Context, name string, arg ...string) ([]byte, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if name == "/usr/sbin/sshd" {
		if rest, _ := masterOptions(arg); len(rest) < len(arg) {
			h.masterRuns = append(h.masterRuns, strings.Join(append([]string{name}, arg...), " "))
			if h.optsFail != "" {
				return nil, errors.New(h.optsFail)
			}
			arg = rest
		}
	}
	line := strings.Join(append([]string{name}, arg...), " ")
	in := h.exists(dropInPath)
	h.calls = append(h.calls, line)
	h.withIn = append(h.withIn, in)
	tool := strings.TrimPrefix(name, h.Root+"/usr/sbin/")
	if name == "/usr/sbin/sshd" && h.privsep != "" && !h.exists(h.privsep) {
		return nil, errors.New("exit status 255: Missing privilege separation directory: " + h.privsep)
	}
	switch {
	case name == "/usr/sbin/sshd" && line == "/usr/sbin/sshd -t":
		if h.tFails != nil && h.tFails(in) {
			return nil, errors.New("exit status 255: bad configuration")
		}
		return nil, nil
	case name == "/usr/sbin/sshd" && len(arg) >= 1 && arg[0] == "-T":
		user := ""
		if len(arg) == 3 {
			user, _, _ = strings.Cut(strings.TrimPrefix(arg[2], "user="), ",")
		}
		return []byte(h.effective(user)), nil
	case tool == "groupadd":
		h.editLines("/etc/group", func(s string) string { return s + svcGroup })
	case tool == "useradd":
		h.editLines("/etc/passwd", func(s string) string { return s + svcLine })
	case tool == "userdel":
		h.editLines("/etc/passwd", func(s string) string { return strings.Replace(s, svcLine, "", 1) })
	case tool == "groupdel":
		h.editLines("/etc/group", func(s string) string { return strings.Replace(s, svcGroup, "", 1) })
	case name == "kill":
		return nil, nil
	case name == h.Root+"/usr/bin/setpriv":
		if h.probeHangs {
			h.mu.Unlock()
			<-ctx.Done()
			h.mu.Lock()
			return nil, ctx.Err()
		}
		if h.probeFail != "" {
			return nil, errors.New("exit status 1: " + h.probeFail)
		}
		return nil, nil
	case name == "journalctl":
		return []byte("serve: coordinator unreachable\n"), nil
	case name == "systemctl":
		h.shown = ""
		err := h.systemctl(arg)
		return []byte(h.shown), err
	default:
		return nil, fmt.Errorf("unexpected command %q", line)
	}
	return nil, nil
}

func (h *fakeSetup) systemctl(arg []string) error {
	unit := arg[len(arg)-1]
	switch arg[0] {
	case "show":
		return h.show(unit)
	case "show-environment":
		h.shown = "LANG=C.UTF-8\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin\n"
	case "daemon-reload":
	case "is-active":
		if !h.active[unit] {
			return errExit
		}
	case "enable":
		h.enabled, h.running = true, true
	case "disable":
		if !h.exists(install.UnitPath) {
			return errors.New("exit status 1: Failed to disable unit: Unit file " + unit + " does not exist.")
		}
		h.enabled, h.running = false, false
	case "stop":
		if !h.running {
			return errors.New("exit status 5: Failed to stop " + unit + ": Unit " + unit + " not loaded.")
		}
		h.running = false
	case "reload":
		if h.reloadFails {
			if h.reloadsOK > 0 {
				h.reloadsOK--
				return nil
			}
			return errExit
		}
	case "restart":
		if h.restartFails {
			h.active[unit] = h.restartKeepsActive
			return errExit
		}
	case "start":
		if h.startFails > 0 {
			h.startFails--
			return errExit
		}
		h.active[unit] = true
	default:
		return fmt.Errorf("unexpected systemctl %v", arg)
	}
	return nil
}

// show answers systemctl show as Debian's units do: ssh.service runs
// "sshd -D $SSHD_OPTS" with /etc/default/ssh, ssh.socket starts it at
// the first connection.
func (h *fakeSetup) show(unit string) error {
	switch {
	case unit == "ssh.service" || unit == "sshd.service":
		h.shown = "LoadState=loaded\nExecStart={ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D $SSHD_OPTS ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }\n" +
			"Environment=\nEnvironmentFiles=/etc/default/ssh (ignore_errors=yes)\n"
	case strings.HasSuffix(unit, ".socket"):
		h.shown = "Accept=no\nTriggers=ssh.service\n"
	default:
		h.shown = "LoadState=not-found\n"
	}
	return nil
}

type stopSignal string

func (h *fakeSetup) env() setupEnv {
	s := sshdconf.Sys{Root: h.Root, Run: h.run}
	return setupEnv{
		Sys: s,
		Stat: func(p string) (uint32, uint32, fs.FileMode, error) {
			if p != h.Root && !strings.HasPrefix(p, h.Root+"/") {
				return 0, 0, fs.ModeDir | 0o755, nil
			}
			fi, err := os.Stat(p)
			if err != nil {
				return 0, 0, 0, err
			}
			return h.owner[h.host(p)], 0, fi.Mode(), nil
		},
		ACL:    func(p string) (bool, error) { return h.acl[h.host(p)], nil },
		Binary: testBin,
		EUID:   h.euid,
		Getenv: func(k string) string { return h.vars[k] },
		Ask: func(string) error {
			if h.enabled && !h.silent {
				return nil
			}
			return errors.New("dial unix: no such file")
		},
		Status: func(string) (daemon.Status, error) {
			if !h.enabled || h.silent {
				return daemon.Status{}, errors.New("dial unix: no such file")
			}
			st := daemon.Status{Host: "rack-01", Complete: true, Exporters: []string{"rack-01"},
				Known: []string{"rack-01"}, Unproxied: []string{}}
			if c, _, err := config.LoadLenient(h.Root + config.DefaultPath); err == nil {
				st.Mode = c.Mode
			}
			if h.status != nil {
				st = *h.status
			}
			if h.statusHook != nil {
				st = h.statusHook(st)
			}
			return st, nil
		},
		ProbeResult: func(_, nonce string) (daemon.StatusProbe, bool, error) {
			h.probeNonces = append(h.probeNonces, nonce)
			if h.probeResult != nil {
				p, found := h.probeResult(nonce)
				return p, found, nil
			}
			return daemon.StatusProbe{Nonce: nonce, Identified: true}, true, nil
		},
		Save: func(r install.Record) error {
			h.saves++
			if h.saves == h.failSave {
				if h.onFailSave != nil {
					h.onFailSave()
				}
				return errors.New("disk full")
			}
			return r.Save(s)
		},
		Stop:         func(step string) { panic(stopSignal(step)) },
		Poll:         time.Millisecond,
		ProbeTimeout: 50 * time.Millisecond,
		Wait:         20 * time.Millisecond,
		Version:      "test",
		SELinux:      h.se,
	}
}

func (h *fakeSetup) setup(args ...string) (stdout, stderr string, code int) {
	return h.setupWith(h.env(), args...)
}

func (h *fakeSetup) setupWith(e setupEnv, args ...string) (stdout, stderr string, code int) {
	var out, errb bytes.Buffer
	defer func() {
		if r := recover(); r != nil {
			s, ok := r.(stopSignal)
			if !ok {
				panic(r)
			}
			h.stopped = string(s)
			stdout, stderr, code = out.String(), errb.String(), -1
		}
	}()
	code = setup(context.Background(), e, args, &out, &errb)
	return out.String(), errb.String(), code
}

// tree is every file and directory under the root with its mode and
// content.
func (h *fakeSetup) tree() map[string]string {
	h.t.Helper()
	m := map[string]string{}
	err := filepath.WalkDir(h.Root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		v := fi.Mode().String()
		if fi.Mode().IsRegular() {
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			v += " " + string(b)
		}
		m[strings.TrimPrefix(p, h.Root)] = v
		return nil
	})
	if err != nil {
		h.t.Fatal(err)
	}
	return m
}

func sameTree(t *testing.T, before, after map[string]string) {
	t.Helper()
	for p, v := range before {
		if w, ok := after[p]; !ok {
			t.Errorf("%s removed", p)
		} else if w != v {
			t.Errorf("%s changed: %q -> %q", p, v, w)
		}
	}
	for p := range after {
		if _, ok := before[p]; !ok {
			t.Errorf("%s left behind", p)
		}
	}
}

// changed reports commands that change the machine.
func (h *fakeSetup) changed() []string {
	var c []string
	for _, l := range h.calls {
		if strings.HasPrefix(l, "/usr/sbin/sshd ") || strings.HasPrefix(l, "systemctl is-active") || strings.HasPrefix(l, "systemctl show") {
			continue
		}
		c = append(c, l)
	}
	return c
}

func (h *fakeSetup) index(prefix string, wantIn bool) int {
	for i, l := range h.calls {
		if strings.HasPrefix(l, prefix) && h.withIn[i] == wantIn {
			return i
		}
	}
	return -1
}

func (h *fakeSetup) record() install.Record {
	h.t.Helper()
	r, found, err := install.LoadRecord(sshdconf.Sys{Root: h.Root})
	if err != nil || !found {
		h.t.Fatalf("record: found %v err %v", found, err)
	}
	return r
}

func (h *fakeSetup) cfg() config.Config {
	h.t.Helper()
	c, err := config.Load(h.Root + config.DefaultPath)
	if err != nil {
		h.t.Fatal(err)
	}
	return c
}

// unchanged runs setup expecting a refusal before any change.
func (h *fakeSetup) refused(t *testing.T, args ...string) string {
	t.Helper()
	before := h.tree()
	out, errb, code := h.setup(args...)
	if code != 1 {
		t.Fatalf("code %d\nstdout %s\nstderr %s", code, out, errb)
	}
	sameTree(t, before, h.tree())
	if c := h.changed(); len(c) != 0 {
		t.Errorf("ran %q", c)
	}
	return out + errb
}

func (h *fakeSetup) rolledBack(t *testing.T, before map[string]string, out, errb string, code int) {
	t.Helper()
	if code != 1 {
		t.Fatalf("code %d\nstdout %s\nstderr %s", code, out, errb)
	}
	sameTree(t, before, h.tree())
	if h.enabled {
		t.Error("unit still enabled")
	}
}

func (h *fakeSetup) previousFile(pattern string) {
	h.prev["authorizedprincipalsfile"] = pattern
}

const coord = "--coordinator=coordinator.example:20408"

func TestSetupNotRoot(t *testing.T) {
	h := newSetupHost(t)
	h.euid = 1000
	msg := h.refused(t, coord)
	if !strings.Contains(msg, "root") {
		t.Errorf("message %q", msg)
	}
	if c := h.changed(); len(c) != 0 {
		t.Errorf("ran %q", c)
	}
}

func TestSetupDryRunPrintsEveryStep(t *testing.T) {
	h := newSetupHost(t)
	before := h.tree()
	out, errb, code := h.setup(coord, "--dry-run")
	if code != 0 {
		t.Fatalf("code %d: %s", code, errb)
	}
	var would []string
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "would: ") {
			would = append(would, l)
		}
	}
	if len(would) != 6 {
		t.Errorf("%d steps:\n%s", len(would), out)
	}
	sameTree(t, before, h.tree())
	if c := h.changed(); len(c) != 0 {
		t.Errorf("ran %q", c)
	}
}

func TestSetupStockHost(t *testing.T) {
	h := newSetupHost(t)
	out, errb, code := h.setup(coord, "--accounts=labgrid")
	if code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	c := h.cfg()
	if c.Mode != "observe" || c.PreviousPrincipalsFile != "" || c.SocketGroup != "labgrid-bouncer" ||
		c.Coordinator != "coordinator.example:20408" || strings.Join(c.Accounts, ",") != "labgrid" {
		t.Errorf("config %+v", c)
	}
	b := sshdconf.Block{Binary: testBin, User: install.ServiceUser}
	if ex, same := sshdconf.Present(sshdconf.Sys{Root: h.Root}, b); !ex || !same {
		t.Errorf("drop-in exists %v same %v", ex, same)
	}
	r := h.record()
	if r.Status != "complete" || !r.CreatedUser || !r.CreatedGroup || !r.WroteConfig ||
		!r.CreatedConfigDir || !r.WroteUnit || !r.DropIn || r.SSHDUnit != "ssh.service" ||
		!r.CreatedStateDir || r.Binary != testBin || r.Block != b {
		t.Errorf("record %+v", r)
	}
	reload := h.index("systemctl reload ssh.service", true)
	test := h.index("/usr/sbin/sshd -t", true)
	if reload < 0 || test < 0 || test > reload {
		t.Errorf("sshd -t at %d, reload at %d: %q", test, reload, h.calls)
	}
	if !h.enabled || !strings.Contains(strings.Join(h.calls, "\n"), "systemctl enable --now labgrid-bouncer.service") {
		t.Errorf("unit not enabled: %q", h.calls)
	}
	probe := h.index(h.Root+"/usr/bin/setpriv --reuid=998 --regid=998 --init-groups -- "+testBin+" check --probe", false)
	enable := h.index("systemctl enable --now", false)
	if probe < 0 || probe < enable || probe > test || !strings.Contains(h.calls[probe], "check --probe --nonce ") {
		t.Errorf("probe at %d (enable %d, sshd -t %d): %q", probe, enable, test, h.calls)
	}
	if unit := h.read(install.UnitPath); !strings.Contains(unit, "ExecStart="+testBin+" serve\n") {
		t.Errorf("unit %q", unit)
	}
	if !strings.Contains(h.read("/etc/passwd"), svcLine) {
		t.Error("no service user")
	}
	for _, want := range []string{"set up in observe mode", "labgrid-bouncer check-setup",
		"labgrid-bouncer report", "labgrid-bouncer status"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestSetupWithoutSystemdPrintsUnit(t *testing.T) {
	h := newSetupHost(t)
	if err := os.RemoveAll(h.Root + "/run/systemd"); err != nil {
		t.Fatal(err)
	}
	h.put("/run/sshd.pid", "4242\n", 0o644)
	h.put("/proc/4242/comm", "sshd\n", 0o644)
	out, errb, code := h.setup(coord)
	if code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	if !strings.Contains(out, "ExecStart="+testBin+" serve") ||
		!strings.Contains(out, `start "labgrid-bouncer serve" with your service manager`) {
		t.Errorf("output:\n%s", out)
	}
	if h.exists(install.UnitPath) {
		t.Error("unit written")
	}
	if r := h.record(); r.WroteUnit || r.Status != "complete" {
		t.Errorf("record %+v", r)
	}
	if h.index("kill -HUP 4242", true) < 0 {
		t.Errorf("no HUP: %q", h.calls)
	}
	if h.index(h.Root+"/usr/bin/setpriv --reuid=998 --regid=998 --init-groups -- "+testBin+" check --probe --no-socket", false) < 0 {
		t.Errorf("no config-only probe: %q", h.calls)
	}
}

func (h *fakeSetup) principalsFiles() {
	h.previousFile("/etc/ssh/auth_principals/%u")
	h.put("/etc/ssh/auth_principals/labgrid", "alice\nbob\n", 0o644)
}

func TestSetupPreviousFile(t *testing.T) {
	h := newSetupHost(t)
	h.principalsFiles()
	if _, errb, code := h.setup(coord); code != 0 {
		t.Fatalf("code %d: %s", code, errb)
	}
	if c := h.cfg(); c.PreviousPrincipalsFile != "/etc/ssh/auth_principals/%u" || c.Mode != "observe" {
		t.Errorf("config %+v", c)
	}
	if r := h.record(); r.Previous.PrincipalsFile != "/etc/ssh/auth_principals/%u" {
		t.Errorf("record %+v", r.Previous)
	}
}

func TestSetupEnforceKeepsPreviousFile(t *testing.T) {
	h := newSetupHost(t)
	h.principalsFiles()
	out, errb, code := h.setup(coord, "--enforce")
	if code != 0 {
		t.Fatalf("code %d: %s", code, errb)
	}
	if c := h.cfg(); c.PreviousPrincipalsFile != "/etc/ssh/auth_principals/%u" || c.Mode != "enforce" {
		t.Errorf("config %+v", c)
	}
	if !strings.Contains(out, "set up in enforce mode") {
		t.Errorf("output:\n%s", out)
	}
	if strings.Contains(out, "labgrid-bouncer report") {
		t.Errorf("enforce mode points to the observe report:\n%s", out)
	}
}

func TestSetupPreviousCommandStops(t *testing.T) {
	h := newSetupHost(t)
	h.prev["authorizedprincipalscommand"] = "/usr/local/bin/principals %u"
	h.prev["authorizedprincipalscommanduser"] = "nobody"
	msg := h.refused(t, coord)
	for _, want := range []string{"/usr/local/bin/principals %u", `run "setup --enforce"`} {
		if !strings.Contains(msg, want) {
			t.Errorf("message lacks %q:\n%s", want, msg)
		}
	}
}

func TestSetupHomeRelativePrincipalsFileStops(t *testing.T) {
	h := newSetupHost(t)
	h.previousFile(".ssh/authorized_principals")
	msg := h.refused(t, coord)
	for _, want := range []string{".ssh/authorized_principals", "--enforce"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message lacks %q:\n%s", want, msg)
		}
	}
}

func TestSetupEnforceOverPreviousCommand(t *testing.T) {
	h := newSetupHost(t)
	h.prev["authorizedprincipalscommand"] = "/usr/local/bin/principals %u"
	h.prev["authorizedprincipalscommanduser"] = "nobody"
	h.previousFile("%h/.ssh/principals")
	out, errb, code := h.setup(coord, "--enforce")
	if code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	if !strings.Contains(out+errb, "no longer consulted: ") {
		t.Errorf("output:\n%s%s", out, errb)
	}
	r := h.record()
	if r.Previous.PrincipalsCommand != "/usr/local/bin/principals %u" {
		t.Errorf("record %+v", r.Previous)
	}
	if c := h.cfg(); c.PreviousPrincipalsFile != "" || c.Mode != "enforce" {
		t.Errorf("config %+v", c)
	}
}

func TestSetupUnreadablePerUserFileStops(t *testing.T) {
	for name, tc := range map[string]struct {
		mode  fs.FileMode
		owner uint32
	}{
		"not readable by others": {0o640, 0},
		"group writable":         {0o664, 0},
		"foreign owner":          {0o644, 1001},
	} {
		t.Run(name, func(t *testing.T) {
			h := newSetupHost(t)
			h.principalsFiles()
			h.put("/etc/ssh/auth_principals/labgrid", "alice\n", tc.mode)
			h.owner["/etc/ssh/auth_principals/labgrid"] = tc.owner
			msg := h.refused(t, coord)
			for _, want := range []string{"/etc/ssh/auth_principals/labgrid", `run "setup --enforce"`} {
				if !strings.Contains(msg, want) {
					t.Errorf("message lacks %q:\n%s", want, msg)
				}
			}
		})
	}
}

func TestSetupOwnFileOwnerAccepted(t *testing.T) {
	h := newSetupHost(t)
	h.principalsFiles()
	h.owner["/etc/ssh/auth_principals/labgrid"] = 1000
	if out, errb, code := h.setup(coord); code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
}

func TestSetupPreviousKeysCommandStops(t *testing.T) {
	h := newSetupHost(t)
	h.prev["authorizedkeyscommand"] = "/usr/bin/sss_ssh_authorizedkeys %u"
	msg := h.refused(t, coord, "--enforce")
	if !strings.Contains(msg, "AuthorizedKeysCommand") {
		t.Errorf("message %q", msg)
	}
}

func TestSetupNoIncludeStops(t *testing.T) {
	h := newSetupHost(t)
	h.put("/etc/ssh/sshd_config", "Port 22\n", 0o644)
	msg := h.refused(t, coord)
	if !strings.Contains(msg, "Include /etc/ssh/sshd_config.d/*.conf") {
		t.Errorf("message %q", msg)
	}
}

func TestSetupNoCoordinatorStops(t *testing.T) {
	h := newSetupHost(t)
	msg := h.refused(t)
	if !strings.Contains(msg, "--coordinator") {
		t.Errorf("message %q", msg)
	}
}

func TestSetupBadCoordinatorStops(t *testing.T) {
	h := newSetupHost(t)
	msg := h.refused(t, "--coordinator=a:b:c")
	if !strings.Contains(msg, "HOST[:PORT]") || !strings.Contains(msg, "--coordinator") {
		t.Errorf("message %q", msg)
	}
}

func TestSetupCoordinatorFromEnvironment(t *testing.T) {
	h := newSetupHost(t)
	h.vars["LG_COORDINATOR"] = "lab.example:20408"
	if out, errb, code := h.setup(); code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	if c := h.cfg(); c.Coordinator != "lab.example:20408" {
		t.Errorf("coordinator %q", c.Coordinator)
	}
}

func (h *fakeSetup) selinux() { h.put("/sys/fs/selinux/enforce", "1\n", 0o644) }

func TestSetupEnforceRefusedUnderSELinux(t *testing.T) {
	h := newSetupHost(t)
	h.selinux()
	msg := h.refused(t, coord, "--enforce")
	if !strings.Contains(msg, "SELinux is enforcing; labgrid-bouncer is not supported there and enforce mode would refuse every login it gates") {
		t.Errorf("message %q", msg)
	}
}

func TestSetupObserveWarnsUnderSELinux(t *testing.T) {
	h := newSetupHost(t)
	h.selinux()
	out, errb, code := h.setup(coord)
	if code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	if !strings.Contains(out+errb, "SELinux is enforcing: not supported; observations will probably be lost") {
		t.Errorf("output:\n%s%s", out, errb)
	}
}

const goodConfig = `mode = "observe"
coordinator = "coordinator.example:20408"
socket_group = "labgrid-bouncer"
accounts = ["labgrid"]
exempt_accounts = ["root"]
bypass_principals = ["admin"]
`

func TestSetupExistingConfigKept(t *testing.T) {
	h := newSetupHost(t)
	h.put(config.DefaultPath, goodConfig, 0o644)
	if out, errb, code := h.setup(coord, "--accounts=labgrid"); code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	if got := h.read(config.DefaultPath); got != goodConfig {
		t.Errorf("config changed: %q", got)
	}
	if r := h.record(); r.WroteConfig || r.CreatedConfigDir || r.Status != "complete" {
		t.Errorf("record %+v", r)
	}
}

func TestSetupExistingConfigModeMismatchStops(t *testing.T) {
	h := newSetupHost(t)
	h.put(config.DefaultPath, goodConfig, 0o644)
	msg := h.refused(t, "--enforce")
	if !strings.Contains(msg, `mode = "enforce"`) {
		t.Errorf("message %q", msg)
	}
}

func TestSetupExistingConfigMissingPreviousFileStops(t *testing.T) {
	h := newSetupHost(t)
	h.principalsFiles()
	h.put(config.DefaultPath, goodConfig, 0o644)
	msg := h.refused(t)
	if !strings.Contains(msg, `previous_principals_file = "/etc/ssh/auth_principals/%u"`) {
		t.Errorf("message %q", msg)
	}
}

func TestSetupExistingConfigInvalidStops(t *testing.T) {
	h := newSetupHost(t)
	h.put(config.DefaultPath, goodConfig+"surprise = 1\n", 0o644)
	msg := h.refused(t)
	if !strings.Contains(msg, "surprise") {
		t.Errorf("message %q", msg)
	}
}

func TestSetupExistingConfigWrongSocketGroupStops(t *testing.T) {
	h := newSetupHost(t)
	h.put(config.DefaultPath, strings.Replace(goodConfig, `socket_group = "labgrid-bouncer"`, `socket_group = "wheel"`, 1), 0o644)
	msg := h.refused(t)
	if !strings.Contains(msg, `socket_group = "labgrid-bouncer"`) {
		t.Errorf("message %q", msg)
	}
}

func TestSetupVerifyMismatchRollsBack(t *testing.T) {
	h := newSetupHost(t)
	h.broken = true
	before := h.tree()
	out, errb, code := h.setup(coord)
	h.rolledBack(t, before, out, errb, code)
	if !strings.Contains(errb, `authorizedprincipalscommand is "none"`) {
		t.Errorf("stderr:\n%s", errb)
	}
	removed := h.index("systemctl reload ssh.service", false)
	if removed < 0 || removed < h.index("systemctl reload ssh.service", true) {
		t.Errorf("no reload after the drop-in was removed: %q", h.calls)
	}
}

func TestSetupSshdTestFailsRollsBack(t *testing.T) {
	h := newSetupHost(t)
	h.tFails = func(in bool) bool { return in }
	before := h.tree()
	out, errb, code := h.setup(coord)
	h.rolledBack(t, before, out, errb, code)
	if i := h.index("systemctl reload", true); i >= 0 {
		t.Errorf("reload with the drop-in in place: %q", h.calls)
	}
}

func TestSetupDaemonSilentRollsBack(t *testing.T) {
	h := newSetupHost(t)
	h.silent = true
	before := h.tree()
	out, errb, code := h.setup(coord)
	h.rolledBack(t, before, out, errb, code)
	if !strings.Contains(errb, "serve: coordinator unreachable") {
		t.Errorf("no journal lines:\n%s", errb)
	}
	if h.index("systemctl disable --now labgrid-bouncer.service", false) < 0 {
		t.Errorf("not disabled: %q", h.calls)
	}
	if h.index("/usr/sbin/sshd -t", true) >= 0 {
		t.Error("sshd step ran")
	}
}

func TestSetupRecordWriteFailsAfterReloadRestoresSshd(t *testing.T) {
	h := newSetupHost(t)
	h.failSave = 6
	before := h.tree()
	out, errb, code := h.setup(coord)
	h.rolledBack(t, before, out, errb, code)
	first := h.index("systemctl reload ssh.service", true)
	again := h.index("systemctl reload ssh.service", false)
	if first < 0 || again < first {
		t.Errorf("reloads: with file %d, after removal %d: %q", first, again, h.calls)
	}
}

func TestSetupRestartFailsStartsSshdAgain(t *testing.T) {
	h := newSetupHost(t)
	h.broken = true
	h.reloadFails, h.restartFails = true, true
	h.startFails = 1 // the start inside sshdconf.Reload
	before := h.tree()
	out, errb, code := h.setup(coord)
	h.rolledBack(t, before, out, errb, code)
	last := -1
	for i, l := range h.calls {
		if l == "systemctl start ssh.service" {
			last = i
		}
	}
	if last < 0 || h.withIn[last] || !h.active["ssh.service"] {
		t.Errorf("sshd not started again: active %v %q", h.active, h.calls)
	}
}

func TestSetupStrictModesNoStops(t *testing.T) {
	h := newSetupHost(t)
	h.principalsFiles()
	h.prev["strictmodes"] = "no"
	msg := h.refused(t, coord)
	if !strings.Contains(strings.ToLower(msg), "strictmodes no") || !strings.Contains(msg, "--enforce") {
		t.Errorf("message %q", msg)
	}
}

func TestSetupWarnsRootUnlisted(t *testing.T) {
	h := newSetupHost(t)
	out, errb, code := h.setup(coord)
	if code != 0 {
		t.Fatalf("code %d: %s", code, errb)
	}
	if !strings.Contains(out+errb, "nobody logs in as root with a certificate") {
		t.Errorf("no warning:\n%s%s", out, errb)
	}
	h2 := newSetupHost(t)
	h2.put(config.DefaultPath, goodConfig, 0o644)
	out, errb, _ = h2.setup()
	if strings.Contains(out+errb, "nobody logs in as root") {
		t.Errorf("warned with root exempt:\n%s%s", out, errb)
	}
}

func TestSetupCoordinatorFromExistingConfig(t *testing.T) {
	h := newSetupHost(t)
	h.put(config.DefaultPath, goodConfig, 0o644)
	h.vars["LG_COORDINATOR"] = "elsewhere.example:20408"
	if out, errb, code := h.setup(); code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	if c := h.cfg(); c.Coordinator != "coordinator.example:20408" {
		t.Errorf("coordinator %q", c.Coordinator)
	}
}

func TestSetupFlagDiffersFromExistingConfigStops(t *testing.T) {
	h := newSetupHost(t)
	h.put(config.DefaultPath, goodConfig, 0o644)
	msg := h.refused(t, "--coordinator=other.example:20408")
	if !strings.Contains(msg, `coordinator = "other.example:20408"`) {
		t.Errorf("message %q", msg)
	}
	h2 := newSetupHost(t)
	h2.put(config.DefaultPath, goodConfig, 0o644)
	msg = h2.refused(t, "--accounts=labgrid,lab2")
	if !strings.Contains(msg, `accounts = ["labgrid", "lab2"]`) {
		t.Errorf("message %q", msg)
	}
}

func TestSetupRecordSaveFailsBeforeStep(t *testing.T) {
	h := newSetupHost(t)
	h.failSave = 3
	before := h.tree()
	out, errb, code := h.setup(coord)
	h.rolledBack(t, before, out, errb, code)
	if !strings.Contains(errb, "disk full") {
		t.Errorf("stderr:\n%s", errb)
	}
	if h.index(h.Root+"/usr/sbin/useradd", false) < 0 || h.index(h.Root+"/usr/sbin/userdel", false) < 0 {
		t.Errorf("user not created and removed: %q", h.calls)
	}
}

func TestSetupMatchOverrideIsNotAFailure(t *testing.T) {
	h := newSetupHost(t)
	h.match["labgrid"] = map[string]string{"authorizedprincipalsfile": "/etc/ssh/other"}
	out, errb, code := h.setup(coord, "--accounts=labgrid")
	if code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	if !strings.Contains(out+errb, "NOT PROTECTED: account labgrid is decided by a Match block") {
		t.Errorf("output:\n%s%s", out, errb)
	}
	if h.record().Status != "complete" {
		t.Error("not complete")
	}
}

func TestSetupTwice(t *testing.T) {
	h := newSetupHost(t)
	if _, errb, code := h.setup(coord); code != 0 {
		t.Fatalf("first: %d %s", code, errb)
	}
	h.calls, h.withIn = nil, nil
	before := h.tree()
	out, errb, code := h.setup()
	if code != 0 || !strings.Contains(out+errb, "already set up in observe mode") ||
		strings.Contains(out+errb, "ignored") {
		t.Errorf("code %d\n%s%s", code, out, errb)
	}
	out, errb, code = h.setup(coord, "--enforce")
	for _, want := range []string{"already set up in observe mode", "--coordinator --enforce ignored",
		`mode = "enforce"`, "systemctl restart labgrid-bouncer.service", "labgrid-bouncer remove"} {
		if code != 0 || !strings.Contains(out+errb, want) {
			t.Errorf("lacks %q: code %d\n%s%s", want, code, out, errb)
		}
	}
	if c := h.changed(); len(c) != 0 {
		t.Errorf("ran %q", c)
	}
	sameTree(t, before, h.tree())

	// Without systemd the daemon is restarted the way it was started.
	if err := os.RemoveAll(h.Root + "/run/systemd"); err != nil {
		t.Fatal(err)
	}
	out, errb, _ = h.setup(coord, "--enforce")
	if !strings.Contains(out, `restart "labgrid-bouncer serve" the way it was started`) || strings.Contains(out+errb, "systemctl") {
		t.Errorf("no systemd:\n%s%s", out, errb)
	}
}

const unfinished = `a previous setup did not finish; run "labgrid-bouncer remove" first`

const unfinishedRemove = `a previous remove did not finish; run "labgrid-bouncer remove" again`

func TestSetupAfterInterruptedRemoveStops(t *testing.T) {
	h := newSetupHost(t)
	h.mkdir(install.StateDir)
	if err := (install.Record{Status: "removing", SetupStatus: "complete"}).Save(sshdconf.Sys{Root: h.Root}); err != nil {
		t.Fatal(err)
	}
	if msg := h.refused(t, coord); !strings.Contains(msg, unfinishedRemove) || strings.Contains(msg, "already set up") {
		t.Errorf("message %q", msg)
	}
}

func TestSetupAfterInterruptedSetupStops(t *testing.T) {
	h := newSetupHost(t)
	h.mkdir(install.StateDir)
	if err := (install.Record{Status: "pending"}).Save(sshdconf.Sys{Root: h.Root}); err != nil {
		t.Fatal(err)
	}
	if msg := h.refused(t, coord); !strings.Contains(msg, unfinished) {
		t.Errorf("message %q", msg)
	}
	if c := h.changed(); len(c) != 0 {
		t.Errorf("ran %q", c)
	}
}

func TestSetupDropInWithoutRecordStops(t *testing.T) {
	h := newSetupHost(t)
	h.put(dropInPath, "AuthorizedPrincipalsFile none\n", 0o644)
	if msg := h.refused(t, coord); !strings.Contains(msg, dropInPath+" exists without a setup record") {
		t.Errorf("message %q", msg)
	}
}

func TestSetupUnsafeBinaryStops(t *testing.T) {
	h := newSetupHost(t)
	h.owner["/usr/local/bin"] = 1000
	msg := h.refused(t, coord)
	if !strings.Contains(msg, "/usr/local/bin") || !strings.Contains(msg, "owned by uid 1000") {
		t.Errorf("message %q", msg)
	}
}

func TestSetupBinaryUnusableInUnitStops(t *testing.T) {
	h := newSetupHost(t)
	h.put("/opt/lab bin/labgrid-bouncer", "binary", 0o755)
	e := h.env()
	e.Binary = "/opt/lab bin/labgrid-bouncer"
	var out, errb bytes.Buffer
	if code := setup(context.Background(), e, []string{coord}, &out, &errb); code != 1 {
		t.Fatalf("code %d", code)
	}
	if !strings.Contains(errb.String(), "/usr/local/bin") || h.exists(install.StateDir) {
		t.Errorf("stderr %q", errb.String())
	}
}

func TestSetupNoSshdStops(t *testing.T) {
	h := newSetupHost(t)
	if err := os.Remove(h.Root + "/usr/sbin/sshd"); err != nil {
		t.Fatal(err)
	}
	if msg := h.refused(t, coord); !strings.Contains(msg, "sshd") {
		t.Errorf("message %q", msg)
	}
	h2 := newSetupHost(t)
	h2.tFails = func(bool) bool { return true }
	if msg := h2.refused(t, coord); !strings.Contains(msg, "sshd -t") {
		t.Errorf("message %q", msg)
	}
}

func TestSetupExistingUnitStops(t *testing.T) {
	h := newSetupHost(t)
	h.put(install.UnitPath, "[Service]\n", 0o644)
	if msg := h.refused(t, coord); !strings.Contains(msg, install.UnitPath) {
		t.Errorf("message %q", msg)
	}
}

func TestSetupNoUserToolsStops(t *testing.T) {
	h := newSetupHost(t)
	if err := os.Remove(h.Root + "/usr/sbin/useradd"); err != nil {
		t.Fatal(err)
	}
	before := h.tree()
	out, errb, code := h.setup(coord)
	h.rolledBack(t, before, out, errb, code)
	if !strings.Contains(errb, "a system group and a system user named labgrid-bouncer") {
		t.Errorf("stderr:\n%s", errb)
	}
}

func TestSetupExistingUserKept(t *testing.T) {
	h := newSetupHost(t)
	h.editLines("/etc/passwd", func(s string) string { return s + svcLine })
	h.editLines("/etc/group", func(s string) string { return s + svcGroup })
	h.silent = true
	before := h.tree()
	out, errb, code := h.setup(coord)
	h.rolledBack(t, before, out, errb, code)
	if h.index(h.Root+"/usr/sbin/userdel", false) >= 0 {
		t.Errorf("existing user removed: %q", h.calls)
	}
}

func TestSetupTestStop(t *testing.T) {
	for _, tc := range []struct {
		n     string
		check func(t *testing.T, h *fakeSetup, r install.Record)
	}{
		{"1", func(t *testing.T, h *fakeSetup, r install.Record) {
			if !r.CreatedStateDir || r.CreatedUser || h.exists(install.ConfigDir) {
				t.Errorf("record %+v", r)
			}
		}},
		{"2", func(t *testing.T, h *fakeSetup, r install.Record) {
			if !r.CreatedUser || !r.CreatedGroup || !strings.Contains(h.read("/etc/passwd"), svcLine) || r.WroteConfig {
				t.Errorf("record %+v", r)
			}
		}},
		{"5a", func(t *testing.T, h *fakeSetup, r install.Record) {
			if !r.DropIn || !h.exists(dropInPath) || h.index("systemctl reload", true) >= 0 {
				t.Errorf("record %+v calls %q", r, h.calls)
			}
		}},
		{"5", func(t *testing.T, h *fakeSetup, r install.Record) {
			if !r.DropIn || h.index("systemctl reload ssh.service", true) < 0 {
				t.Errorf("record %+v calls %q", r, h.calls)
			}
		}},
	} {
		t.Run(tc.n, func(t *testing.T) {
			h := newSetupHost(t)
			h.vars["LABGRID_BOUNCER_TEST_STOP"] = tc.n
			_, errb, code := h.setup(coord)
			if code != -1 || h.stopped != tc.n {
				t.Fatalf("code %d stopped %q", code, h.stopped)
			}
			if !strings.HasSuffix(errb, "LABGRID_BOUNCER_TEST_STOP="+tc.n+": killing setup after step "+tc.n+"\n") {
				t.Errorf("stderr %q", errb)
			}
			r := h.record()
			if r.Status != "pending" {
				t.Errorf("status %q", r.Status)
			}
			tc.check(t, h, r)
		})
	}
	h := newSetupHost(t)
	h.vars["LABGRID_BOUNCER_TEST_STOP"] = "6"
	h.setup(coord)
	if h.stopped != "6" || h.record().Status != "complete" {
		t.Errorf("stopped %q", h.stopped)
	}
}

func TestSetupUsage(t *testing.T) {
	h := newSetupHost(t)
	if _, _, code := h.setup("--bogus"); code != 2 {
		t.Errorf("code %d", code)
	}
	if _, _, code := h.setup("extra"); code != 2 {
		t.Errorf("code %d", code)
	}
	if _, _, code := h.setup(coord, "--accounts=a,,b"); code != 2 {
		t.Errorf("code %d", code)
	}
}

// The service user must reach the binary, the configuration and the
// socket, or every gated login is refused.

func TestSetupBinaryNotExecutableByServiceUserStops(t *testing.T) {
	h := newSetupHost(t)
	h.put(testBin, "binary", 0o750)
	msg := h.refused(t, coord)
	if !strings.Contains(msg, testBin) || !strings.Contains(msg, "chmod o+x "+testBin) {
		t.Errorf("message %q", msg)
	}
}

func TestSetupBinaryDirectoryNotSearchableStops(t *testing.T) {
	h := newSetupHost(t)
	if err := os.Chmod(h.Root+"/usr/local/bin", 0o700); err != nil {
		t.Fatal(err)
	}
	msg := h.refused(t, coord)
	if !strings.Contains(msg, "chmod o+x /usr/local/bin") {
		t.Errorf("message %q", msg)
	}
}

func TestSetupExistingConfigUnreadableStops(t *testing.T) {
	h := newSetupHost(t)
	h.put(config.DefaultPath, goodConfig, 0o640)
	msg := h.refused(t)
	if !strings.Contains(msg, "chmod o+r "+config.DefaultPath) {
		t.Errorf("message %q", msg)
	}
	h2 := newSetupHost(t)
	h2.put(config.DefaultPath, goodConfig, 0o644)
	if err := os.Chmod(h2.Root+install.ConfigDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if msg := h2.refused(t); !strings.Contains(msg, "chmod o+x "+install.ConfigDir) {
		t.Errorf("message %q", msg)
	}
}

func TestSetupWrittenConfigModes(t *testing.T) {
	h := newSetupHost(t)
	if _, errb, code := h.setup(coord); code != 0 {
		t.Fatalf("code %d: %s", code, errb)
	}
	for p, want := range map[string]fs.FileMode{install.ConfigDir: 0o755, config.DefaultPath: 0o644} {
		if fi, err := os.Stat(h.Root + p); err != nil || fi.Mode().Perm() != want {
			t.Errorf("%s: %v %v", p, fi.Mode(), err)
		}
	}
}

func TestSetupProbeFailsRollsBack(t *testing.T) {
	h := newSetupHost(t)
	h.probeFail = "probe: socket /run/labgrid-bouncer/check.sock: permission denied"
	before := h.tree()
	out, errb, code := h.setup(coord)
	h.rolledBack(t, before, out, errb, code)
	if !strings.Contains(errb, h.probeFail) {
		t.Errorf("stderr:\n%s", errb)
	}
	if h.index("/usr/sbin/sshd -t", true) >= 0 || h.exists(dropInPath) {
		t.Error("sshd step ran")
	}
}

// The check's own rule decides the previous files.

func TestSetupPreviousFileRuleFromCheck(t *testing.T) {
	for name, set := range map[string]func(h *fakeSetup){
		"file 0604": func(h *fakeSetup) {
			h.put("/etc/ssh/auth_principals/labgrid", "alice\n", 0o604)
		},
		"directory 0705": func(h *fakeSetup) {
			if err := os.Chmod(h.Root+"/etc/ssh/auth_principals", 0o705); err != nil {
				h.t.Fatal(err)
			}
		},
		"acl": func(h *fakeSetup) { h.acl["/etc/ssh/auth_principals/labgrid"] = true },
	} {
		t.Run(name, func(t *testing.T) {
			h := newSetupHost(t)
			h.principalsFiles()
			set(h)
			msg := h.refused(t, coord)
			if !strings.Contains(msg, "/etc/ssh/auth_principals") || !strings.Contains(msg, `run "setup --enforce"`) {
				t.Errorf("message %q", msg)
			}
		})
	}
}

func TestSetupLaterDropInIsPrevious(t *testing.T) {
	h := newSetupHost(t)
	h.put(sshdconf.DropInDir+"/50-lab.conf", "AuthorizedPrincipalsFile /etc/ssh/auth_principals/%u\n", 0o644)
	h.put("/etc/ssh/auth_principals/labgrid", "alice\n", 0o644)
	if out, errb, code := h.setup(coord); code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	if c := h.cfg(); c.PreviousPrincipalsFile != "/etc/ssh/auth_principals/%u" {
		t.Errorf("config %+v", c)
	}
}

func TestSetupEarlierDropInStops(t *testing.T) {
	h := newSetupHost(t)
	h.put(sshdconf.DropInDir+"/00-aaa.conf", "Port 22\nauthorizedPrincipalsFile /etc/ssh/p/%u\nMatch User x\n  AuthorizedKeysCommand /y\n", 0o644)
	msg := h.refused(t, coord)
	for _, want := range []string{sshdconf.DropInDir + "/00-aaa.conf", "AuthorizedPrincipalsFile", "win over"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message lacks %q: %q", want, msg)
		}
	}
	if strings.Contains(msg, "AuthorizedKeysCommand") {
		t.Errorf("Match block counted: %q", msg)
	}
}

// A Match block for every connection replaces the drop-in's value
// wherever it stands: setup stops before any change. Real sshd -T
// gives the block's AuthorizedPrincipalsCommand for each of these.
func TestSetupEveryConnectionMatchStops(t *testing.T) {
	for _, m := range []string{"All", "User *", "Address *", "Host *", "LocalAddress *", "User alice,*", "User * Address *"} {
		h := newSetupHost(t)
		h.put("/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nMatch "+m+"\n  AuthorizedPrincipalsCommand /bin/true\n", 0o644)
		msg := h.refused(t, coord)
		if !strings.Contains(msg, "/etc/ssh/sshd_config line 3 sets AuthorizedPrincipalsCommand in the Match block at /etc/ssh/sshd_config line 2 (Match "+m+"), which matches every connection") {
			t.Errorf("Match %s: %q", m, msg)
		}
	}
	// Not every connection: setup goes on, warning for the
	// connection-dependent one.
	for m, warn := range map[string]bool{"User alice": false, "Group *": false, "Address !192.0.2.1,*": true, "User * Address 10.0.0.0/8": true} {
		h := newSetupHost(t)
		h.put("/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nMatch "+m+"\n  AuthorizedPrincipalsCommand /bin/true\n", 0o644)
		out, errb, code := h.setup(coord)
		if code != 0 || strings.Contains(errb, "matches every connection") || strings.Contains(errb, "cannot confirm") != warn {
			t.Errorf("Match %s: code %d\n%s\n%s", m, code, out, errb)
		}
	}
}

func TestSetupKeywordBeforeIncludeStops(t *testing.T) {
	h := newSetupHost(t)
	h.put("/etc/ssh/sshd_config", "AuthorizedKeysCommandUser nobody\nInclude /etc/ssh/sshd_config.d/*.conf\n", 0o644)
	msg := h.refused(t, coord)
	if !strings.Contains(msg, "/etc/ssh/sshd_config") || !strings.Contains(msg, "AuthorizedKeysCommandUser") {
		t.Errorf("message %q", msg)
	}
}

// Enforce needs a daemon setup can start.

func TestSetupEnforceWithoutSystemdStops(t *testing.T) {
	h := newSetupHost(t)
	if err := os.RemoveAll(h.Root + "/run/systemd"); err != nil {
		t.Fatal(err)
	}
	msg := h.refused(t, coord, "--enforce")
	for _, want := range []string{"without --enforce", "labgrid-bouncer serve", "labgrid-bouncer status", `mode = "enforce"`} {
		if !strings.Contains(msg, want) {
			t.Errorf("message lacks %q: %q", want, msg)
		}
	}
}

// A failed sshd undo keeps what the drop-in relies on.

func (h *fakeSetup) keptForRemove(t *testing.T, out, errb string, code int) {
	t.Helper()
	if code != 1 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	r := h.record()
	if r.Status != "pending" || !r.DropIn {
		t.Errorf("record %+v", r)
	}
	if !h.enabled || !h.exists(config.DefaultPath) || !strings.Contains(h.read("/etc/passwd"), svcLine) {
		t.Errorf("older steps undone: enabled %v", h.enabled)
	}
	if h.index("systemctl disable", false) >= 0 {
		t.Errorf("daemon stopped: %q", h.calls)
	}
	for _, want := range []string{"labgrid-bouncer remove", "daemon", install.RecordPath} {
		if !strings.Contains(errb, want) {
			t.Errorf("stderr lacks %q:\n%s", want, errb)
		}
	}
}

func TestSetupSshdUndoModifiedKeepsRest(t *testing.T) {
	h := newSetupHost(t)
	h.tFails = func(in bool) bool {
		if in {
			h.editLines(dropInPath, func(s string) string { return s + "# edited\n" })
		}
		return in
	}
	out, errb, code := h.setup(coord)
	h.keptForRemove(t, out, errb, code)
	if !h.exists(dropInPath) || !strings.Contains(errb, "still in place") ||
		!strings.Contains(errb, "sshd will use it at its next reload") || strings.Contains(errb, "already using") {
		t.Errorf("stderr:\n%s", errb)
	}
}

func TestSetupSshdUndoReloadFailsKeepsRest(t *testing.T) {
	h := newSetupHost(t)
	h.reloadFails, h.reloadsOK = true, 1
	h.restartFails, h.restartKeepsActive = true, true
	h.failSave = 6
	out, errb, code := h.setup(coord)
	h.keptForRemove(t, out, errb, code)
	if h.exists(dropInPath) || !strings.Contains(errb, "removed, but sshd is still using it") {
		t.Errorf("stderr:\n%s", errb)
	}
}

func TestSetupCoordinatorDefaultPort(t *testing.T) {
	h := newSetupHost(t)
	if _, errb, code := h.setup("--coordinator=lab.example"); code != 0 {
		t.Fatalf("code %d: %s", code, errb)
	}
	if c := h.cfg(); c.Coordinator != "lab.example:20408" {
		t.Errorf("coordinator %q", c.Coordinator)
	}
	h2 := newSetupHost(t)
	h2.put(config.DefaultPath, goodConfig, 0o644)
	if _, errb, code := h2.setup("--coordinator=coordinator.example"); code != 0 {
		t.Errorf("same coordinator without port: code %d: %s", code, errb)
	}
}

func TestSetupBadCoordinatorNamesSource(t *testing.T) {
	h := newSetupHost(t)
	h.vars["LG_COORDINATOR"] = "a b"
	msg := h.refused(t)
	if !strings.Contains(msg, "LG_COORDINATOR") || !strings.Contains(msg, "sudo") {
		t.Errorf("message %q", msg)
	}
	h2 := newSetupHost(t)
	h2.put(config.DefaultPath, strings.Replace(goodConfig, "coordinator.example:20408", "x:y:z", 1), 0o644)
	if msg := h2.refused(t); !strings.Contains(msg, config.DefaultPath) {
		t.Errorf("message %q", msg)
	}
}

func TestSetupNoRunAsToolStops(t *testing.T) {
	h := newSetupHost(t)
	if err := os.Remove(h.Root + "/usr/bin/setpriv"); err != nil {
		t.Fatal(err)
	}
	if msg := h.refused(t, coord); !strings.Contains(msg, "util-linux") {
		t.Errorf("message %q", msg)
	}
}

func TestSetupProbeTimeoutRollsBack(t *testing.T) {
	h := newSetupHost(t)
	h.probeHangs = true
	before := h.tree()
	out, errb, code := h.setup(coord)
	h.rolledBack(t, before, out, errb, code)
	if !strings.Contains(errb, "did not finish within 50ms") {
		t.Errorf("stderr:\n%s", errb)
	}
}

// The value the daemon loads must carry labgrid's default port: gRPC
// would read a bare host with a port of its own.
func TestSetupPortlessExistingConfig(t *testing.T) {
	h := newSetupHost(t)
	body := strings.Replace(goodConfig, "coordinator.example:20408", "coordinator.example", 1)
	h.put(config.DefaultPath, body, 0o644)
	if out, errb, code := h.setup("--coordinator=coordinator.example:20408"); code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	if got := h.read(config.DefaultPath); got != body {
		t.Errorf("file changed: %q", got)
	}
	if c := h.cfg(); c.Coordinator != "coordinator.example:20408" {
		t.Errorf("daemon sees %q", c.Coordinator)
	}
}

func TestSetupEarlierSettingEqualsForms(t *testing.T) {
	h := newSetupHost(t)
	h.put(sshdconf.DropInDir+"/00-aaa.conf", "AuthorizedPrincipalsFile=/etc/ssh/p/%u\nAuthorizedKeysCommandUser = nobody\n", 0o644)
	msg := h.refused(t, coord)
	for _, want := range []string{"line 1 sets AuthorizedPrincipalsFile", "line 2 sets AuthorizedKeysCommandUser"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message lacks %q: %q", want, msg)
		}
	}
}

// sshd honours a quoted keyword and ends a line at an unquoted "#";
// the pre-check reads lines the same way.
func TestSetupEarlierSettingAsSshdReadsIt(t *testing.T) {
	h := newSetupHost(t)
	h.put(sshdconf.DropInDir+"/00-aaa.conf", "\"AuthorizedPrincipalsFile\" /etc/ssh/early/%u\n", 0o644)
	if msg := h.refused(t, coord); !strings.Contains(msg, "00-aaa.conf line 1 sets AuthorizedPrincipalsFile") {
		t.Errorf("quoted keyword: %q", msg)
	}
	// A comment after an Include names no file sshd reads.
	h2 := newSetupHost(t)
	h2.put("/etc/ssh/sshd_config", "Include /etc/ssh/early.conf # see /etc/ssh/notes/*.conf\nInclude=/etc/ssh/sshd_config.d/*.conf\n", 0o644)
	h2.put("/etc/ssh/early.conf", "Port 22\n", 0o644)
	h2.put("/etc/ssh/notes/a.conf", "AuthorizedPrincipalsFile /etc/ssh/p/%u\n", 0o644)
	if out, errb, code := h2.setup(coord); code != 0 {
		t.Errorf("comment after Include: code %d\n%s\n%s", code, out, errb)
	}
}

// A Match block that depends on the connection is invisible to sshd
// -T -C user=NAME: setup says it cannot confirm it and goes on.
func TestSetupWarnsConnectionMatch(t *testing.T) {
	h := newSetupHost(t)
	h.put(sshdconf.DropInDir+"/00-aaa.conf", "Match Address 192.0.2.1\n  AuthorizedPrincipalsFile /etc/ssh/p/%u\n", 0o644)
	out, errb, code := h.setup(coord)
	if code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	if !strings.Contains(errb, "cannot confirm: "+sshdconf.DropInDir+"/00-aaa.conf line 1 (Match Address 192.0.2.1) sets AuthorizedPrincipalsFile") {
		t.Errorf("stderr:\n%s", errb)
	}
}

func TestSetupEarlierIncludesInspected(t *testing.T) {
	for name, tc := range map[string]struct{ conf, file string }{
		"absolute glob before": {"Include /etc/ssh/local.d/*.conf\nInclude /etc/ssh/sshd_config.d/*.conf\n", "/etc/ssh/local.d/a.conf"},
		"relative path":        {"Include extra.conf /etc/ssh/sshd_config.d/*.conf\n", "/etc/ssh/extra.conf"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newSetupHost(t)
			h.put("/etc/ssh/sshd_config", tc.conf, 0o644)
			h.put(tc.file, "AuthorizedPrincipalsCommand /usr/local/bin/x %u\n", 0o644)
			msg := h.refused(t, coord)
			if !strings.Contains(msg, tc.file+" line 1 sets AuthorizedPrincipalsCommand") {
				t.Errorf("message %q", msg)
			}
		})
	}
	h := newSetupHost(t)
	h.put(sshdconf.DropInDir+"/00-aaa.conf", "Include /etc/ssh/nested.conf\n", 0o644)
	h.put("/etc/ssh/nested.conf", "AuthorizedKeysCommand=/x\n", 0o644)
	if msg := h.refused(t, coord); !strings.Contains(msg, "/etc/ssh/nested.conf line 1 sets AuthorizedKeysCommand") {
		t.Errorf("nested: %q", msg)
	}
	// An Include after the bouncer's directory is read after its file.
	h2 := newSetupHost(t)
	h2.put("/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nInclude /etc/ssh/late.conf\n", 0o644)
	h2.put("/etc/ssh/late.conf", "AuthorizedPrincipalsFile /etc/ssh/auth_principals/%u\n", 0o644)
	h2.put("/etc/ssh/auth_principals/labgrid", "alice\n", 0o644)
	if out, errb, code := h2.setup(coord); code != 0 {
		t.Errorf("late include: code %d\n%s\n%s", code, out, errb)
	}
}

func TestSetupSshdUndoModifiedAfterReloadKeepsRest(t *testing.T) {
	h := newSetupHost(t)
	h.failSave = 6
	h.onFailSave = func() {
		h.editLines(dropInPath, func(s string) string { return s + "# edited\n" })
	}
	out, errb, code := h.setup(coord)
	h.keptForRemove(t, out, errb, code)
	if !strings.Contains(errb, "still in place") || !strings.Contains(errb, "sshd is already using it") {
		t.Errorf("stderr:\n%s", errb)
	}
}

const privsepNote = "created /run/sshd (sshd's privilege separation directory; ssh.service normally makes it at start)"

func (h *fakeSetup) needPrivsep() {
	h.mkdir("/run")
	h.privsep = "/run/sshd"
}

func TestSetupSaysItCreatedThePrivsepDir(t *testing.T) {
	h := newSetupHost(t)
	h.needPrivsep()
	out, errb, code := h.setup(coord, "--dry-run")
	if code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	if !strings.Contains(out, privsepNote+"\n") {
		t.Errorf("no note:\n%s", out)
	}
	if strings.Contains(out, "dry run: nothing was changed\n") ||
		!strings.Contains(out, "dry run: nothing was changed except /run/sshd\n") {
		t.Errorf("closing line is not true:\n%s", out)
	}
	if !h.exists("/run/sshd") {
		t.Error("directory not created")
	}

	h2 := newSetupHost(t)
	h2.needPrivsep()
	out, errb, code = h2.setup(coord)
	if code != 0 || strings.Count(out, privsepNote) != 1 {
		t.Errorf("code %d\n%s\n%s", code, out, errb)
	}

	h3 := newSetupHost(t)
	out, _, _ = h3.setup(coord, "--dry-run")
	if strings.Contains(out, "created") || !strings.Contains(out, "dry run: nothing was changed\n") {
		t.Errorf("host without the need:\n%s", out)
	}
}

// With many accounts setup asks sshd once per class of accounts no
// Match block tells apart and reports a Match override for every
// member of the class.
func TestSetupVerifiesManyAccountsByEquivalence(t *testing.T) {
	h := newSetupHost(t)
	c := &csHost{fakeSetup: h}
	c.manyAccounts(300)
	h.put("/etc/nsswitch.conf", "group: files\n", 0o644)
	c.appendSSHD("Match Group lab\n  AuthorizedPrincipalsFile /etc/ssh/lab/%u\n")
	for i := 0; i < 300; i += 10 {
		h.match[fmt.Sprintf("u%04d", i)] = map[string]string{"authorizedprincipalsfile": "/etc/ssh/lab/%u"}
	}
	out, errb, code := h.setup(coord)
	if code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	n := 0
	for _, l := range h.calls {
		if strings.HasPrefix(l, "/usr/sbin/sshd -T -C") {
			n++
		}
	}
	if n > 30 || !strings.Contains(out, "accounts verified directly") {
		t.Errorf("%d sshd -T -C runs\n%s", n, out)
	}
	if got := strings.Count(errb, "NOT PROTECTED"); got != 30 {
		t.Errorf("%d accounts reported, want 30:\n%s", got, errb)
	}
}

// A stop after sshd's privilege separation directory was created says
// so instead of claiming that nothing was changed.
func TestSetupStopNamesCreatedPrivsepDir(t *testing.T) {
	h := newSetupHost(t)
	h.needPrivsep()
	h.put(sshdconf.DropInDir+"/00-aaa.conf", "AuthorizedPrincipalsFile /etc/ssh/p/%u\n", 0o644)
	_, errb, code := h.setup(coord)
	if code != 1 || !strings.Contains(errb, "nothing was changed except /run/sshd (created for sshd to run)") {
		t.Errorf("code %d\n%s", code, errb)
	}
	// A rollback says the same of its closing line.
	h2 := newSetupHost(t)
	h2.needPrivsep()
	h2.broken = true
	_, errb, code = h2.setup(coord)
	if code != 1 || !strings.Contains(errb, "every change was undone except /run/sshd (created for sshd to run)") {
		t.Errorf("rollback: code %d\n%s", code, errb)
	}
}
