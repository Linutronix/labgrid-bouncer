// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/BurntSushi/toml"

	"github.com/Linutronix/labgrid-bouncer/internal/check"
	"github.com/Linutronix/labgrid-bouncer/internal/config"
	"github.com/Linutronix/labgrid-bouncer/internal/daemon"
	"github.com/Linutronix/labgrid-bouncer/internal/install"
	"github.com/Linutronix/labgrid-bouncer/internal/sshdconf"
)

const setupUsage = "usage: labgrid-bouncer setup [--coordinator HOST:PORT] [--enforce] [--accounts a,b] [--dry-run]"

const includeLine = "Include " + sshdconf.DropInDir + "/*.conf"

// setupEnv is everything setup touches; tests replace it.
type setupEnv struct {
	Sys sshdconf.Sys
	// Stat takes Root-prefixed paths and follows links.
	Stat func(path string) (uid, gid uint32, mode fs.FileMode, err error)
	// ACL nil reads the extended attribute.
	ACL func(path string) (bool, error)
	// Binary is this program's absolute path on the host, links
	// resolved; Invoked is the absolute path it was started by, if
	// that differs ("" otherwise).
	Binary  string
	Invoked string
	EUID    int
	Getenv  func(string) string
	// Ask makes one status request to the daemon.
	Ask func(socket string) error
	// Status asks the daemon for its state, as root.
	Status func(socket string) (daemon.Status, error)
	// ProbeResult asks root's status what the daemon read of the
	// probe that sent nonce.
	ProbeResult func(socket, nonce string) (daemon.StatusProbe, bool, error)
	Save        func(install.Record) error
	// Stop must not return.
	Stop func(step string)
	Poll time.Duration
	Wait time.Duration
	// ProbeTimeout bounds the probe run as the service user.
	ProbeTimeout time.Duration
	// SELinux nil reads the host's.
	SELinux install.SELinux
	// ViewBudget bounds check-setup's sshd -T runs for the accounts;
	// 0 is viewBudget.
	ViewBudget time.Duration
	Version    string
	// Lock takes the lock setup and remove share for one run; nil
	// takes none.
	Lock func(what string) (unlock func(), err error)
}

func hostSetupEnv() (setupEnv, error) {
	bin, err := os.Executable()
	if err != nil {
		return setupEnv{}, fmt.Errorf("cannot find the path of this program: %w", err)
	}
	s := sshdconf.Host()
	invoked := os.Args[0]
	if !strings.Contains(invoked, "/") {
		invoked, _ = exec.LookPath(invoked)
	}
	if !filepath.IsAbs(invoked) || invoked == bin {
		invoked = ""
	}
	return setupEnv{
		Sys:     s,
		Stat:    checkStat,
		Binary:  bin,
		Invoked: invoked,
		EUID:    os.Geteuid(),
		Getenv:  hostGetenv,
		Ask: func(socket string) error {
			_, err := daemon.AskStatus(socket, "", time.Second)
			return err
		},
		Status: func(socket string) (daemon.Status, error) {
			return daemon.AskStatus(socket, "", statusTimeout)
		},
		ProbeResult: func(socket, nonce string) (daemon.StatusProbe, bool, error) {
			return daemon.AskProbe(socket, nonce, statusTimeout)
		},
		Save: func(r install.Record) error { return r.Save(s) },
		Stop: func(string) {
			_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
			select {}
		},
		Poll:         250 * time.Millisecond,
		Wait:         10 * time.Second,
		ProbeTimeout: 10 * time.Second,
		Version:      version,
		Lock:         func(what string) (func(), error) { return install.Lock(s, what) },
	}, nil
}

// testStopVar kills setup after the step it names, for the
// integration tests; release builds do not see it.
const testStopVar = "LABGRID_BOUNCER_TEST_STOP"

func hostGetenv(k string) string {
	if k == testStopVar && !testStopHonoured {
		return ""
	}
	return os.Getenv(k)
}

func runSetup(args []string, stdout, stderr io.Writer) int {
	e, err := hostSetupEnv()
	if err != nil {
		fmt.Fprintf(stderr, "labgrid-bouncer: setup: %v\n", err)
		return 1
	}
	// An interrupt fails the running step; the undos still run.
	// SIGHUP: the administrator's ssh session dropped.
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer cancel()
	return setup(ctx, e, args, stdout, stderr)
}

type setupOpts struct {
	coordinator    string
	coordinatorSet bool
	enforce        bool
	accounts       []string
	accountsSet    bool
	dry            bool
}

func (o setupOpts) mode() string {
	if o.enforce {
		return "enforce"
	}
	return "observe"
}

func parseSetup(args []string, stderr io.Writer) (setupOpts, bool) {
	var o setupOpts
	var accounts string
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&o.coordinator, "coordinator", "", "")
	fs.BoolVar(&o.enforce, "enforce", false, "")
	fs.StringVar(&accounts, "accounts", "", "")
	fs.BoolVar(&o.dry, "dry-run", false, "")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		fmt.Fprintln(stderr, setupUsage)
		return o, false
	}
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "coordinator":
			o.coordinatorSet = true
		case "accounts":
			o.accountsSet = true
		}
	})
	o.accounts = []string{}
	if accounts != "" {
		for _, a := range strings.Split(accounts, ",") {
			if a = strings.TrimSpace(a); a == "" {
				fmt.Fprintln(stderr, "labgrid-bouncer: setup: --accounts contains an empty name")
				fmt.Fprintln(stderr, setupUsage)
				return o, false
			}
			o.accounts = append(o.accounts, a)
		}
	}
	return o, true
}

// setupPlan is what the checks found and the steps carry out.
type setupPlan struct {
	e       setupEnv
	opts    setupOpts
	block   sshdconf.Block
	prev    sshdconf.Previous
	sshd    string         // active sshd unit before setup
	route   sshdconf.Route // without systemd: how sshd reloads
	systemd bool
	made    []string // directories created for sshd to run
	// selinux: SELinux is enforcing and its policy lets the check
	// reach the daemon, which step 4 confirms on the running daemon.
	selinux bool

	cfg     config.Config // the existing file, or the one to write
	cfgText []byte        // nil: a configuration exists and is kept
	unit    string

	rec        install.Record
	undoFailed bool
	hostState  string // set by an undo that keeps the older steps
}

// newConfig is the file setup writes, in this order.
type newConfig struct {
	Mode                   string   `toml:"mode"`
	Coordinator            string   `toml:"coordinator"`
	SocketGroup            string   `toml:"socket_group"`
	Accounts               []string `toml:"accounts"`
	PreviousPrincipalsFile string   `toml:"previous_principals_file,omitempty"`
}

// createdNote is the line printed when sshd's privilege separation
// directory had to be created for sshd -t or -T to run.
func createdNote(dir string) string {
	return "created " + dir + " (sshd's privilege separation directory; ssh.service normally makes it at start)"
}

// exceptMade keeps a message's "nothing was changed" true when sshd's
// privilege separation directory was created for sshd to run.
func exceptMade(msg string, made []string) string {
	if len(made) == 0 {
		return msg
	}
	add := " except " + strings.Join(made, ", ") + " (created for sshd to run)"
	for _, p := range []string{"nothing was changed", "Nothing was changed", "nothing else was changed", "every change was undone"} {
		msg = strings.ReplaceAll(msg, p, p+add)
	}
	return msg
}

// dryDone is the closing line of a dry run; made are the directories
// created for sshd to run.
func dryDone(made []string) string {
	if len(made) == 0 {
		return "dry run: nothing was changed"
	}
	return "dry run: nothing was changed except " + strings.Join(made, ", ")
}

func setup(ctx context.Context, e setupEnv, args []string, stdout, stderr io.Writer) int {
	opts, ok := parseSetup(args, stderr)
	if !ok {
		return 2
	}
	if e.EUID != 0 {
		fmt.Fprintln(stderr, "labgrid-bouncer: setup must run as root: it creates a system user, a service and an sshd drop-in")
		return 1
	}
	if e.Lock != nil {
		unlock, err := e.Lock("setup")
		if err != nil {
			fmt.Fprintf(stderr, "labgrid-bouncer: setup: %v; nothing was changed\n", err)
			return 1
		}
		defer unlock()
	}
	e.Sys.Run = timedSystemctl(e.Sys.Run)
	p := &setupPlan{opts: opts}
	e.Sys.OnCreate = func(dir string) {
		p.made = append(p.made, dir)
		fmt.Fprintln(stdout, createdNote(dir))
	}
	p.e = e
	if !adoptStartNote(ctx, &p.e, "setup", stdout, stderr) {
		return 1
	}
	if code, done := p.precheck(ctx, stdout, stderr); done {
		return code
	}
	steps := p.steps(stdout, stderr)
	if opts.dry {
		_ = install.Apply(ctx, steps, true, stdout)
		fmt.Fprintln(stdout, dryDone(p.made))
		return 0
	}
	var undo bytes.Buffer
	if err := install.Apply(ctx, steps, false, &undo); err != nil {
		fmt.Fprintf(stderr, "labgrid-bouncer: setup failed: %v\n", err)
		if errors.Is(err, install.ErrKeepRest) {
			stderr.Write(undo.Bytes())
			daemonState := "the daemon (labgrid-bouncer.service, running)"
			if !p.systemd {
				daemonState = "the daemon you started, if any"
			}
			fmt.Fprintf(stderr, "labgrid-bouncer: setup: %s.\n"+
				"The service user %s, %s, %s and the setup record %s (status pending) were kept, so that the logins sshd sends to the bouncer keep working.\n"+
				"Fix what is named above, then run \"labgrid-bouncer remove\": it removes the drop-in, reloads sshd and then removes the rest.\n",
				p.hostState, install.ServiceUser, config.DefaultPath, daemonState, install.RecordPath)
			return 1
		}
		if undo.Len() > 0 || p.undoFailed {
			stderr.Write(undo.Bytes())
			fmt.Fprintf(stderr, "labgrid-bouncer: setup: some changes could not be undone (see above); the record %s is kept: fix what is named above, then run \"labgrid-bouncer remove\"\n", install.RecordPath)
		} else {
			fmt.Fprintln(stderr, exceptMade("labgrid-bouncer: setup: every change was undone; logins work as before", p.made))
		}
		return 1
	}
	fmt.Fprintf(stdout, "set up in %s mode\n\nnext:\n", opts.mode())
	fmt.Fprintln(stdout, "  labgrid-bouncer check-setup   verify the installation")
	if !p.opts.enforce {
		fmt.Fprintln(stdout, "  labgrid-bouncer report        what observe mode saw")
	}
	fmt.Fprintln(stdout, "  labgrid-bouncer status        what the daemon knows now")
	waitPicture(ctx, e, p.cfg.Socket)
	fmt.Fprint(stdout, "\ncheck-setup:\n")
	// The findings inform; setup itself succeeded.
	_ = reportSetup(ctx, e, "", false, nil, stdout)
	return 0
}

// waitPicture gives the daemon up to e.Wait to get its first picture
// of the coordinator, so that check-setup does not report one that is
// only about to arrive.
func waitPicture(ctx context.Context, e setupEnv, socket string) {
	deadline := time.Now().Add(e.Wait)
	for {
		if st, err := e.Status(socket); err == nil && st.Complete {
			return
		}
		if !time.Now().Before(deadline) {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(e.Poll):
		}
	}
}

func (p *setupPlan) precheck(ctx context.Context, stdout, stderr io.Writer) (code int, done bool) {
	e, s := p.e, p.e.Sys
	stop := func(format string, a ...any) (int, bool) {
		fmt.Fprintln(stderr, exceptMade("labgrid-bouncer: setup: "+fmt.Sprintf(format, a...), p.made))
		return 1, true
	}
	warn := func(format string, a ...any) {
		fmt.Fprintf(stderr, "labgrid-bouncer: setup: "+format+"\n", a...)
	}

	if err := install.StateDirSafe(s); err != nil {
		return stop("%v (nothing was changed)", err)
	}
	rec, found, err := install.LoadRecord(s)
	if err != nil {
		return stop("%v\nthe setup record is unreadable; a previous setup may not have finished: inspect the file, then run \"labgrid-bouncer remove\"", err)
	}
	if found && rec.Status == "complete" {
		p.alreadySetUp(rec, stdout)
		return 0, true
	}
	if found && rec.Status == "removing" {
		return stop(`a previous remove did not finish; run "labgrid-bouncer remove" again (record %s)`, install.RecordPath)
	}
	unfinished := `a previous setup did not finish; run "labgrid-bouncer remove" first`
	if found {
		return stop("%s (record %s, status %q)", unfinished, install.RecordPath, rec.Status)
	}
	dropIn := sshdconf.DropInDir + "/" + sshdconf.DropInName
	if _, err := os.Lstat(s.Root + dropIn); err == nil {
		return stop("%s exists without a setup record: it was deployed by hand or by configuration management, or its setup record was deleted. \"labgrid-bouncer remove\" takes away this drop-in alone if it sets exactly the bouncer's settings, and lists what else may be left; then run setup again (nothing was changed)", dropIn)
	}

	if _, err := sshdconf.SSHD(s); err != nil {
		return stop("%v; install the OpenSSH server first", err)
	}
	if err := sshdconf.Test(ctx, s); err != nil {
		return stop("%v\nsshd rejects its configuration as it is now; fix that first (nothing was changed)", err)
	}

	const suggest = "install it as /usr/local/bin/labgrid-bouncer (owner root, mode 0755) and run setup from there"
	p.chooseBinary(stdout)
	e = p.e
	if err := install.SafePath(s, p.ownerStat, e.Binary); err != nil {
		return stop("sshd will not run %s: %v\nsshd runs the bouncer only if the file and every directory above it are owned by root and not writable by group or others; %s", e.Binary, err, suggest)
	}
	p.unit, err = install.Unit(e.Binary, "")
	if err != nil {
		return stop("%v\n%s", err, suggest)
	}
	if err := p.serviceReach(e.Binary, 1); err != nil {
		return stop("%v\nsshd runs the bouncer as %s, which is in no group of these files", err, install.ServiceUser)
	}
	if _, err := install.RunAsTool(s); err != nil {
		return stop("%v\nsetup runs the check as %s once before sshd does, to prove it works", err, install.ServiceUser)
	}
	p.block = sshdconf.Block{Binary: e.Binary, User: install.ServiceUser}

	ok, err := sshdconf.Included(s)
	if err != nil {
		return stop("reading sshd_config: %v", err)
	}
	if !ok {
		return stop("/etc/ssh/sshd_config does not include %s before its first Match line; add this line at the top of the file and run setup again (nothing was changed):\n\n    %s\n", sshdconf.DropInDir, includeLine)
	}
	if fi, err := os.Stat(s.Root + sshdconf.DropInDir); err != nil || !fi.IsDir() {
		return stop("%s does not exist; create it (mkdir -m 0755 %s) and run setup again", sshdconf.DropInDir, sshdconf.DropInDir)
	}

	earlier, every, conditional, err := p.earlierSettings()
	if err != nil {
		return stop("%v\nsetup cannot read sshd's configuration as sshd does (nothing was changed)", err)
	}
	if len(every) > 0 {
		return stop("%s\nfor the connections a Match block matches, its value replaces the global one wherever the block stands, so this would replace the bouncer's %s for every login; remove the setting from the block and run setup again (nothing was changed)",
			strings.Join(every, "\n"), sshdconf.DropInName)
	}
	if len(earlier) > 0 {
		return stop("%s\nsshd takes the first value it reads, so this would win over the bouncer's %s; remove it, or move it below the Include line or into a file that sorts after %s, and run setup again (nothing was changed)",
			strings.Join(earlier, "\n"), sshdconf.DropInName, sshdconf.DropInName)
	}
	for _, c := range conditional {
		warn("cannot confirm: %s; setup verifies sshd's view only for logins from 127.0.0.1, so it does not see what this block does: run \"labgrid-bouncer check-setup\" after setup", c)
	}

	p.systemd = install.Systemd(s)
	if p.opts.enforce && !p.systemd {
		return stop("systemd is not running, so setup cannot start the daemon, and enforce mode without a running daemon refuses every login it gates.\n" +
			"Run setup without --enforce, start \"labgrid-bouncer serve\" under your init system, check it with \"labgrid-bouncer status\", then set mode = \"enforce\" in " +
			config.DefaultPath + " and restart serve")
	}
	if !p.systemd {
		// Setup must know before any change how sshd will read the
		// drop-in; remove decides the same way.
		p.route = sshdconf.FindRoute(ctx, s)
		switch r := p.route; r.Kind {
		case sshdconf.RouteDown:
			return stop("no running sshd was found, so setup cannot make sshd read the drop-in or verify that it does (%s); start sshd and run setup again (nothing was changed)", r.Why)
		case sshdconf.RouteNone:
			return stop("%s", noRouteMsg("setup", r))
		}
	}

	p.prev, err = sshdconf.ReadPrevious(ctx, s)
	if err != nil {
		if strings.Contains(err.Error(), "LocalPort") || strings.Contains(err.Error(), "lport") {
			return stop("%v\nhosts with a Match LocalPort block are not supported: sshd -T needs a connection's local port to show the settings, so setup cannot read or verify them (nothing was changed)", err)
		}
		return stop("%v", err)
	}
	if p.prev.KeysCommand != "" {
		return stop("sshd already has an AuthorizedKeysCommand (%s, run as %s); hosts with one are not supported: the bouncer's own would take its place. Nothing was changed.", p.prev.KeysCommand, p.prev.KeysCommandUser)
	}

	findings, reproducible, err := p.previousFindings(ctx)
	if err != nil {
		return stop("%v", err)
	}
	if len(findings) > 0 && !p.opts.enforce {
		for _, f := range findings {
			warn("%s", f)
		}
		return stop(`observe mode cannot reproduce this; run "setup --enforce" to put the bouncer in force directly`)
	}
	for _, f := range findings {
		warn("no longer consulted: %s", f)
	}
	prevFile := ""
	if reproducible {
		prevFile = p.prev.PrincipalsFile
	}

	if err := p.configSafe(config.DefaultPath, config.Config{}); err != nil {
		return stop("%v", err)
	}
	existing, exists, err := p.loadExisting()
	if exists && err != nil {
		return stop("%v\nfix the file, or move it away to let setup write one, and run setup again", err)
	}
	if err := p.configSafe(config.DefaultPath, existing); err != nil {
		return stop("%v", err)
	}
	const sudoNote = "(sudo drops LG_COORDINATOR unless it is passed explicitly: sudo LG_COORDINATOR=HOST:PORT labgrid-bouncer setup)"
	raw, source := p.opts.coordinator, "--coordinator"
	switch {
	case p.opts.coordinatorSet:
	case exists:
		raw, source = existing.Coordinator, "coordinator in "+config.DefaultPath
	default:
		raw, source = e.Getenv("LG_COORDINATOR"), "LG_COORDINATOR in setup's environment "+sudoNote
	}
	if raw == "" {
		return stop("no coordinator address: give --coordinator HOST[:PORT], or set LG_COORDINATOR %s", sudoNote)
	}
	// The loader has normalised the file's address already.
	coordinator, err := config.NormalizeCoordinator(raw)
	if err != nil {
		return stop("coordinator %q from %s is not HOST[:PORT]: %v", raw, source, err)
	}

	if e.selinux().Enforcing() {
		prob, err := e.selinuxReach(e.Binary, "")
		switch {
		case err != nil:
			return stop("SELinux is enforcing, and setup cannot tell whether its policy lets sshd's check reach the daemon: %v (nothing was changed)", err)
		case prob == nil:
			p.selinux = true
		case prob.Foreign && p.opts.enforce:
			return stop("%s: %s", selinuxUnsupported, prob)
		case prob.Foreign:
			warn("%s: %s", selinuxObserveLost, prob)
		case prob.Missing:
			return stop("SELinux is enforcing and %s, so %s (nothing was changed)\nload the module (semodule comes with policycoreutils): %s; then run setup again", prob, selinuxCutOff, install.SELinuxLoadFix)
		default:
			return stop("SELinux is enforcing and %s, so %s (nothing was changed)\n%s\nthen run setup again", prob, selinuxCutOff, strings.Join(prob.Remedies(), "\n"))
		}
	}

	if exists {
		if err := p.serviceReach(config.DefaultPath, 4); err != nil {
			return stop("%v\nthe check runs as %s and must read the configuration", err, install.ServiceUser)
		}
		if existing.Users != "" {
			if err := p.serviceReach(existing.Users, 4); err != nil {
				return stop("%v\nthe check runs as %s and must read the users file", err, install.ServiceUser)
			}
		}
	} else if err := p.serviceReachDir(filepath.Dir(install.ConfigDir)); err != nil {
		return stop("%v\nthe check runs as %s and must reach %s", err, install.ServiceUser, config.DefaultPath)
	}
	if exists {
		p.cfg = existing
		if lines := p.mismatch(existing, coordinator, prevFile); len(lines) > 0 {
			return stop("%s exists and does not fit this setup; it needs:\n\n    %s\n\nedit the file, or move it away to let setup write one, and run setup again", config.DefaultPath, strings.Join(lines, "\n    "))
		}
	} else {
		nc := newConfig{
			Mode:                   p.opts.mode(),
			Coordinator:            coordinator,
			SocketGroup:            install.ServiceUser,
			Accounts:               p.opts.accounts,
			PreviousPrincipalsFile: prevFile,
		}
		var buf bytes.Buffer
		if err := toml.NewEncoder(&buf).Encode(nc); err != nil {
			return stop("encoding the configuration: %v", err)
		}
		p.cfgText = buf.Bytes()
		p.cfg = config.Config{
			Mode: nc.Mode, Coordinator: nc.Coordinator, SocketGroup: nc.SocketGroup,
			Accounts: nc.Accounts, PreviousPrincipalsFile: nc.PreviousPrincipalsFile,
			Socket: "/run/labgrid-bouncer/check.sock",
		}
	}

	if !slices.Contains(p.cfg.Accounts, "root") && !slices.Contains(p.cfg.ExemptAccounts, "root") {
		warn("warning: root is in neither accounts nor exempt_accounts: in enforce mode nobody logs in as root with a certificate, exempt principals and keys included; add root to exempt_accounts in %s if they need it", config.DefaultPath)
	}
	for _, a := range p.cfg.Accounts {
		if strings.ContainsAny(a, ",=") || strings.IndexFunc(a, unicode.IsSpace) >= 0 {
			return stop("account %q in accounts cannot be checked with sshd -T; remove it from accounts", a)
		}
	}

	if p.systemd {
		if o := unitOverrides(s.Root); len(o) > 0 {
			return stop("%s exists: settings there change the unit setup writes (ExecStart, User and the hardening); move it away and run setup again (setup and remove never delete it; nothing was changed)", strings.Join(o, " and "))
		}
		if _, err := os.Lstat(s.Root + install.UnitPath); err == nil {
			return stop("%s exists already and setup does not replace a unit it did not write; remove it (systemctl disable --now labgrid-bouncer.service) or install by hand as docs/special-hosts.md describes", install.UnitPath)
		}
		p.sshd = sshdconf.ActiveUnit(ctx, s)
		if p.sshd == "" {
			return stop("no sshd service or socket is active under systemd; start sshd and run setup again")
		}
	}
	return 0, false
}

// configSafe applies the configuration file rule to path and the
// files c names, or, when path does not exist, to the nearest
// directory of it that does: setup never writes into a directory
// someone else can change, and never keeps such a file.
func (p *setupPlan) configSafe(path string, c config.Config) error {
	root := p.e.Sys.Root
	target := path
	for {
		if _, err := os.Lstat(root + target); err == nil || target == "/" {
			break
		}
		target = filepath.Dir(target)
	}
	err := config.CheckFiles(root, p.ownerStat, target, c)
	var u *config.UnsafeError
	if !errors.As(err, &u) {
		if err != nil {
			return fmt.Errorf("%s: %v (nothing was changed)", path, p.unroot(err.Error()))
		}
		return nil
	}
	return fmt.Errorf("%s\nthe check and the daemon trust %s and the files it names to decide who logs in: they and every directory above them must be owned by root and not writable by group or others. Fix: %s; then run setup again (nothing was changed)",
		p.unroot(u.Error()), path, u.Fix(root))
}

// chooseBinary makes the path the administrator invoked, when it is
// a link to the running program that sshd would run, the one the
// drop-in and the unit name: a later switch of the link then switches
// the bouncer. Otherwise the running program's own path is used.
// Either way it says which.
func (p *setupPlan) chooseBinary(stdout io.Writer) {
	inv := p.e.Invoked
	if inv == "" || inv == p.e.Binary {
		return
	}
	// The checks ran this program: a path leading to another file
	// would install a version they never saw.
	root := p.e.Sys.Root
	ifi, ierr := os.Stat(root + inv)
	bfi, berr := os.Stat(root + p.e.Binary)
	if ierr != nil || berr != nil || !os.SameFile(ifi, bfi) {
		fmt.Fprintf(stdout, "using %s, the running program: %s is another file (or cannot be read), not the one that runs\n", p.e.Binary, inv)
		return
	}
	if err := install.SafePath(p.e.Sys, p.ownerStat, inv); err != nil {
		fmt.Fprintf(stdout, "using %s, the file %s resolves to: sshd would not run %s itself (%v)\n", p.e.Binary, inv, inv, p.unroot(err.Error()))
		return
	}
	fmt.Fprintf(stdout, "using %s as invoked (it resolves to %s)\n", inv, p.e.Binary)
	p.e.Binary = inv
}

func (p *setupPlan) ownerStat(path string) (uint32, fs.FileMode, error) {
	uid, _, mode, err := p.e.Stat(path)
	return uid, mode, err
}

// loadExisting loads the configuration file with the strict loader.
func (p *setupPlan) loadExisting() (config.Config, bool, error) {
	path := p.e.Sys.Root + config.DefaultPath
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		return config.Config{}, false, nil
	}
	c, err := config.Load(path)
	if err != nil {
		return c, true, errors.New(strings.Replace(err.Error(), path, config.DefaultPath, 1))
	}
	return c, true, nil
}

// mismatch returns the lines an existing file needs.
func (p *setupPlan) mismatch(c config.Config, coordinator, prevFile string) []string {
	var lines []string
	if c.Mode != p.opts.mode() {
		lines = append(lines, "mode = "+strconv.Quote(p.opts.mode()))
	}
	if c.Coordinator != coordinator {
		lines = append(lines, "coordinator = "+strconv.Quote(coordinator))
	}
	if c.SocketGroup != install.ServiceUser {
		lines = append(lines, "socket_group = "+strconv.Quote(install.ServiceUser))
	}
	if p.opts.accountsSet && !sameSet(c.Accounts, p.opts.accounts) {
		q := make([]string, len(p.opts.accounts))
		for i, a := range p.opts.accounts {
			q[i] = strconv.Quote(a)
		}
		lines = append(lines, "accounts = ["+strings.Join(q, ", ")+"]")
	}
	// Observe mode answers by this setting: a file the host does not
	// use would be a different rule.
	if (!p.opts.enforce || prevFile != "") && c.PreviousPrincipalsFile != prevFile {
		if prevFile == "" {
			lines = append(lines, "no previous_principals_file (sshd has none)")
		} else {
			lines = append(lines, "previous_principals_file = "+strconv.Quote(prevFile))
		}
	}
	return lines
}

func sameSet(a, b []string) bool {
	x, y := slices.Clone(a), slices.Clone(b)
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(slices.Compact(x), slices.Compact(y))
}

// previousFindings lists what observe mode cannot reproduce of the
// previous rule; reproducible says whether a previous principals
// file is there and can be answered by the check.
func (p *setupPlan) previousFindings(ctx context.Context) (findings []string, reproducible bool, err error) {
	prev := p.prev
	if prev.PrincipalsCommand != "" {
		f := "sshd has an AuthorizedPrincipalsCommand (" + prev.PrincipalsCommand
		if prev.PrincipalsCommandUser != "" {
			f += ", run as " + prev.PrincipalsCommandUser
		}
		findings = append(findings, f+")")
	}
	pf := prev.PrincipalsFile
	if pf == "" {
		return findings, false, nil
	}
	if !config.ValidPreviousFile(pf) {
		return append(findings, fmt.Sprintf("sshd's AuthorizedPrincipalsFile %s is relative to the home directory or uses a token other than %%u, %%U and %%%%", pf)), false, nil
	}
	n := len(findings)
	m, err := sshdconf.Effective(ctx, p.e.Sys, "")
	if err != nil {
		return nil, false, err
	}
	if strings.EqualFold(m["strictmodes"], "no") {
		findings = append(findings, fmt.Sprintf("sshd runs with StrictModes no while AuthorizedPrincipalsFile %s is set", pf))
	}
	findings = append(findings, p.fileFindings(pf)...)
	return findings, len(findings) == n, nil
}

// anyAccount stands for an account setup cannot name: it owns
// nothing and is in no group, the strictest case of the rule. It must
// fit an int on 32-bit targets.
const anyAccount = 1<<31 - 2

// fileFindings applies the check's own rule (check.PreviousFileUsable)
// to every existing file the pattern covers, for each account the file
// is for, and requires that the service user can read it.
func (p *setupPlan) fileFindings(pattern string) []string {
	root := p.e.Sys.Root
	var glob, re strings.Builder
	re.WriteString("^")
	for i := 0; i < len(pattern); i++ {
		c := pattern[i]
		if c == '%' && i+1 < len(pattern) {
			i++
			switch pattern[i] {
			case 'u':
				glob.WriteString("*")
				re.WriteString(`(?P<u>[^/]+)`)
				continue
			case 'U':
				glob.WriteString("*")
				re.WriteString(`(?P<U>[0-9]+)`)
				continue
			}
			c = '%'
		}
		if strings.IndexByte(`*?[\`, c) >= 0 {
			glob.WriteByte('\\')
		}
		glob.WriteByte(c)
		re.WriteString(regexp.QuoteMeta(string(c)))
	}
	re.WriteString("$")
	rx := regexp.MustCompile(re.String())
	matches, err := filepath.Glob(root + glob.String())
	if err != nil {
		return []string{fmt.Sprintf("previous principals files %s: %v", pattern, err)}
	}
	passwd, group := root+"/etc/passwd", root+"/etc/group"
	env := check.Env{
		Stat: p.e.Stat,
		ACL:  p.e.ACL,
		Groups: func(login string, uid int) []uint32 {
			return check.LookupGroups(passwd, group, login, uid)
		},
	}
	var out []string
	for _, full := range matches {
		host := p.hostOf(full)
		login, uid := "", anyAccount
		if g := rx.FindStringSubmatch(host); g != nil {
			if i := rx.SubexpIndex("u"); i >= 0 && g[i] != "" {
				login = g[i]
				if n, ok := check.LookupUID(passwd, login); ok {
					uid = n
				}
			}
			if i := rx.SubexpIndex("U"); i >= 0 && g[i] != "" {
				if n, err := strconv.Atoi(g[i]); err == nil {
					uid = n
					if login == "" {
						login = lookupName(passwd, n)
					}
				}
			}
		}
		who := "every account"
		if uid != anyAccount {
			who = fmt.Sprintf("account %s (id %d)", login, uid)
		} else if login != "" {
			who = "account " + login + " (not in /etc/passwd)"
		}
		env.UID = uid
		if err := check.PreviousFileUsable(full, login, env); err != nil {
			out = append(out, fmt.Sprintf("previous principals file %s, for %s: %s", host, who, p.unroot(err.Error())))
			continue
		}
		if err := p.serviceReach(host, 4); err != nil {
			out = append(out, fmt.Sprintf("previous principals file %s: %v", host, err))
			continue
		}
		if fi, err := os.Stat(full); err == nil && fi.Size() > 64<<10 {
			out = append(out, fmt.Sprintf("previous principals file %s is longer than 64 KiB", host))
		}
	}
	return out
}

// lookupName returns the first account with id uid in a passwd file.
func lookupName(passwd string, uid int) string {
	data, err := os.ReadFile(passwd)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Split(line, ":")
		if len(f) > 2 && f[2] == strconv.Itoa(uid) {
			return f[0]
		}
	}
	return ""
}

func (p *setupPlan) hostOf(full string) string {
	if h := strings.TrimPrefix(full, p.e.Sys.Root); h != "" {
		return h
	}
	return "/"
}

func (p *setupPlan) unroot(msg string) string {
	if p.e.Sys.Root == "" {
		return msg
	}
	return strings.ReplaceAll(msg, p.e.Sys.Root, "")
}

func (p *setupPlan) inRoot(full string) bool {
	r := p.e.Sys.Root
	return r == "" || full == r || strings.HasPrefix(full, r+"/")
}

// serviceReach reports what keeps the service user, which is in no
// group of the host's files, from reading (need 4) or executing
// (need 1) host: the file's other bits, and search by others on
// every directory above it and above its resolved target.
func (p *setupPlan) serviceReach(host string, need fs.FileMode) error {
	full := p.e.Sys.Root + host
	real, err := filepath.EvalSymlinks(full)
	if err != nil {
		return err
	}
	_, _, mode, err := p.e.Stat(real)
	if err != nil {
		return err
	}
	if mode.Perm()&need == 0 {
		verb, bit := "read", "r"
		if need == 1 {
			verb, bit = "execute", "x"
		}
		h := p.hostOf(real)
		return fmt.Errorf("the service user %s cannot %s %s (mode %04o); fix: chmod o+%s %s",
			install.ServiceUser, verb, h, mode.Perm(), bit, h)
	}
	for _, d := range []string{filepath.Dir(full), filepath.Dir(real)} {
		if err := p.serviceReachDir(p.hostOf(d)); err != nil {
			return fmt.Errorf("%v (on the way to %s)", err, host)
		}
	}
	return nil
}

// serviceReachDir requires search by others on dir and every
// directory above it.
func (p *setupPlan) serviceReachDir(dir string) error {
	for q := p.e.Sys.Root + dir; p.inRoot(q); q = filepath.Dir(q) {
		_, _, mode, err := p.e.Stat(q)
		if err != nil {
			return err
		}
		if mode.Perm()&1 == 0 {
			h := p.hostOf(q)
			return fmt.Errorf("the service user %s cannot search directory %s (mode %04o); fix: chmod o+x %s",
				install.ServiceUser, h, mode.Perm(), h)
		}
		if q == filepath.Dir(q) || q == p.e.Sys.Root {
			break
		}
	}
	return nil
}

// gateKeywords are the settings the drop-in makes; sshd takes the
// first value it reads at global level.
var gateKeywords = []string{
	"AuthorizedPrincipalsCommand", "AuthorizedPrincipalsCommandUser",
	"AuthorizedPrincipalsFile", "AuthorizedKeysCommand", "AuthorizedKeysCommandUser",
}

// unitDropInDirs are the directories systemd reads the unit's
// drop-ins from (systemd.unit(5)); the ones in /run are made by
// systemctl edit --runtime and set-property --runtime.
var unitDropInDirs = []string{"/etc/systemd/system.control", "/run/systemd/system.control",
	"/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system",
	"/usr/lib/systemd/system", "/lib/systemd/system"}

// unitDropInNames are the drop-in directory names systemd reads for
// the bouncer's unit: its own, each dash prefix of its name
// (labgrid-.service.d) and the one for every service (service.d).
func unitDropInNames() []string {
	base, typ, _ := strings.Cut(unitName, ".")
	names := []string{unitName + ".d"}
	for i, r := range base {
		if r == '-' {
			names = append(names, base[:i+1]+"."+typ+".d")
		}
	}
	return append(names, typ+".d")
}

// unitOverrides are the drop-in directories for the bouncer's unit
// that exist; one reached twice through a symbolic link (/lib) is
// named once. Distributions ship service.d drop-ins for every service
// in the vendor directories (timeouts); only an administrator's in
// /etc or /run counts.
func unitOverrides(root string) []string {
	var out []string
	var seen []os.FileInfo
	for _, d := range unitDropInDirs {
		for _, n := range unitDropInNames() {
			if n == "service.d" && !strings.HasPrefix(d, "/etc/") && !strings.HasPrefix(d, "/run/") {
				continue
			}
			p := d + "/" + n
			if _, err := os.Lstat(root + p); err != nil {
				continue
			}
			if fi, err := os.Stat(root + p); err == nil {
				if slices.ContainsFunc(seen, func(o os.FileInfo) bool { return os.SameFile(o, fi) }) {
					continue
				}
				seen = append(seen, fi)
			}
			out = append(out, p)
		}
	}
	return out
}

// earlierSettings lists global settings of gateKeywords that sshd
// reads before the drop-in, and in every the settings of them in
// Match blocks that match every connection. conditional lists Match
// blocks setting one of them whose criteria depend on the connection:
// sshd -T -C user=NAME, which setup verifies with, cannot show what
// they do.
func (p *setupPlan) earlierSettings() (found, every, conditional []string, err error) {
	f, err := sshdconf.ReadFiles(p.e.Sys)
	if err != nil {
		return nil, nil, nil, err
	}
	var bad []string
	for _, pr := range f.Problems {
		if f.DropIn < 0 || pr.Seq < f.DropIn {
			bad = append(bad, pr.Where+": "+pr.What)
		}
	}
	if len(bad) > 0 {
		return nil, nil, nil, errors.New(p.unroot(strings.Join(bad, "\n")))
	}
	seen := map[*sshdconf.Match]bool{}
	for _, st := range f.Settings {
		i := slices.IndexFunc(gateKeywords, func(g string) bool { return strings.ToLower(g) == st.Keyword })
		if i < 0 {
			continue
		}
		g := gateKeywords[i]
		if st.Match == nil {
			if f.DropIn < 0 || st.Seq < f.DropIn {
				found = append(found, fmt.Sprintf("%s line %d sets %s at global level", st.File, st.Line, g))
			}
			continue
		}
		b := &matchBlock{Match: st.Match}
		if everyConnection(b.crit()) {
			every = append(every, fmt.Sprintf("%s line %d sets %s in the Match block at %s, which matches every connection", st.File, st.Line, g, b.where()))
			continue
		}
		if conn, _ := connectionCriteria(b.crit()); len(conn) > 0 && !seen[st.Match] {
			seen[st.Match] = true
			conditional = append(conditional, fmt.Sprintf("%s sets %s for the connections it matches (%s)", b.where(), g, strings.Join(conn, ", ")))
		}
	}
	return found, every, conditional, nil
}

// everyConnection reports whether sshd applies a block with these
// criteria to every login: each is "all", or a list of patterns
// without negation that holds "*" for the user, the remote host or
// address, or the local address. Group is left out: an account whose
// groups have no names in the group database does not match "*".
func everyConnection(crit []criterion) bool {
	for _, c := range crit {
		if c.Key == "all" {
			continue
		}
		if !slices.Contains([]string{"user", "host", "address", "localaddress"}, c.Key) {
			return false
		}
		pats := strings.Split(c.Arg, ",")
		if !slices.Contains(pats, "*") || slices.ContainsFunc(pats, func(p string) bool { return strings.HasPrefix(p, "!") }) {
			return false
		}
	}
	return len(crit) > 0
}

func (p *setupPlan) alreadySetUp(rec install.Record, stdout io.Writer) {
	path := rec.ConfigPath
	if path == "" {
		path = config.DefaultPath
	}
	mode := "an unknown"
	if c, _, err := config.LoadLenient(p.e.Sys.Root + path); err == nil {
		mode = c.Mode
	}
	fmt.Fprintf(stdout, "already set up in %s mode (record %s); run \"labgrid-bouncer check-setup\" to verify it\n", mode, install.RecordPath)
	var flags []string
	if p.opts.coordinatorSet {
		flags = append(flags, "--coordinator")
	}
	if p.opts.enforce {
		flags = append(flags, "--enforce")
	}
	if p.opts.accountsSet {
		flags = append(flags, "--accounts")
	}
	if len(flags) == 0 {
		return
	}
	other := p.opts.mode()
	if other == mode {
		other = map[bool]string{true: "observe", false: "enforce"}[mode == "enforce"]
	}
	fmt.Fprintf(stdout, "%s ignored. To change the mode, set mode = %q in %s, then: %s; to change anything else, edit that file and restart the same way, or run \"labgrid-bouncer remove\" and set up again\n",
		strings.Join(flags, " "), other, path, restartDaemon(p.e.Sys))
}

func dirExists(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.IsDir()
}

func (p *setupPlan) steps(stdout, stderr io.Writer) []install.Step {
	e, s := p.e, p.e.Sys
	p.rec = install.Record{
		Version:    e.Version,
		Status:     "pending",
		Binary:     e.Binary,
		ConfigPath: config.DefaultPath,
		SSHDUnit:   p.sshd,
		Block:      p.block,
		Previous:   p.prev,
		DropInText: string(p.block.Content()),
	}
	// Save creates the state directory: this must be known first.
	stateExisted := dirExists(s.Root + install.StateDir)
	cfgDirExisted := dirExists(s.Root + install.ConfigDir)
	hadUser, hadGroup := install.UserExists(s)

	save := func(set func(r *install.Record)) error {
		set(&p.rec)
		if err := e.Save(p.rec); err != nil {
			return fmt.Errorf("saving the setup record %s: %w", install.RecordPath, err)
		}
		return nil
	}
	stopAt := func(n string) {
		if e.Getenv(testStopVar) == n {
			fmt.Fprintf(stderr, "labgrid-bouncer: setup: %s=%s: killing setup after step %s\n", testStopVar, n, n)
			e.Stop(n)
		}
	}
	undoErr := func(err error) error {
		if err != nil {
			p.undoFailed = true
		}
		return err
	}

	// What an earlier remove kept describes an earlier setup: from the
	// first change on, the record describes this one.
	var removed *install.Record
	steps := []install.Step{{
		Name: "create " + install.StateDir + " (0700) if missing and write the setup record",
		Do: func(context.Context) error {
			if err := save(func(r *install.Record) { r.CreatedStateDir = !stateExisted }); err != nil {
				return err
			}
			rm, found, err := install.LoadRemoved(s)
			if err == nil && found {
				removed = &rm
			}
			if err := install.DeleteRemoved(s); err != nil {
				return err
			}
			stopAt("1")
			return nil
		},
		Undo: func(context.Context) error {
			// remove reads what is left from the record.
			if p.undoFailed {
				return fmt.Errorf("the setup record %s is kept for \"labgrid-bouncer remove\"", install.RecordPath)
			}
			if p.rec.CreatedStateDir {
				return install.RemoveStateDir(s)
			}
			if removed != nil {
				if err := install.SaveRemoved(s, *removed); err != nil {
					return undoErr(err)
				}
			}
			return install.DeleteRecord(s)
		},
	}, {
		Name: "create the system group and user " + install.ServiceUser + " if missing",
		Do: func(ctx context.Context) error {
			if err := save(func(r *install.Record) {
				r.CreatedUser, r.CreatedGroup = !hadUser, !hadGroup
			}); err != nil {
				return err
			}
			if err := install.EnsureUser(ctx, s); err != nil {
				if errors.Is(err, install.ErrNoUserTools) {
					return fmt.Errorf("groupadd and useradd are not available; create the account by hand and run setup again: a system group and a system user named %s, no home directory, no login shell, the group as the user's primary group", install.ServiceUser)
				}
				return err
			}
			stopAt("2")
			return nil
		},
		Undo: func(ctx context.Context) error {
			// userdel can take a group setup did not create with it: its
			// gid goes into the record first, for remove to restore.
			if p.rec.CreatedUser && !p.rec.CreatedGroup && p.rec.GroupGID == "" {
				if gid, ok := install.GroupGID(s); ok {
					if err := save(func(r *install.Record) { r.GroupGID = gid }); err != nil {
						return undoErr(err)
					}
				}
			}
			err := install.RemoveUser(ctx, s, p.rec.CreatedUser, p.rec.CreatedGroup)
			if errors.Is(err, install.ErrGroupRestored) {
				fmt.Fprintf(stderr, "labgrid-bouncer: setup: note: %v\n", err)
				return nil
			}
			if errors.Is(err, install.ErrGroupLost) {
				return undoErr(fmt.Errorf("WARNING: %w; recreate the group with that gid", err))
			}
			return undoErr(err)
		},
	}, p.configStep(save, stopAt, cfgDirExisted, undoErr),
		p.unitStep(save, stopAt, stdout, undoErr),
		p.sshdStep(save, stopAt, stdout, stderr, undoErr),
		{
			Name: "mark the setup record complete",
			Do: func(context.Context) error {
				if err := p.commandUserReady(); err != nil {
					return err
				}
				if err := save(func(r *install.Record) { r.Status = "complete" }); err != nil {
					return err
				}
				stopAt("6")
				return nil
			},
		}}
	return steps
}

// verifyAccounts are the accounts whose sshd view setup compares with
// the block: root, accounts and, as check-setup, every ordinary account
// with a login shell, since a Match block can take any of them.
func (p *setupPlan) verifyAccounts() []string {
	users := []string{"root"}
	add := func(a string) {
		if !slices.Contains(users, a) {
			users = append(users, a)
		}
	}
	for _, a := range p.cfg.Accounts {
		add(a)
	}
	v := &verifier{e: p.e}
	for _, e := range v.passwd() {
		// sshd -C cannot take such a name; precheck refuses it in
		// accounts.
		if strings.ContainsAny(e.name, ",=") || strings.IndexFunc(e.name, unicode.IsSpace) >= 0 {
			continue
		}
		if e.uid >= 1000 && e.uid != 65534 && loginShell(e.shell) {
			add(e.name)
		}
	}
	return users
}

// verifyClasses returns the accounts whose sshd view setup asks for
// and, for each account, the one whose view stands for it (nil when
// every account is asked).
func (p *setupPlan) verifyClasses(users []string) (asked []string, same map[string]string) {
	v := &verifier{e: p.e, p: p, cfg: p.cfg}
	v.loadAccounts()
	blocks, _ := v.matchBlocks()
	same = v.viewClasses(users, blocks)
	if same == nil {
		return users, nil
	}
	for _, u := range users {
		if same[u] == u {
			asked = append(asked, u)
		}
	}
	return asked, same
}

// sameProblems gives every account the problems found for the account
// whose view stands for it.
func sameProblems(probs []sshdconf.Problem, users []string, same map[string]string) []sshdconf.Problem {
	var out []sshdconf.Problem
	for _, pr := range probs {
		if pr.User == "" {
			out = append(out, pr)
		}
	}
	for _, u := range users {
		for _, pr := range probs {
			if pr.User != "" && pr.User == same[u] {
				out = append(out, sshdconf.Problem{User: u, Text: pr.Text})
			}
		}
	}
	return out
}

type saveFunc func(func(*install.Record)) error

func (p *setupPlan) configStep(save saveFunc, stopAt func(string), dirExisted bool, undoErr func(error) error) install.Step {
	s := p.e.Sys
	name := "keep the existing " + config.DefaultPath
	if p.cfgText != nil {
		name = "create " + install.ConfigDir + " (0755) if missing and write " + config.DefaultPath + " (mode " + p.cfg.Mode + ")"
	}
	return install.Step{
		Name: name,
		Do: func(context.Context) error {
			if err := save(func(r *install.Record) {
				r.CreatedConfigDir = p.cfgText != nil && !dirExisted
				r.WroteConfig = p.cfgText != nil
			}); err != nil {
				return err
			}
			if p.cfgText != nil {
				created, err := install.MakeDir(s, install.ConfigDir, 0o755)
				if err != nil {
					return err
				}
				p.rec.CreatedConfigDir = created
				if err := install.CreateFile(s, config.DefaultPath, p.cfgText, 0o644); err != nil {
					return err
				}
				if _, err := config.Load(s.Root + config.DefaultPath); err != nil {
					return fmt.Errorf("the written configuration does not load: %w", err)
				}
			}
			stopAt("3")
			return nil
		},
		Undo: func(context.Context) error {
			var errs []error
			if p.rec.WroteConfig {
				errs = append(errs, install.RemoveFileIfSame(s, config.DefaultPath, p.cfgText))
			}
			if p.rec.CreatedConfigDir {
				errs = append(errs, install.RemoveDir(s, install.ConfigDir))
			}
			return undoErr(errors.Join(errs...))
		},
	}
}

func (p *setupPlan) unitStep(save saveFunc, stopAt func(string), stdout io.Writer, undoErr func(error) error) install.Step {
	e, s := p.e, p.e.Sys
	if !p.systemd {
		return install.Step{
			Name: "check that " + install.ServiceUser + " can load the configuration, and print the unit for your service manager (no systemd)",
			Do: func(ctx context.Context) error {
				if err := save(func(r *install.Record) { r.WroteUnit = false }); err != nil {
					return err
				}
				if err := p.probe(ctx, "--no-socket"); err != nil {
					return err
				}
				fmt.Fprintf(stdout, "systemd is not running; this is the unit labgrid-bouncer needs:\n\n%s\nstart \"labgrid-bouncer serve\" with your service manager\n\n", p.unit)
				stopAt("4")
				return nil
			},
		}
	}
	const svc = "labgrid-bouncer.service"
	written := false
	return install.Step{
		Name: "write " + install.UnitPath + ", enable and start it, wait for the daemon, and check that " + install.ServiceUser + " can load the configuration and reach the socket",
		Do: func(ctx context.Context) error {
			if err := save(func(r *install.Record) { r.WroteUnit = true }); err != nil {
				return err
			}
			if err := install.WriteUnit(s, p.unit); err != nil {
				return err
			}
			written = true
			if err := install.Systemctl(ctx, s, "daemon-reload"); err != nil {
				return err
			}
			if err := install.Systemctl(ctx, s, "enable", "--now", svc); err != nil {
				return fmt.Errorf("%w; its last log lines:\n%s", err, install.Journal(ctx, s))
			}
			if err := waitDaemon(ctx, e, p.cfg.Socket); err != nil {
				return fmt.Errorf("the daemon did not answer on %s within %s (%v); its last log lines:\n%s",
					p.cfg.Socket, e.Wait, err, install.Journal(context.WithoutCancel(ctx), s))
			}
			if err := p.probe(ctx); err != nil {
				return err
			}
			if err := p.selinuxLive(); err != nil {
				return err
			}
			stopAt("4")
			return nil
		},
		Undo: func(ctx context.Context) error {
			if !written {
				return nil
			}
			errs := []error{
				install.Systemctl(ctx, s, "disable", "--now", svc),
				install.RemoveUnit(s, p.unit),
				install.Systemctl(ctx, s, "daemon-reload"),
			}
			return undoErr(errors.Join(errs...))
		},
	}
}

// selinuxLive confirms on the running daemon what the precheck read
// from the policy: the labels systemd and the daemon gave the socket
// and the daemon's domain. The probe ran unconfined and cannot show it.
func (p *setupPlan) selinuxLive() error {
	if !p.selinux {
		return nil
	}
	prob, err := p.e.selinuxReach(p.e.Binary, p.cfg.Socket)
	if err != nil {
		return fmt.Errorf("SELinux is enforcing, and setup cannot tell whether sshd's check reaches the daemon: %w", err)
	}
	if prob != nil {
		msg := fmt.Sprintf("SELinux is enforcing and %s, so %s", prob, selinuxCutOff)
		if r := prob.Remedies(); len(r) > 0 {
			msg += "\n" + strings.Join(r, "\n")
		}
		return errors.New(msg)
	}
	return nil
}

// commandUserReady confirms that the command user the drop-in names
// exists and can execute the binary: sshd refuses every certificate
// login whose command user is missing.
func (p *setupPlan) commandUserReady() error {
	if user, _ := install.UserExists(p.e.Sys); !user {
		return fmt.Errorf("the command user %s does not exist (was it removed while setup ran?)", install.ServiceUser)
	}
	return p.serviceReach(p.e.Binary, 1)
}

// probe runs "check --probe" as the service user, as sshd will run
// the check; with the socket, the daemon must have identified it.
func (p *setupPlan) probe(ctx context.Context, extra ...string) error {
	argv := append([]string{p.e.Binary, "check", "--probe"}, extra...)
	nonce := ""
	if !slices.Contains(extra, "--no-socket") {
		nonce = newNonce()
		argv = append(argv, "--nonce", nonce)
	}
	if err := install.RunAs(ctx, p.e.Sys, p.block.User, p.e.ProbeTimeout, argv...); err != nil {
		return fmt.Errorf("the check cannot work for sshd: %w", err)
	}
	if nonce != "" {
		if err := probeIdentified(p.e, p.cfg.Socket, nonce); err != nil {
			return fmt.Errorf("the check cannot work for sshd: %w", err)
		}
	}
	return nil
}

func waitDaemon(ctx context.Context, e setupEnv, socket string) error {
	deadline := time.Now().Add(e.Wait)
	for {
		err := e.Ask(socket)
		if err == nil {
			return nil
		}
		if !time.Now().Before(deadline) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(e.Poll):
		}
	}
}

func (p *setupPlan) sshdStep(save saveFunc, stopAt func(string), stdout, stderr io.Writer, undoErr func(error) error) install.Step {
	s := p.e.Sys
	users := p.verifyAccounts()
	asked, same := p.verifyClasses(users)
	installed, reloaded := false, false
	// mayHaveLoaded says why sshd may have read the drop-in without a
	// reload that succeeded; "" when it cannot have.
	mayHaveLoaded := ""
	dropIn := sshdconf.DropInDir + "/" + sshdconf.DropInName
	return install.Step{
		Name: "write " + sshdconf.DropInDir + "/" + sshdconf.DropInName + ", test it with sshd -t, verify it with sshd -T and reload sshd",
		Do: func(ctx context.Context) error {
			if err := save(func(r *install.Record) { r.DropIn = true }); err != nil {
				return err
			}
			if _, err := sshdconf.Install(s, p.block); err != nil {
				return err
			}
			installed = true
			switch {
			case strings.HasSuffix(p.sshd, ".socket"):
				mayHaveLoaded = "a connection may have started sshd while it was in place"
			case p.route.Kind == sshdconf.RoutePerConnection:
				mayHaveLoaded = "connections made while it was in place read it"
			}
			stopAt("5a")
			if err := sshdconf.Test(ctx, s); err != nil {
				return err
			}
			probs, err := sshdconf.Verify(ctx, s, p.block, asked)
			if err != nil {
				return err
			}
			if len(asked) < len(users) {
				fmt.Fprintf(stdout, "sshd -T: %d of %d accounts verified directly, the other %d through an account no Match block tells apart from them\n",
					len(asked), len(users), len(users)-len(asked))
				probs = sameProblems(probs, users, same)
			}
			var global []string
			seen := map[string]bool{}
			for _, pr := range probs {
				if pr.User == "" {
					global = append(global, pr.Text)
					continue
				}
				if !seen[pr.User] {
					seen[pr.User] = true
					fmt.Fprintf(stderr, "NOT PROTECTED: account %s is decided by a Match block\n", pr.User)
				}
				fmt.Fprintf(stderr, "  %s\n", pr.Text)
			}
			if len(global) > 0 {
				return fmt.Errorf("sshd does not apply the drop-in as written:\n  %s\nsomething read before it (sshd_config above the Include line, or an earlier file in %s) may set these keywords",
					strings.Join(global, "\n  "), sshdconf.DropInDir)
			}
			if err := p.commandUserReady(); err != nil {
				return err
			}
			how, err := sshdconf.Reload(ctx, s)
			switch {
			case errors.Is(err, sshdconf.ErrStartedAgain):
				reloaded = true
				return err
			case err != nil && !errors.Is(err, sshdconf.ErrNotSent):
				mayHaveLoaded = "sshd may have loaded it in the reload that failed"
				return err
			case err != nil:
				return err
			}
			reloaded = true
			fmt.Fprintf(stdout, "sshd: %s\n", how)
			stopAt("5")
			return nil
		},
		Undo: func(ctx context.Context) error {
			if !installed {
				return nil
			}
			// The older steps are what the drop-in calls: they stay while
			// sshd may still use it.
			if err := sshdconf.Uninstall(s, p.block); err != nil {
				if reloaded {
					p.hostState = fmt.Sprintf("the drop-in %s is still in place (%v), and sshd is already using it", dropIn, err)
				} else {
					p.hostState = fmt.Sprintf("the drop-in %s is still in place (%v); sshd will use it at its next reload (or, when socket-activated, at its next connection)", dropIn, err)
				}
				return fmt.Errorf("%w; sshd was not reloaded (%w)", err, install.ErrKeepRest)
			}
			// Reload runs sshd -t first and does nothing when it fails.
			how, warn, err := sshdconf.ReloadOrStart(ctx, s, p.rec.SSHDUnit)
			if warn != nil {
				fmt.Fprintf(stdout, "sshd: %v\n", warn)
			}
			if err == nil {
				fmt.Fprintf(stdout, "sshd: %s\n", how)
				return nil
			}
			// A fresh sshd read the files without the drop-in.
			if errors.Is(err, sshdconf.ErrStartedAgain) {
				fmt.Fprintf(stdout, "sshd: %v; the new sshd does not use the drop-in\n", err)
				return nil
			}
			// A stopped sshd has nothing loaded.
			if errors.Is(err, sshdconf.ErrDown) {
				return undoErr(err)
			}
			if !reloaded && mayHaveLoaded == "" && errors.Is(err, sshdconf.ErrNotSent) {
				fmt.Fprintf(stdout, "sshd: %v; it never read the drop-in, so it runs as before setup\n", err)
				return nil
			}
			switch {
			case reloaded:
				p.hostState = fmt.Sprintf("the drop-in %s was removed, but sshd is still using it: reloading sshd again failed: %v", dropIn, err)
			case mayHaveLoaded != "":
				p.hostState = fmt.Sprintf("the drop-in %s was removed, but %s, and reloading sshd now failed: %v", dropIn, mayHaveLoaded, err)
			default:
				return undoErr(err)
			}
			return fmt.Errorf("%w (%w)", err, install.ErrKeepRest)
		},
	}
}
