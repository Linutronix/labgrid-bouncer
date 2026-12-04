// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"

	"github.com/Linutronix/labgrid-bouncer/internal/config"
	"github.com/Linutronix/labgrid-bouncer/internal/daemon"
	"github.com/Linutronix/labgrid-bouncer/internal/install"
	"github.com/Linutronix/labgrid-bouncer/internal/sshdconf"
	"github.com/Linutronix/labgrid-bouncer/internal/termtext"
)

const checkSetupUsage = "usage: labgrid-bouncer check-setup [--strict] [--config path] [--account NAME]..."

// Finding levels. lvError: the bouncer does not work as configured
// (exit 1). lvOpen: a way in the bouncer does not see (exit 1 only
// with --strict, and only for an account it gates).
const (
	lvOK    = "ok"
	lvInfo  = "info"
	lvWarn  = "warn"
	lvOpen  = "open"
	lvError = "error"
)

var levels = []string{lvOK, lvInfo, lvWarn, lvOpen, lvError}

// finding is one entry of check-setup's output. Means says what it
// does to who can log in, Fix what to run or edit; both are empty
// for ok. Gated: an open finding about an account the bouncer opens
// to holders.
type finding struct {
	Level, Text, Means, Fix string
	Gated                   bool
}

func runCheckSetup(args []string, stdout, stderr io.Writer) int {
	e, err := hostSetupEnv()
	if err != nil {
		fmt.Fprintf(stderr, "labgrid-bouncer: check-setup: %v\n", err)
		return 1
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	return checkSetup(ctx, e, args, stdout, stderr)
}

// checkSetup reports what is in force on the host and what is not
// protected. It changes nothing: it reads files, asks sshd -T and the
// daemon, and runs the probe as the command user.
func checkSetup(ctx context.Context, e setupEnv, args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("check-setup", flag.ContinueOnError)
	fl.SetOutput(io.Discard)
	cfgFlag := fl.String("config", "", "")
	strict := fl.Bool("strict", false, "")
	var named accountNames
	fl.Var(&named, "account", "")
	if err := fl.Parse(args); err != nil || fl.NArg() != 0 {
		if err != nil && strings.HasPrefix(err.Error(), "invalid value") {
			fmt.Fprintf(stderr, "labgrid-bouncer: check-setup: %v\n", err)
		}
		fmt.Fprintln(stderr, checkSetupUsage)
		return 2
	}
	if e.EUID != 0 {
		fmt.Fprintln(stderr, "labgrid-bouncer: check-setup must run as root: sshd -T needs root and the host keys, and the daemon tells its state to root only")
		return 1
	}
	return reportSetup(ctx, e, *cfgFlag, *strict, named, stdout)
}

// accountNames collects --account: names for getent passwd NAME, so
// none may be read as an option or hold a passwd field separator.
type accountNames []string

func (n *accountNames) String() string { return strings.Join(*n, " ") }

func (n *accountNames) Set(s string) error {
	if s == "" || strings.HasPrefix(s, "-") || strings.ContainsAny(s, ": \t\n\x00") {
		return fmt.Errorf("not an account name: %q", s)
	}
	if !slices.Contains(*n, s) {
		*n = append(*n, s)
	}
	return nil
}

// reportSetup prints the findings and the summary and returns the
// exit status.
func reportSetup(ctx context.Context, e setupEnv, cfgFlag string, strict bool, named []string, w io.Writer) int {
	var made []string
	e.Sys.OnCreate = func(dir string) { made = append(made, dir) }
	v := &verifier{e: e, p: &setupPlan{e: e}, cfgFlag: cfgFlag, named: named}
	fs := v.run(ctx)
	var notes []finding
	for _, d := range made {
		notes = append(notes, finding{Level: lvInfo, Text: createdNote(d),
			Means: "this run created it so that sshd -T could run; the check is otherwise read-only"})
	}
	notes = append(notes, hostFindings(v)...)
	fs = append(notes, fs...)
	code := 0
	count := map[string]int{}
	gatedOpen := 0
	for _, f := range fs {
		printFinding(w, f)
		count[f.Level]++
		if f.Level == lvOpen && f.Gated {
			gatedOpen++
		}
		if f.Level == lvError || (strict && f.Level == lvOpen && f.Gated) {
			code = 1
		}
	}
	var parts []string
	for _, l := range levels {
		parts = append(parts, fmt.Sprintf("%d %s", count[l], l))
	}
	sum := strings.Join(parts, ", ")
	ways := func(n int) string {
		if n == 1 {
			return "1 way"
		}
		return fmt.Sprintf("%d ways", n)
	}
	other := count[lvOpen] - gatedOpen
	switch {
	case gatedOpen > 0 && !strict:
		sum += "; " + ways(gatedOpen) + " in that the bouncer does not see; run with --strict to fail on them"
		if other > 0 {
			sum += fmt.Sprintf("; %d more to accounts it does not gate", other)
		}
	case other > 0:
		sum += "; " + ways(other) + " in to accounts the bouncer does not gate"
	}
	for _, l := range wrap(sum, "summary: ", "         ") {
		fmt.Fprintln(w, l)
	}
	for _, l := range v.notEvaluated() {
		fmt.Fprintln(w, termtext.Line(l))
	}
	return code
}

// notEvaluated are the summary's last lines: what check-setup did not
// evaluate, so that an administrator reading only the end knows what
// the counts above do not cover.
func (v *verifier) notEvaluated() []string {
	var out []string
	if n := len(v.notEval); n > 0 {
		what := fmt.Sprintf("%d settings that decide logins depend", n)
		if n == 1 {
			what = "1 setting that decides logins depends"
		}
		out = append(out, wrap("not evaluated: "+what+" on the connection or on files check-setup could not read; review by hand:", "", "  ")...)
		for _, e := range v.notEval {
			out = append(out, wrap(e, "  ", "    ")...)
		}
	}
	if len(v.unasked) > 0 {
		out = append(out, wrap(fmt.Sprintf("not evaluated: %d accounts sshd was not asked about: %s", len(v.unasked), shortList(v.unasked, 10)), "", "  ")...)
	}
	if v.sshdErr == nil && v.global != nil && !v.start.known() && len(v.start.masters) < 2 {
		out = append(out, wrap("not evaluated: the options sshd is started with (see the sshd warning above)", "", "  ")...)
	}
	return out
}

// width bounds printed prose, in characters; longer text continues
// on the next line.
const width = 80

// wrap breaks s at blanks so that prefix+line fits width; cont
// prefixes the continuation lines. A word is never split: one longer
// than a line stands on a line of its own.
func wrap(s, prefix, cont string) []string {
	var out []string
	line := prefix
	n := utf8.RuneCountInString(line)
	empty := true
	for _, word := range strings.Fields(s) {
		w := utf8.RuneCountInString(word)
		if !empty && n+1+w > width {
			out = append(out, line)
			line, n, empty = cont, utf8.RuneCountInString(cont), true
		}
		if !empty {
			line += " "
			n++
		}
		line += word
		n += w
		empty = false
	}
	return append(out, line)
}

func printFinding(w io.Writer, f finding) {
	lines := wrap(f.Text, fmt.Sprintf("%-5s ", f.Level), "      ")
	if f.Means != "" {
		lines = append(lines, wrap(f.Means, "      means: ", "             ")...)
	}
	// Fix lines carry commands to copy: each is printed whole.
	if f.Fix != "" {
		for i, l := range strings.Split(f.Fix, "\n") {
			first := "      fix:   "
			if i > 0 {
				first = "             "
			}
			lines = append(lines, first+strings.Join(strings.Fields(l), " "))
		}
	}
	for _, l := range lines {
		fmt.Fprintln(w, termtext.Line(l))
	}
}

// account is a login check-setup looks at: root, every name in
// accounts, and every ordinary account with a login shell.
type account struct {
	name  string
	uid   int // -1: not in /etc/passwd
	gid   int
	home  string
	shell string
	gated bool // the bouncer admits holders to it
	// directory: listed by getent passwd, not in /etc/passwd; its
	// password and group memberships are not visible to check-setup.
	directory bool
	named     bool // found with getent passwd NAME for --account
}

type verifier struct {
	e       setupEnv
	p       *setupPlan // setup's helpers over the same environment
	cfgFlag string
	named   []string // --account

	rec          *install.Record
	global       map[string]string
	sshdErr      error
	block        *sshdconf.Block
	cfgPath      string
	cfg          config.Config
	status       *daemon.Status
	stErr        error
	binOK        bool
	views        map[string][]map[string]string // sshd -T -C: viewLocal, viewRemote, viewBase
	wide         map[string]view                // the most permissive view (loadWide)
	cutoff       map[string]map[string]int      // account, key: loadCutoffs
	unasked      []string                       // accounts sshd was not asked about
	notEval      []string                       // settings and places not evaluated
	sshdFiles    []string                       // files sshd reads, in order
	sshdDirs     []string                       // directories they are read from
	sshdUnit     string                         // sshdconf.ActiveUnit
	textProblems []sshdconf.ReadProblem
	connLogin    bool // a connection-dependent block sets a login keyword
	accounts     []account
	out          []finding

	groupCache []groupEntry
	groupRead  bool
	nssCache   map[string][]string
	start      sshdStart
	dirSources []string // passwd sources outside /etc
	getentErr  error
}

func (v *verifier) add(level, text, means, fix string) {
	v.out = append(v.out, finding{Level: level, Text: text, Means: means, Fix: fix})
}

func (v *verifier) addFor(gated bool, level, text, means, fix string) {
	v.out = append(v.out, finding{Level: level, Text: text, Means: means, Fix: fix, Gated: gated})
}

// addGated adds a finding about accounts the bouncer gates: an open
// one fails --strict.
func (v *verifier) addGated(level, text, means, fix string) {
	v.out = append(v.out, finding{Level: level, Text: text, Means: means, Fix: fix, Gated: true})
}

func (v *verifier) root() string { return v.e.Sys.Root }

func (v *verifier) run(ctx context.Context) []finding {
	v.start = adoptStart(ctx, &v.e)
	v.p.e = v.e
	s := v.e.Sys
	var recFinding *finding
	if rec, found, err := install.LoadRecord(s); err != nil {
		recFinding = &finding{Level: lvError, Text: "setup record: " + v.p.unroot(err.Error()),
			Means: "check-setup verifies the host as one installed without setup; \"labgrid-bouncer remove\" cannot work from this record",
			Fix:   "inspect " + install.RecordPath + "; restore it, or remove what setup made by hand"}
	} else if found {
		v.rec = &rec
	}
	v.global, v.sshdErr = sshdconf.Effective(ctx, s, "")
	v.sshdUnit = sshdconf.ActiveUnit(ctx, s)
	switch {
	case v.rec != nil:
		b := v.rec.Block
		v.block = &b
	case v.sshdErr == nil:
		v.block = blockFromSSHD(v.global)
	}

	sshdCfg := config.DefaultPath
	if v.block != nil && v.block.Config != "" {
		sshdCfg = v.block.Config
	}
	v.cfgPath = sshdCfg
	if v.cfgFlag != "" {
		v.cfgPath = v.cfgFlag
	}
	cfg, err := config.Load(v.root() + v.cfgPath)
	if err != nil {
		means := "the daemon does not start with it; the check honours only exempt principals and keys (observe mode: the previous rule, when it can be read)"
		// Unparseable, the check has no exempt list either.
		if _, _, lerr := config.LoadLenient(v.root() + v.cfgPath); lerr != nil {
			means = "the daemon does not start with it; the check refuses every login it decides, exempt ones included (observe mode: the previous rule, when it can be read)"
		}
		return []finding{{Level: lvError, Text: "configuration: " + v.p.unroot(err.Error()),
			Means: means,
			Fix:   "fix the file named, then: " + v.restartFix()}}
	}
	v.cfg = cfg
	if v.cfgPath != sshdCfg {
		v.add(lvWarn, "configuration: sshd's check reads "+sshdCfg+"; check-setup read "+v.cfgPath+" as asked",
			"what is reported below about the configuration may not be what sshd's check does",
			"run check-setup without --config, or point the sshd drop-in and the unit at "+v.cfgPath)
	}
	if recFinding != nil {
		v.out = append(v.out, *recFinding)
	}
	v.loadAccounts()
	v.directoryAccounts(ctx)

	v.mode()
	v.binary()
	v.commandUser(ctx)
	v.daemon()
	v.metricsFile()
	v.probe(ctx)
	v.sshd(ctx)
	v.directoryFinding()
	v.authorizedKeysFiles()
	v.passwords()
	v.otherMethods()
	v.systemAccounts()
	v.unproxied()
	v.privileged()
	v.previous()
	v.selinux()
	if v.observe() {
		v.add(lvInfo, "note: only certificate logins are seen in observe mode, not logins by authorized_keys, passwords or Match blocks; certificates the previous rule accepts count as admitted, including a few sshd refuses afterwards for another reason", "", "")
	}
	return v.out
}

// sshdStart is how the sshd that serves connections is started, and
// what of it every sshd -t and -T run carries.
type sshdStart struct {
	masters []sshdconf.Master
	start   sshdconf.Start
	opts    []string // the options applied ("-f FILE", -o ...)
	extra   []string // options of start.Argv that were not applied
	// failed is sshd's message when sshd -T failed with start's
	// options and ran without them, which are then not applied.
	failed string
}

// known reports whether every sshd -t and -T run carries the options
// sshd is started with.
func (st sshdStart) known() bool { return st.start.Argv != nil && st.failed == "" }

// adoptStart sets e up to run sshd -t and -T with the options sshd is
// started with (sshdconf.StartOf). When sshd -T fails with them and
// passes without, they are not applied: a host whose files are fine
// is then examined as its files say, and failed says why.
func adoptStart(ctx context.Context, e *setupEnv) sshdStart {
	st := sshdStart{masters: sshdconf.Masters(e.Sys)}
	st.start = sshdconf.StartOf(ctx, e.Sys, st.masters)
	if st.start.Argv == nil {
		return st
	}
	s, extra := e.Sys.WithCmdline(st.start.Argv)
	st.extra = extra
	opts := sshdOptions(s)
	if len(opts) == 0 {
		e.Sys = s
		return st
	}
	if _, err := sshdconf.Effective(ctx, s, ""); err != nil {
		if _, plain := sshdconf.Effective(ctx, e.Sys, ""); plain == nil {
			st.failed = strings.TrimPrefix(oneLine(err), "sshdconf: sshd -T: ")
			st.opts = opts
			return st
		}
	}
	e.Sys, st.opts = s, opts
	return st
}

// startedWith begins the sentence that names options of st.
func (st sshdStart) startedWith() string {
	if strings.HasPrefix(st.start.From, "the running sshd") {
		return st.start.From + " was started with "
	}
	return st.start.From + " starts sshd with "
}

// says names the options applied and where they were read.
func (st sshdStart) says() string { return st.startedWith() + strings.Join(st.opts, " ") }

// adoptStartNote is adoptStart for setup and remove: it says which
// options their sshd -t and -T runs carry, and warns of what could not
// be determined or applied. It reports false, having said why, when
// sshd -T fails with the options sshd is started with: a reload
// re-executes sshd with them, so it would not come back.
func adoptStartNote(ctx context.Context, e *setupEnv, cmd string, stdout, stderr io.Writer) bool {
	st := adoptStart(ctx, e)
	if st.failed != "" {
		fmt.Fprintf(stderr, "labgrid-bouncer: %s: %s, and sshd -T fails with them: %s\n"+
			"sshd re-executes itself with that command line when it is reloaded, so reloading it now would stop it; "+
			"fix the options or the files they name first (sshd -T %s shows the error); nothing was changed\n",
			cmd, st.says(), st.failed, strings.Join(st.opts, " "))
		return false
	}
	warn := func(format string, a ...any) {
		fmt.Fprintf(stderr, "labgrid-bouncer: %s: warning: "+format+"\n", append([]any{cmd}, a...)...)
	}
	switch {
	case st.start.Argv == nil && len(st.masters) < 2:
		warn("the options sshd is started with could not be determined (%s); %s tests and verifies sshd as %s configures it, without command line options",
			st.start.Why, cmd, e.Sys.ConfigPath())
	case len(st.opts) > 0:
		fmt.Fprintf(stdout, "sshd: %s; %s tests and verifies with them\n", st.says(), cmd)
	}
	if len(st.extra) > 0 {
		warn("%soptions %s does not apply: %s", st.startedWith(), cmd, strings.Join(st.extra, " "))
	}
	return true
}

// sshdOptions are the options every sshd -t and -T runs with.
func sshdOptions(s sshdconf.Sys) []string {
	var opts []string
	if s.Config != "" {
		opts = append(opts, "-f", s.Config)
	}
	return append(opts, s.Args...)
}

// blockFromSSHD reads the bouncer's block back from sshd's effective
// principals command: "BIN check [--config PATH] principals ...".
func blockFromSSHD(m map[string]string) *sshdconf.Block {
	f := strings.Fields(m["authorizedprincipalscommand"])
	if len(f) < 3 || f[1] != "check" || !strings.HasPrefix(f[0], "/") {
		return nil
	}
	b := sshdconf.Block{Binary: f[0], User: m["authorizedprincipalscommanduser"]}
	switch {
	case f[2] == "--config" && len(f) > 3:
		b.Config = f[3]
	case strings.HasPrefix(f[2], "--config="):
		b.Config = strings.TrimPrefix(f[2], "--config=")
	}
	return &b
}

// commandUserName is the user sshd runs the principals command as:
// sshd's own view first, since a drop-in deployed by hand may name
// another user than setup writes.
func (v *verifier) commandUserName() string {
	return v.commandUsers()[0]
}

// commandUsers are the principals command's user and, when sshd runs
// the keys command as another one, that user.
func (v *verifier) commandUsers() []string {
	pick := func(key, block string) string {
		for _, u := range []string{v.global[key], block} {
			if u != "" && u != "none" {
				return u
			}
		}
		return install.ServiceUser
	}
	block := ""
	if v.block != nil {
		block = v.block.User
	}
	users := []string{pick("authorizedprincipalscommanduser", block)}
	if k := pick("authorizedkeyscommanduser", block); k != users[0] {
		users = append(users, k)
	}
	return users
}

// privilegedAccount is the check's rule for accounts that must be
// listed: root, system accounts, nobody and unknown ids.
func privilegedAccount(name string, uid int) bool {
	return name == "root" || uid < 1000 || uid == 65534
}

type passwdEntry struct {
	name        string
	uid, gid    int
	home, shell string
}

func (v *verifier) passwd() []passwdEntry {
	data, err := os.ReadFile(v.root() + "/etc/passwd")
	if err != nil {
		return nil
	}
	var out []passwdEntry
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Split(line, ":")
		if len(f) < 7 || f[0] == "" || f[0][0] == '+' || f[0][0] == '-' {
			continue
		}
		uid, err1 := strconv.Atoi(f[2])
		gid, err2 := strconv.Atoi(f[3])
		if err1 != nil || err2 != nil {
			continue
		}
		out = append(out, passwdEntry{name: f[0], uid: uid, gid: gid, home: f[5], shell: f[6]})
	}
	return out
}

type groupEntry struct {
	name    string
	gid     int
	members []string
}

func (v *verifier) groups() []groupEntry {
	if !v.groupRead {
		v.groupCache, v.groupRead = v.readGroups(), true
	}
	return v.groupCache
}

func (v *verifier) readGroups() []groupEntry {
	data, err := os.ReadFile(v.root() + "/etc/group")
	if err != nil {
		return nil
	}
	var out []groupEntry
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Split(line, ":")
		if len(f) < 4 || f[0] == "" {
			continue
		}
		gid, err := strconv.Atoi(f[2])
		if err != nil {
			continue
		}
		var m []string
		for _, n := range strings.Split(f[3], ",") {
			if n = strings.TrimSpace(n); n != "" {
				m = append(m, n)
			}
		}
		out = append(out, groupEntry{name: f[0], gid: gid, members: m})
	}
	return out
}

// loginShell reports whether sh gives a session: nologin, false and
// the one-shot commands passwd gives sync, shutdown and halt do not.
func loginShell(sh string) bool {
	if sh == "" {
		return false
	}
	switch path.Base(sh) {
	case "nologin", "false", "sync", "shutdown", "halt":
		return false
	}
	return true
}

func (v *verifier) loadAccounts() {
	if _, err := os.ReadFile(v.root() + "/etc/passwd"); err != nil {
		v.addGated(lvOpen, "accounts: /etc/passwd cannot be read: "+v.p.unroot(oneLine(err)),
			"check-setup examined no account's keys, password or sshd settings but root's and those in accounts",
			"make /etc/passwd readable by root (it is world-readable on a normal system)")
	}
	pw := v.passwd()
	byName := map[string]passwdEntry{}
	for _, e := range pw {
		if _, ok := byName[e.name]; !ok {
			byName[e.name] = e
		}
	}
	add := func(name string) {
		if slices.ContainsFunc(v.accounts, func(a account) bool { return a.name == name }) {
			return
		}
		a := account{name: name, uid: -1, gid: -1}
		if e, ok := byName[name]; ok {
			a.uid, a.gid, a.home, a.shell = e.uid, e.gid, e.home, e.shell
		}
		a.gated = !privilegedAccount(name, a.uid) || slices.Contains(v.cfg.Accounts, name)
		v.accounts = append(v.accounts, a)
	}
	add("root")
	for _, a := range v.cfg.Accounts {
		add(a)
	}
	for _, e := range pw {
		add(e.name)
	}
}

func (v *verifier) observe() bool { return v.cfg.Mode == "observe" }

// 1. mode
func (v *verifier) mode() {
	if v.observe() {
		v.add(lvInfo, "mode: observe: nobody is refused and no session is ended",
			"logins follow the previous rule; the daemon only records what enforce mode would do (labgrid-bouncer report)",
			"when the report shows what you expect: set mode = \"enforce\" in "+v.cfgPath+", then: "+v.restartFix())
	} else {
		v.add(lvOK, "mode: enforce", "", "")
	}
	if v.rec != nil && v.rec.Status == "removing" {
		v.add(lvError, "remove did not finish; run labgrid-bouncer remove again",
			"some of the bouncer's settings may already be gone and others still in force; the findings below show what is in force now",
			"labgrid-bouncer remove")
	} else if v.rec != nil && v.rec.Status != "complete" {
		v.add(lvError, "setup did not finish; run remove (record "+install.RecordPath+", status "+strconv.Quote(v.rec.Status)+")",
			"some of setup's changes may be missing or half made; the findings below show what is in force now",
			"labgrid-bouncer remove, then labgrid-bouncer setup")
	}
}

// 2. binary
func (v *verifier) binary() {
	if v.block == nil {
		return
	}
	bin := v.block.Binary
	if err := install.SafePath(v.e.Sys, v.p.ownerStat, bin); err != nil {
		v.add(lvError, "binary: sshd will not run "+bin+": "+v.p.unroot(err.Error()),
			"sshd refuses every certificate and key login it hands to the bouncer, exempt principals and keys included",
			v.binaryFix(bin))
		return
	}
	v.binOK = true
	v.add(lvOK, "binary: "+bin+" is owned by root and not writable by group or others, nor is any directory above it", "", "")
}

// binaryFix fixes the file itself, and never a directory above it:
// directories such as /opt or a home are shared with other software.
func (v *verifier) binaryFix(bin string) string {
	if uid, mode, err := v.p.ownerStat(v.root() + bin); err == nil && (uid != 0 || mode.Perm()&0o022 != 0) {
		return "chown root:root " + bin + "\nchmod 0755 " + bin
	}
	const dst = "/usr/local/bin/labgrid-bouncer"
	return "install it as " + dst + ": install -o root -g root -m 0755 " + bin + " " + dst +
		"\nthen point the command lines in " + dropIn() + " at " + dst + " and: " + v.reloadFix()
}

// 3. command user and socket group
func (v *verifier) commandUser(ctx context.Context) {
	user := v.commandUserName()
	sg := v.cfg.SocketGroup
	if sg == "" {
		group := install.ServiceUser
		if user != install.ServiceUser {
			group = user
			if g, ok := v.primaryGroup(user); ok {
				group = g
			}
		}
		v.add(lvError, "command user: socket_group is not set: the daemon answers no check from "+user,
			v.closedMeans(),
			"add socket_group = \""+group+"\" to "+v.cfgPath+", then: "+v.restartFix())
		return
	}
	var ue *passwdEntry
	pw := v.passwd()
	for i := range pw {
		if pw[i].name == user {
			ue = &pw[i]
			break
		}
	}
	gs := v.groups()
	gid := -1
	var members []string
	for _, g := range gs {
		if g.name == sg {
			gid, members = g.gid, g.members
			break
		}
	}
	switch {
	case ue == nil:
		v.add(lvError, "command user: "+user+" does not exist",
			"sshd refuses every certificate and key login it hands to the bouncer, exempt principals and keys included",
			"groupadd --system "+sg+"\nuseradd --system --gid "+sg+" --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "+user)
		return
	case gid < 0:
		v.add(lvError, "command user: the socket group "+sg+" does not exist",
			v.closedMeans(),
			"groupadd --system "+sg+"; usermod -g "+sg+" "+user+"; then: "+v.restartFix())
		return
	case ue.gid != gid:
		v.add(lvError, fmt.Sprintf("command user: the primary group of %s is %s (%d), not %s (%d)", user, groupName(gs, ue.gid), ue.gid, sg, gid),
			"the daemon answers a check only when its caller's primary group is the socket group; "+v.closedMeans(),
			"usermod -g "+sg+" "+user)
		return
	}
	others := 0
	for _, a := range v.accounts {
		if a.directory && a.gid == gid {
			pw = append(pw, passwdEntry{name: a.name, uid: a.uid, gid: a.gid})
		}
	}
	members = append(members, v.directoryGroupMembers(ctx, sg, members)...)
	for _, e := range pw {
		if e.gid == gid && e.name != user {
			others++
			v.add(lvError, "socket group: "+e.name+" has "+sg+" as primary group",
				e.name+" can connect to the daemon's socket and send it check requests, as only "+user+" should",
				"usermod -g GROUP "+e.name+" (any group other than "+sg+")")
		}
	}
	for _, m := range members {
		if m == user {
			continue
		}
		others++
		v.add(lvError, "socket group: "+m+" is a member of "+sg,
			m+" can make "+sg+" its primary group (sg, newgrp) and then connect to the daemon's socket and send it check requests, as only "+user+" should",
			"gpasswd -d "+m+" "+sg)
	}
	unseen := slices.Concat(v.dirSources, v.foreignSources("group"))
	if others == 0 {
		t := "command user: " + user + ", primary group " + sg + ", nobody else in that group"
		if len(unseen) > 0 {
			t += " as far as /etc/passwd, /etc/group and getent show"
		}
		v.add(lvOK, t, "", "")
	}
	if len(unseen) > 0 {
		slices.Sort(unseen)
		v.add(lvWarn, "socket group: accounts and memberships from "+strings.Join(slices.Compact(unseen), ", ")+
			" that getent does not list cannot be seen; one with "+sg+" as its group can send the daemon check requests",
			"only "+user+" should reach the daemon's socket",
			"make sure no directory account or group gives anyone "+sg+": getent group "+sg+", and the directory's own tools")
	}
}

// primaryGroup is the name of user's primary group.
func (v *verifier) primaryGroup(user string) (string, bool) {
	for _, e := range v.passwd() {
		if e.name == user {
			return groupName(v.groups(), e.gid), true
		}
	}
	return "", false
}

func groupName(gs []groupEntry, gid int) string {
	for _, g := range gs {
		if g.gid == gid {
			return g.name
		}
	}
	return strconv.Itoa(gid)
}

// closedMeans says what happens while checks cannot reach the daemon.
func (v *verifier) closedMeans() string {
	if v.observe() {
		return "logins still follow the previous rule, but nothing is observed"
	}
	return "every certificate login the bouncer gates is refused; exempt principals and keys still log in, and no session is ended when a place is released"
}

func (v *verifier) restartFix() string { return restartDaemon(v.e.Sys) }

// restartDaemon is how to restart the daemon on the host s: without
// systemd, setup leaves starting it to the administrator.
func restartDaemon(s sshdconf.Sys) string {
	if install.Systemd(s) {
		return "systemctl restart labgrid-bouncer.service"
	}
	return "restart \"labgrid-bouncer serve\" the way it was started (systemd is not running)"
}

// daemonLog is where the daemon's log is on the host s.
func daemonLog(s sshdconf.Sys) string {
	if install.Systemd(s) {
		return "journalctl -u labgrid-bouncer -n 50"
	}
	return "the log of \"labgrid-bouncer serve\" (its standard error)"
}

// 4. daemon
func (v *verifier) daemon() {
	st, err := v.e.Status(v.cfg.Socket)
	var ve *daemon.VersionError
	if errors.As(err, &ve) {
		v.stErr = err
		v.add(lvError, "daemon: "+oneLine(err), v.closedMeans(), v.restartFix())
		return
	}
	if err != nil && strings.Contains(err.Error(), daemon.NotCheck) {
		// A root caller is refused so only when the daemon cannot see
		// its process: no peer credentials, or /proc unreadable.
		v.stErr = err
		means := "the daemon cannot identify the checks sshd starts either: " +
			"either it cannot read /proc (it does not run as root under the unit setup writes, " +
			"and /proc is mounted with hidepid and a gid= group it is not in) or it runs in another pid namespace than sshd; "
		if v.observe() {
			means += v.closedMeans()
		} else {
			means += "every login the check asks about is refused; exempt principals and keys still log in"
		}
		v.add(lvError, "daemon: refuses check-setup's own request as root: it could not identify check-setup's process",
			means, "run the daemon as root under the unit setup writes, in the host's pid namespace: "+v.restartFix())
		return
	}
	if err != nil {
		v.stErr = err
		fix := v.restartFix() + "\nif it does not stay up: " + daemonLog(v.e.Sys)
		v.add(lvError, "daemon: not reachable at "+v.cfg.Socket+": "+oneLine(err), v.closedMeans(), fix)
		return
	}
	v.status = &st
	found := false
	if st.Version != daemon.ProtocolVersion {
		found = true
		v.add(lvWarn, fmt.Sprintf("daemon: the running daemon speaks protocol version %d, this program %d",
			st.Version, daemon.ProtocolVersion),
			"the daemon was not restarted after an upgrade; it still understands the check, but runs the old program",
			v.restartFix())
	}
	if st.Mode != v.cfg.Mode {
		found = true
		v.add(lvError, "daemon: the daemon runs in "+termtext.Line(st.Mode)+", the configuration says "+v.cfg.Mode+": restart it",
			"until it is restarted, logins follow the file ("+v.cfg.Mode+") and the ending of sessions follows the daemon ("+termtext.Line(st.Mode)+")",
			v.restartFix())
	}
	if !st.Complete {
		found = true
		t := "daemon: no current picture of the coordinator"
		if st.LostFor != "" {
			t += " (lost for " + termtext.Line(st.LostFor) + ")"
		}
		means := "new logins the bouncer gates are refused until it has one, exempt principals and keys excepted; recorded sessions end after coordinator_grace"
		if v.observe() {
			means = "logins follow the previous rule; observations record them as refused"
		}
		v.add(lvWarn, t, means,
			"check that "+v.cfg.Coordinator+" is reachable from this host: "+daemonLog(v.e.Sys))
	} else if missing := missingExporters(v.cfg.Exporters, slices.Concat(st.Known, absentNames(st))); len(missing) > 0 {
		found = true
		v.add(lvWarn, "daemon: configured exporters not in the coordinator's picture: "+termtext.Join(missing, ", "),
			"no resource of theirs is known, so holders of their places are refused here",
			"correct exporters = [...] in "+v.cfgPath+" to the names the exporters register with, then: "+v.restartFix())
	} else if len(st.Exporters) == 0 {
		found = true
		v.add(lvWarn, "daemon: no exporter of this host ("+termtext.Line(st.Host)+") is known to the coordinator",
			"no place is on this host, so the bouncer admits nobody but exempt principals and keys",
			"set host = \"NAME\" in "+v.cfgPath+" to the name labgrid's exporter reports as its proxy, or list the exporters in exporters = [...], then: "+v.restartFix())
	}
	if st.SessionTableNotWritten {
		found = true
		means := "logins are being refused until the table can be written, exempt principals and keys excepted"
		reason := "a restart forgets the session scopes recorded since the failure, so what those sessions leave behind is not ended with them"
		if v.observe() {
			means = "a daemon restarted now would not know the sessions admitted since, and would never end them"
			reason = "a restarted daemon would never end the sessions admitted since the failure"
		}
		v.add(lvError, "daemon: session table not written since "+
			st.SessionTableNotWrittenSince.UTC().Format("2006-01-02T15:04:05Z"),
			means,
			"see why the daemon cannot write "+path.Join(v.cfg.StateDir, "sessions.json")+" (disk full, read-only file system, permissions): "+daemonLog(v.e.Sys)+
				"; do not restart the daemon until it writes the table again: "+reason)
	}
	for _, e := range st.Absent {
		found = true
		means := "holders of its places keep their sessions and may log in for " + termtext.Line(e.CountsFor) +
			" more (coordinator_grace); then their sessions end unless it returns"
		if e.CountsFor == "0s" {
			means = "coordinator_grace has passed: its places no longer count, so their holders are refused here"
		}
		fix := "start the exporter on this host and check its link to " + v.cfg.Coordinator
		if e.Forgotten {
			fix += "; an exporter removed for good is forgotten once coordinator_grace has passed"
		} else {
			fix += "; an exporter removed for good belongs out of exporters = [...] in " + v.cfgPath
		}
		v.add(lvWarn, "daemon: exporter "+termtext.Line(e.Name)+" of this host not connected for "+termtext.Line(e.For), means, fix)
	}
	if !found {
		t := fmt.Sprintf("daemon: running in %s mode, picture complete, exporters %s, %d places held on this host",
			termtext.Line(st.Mode), termtext.Join(st.Exporters, ", "), len(st.Places))
		if len(st.Places) == 0 {
			t += "; a free place is not listed: labgrid tells the daemon which resources a place uses only while it is held"
		}
		v.add(lvOK, t, "", "")
	}
}

// setprivAs is the command prefix that runs as user the way sshd runs
// its command user: numeric ids, with the supplementary groups.
func (v *verifier) setprivAs(user string) string {
	for _, e := range v.passwd() {
		if e.name == user {
			return fmt.Sprintf("setpriv --reuid=%d --regid=%d --init-groups -- ", e.uid, e.gid)
		}
	}
	return "setpriv --reuid=$(id -u " + user + ") --regid=$(id -g " + user + ") --init-groups -- "
}

// probe runs "check --probe" as each command user, as sshd runs the
// check.
func (v *verifier) probe(ctx context.Context) {
	if v.block == nil || !v.binOK {
		return
	}
	for _, user := range v.commandUsers() {
		v.probeAs(ctx, user)
	}
}

func (v *verifier) probeAs(ctx context.Context, user string) {
	argv := []string{v.block.Binary, "check", "--probe"}
	if v.stErr != nil {
		argv = append(argv, "--no-socket")
	}
	if v.block.Config != "" {
		argv = append(argv, "--config", v.block.Config)
	}
	nonce := ""
	if v.stErr == nil {
		nonce = newNonce()
		argv = append(argv, "--nonce", nonce)
	}
	if err := install.RunAs(ctx, v.e.Sys, user, v.e.ProbeTimeout, argv...); err != nil {
		v.add(lvError, "check as "+user+": "+v.p.unroot(oneLine(err)),
			"the check sshd runs as "+user+" fails the same way; "+v.closedMeans(),
			"give "+user+" access to what is named, then see it pass: "+v.setprivAs(user)+strings.Join(argv, " "))
		return
	}
	if nonce != "" {
		if err := probeIdentified(v.e, v.cfg.Socket, nonce); err != nil {
			v.add(lvError, "check as "+user+": "+oneLine(err), v.closedMeans(),
				"fix what is named, restart the daemon, then run check-setup again")
			return
		}
	}
	what := "runs, reads the configuration and reaches the socket"
	if v.stErr != nil {
		what = "runs and reads the configuration (the socket was not tried: see the daemon finding above)"
	}
	if v.e.selinux().Enforcing() {
		// The probe cannot run in sshd's domain; the SELinux finding
		// judges that one from the policy.
		what += " as the service user from check-setup's own domain; whether sshd's domain may reach it is judged separately below"
	}
	v.add(lvOK, "check as "+user+": "+what, "", "")
}

// sshdNames are the accounts sshd -T -C can be asked about.
func (v *verifier) sshdNames() []string {
	var out []string
	for _, a := range v.accounts {
		if !strings.ContainsAny(a.name, ",=") && strings.IndexFunc(a.name, unicode.IsSpace) < 0 {
			out = append(out, a.name)
		}
	}
	return out
}

func (v *verifier) account(name string) account {
	for _, a := range v.accounts {
		if a.name == name {
			return a
		}
	}
	return account{name: name, uid: -1, gid: -1}
}

// 5. sshd
func (v *verifier) sshd(ctx context.Context) {
	s := v.e.Sys
	if v.sshdErr != nil {
		v.add(lvError, "sshd: sshd -T failed: "+oneLine(v.sshdErr),
			"check-setup cannot see what sshd applies",
			"run sshd -t to see what sshd rejects")
		return
	}
	expected := func(b sshdconf.Block) string {
		return "the drop-in " + dropIn() + " must read:\n" + strings.Join(b.Lines(), "\n")
	}
	if v.block == nil {
		b := sshdconf.Block{Binary: "/usr/local/bin/labgrid-bouncer", User: install.ServiceUser}
		v.add(lvError, "sshd: sshd does not run labgrid-bouncer (authorizedprincipalscommand is "+v.global["authorizedprincipalscommand"]+")",
			"the bouncer decides no login: certificates follow sshd's own rule",
			"run labgrid-bouncer setup, or deploy the four parts by hand (binary, configuration, unit, drop-in);\n"+expected(b))
		return
	}
	blocks, files := v.matchBlocks()
	v.sshdFiles = files
	v.sshdFreshness()
	v.sshdMasters()
	names := v.sshdNames()
	probs, err := sshdconf.Verify(ctx, s, *v.block, nil)
	if err != nil {
		v.sshdErr = err
		v.add(lvError, "sshd: "+oneLine(err), "check-setup cannot see what sshd applies", "run sshd -t to see what sshd rejects")
		return
	}
	if err := v.loadViews(ctx, blocks); err != nil {
		v.sshdErr = err
		v.addGated(lvError, "sshd: this host cannot be checked: sshd -T -C failed: "+strings.TrimPrefix(oneLine(err), "sshdconf: sshd -T: "),
			"check-setup cannot see what sshd applies to each account and connection; nothing below about logins was examined",
			"run sshd -T -C user=root,host=localhost,addr=127.0.0.1,lport="+strconv.Itoa(v.sshdPort())+" to see what sshd rejects")
		return
	}
	v.loadCutoffs(blocks)
	v.loadWide(blocks)
	v.connLogin = len(v.textProblems) > 0 || slices.ContainsFunc(blocks, func(b *matchBlock) bool {
		return v.connLoginBlock(b) && !v.onlyNarrows(b)
	})
	// The form without %U is valid: the check then looks the id up in
	// /etc/passwd.
	four := map[string]string{}
	var lines []string
	for _, l := range v.block.Lines() {
		k, cmd, _ := strings.Cut(l, " ")
		switch k {
		case "AuthorizedPrincipalsCommand", "AuthorizedKeysCommand":
			four[fmt.Sprintf("%s is %q, want %q", strings.ToLower(k), strings.TrimSuffix(cmd, " %U"), cmd)] = l
		}
	}
	var global []string
	for _, p := range probs {
		if l, ok := four[p.Text]; ok {
			lines = append(lines, l)
			continue
		}
		global = append(global, p.Text)
	}
	if len(lines) > 0 {
		v.add(lvWarn, "sshd: the commands use the four-argument form without %U",
			"the check looks the account's user id up in /etc/passwd; an account sshd knows only through sss or LDAP counts as privileged and is refused unless listed",
			"add %U at the end of the command lines in "+dropIn()+":\n"+strings.Join(lines, "\n")+"\nthen: "+v.reloadFix())
	}
	if len(global) > 0 {
		var fix []string
		if ok, err := sshdconf.Included(s); err == nil && !ok {
			fix = append(fix, s.ConfigPath()+" does not include "+sshdconf.DropInDir+" before its first Match line; add at the top: "+includeLine)
		}
		if found, every, _, err := v.p.earlierSettings(); err == nil {
			for _, f := range found {
				fix = append(fix, "remove or move below the Include line: "+f)
			}
			for _, f := range every {
				fix = append(fix, "remove from the block: "+f)
			}
		}
		if exists, same := sshdconf.Present(s, *v.block); !exists {
			fix = append(fix, dropIn()+" is missing")
		} else if !same {
			fix = append(fix, dropIn()+" was changed since it was written")
		}
		fix = append(fix, expected(*v.block), "then: "+v.reloadFix())
		v.add(lvError, "sshd: the bouncer's settings are not in force: "+strings.Join(global, "; "),
			"sshd does not hand logins to the bouncer as it should: who gets in follows whatever is in force instead",
			strings.Join(fix, "\n"))
	}
	cmdBad := v.commandFindings(blocks)
	loose := v.accountDiffs(blocks, cmdBad)
	// The Match block findings come before every line that refers to
	// them as the blocks above.
	v.connectionFindings(blocks)
	if len(global) == 0 {
		// A loosened account's certificate logins still reach the
		// bouncer; only other commands take them away from it.
		var except, also []string
		for _, n := range names {
			switch {
			case cmdBad[n]:
				except = append(except, n)
			case loose[n]:
				also = append(also, n)
			}
		}
		text := "sshd: sshd asks the bouncer through the principals and keys commands for every account " + v.inPasswd()
		if len(except) > 0 {
			text += " except " + strings.Join(except, ", ") + " (a Match block above hands their logins to other commands)"
		}
		text = v.unconditional(text + v.scopeNote())
		if len(also) > 0 {
			text += "; for " + strings.Join(also, ", ") + " a Match block above changes other login settings"
		}
		v.add(lvOK, text, "", "")
	}
}

func dropIn() string { return sshdconf.DropInDir + "/" + sshdconf.DropInName }

// 8. resources labgrid clients reach without ssh to this host
func (v *verifier) unproxied() {
	if v.status == nil {
		return
	}
	for _, k := range v.status.Unproxied {
		v.add(lvError, termtext.Line(k)+" can be reached without ssh (exporter not isolated)",
			"labgrid clients connect to this resource's network address directly, not through ssh to this host; whoever can reach that address uses it, holding the place or not, and the bouncer never sees it",
			"start labgrid-exporter with --isolated, and close the resource's ports to everything but this host (firewall), so that the only way to them is ssh to this host")
	}
	others := 0
	if v.status.Complete {
		others = v.otherExporters()
	}
	if len(v.status.Unproxied) == 0 && v.status.Complete && len(v.status.Exporters) == 0 {
		v.add(lvWarn, "resources: no exporter of this host is known to the coordinator, so check-setup examined no resource",
			"whether labgrid clients reach this host's resources only through ssh cannot be told until the exporter is known",
			"see the daemon finding above")
		return
	}
	if len(v.status.Unproxied) == 0 && v.status.Complete {
		if others == 0 {
			v.add(lvOK, "resources: labgrid clients reach every resource through ssh to this host", "", "")
		}
		v.add(lvInfo, "resources: their ports may still listen on the network, and check-setup cannot see the firewall",
			"proxy_required only changes what labgrid clients do; ser2net and the like still accept connections from anyone who can reach this host's ports",
			"check that the resources' ports (ser2net, network services) accept connections from this host only: ss -tlnp, and the firewall rules")
	}
}

// 9. privileged accounts
func (v *verifier) privileged() {
	var listed []string
	for _, n := range v.cfg.Accounts {
		if privilegedAccount(n, v.account(n).uid) {
			listed = append(listed, n)
		}
	}
	if len(listed) > 0 {
		v.add(lvWarn, "privileged accounts in accounts: "+strings.Join(listed, ", "),
			"every holder of a place on this host can log in to them",
			"remove them from accounts in "+v.cfgPath+"; for administrators, list their principals in bypass_principals"+
				" or their keys in bypass_keys, and the accounts in exempt_accounts")
	}
	rootListed := slices.Contains(v.cfg.Accounts, "root") || slices.Contains(v.cfg.ExemptAccounts, "root")
	if !rootListed {
		v.add(lvWarn, "root is in neither accounts nor exempt_accounts: in enforce mode nobody logs in as root with a certificate, exempt principals and keys included",
			"root is reached only by ways the bouncer does not see (authorized_keys, passwords, Match blocks; see above)",
			"nothing, if this is intended; to let the principals in bypass_principals or the keys in bypass_keys log in as root,"+
				" add root to exempt_accounts in "+v.cfgPath+", then: "+v.restartFix())
	}
	if len(listed) == 0 && rootListed {
		v.add(lvOK, "privileged accounts: none in accounts; root in exempt_accounts", "", "")
	}
}

// 10. the previous rule, in observe mode
func (v *verifier) previous() {
	if !v.observe() {
		return
	}
	const differ = "; logins differ from before the bouncer"
	file := v.cfg.PreviousPrincipalsFile
	bad := 0
	if v.rec != nil {
		prev := v.rec.Previous
		means := func(what string) string {
			return "certificates sshd accepted through " + what + " before the bouncer are not answered the same way in observe mode"
		}
		toEnforce := "switch to enforce (mode = \"enforce\" in " + v.cfgPath + ", then " + v.restartFix() + "), accepting that it is no longer consulted; or labgrid-bouncer remove to bring it back"
		if prev.PrincipalsCommand != "" {
			bad++
			v.add(lvError, "previous rule: observe mode does not reproduce AuthorizedPrincipalsCommand "+prev.PrincipalsCommand+differ,
				means("that command"), toEnforce)
		}
		switch {
		case prev.PrincipalsFile != "" && prev.PrincipalsFile != file:
			bad++
			fix := toEnforce
			if config.ValidPreviousFile(prev.PrincipalsFile) {
				fix = "previous_principals_file = " + strconv.Quote(prev.PrincipalsFile) + " in " + v.cfgPath + ", then " + v.restartFix() + "; or " + toEnforce
			}
			v.add(lvError, "previous rule: observe mode does not reproduce AuthorizedPrincipalsFile "+prev.PrincipalsFile+differ,
				means("that file"), fix)
		case prev.PrincipalsFile == "" && file != "":
			bad++
			v.add(lvError, "previous rule: observe mode answers with "+file+", but sshd had no principals file"+differ,
				"certificates are answered from that file, where sshd took the login name before",
				"remove previous_principals_file from "+v.cfgPath+", then "+v.restartFix())
		}
	}
	if file == "" {
		if bad == 0 {
			v.add(lvOK, "previous rule: answers with the login name (sshd's default rule)", "", "")
		}
		return
	}
	fileMeans := "the check treats the file as absent: certificates it lists are refused in observe mode where sshd accepted them before"
	if strings.EqualFold(v.global["strictmodes"], "no") {
		bad++
		v.add(lvError, "previous rule: sshd runs with StrictModes no while observe mode answers with "+file,
			"sshd may have read files the check refuses, which holds them to sshd's strict rule; "+fileMeans,
			"StrictModes yes (the default) in sshd_config, then: "+v.reloadFix())
	}
	for _, f := range v.p.fileFindings(file) {
		bad++
		v.add(lvError, "previous rule: "+f, fileMeans,
			"make the file and every directory above it owned by root (or the account) and not writable by group or others, and readable by "+install.ServiceUser)
	}
	if bad == 0 {
		v.add(lvOK, "previous rule: answers with "+file, "", "")
	}
}

// 11. SELinux
func (v *verifier) selinux() {
	if !v.e.selinux().Enforcing() {
		v.add(lvOK, "SELinux: not enforcing", "", "")
		return
	}
	bin := v.e.Binary
	if v.block != nil {
		bin = v.block.Binary
	}
	// Without a running daemon only the policy can be asked; one of
	// another protocol version runs and has its socket.
	socket := ""
	var ve *daemon.VersionError
	if v.status != nil || errors.As(v.stErr, &ve) {
		socket = v.cfg.Socket
	}
	prob, err := v.e.selinuxReach(bin, socket)
	cutOff := lvError
	if v.observe() {
		cutOff = lvWarn
	}
	switch {
	case err != nil:
		v.add(cutOff, "SELinux is enforcing, and check-setup cannot tell whether its policy lets sshd's check reach the daemon: "+v.p.unroot(err.Error()),
			"if it does not, "+selinuxCutOff, "")
	case prob == nil && socket == "":
		v.add(lvInfo, "SELinux: enforcing; its policy lets sshd's check reach the daemon's socket (module "+install.SELinuxModule+"), as far as the policy alone shows: the daemon did not answer",
			"the labels of the socket and the daemon's domain are confirmed once it runs", "")
	case prob == nil:
		v.add(lvOK, "SELinux: enforcing; its policy lets sshd's check reach the daemon's socket (module "+install.SELinuxModule+")", "", "")
	case prob.Foreign && v.observe():
		v.add(lvWarn, selinuxObserveLost+": "+prob.String(), "sshd's check is expected to be cut off from the daemon's socket", "")
	case prob.Foreign:
		v.add(lvError, selinuxUnsupported+": "+prob.String(),
			"sshd's check is expected to be cut off from the daemon's socket; exempt principals and keys still log in",
			"mode = \"observe\" in "+v.cfgPath+", then "+v.restartFix()+"; or labgrid-bouncer remove")
	case prob.Missing:
		v.add(cutOff, "SELinux is enforcing and "+prob.String(), selinuxCutOff,
			"load the module: "+install.SELinuxLoadFix+"; then "+v.restartFix())
	default:
		v.add(cutOff, "SELinux is enforcing and "+prob.String(), selinuxCutOff,
			strings.Join(prob.Remedies(), "\n")+"\nthen: "+v.restartFix())
	}
	v.selinuxVersion()
}

// selinuxVersion reports a loaded module other than the binary's. The
// module's version type is all that can be compared: semodule's listing
// carries no version and the installed CIL is readable only through
// semodule's store.
func (v *verifier) selinuxVersion() {
	se := v.e.selinux()
	if !install.SELinuxModuleLoaded(se) || install.SELinuxModuleCurrent(se) {
		return
	}
	v.add(lvWarn, fmt.Sprintf("SELinux: the loaded module %s is not the version this binary carries (%d)", install.SELinuxModule, install.SELinuxModuleVersion),
		"the rules this binary relies on may be missing",
		"load this binary's module: "+install.SELinuxLoadFix+"; then "+v.restartFix())
}

// absentNames lists the exporters the daemon reports absent.
func absentNames(st daemon.Status) []string {
	var out []string
	for _, e := range st.Absent {
		out = append(out, e.Name)
	}
	return out
}

// missingExporters lists the configured exporters the picture does
// not know.
func missingExporters(configured, known []string) []string {
	var out []string
	for _, e := range configured {
		if !slices.Contains(known, e) {
			out = append(out, e)
		}
	}
	return out
}
