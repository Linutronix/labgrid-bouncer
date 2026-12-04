// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

// Command labgrid-bouncer plugs into sshd on a labgrid exporter host.
package main

import (
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Linutronix/labgrid-bouncer/internal/check"
	"github.com/Linutronix/labgrid-bouncer/internal/config"
	"github.com/Linutronix/labgrid-bouncer/internal/identity"
	"github.com/Linutronix/labgrid-bouncer/internal/sessions"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

// passwdPath, groupPath and checkStat are replaced in tests; each
// holds its production value from the start.
var (
	passwdPath = "/etc/passwd"
	groupPath  = "/etc/group"
	checkStat  = osCheckStat
)

// osCheckStat reports owner, group and mode of path, links followed.
func osCheckStat(path string) (uid, gid uint32, mode fs.FileMode, err error) {
	fi, err := os.Stat(path)
	if err != nil {
		return 0, 0, 0, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, 0, fmt.Errorf("%s: no ownership information", path)
	}
	return st.Uid, st.Gid, fi.Mode(), nil
}

// checkLogger logs to syslog, because sshd discards the stderr of its
// key and principals commands; stderr is the fallback when no syslog
// socket can be opened in time. flush waits a bounded time for the
// lines up to the given time; call it only after the answer is
// written.
func checkLogger(stderr io.Writer) (log *slog.Logger, flush func(time.Duration)) {
	path := syslogPath
	h := newSyslogHandler(func() (net.Conn, error) { return dialSyslog(path) },
		stderr, "labgrid-bouncer")
	return slog.New(h), h.s.flush
}

// newCheckLogger is checkLogger; tests replace it.
var newCheckLogger = checkLogger

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, mainUsage)
		return 2
	}
	switch args[0] {
	case "help", "--help", "-h":
		fmt.Fprint(stdout, mainUsage)
		return 0
	case "version":
		fmt.Fprintln(stdout, versionLine())
		return 0
	case "check":
		return runCheck(args[1:], stdout, stderr)
	case "status":
		return runStatus(args[1:], stdout, stderr)
	case "metrics":
		return runMetrics(args[1:], stdout, stderr)
	case "report":
		return runReport(args[1:], stdout, stderr)
	case "serve":
		return runServe(args[1:], stderr)
	case "setup":
		return runSetup(args[1:], stdout, stderr)
	case "remove":
		return runRemove(args[1:], stdout, stderr)
	case "check-setup":
		return runCheckSetup(args[1:], stdout, stderr)
	case "selinux-module":
		return runSELinuxModule(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "labgrid-bouncer: unknown command %q\n", args[0])
		return 2
	}
}

const mainUsage = `usage: labgrid-bouncer <command> [options]

commands:
  setup        install the bouncer (observe mode unless --enforce)
  check-setup  verify the installation and list the ways in it does not see
  report       what observe mode saw: logins enforce mode would refuse
  status       the daemon's picture; --user NAME: the answer for one person
  metrics      the daemon's metrics in Prometheus's text format
  remove       undo setup
  selinux-module  the SELinux policy module for the RHEL family, as CIL
  serve        the daemon (run by the service)
  check        sshd's principals and keys command
  version      print the version

labgrid-bouncer COMMAND --help shows the options of a command
`

const checkUsage = "usage: labgrid-bouncer check <principals|keys> <login> <keytype> <key> [<uid>] [--config path]"

// runCheck is the sshd AuthorizedPrincipalsCommand and
// AuthorizedKeysCommand. Whatever it decides, it exits 0; the output
// is the decision and only check.Run's result is written to stdout.
func runCheck(args []string, stdout, stderr io.Writer) (code int) {
	// sshd's command line never starts with --probe.
	if len(args) > 0 && args[0] == "--probe" {
		return runProbe(args[1:], stderr)
	}
	cfgPath := config.DefaultPath
	var pos []string
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "--config":
			if i+1 == len(args) {
				fmt.Fprintln(stderr, checkUsage)
				return 2
			}
			i++
			cfgPath = args[i]
		case strings.HasPrefix(a, "--config="):
			cfgPath = strings.TrimPrefix(a, "--config=")
		default:
			pos = append(pos, a)
		}
	}
	if len(pos) != 4 && len(pos) != 5 {
		fmt.Fprintln(stderr, checkUsage)
		return 2
	}
	log, flushLog := newCheckLogger(stderr)
	flushWait := logFlushEnforce
	// Deferred first, so it runs last: after the answer and the panic
	// log line.
	defer func() { flushLog(flushWait) }()
	// sshd refuses on a non-zero exit whatever was printed; in observe
	// mode that would refuse logins the previous rule admits.
	defer func() {
		if r := recover(); r != nil {
			log.Error("check: panic", "panic", fmt.Sprint(r))
			code = 0
		}
	}()
	uid := -1
	if len(pos) == 5 {
		if n, err := strconv.Atoi(pos[4]); err == nil && n >= 0 {
			uid = n
		}
	} else if n, ok := check.LookupUID(passwdPath, pos[1]); ok {
		uid = n
	}
	groups := func(login string, uid int) []uint32 {
		return check.LookupGroups(passwdPath, groupPath, login, uid)
	}
	if err := configFileSafe(cfgPath); err != nil {
		// Its settings, the mode and the previous rule included, are
		// whatever someone other than root made them.
		log.Error("check: configuration file "+fileWhy(err)+"; every login the check decides is refused until it is fixed",
			"path", cfgPath, "err", err)
		return 0
	}
	cfg, unknown, err := config.LoadLenient(cfgPath)
	if err != nil {
		log.Error("check: config", "err", err)
		mode, prev, prevErr := config.Peek(cfgPath)
		if mode != "observe" {
			return 0
		}
		flushWait = logFlushObserve
		log.Error("check: configuration unreadable, observing nothing", "path", cfgPath)
		if prevErr != nil {
			log.Error("check: previous rule unknown", "err", prevErr)
			return 0
		}
		// An invalid previous file is kept: the check then answers
		// nothing rather than the login name, a different rule.
		e := check.Env{
			Cfg:    config.Config{Mode: mode, PreviousPrincipalsFile: prev},
			UID:    uid,
			Log:    log,
			Stat:   checkStat,
			Groups: groups,
		}
		fmt.Fprint(stdout, check.RunPrevious(pos[0], pos[1], e))
		return 0
	}
	if cfg.Observe() {
		flushWait = logFlushObserve
	}
	if len(unknown) > 0 {
		log.Warn("check: config has unknown keys", "path", cfgPath,
			"keys", strings.Join(unknown, ","))
	}
	var users *identity.Users
	if cfg.Users != "" {
		err = configFileSafe(cfg.Users)
	}
	if err != nil {
		log.Error("check: users file "+fileWhy(err)+"; it is not read", "path", cfg.Users, "err", err)
	} else if users, err = identity.LoadUsers(cfg.Users); err != nil {
		log.Error("check: users file", "err", err)
		users = nil
	}
	ppid := os.Getppid()
	// Unreadable under hidepid; 0 lets the daemon read it as root.
	start, _ := sessions.OSProcs("/proc").Start(ppid)
	e := check.Env{
		Cfg:    cfg,
		Users:  users,
		PPID:   ppid,
		PStart: start,
		UID:    uid,
		Dial: func(d time.Duration) (net.Conn, error) {
			return net.DialTimeout("unix", cfg.Socket, d)
		},
		Log:         log,
		Stat:        checkStat,
		Groups:      groups,
		UnknownKeys: unknown,
	}
	fmt.Fprint(stdout, check.Run(pos[0], pos[1], pos[2], pos[3], e))
	return 0
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
