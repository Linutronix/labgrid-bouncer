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
	"strings"
	"syscall"

	"github.com/Linutronix/labgrid-bouncer/internal/config"
	"github.com/Linutronix/labgrid-bouncer/internal/install"
	"github.com/Linutronix/labgrid-bouncer/internal/sshdconf"
)

const removeUsage = "usage: labgrid-bouncer remove [--purge] [--dry-run]"

const (
	dropInFile = sshdconf.DropInDir + "/" + sshdconf.DropInName
	unitName   = "labgrid-bouncer.service"
	runAgain   = `run "labgrid-bouncer remove" again`
)

func runRemove(args []string, stdout, stderr io.Writer) int {
	e, err := hostSetupEnv()
	if err != nil {
		fmt.Fprintf(stderr, "labgrid-bouncer: remove: %v\n", err)
		return 1
	}
	// An interrupt ends remove between two steps, never inside one.
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer cancel()
	return remove(ctx, e, args, stdout, stderr)
}

// remover undoes setup from its record. The sshd step comes first:
// what the drop-in calls (daemon, configuration, user) must stay
// until sshd has stopped using it.
type remover struct {
	e         setupEnv
	s         sshdconf.Sys
	made      []string // directories created for sshd to run
	rec       install.Record
	loaded    install.Record // as found on disk
	found     bool           // rec is a record on disk
	purge     bool
	written   []byte // the drop-in as the record holds it
	out, errw io.Writer

	failed bool // a step failed: the record stays for another run
	// changed: sshd's settings differ from those before setup, or
	// could not be compared.
	changed bool
}

// removeStep is one change. A failing step with stop set ends
// remove and keeps everything after it.
type removeStep struct {
	install.Step
	stop bool
}

func remove(ctx context.Context, e setupEnv, args []string, stdout, stderr io.Writer) int {
	var purge, dry bool
	fs := flag.NewFlagSet("remove", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.BoolVar(&purge, "purge", false, "")
	fs.BoolVar(&dry, "dry-run", false, "")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		fmt.Fprintln(stderr, removeUsage)
		return 2
	}
	if e.EUID != 0 {
		fmt.Fprintln(stderr, "labgrid-bouncer: remove must run as root: it changes sshd's configuration and removes a system user and a service")
		return 1
	}
	if e.Lock != nil {
		unlock, err := e.Lock("remove")
		if err != nil {
			fmt.Fprintf(stderr, "labgrid-bouncer: remove: %v; nothing was changed\n", err)
			return 1
		}
		defer unlock()
	}
	e.Sys.Run = timedSystemctl(e.Sys.Run)
	r := &remover{purge: purge, out: stdout, errw: stderr}
	e.Sys.OnCreate = func(dir string) {
		r.made = append(r.made, dir)
		fmt.Fprintln(stdout, createdNote(dir))
	}
	if !adoptStartNote(ctx, &e, "remove", stdout, stderr) {
		return 1
	}
	r.e, r.s = e, e.Sys
	if err := install.StateDirSafe(r.s); err != nil {
		r.fail("%v; nothing was changed", err)
		return 1
	}
	rec, found, err := install.LoadRecord(r.s)
	if err != nil {
		r.fail("%v\nthe setup record is unreadable; nothing was changed. If it cannot be repaired, delete %s and %s: without a record remove takes away only the bouncer's sshd drop-in, and the user %s, %s, %s and %s must then be removed by hand",
			err, install.RecordPath, runAgain, install.ServiceUser, install.UnitPath, config.DefaultPath, install.StateDir)
		return 1
	}
	if !found {
		if rm, kept, err := install.LoadRemoved(r.s); err == nil && kept {
			if exists, _ := sshdconf.PresentOurs(r.s, sshdconf.Block{}); !exists {
				return r.afterRemove(ctx, rm, dry)
			}
		}
		return r.withoutRecord(ctx, dry)
	}
	r.rec, r.loaded, r.found = rec, rec, true
	if r.rec.ConfigPath == "" {
		r.rec.ConfigPath = config.DefaultPath
	}

	exists, same := sshdconf.Present(r.s, r.rec.Block)
	if exists && !same {
		// The version that ran setup may write the same settings in
		// another form than this one; the record holds what it wrote.
		if !sshdconf.PresentExact(r.s, []byte(r.rec.DropInText)) {
			r.fail("%s", modifiedMsg)
			return 1
		}
		r.written = []byte(r.rec.DropInText)
	}
	steps := r.steps(exists)
	if dry {
		r.dryRun(ctx, steps)
		return 0
	}
	if r.rec.Status != "removing" {
		// setup refuses a host whose removal did not finish, and the
		// next remove still knows how setup had left it.
		status := r.rec.Status
		if err := r.save(func(rec *install.Record) { rec.Status, rec.SetupStatus = "removing", status }); err != nil {
			r.fail("%v; nothing was changed", err)
			return 1
		}
	}
	if code, done := r.run(ctx, steps); done {
		return code
	}
	r.summary()
	if r.failed {
		return 1
	}
	return 0
}

func (r *remover) fail(format string, a ...any) {
	fmt.Fprintln(r.errw, exceptMade("labgrid-bouncer: remove: "+fmt.Sprintf(format, a...), r.made))
}

const modifiedMsg = dropInFile + " was changed by hand; delete it yourself, then run remove again.\n" +
	"Nothing was changed: sshd may be using that file, and it calls the bouncer, which therefore stays installed (--purge does not change this).\n" +
	"After deleting it, \"labgrid-bouncer remove\" tests sshd's configuration, reloads sshd and removes the rest"

func (r *remover) dryRun(ctx context.Context, steps []removeStep) {
	plain := make([]install.Step, len(steps))
	for i, st := range steps {
		plain[i] = st.Step
	}
	_ = install.Apply(ctx, plain, true, r.out)
	fmt.Fprintln(r.out, dryDone(r.made))
}

// run carries out the steps; done means remove ended early with code.
func (r *remover) run(ctx context.Context, steps []removeStep) (code int, done bool) {
	for _, st := range steps {
		if ctx.Err() != nil {
			if r.found {
				r.fail("interrupted; the setup record %s (status removing) keeps what is left: %s", install.RecordPath, runAgain)
			} else {
				r.fail("interrupted; %s", runAgain)
			}
			return 1, true
		}
		// Commands of a started step run to their end.
		if err := st.Do(context.WithoutCancel(ctx)); err != nil {
			r.fail("%s: %v", st.Name, err)
			if st.stop {
				return 1, true
			}
			r.failed = true
			continue
		}
		fmt.Fprintf(r.out, "done: %s\n", st.Name)
	}
	return 0, false
}

// save updates the record on disk; without a record it does nothing.
func (r *remover) save(set func(*install.Record)) error {
	if !r.found {
		return nil
	}
	set(&r.rec)
	if err := r.e.Save(r.rec); err != nil {
		return fmt.Errorf("saving the setup record %s: %w", install.RecordPath, err)
	}
	return nil
}

// restore puts the record back as it was found, for a stop before
// anything else was changed. It returns what to add to the message.
func (r *remover) restore() string {
	if !r.found {
		return ""
	}
	if err := r.e.Save(r.loaded); err != nil {
		return fmt.Sprintf(" (except the setup record %s, now with status removing: putting it back failed: %v)", install.RecordPath, err)
	}
	r.rec = r.loaded
	return ""
}

// unfinishedSetup is decided from how setup left the record, never
// from a removal that stopped half way.
func (r *remover) unfinishedSetup() bool {
	st := r.rec.Status
	if st == "removing" {
		st = r.rec.SetupStatus
	}
	return st == "pending"
}

func (r *remover) steps(dropInExists bool) []removeStep {
	rec := r.rec
	var steps []removeStep
	// The record's flag covers a file already deleted that sshd may
	// still have loaded.
	if dropInExists || rec.DropIn {
		steps = append(steps, r.sshdStep(dropInExists), removeStep{Step: install.Step{
			Name: "compare sshd's settings with those it had before setup",
			Do:   r.comparePrevious,
		}})
	}
	if rec.WroteUnit {
		steps = append(steps, r.unitStep())
	}
	if rec.CreatedUser || rec.CreatedGroup || rec.GroupGID != "" {
		steps = append(steps, r.userStep())
	}
	if r.purge || r.unfinishedSetup() {
		if rec.WroteConfig {
			steps = append(steps, removeStep{Step: install.Step{
				Name: "delete " + rec.ConfigPath + " (setup wrote it)",
				Do: func(context.Context) error {
					if err := install.RemoveFile(r.s, rec.ConfigPath); err != nil {
						return err
					}
					return r.save(func(rec *install.Record) { rec.WroteConfig = false })
				},
			}})
		}
		if rec.CreatedConfigDir {
			steps = append(steps, removeStep{Step: install.Step{
				Name: "delete " + install.ConfigDir + " if it is empty (setup created it)",
				Do: func(context.Context) error {
					if _, err := os.Lstat(r.s.Root + install.ConfigDir); err != nil {
						// already gone
					} else if !emptyDir(r.s.Root + install.ConfigDir) {
						fmt.Fprintf(r.out, "kept %s: it holds files setup did not write\n", install.ConfigDir)
					} else if err := install.RemoveDir(r.s, install.ConfigDir); err != nil {
						return err
					}
					return r.save(func(rec *install.Record) { rec.CreatedConfigDir = false })
				},
			}})
		}
	}
	steps = append(steps, r.stateStep())
	return steps
}

func (r *remover) sshdStep(exists bool) removeStep {
	s, b := r.s, r.rec.Block
	name := "remove " + dropInFile + ", test sshd's configuration with sshd -t and reload sshd"
	if !exists {
		name = "test sshd's configuration with sshd -t and reload sshd (" + dropInFile + " is gone, but sshd may still be using it)"
	}
	return removeStep{stop: true, Step: install.Step{Name: name, Do: func(ctx context.Context) error {
		// Without a record the file was deployed by hand: it is put
		// back as it was.
		// Remove decides how sshd is reloaded as setup does, before
		// anything is changed.
		// A drop-in already gone needs no route: whoever deleted it
		// reloads the sshd that read it.
		var gone *sshdconf.Route
		if !install.Systemd(s) {
			if rt := sshdconf.FindRoute(ctx, s); rt.Kind == sshdconf.RouteNone {
				if exists {
					return fmt.Errorf("%s%s", noRouteMsg("remove", rt), r.restore())
				}
				gone = &rt
			}
		}
		var removed []byte
		putBack := func() error {
			if r.written != nil {
				return sshdconf.Reinstate(s, r.written)
			}
			if r.found {
				_, err := sshdconf.Install(s, b)
				return err
			}
			return sshdconf.Reinstate(s, removed)
		}
		if exists {
			var err error
			switch {
			case r.written != nil:
				err = sshdconf.UninstallExact(s, r.written)
			case r.found:
				err = sshdconf.Uninstall(s, b)
			default:
				removed, err = sshdconf.UninstallOurs(s, b)
			}
			if errors.Is(err, sshdconf.ErrModified) {
				return errors.New(modifiedMsg + r.restore())
			} else if err != nil {
				return fmt.Errorf("%v; nothing was changed%s", err, r.restore())
			}
		}
		if err := sshdconf.Test(ctx, s); err != nil {
			if exists {
				if ierr := putBack(); ierr != nil {
					return fmt.Errorf("%v\nsshd rejects its configuration without the drop-in, and putting %s back failed (%v): sshd was not reloaded and still runs as before, but its next reload or start reads the files as they are now. Fix the error sshd names, then %s", err, dropInFile, ierr, runAgain)
				}
			}
			back := ""
			if exists {
				back = dropInFile + " was put back and "
			}
			return fmt.Errorf("%v\nsshd rejects its configuration without the bouncer's drop-in; %ssshd was not reloaded, and nothing else was changed%s. Fix the error sshd names, then %s", err, back, r.restore(), runAgain)
		}
		if gone != nil {
			fmt.Fprintln(r.out, goneNoRouteNote(*gone))
			return r.save(func(rec *install.Record) { rec.DropIn = false })
		}
		how, warn, err := sshdconf.ReloadOrStart(ctx, s, r.rec.SSHDUnit)
		if warn != nil {
			fmt.Fprintf(r.out, "sshd: %v\n", warn)
		}
		// A fresh sshd read the files without the drop-in.
		if errors.Is(err, sshdconf.ErrStartedAgain) {
			how, err = fmt.Sprintf("%v; the new sshd does not use the drop-in", err), nil
		}
		if err != nil {
			hint := r.sshdHint(ctx)
			if !r.found {
				return fmt.Errorf("%v\n%s was removed, but sshd may still be using it. Make sshd read its configuration (%s); nothing else is left for remove to do", err, dropInFile, hint)
			}
			return fmt.Errorf("%v\n%s was removed, but sshd may still be using it. The daemon, %s, the user %s and the setup record %s (status removing) were kept, so that the logins sshd sends to the bouncer keep working.\nMake sshd read its configuration (%s), then %s",
				err, dropInFile, r.rec.ConfigPath, install.ServiceUser, install.RecordPath, hint, runAgain)
		}
		fmt.Fprintf(r.out, "sshd: %s\n", how)
		if err := r.save(func(rec *install.Record) { rec.DropIn = false }); err != nil {
			return fmt.Errorf("%v\nsshd no longer uses the drop-in, but the record still says it may; %s", err, runAgain)
		}
		return nil
	}}}
}

// sshdHint is how the administrator makes sshd read its
// configuration. A failed socket unit takes the service with it and
// needs both reset before the socket starts again.
func (r *remover) sshdHint(ctx context.Context) string {
	if !install.Systemd(r.s) {
		if rt := sshdconf.FindRoute(ctx, r.s); rt.Kind == sshdconf.RoutePID {
			return fmt.Sprintf("kill -HUP %d, the sshd master", rt.PID)
		}
		return "kill -HUP the sshd master, the process listening on sshd's port"
	}
	unit := r.rec.SSHDUnit
	if unit == "" {
		unit = sshdconf.ActiveUnit(ctx, r.s)
	}
	switch {
	case unit == "":
		return "start it: systemctl start ssh.service (sshd.service on some systems)"
	case strings.HasSuffix(unit, ".socket"):
		svc := strings.TrimSuffix(unit, ".socket") + ".service"
		return "systemctl reset-failed " + unit + " " + svc + "; systemctl start " + unit
	default:
		return "systemctl restart " + unit
	}
}

func (r *remover) comparePrevious(ctx context.Context) error {
	now, err := sshdconf.ReadPrevious(ctx, r.s)
	if err != nil {
		fmt.Fprintf(r.errw, "labgrid-bouncer: remove: warning: cannot compare sshd's settings with those before setup: %v\n", err)
		r.changed = true
		return nil
	}
	was := r.rec.Previous
	none := func(v string) string {
		if v == "" {
			return "none"
		}
		return v
	}
	for _, d := range [][3]string{
		{"AuthorizedPrincipalsFile", was.PrincipalsFile, now.PrincipalsFile},
		{"AuthorizedPrincipalsCommand", was.PrincipalsCommand, now.PrincipalsCommand},
		{"AuthorizedPrincipalsCommandUser", was.PrincipalsCommandUser, now.PrincipalsCommandUser},
		{"AuthorizedKeysCommand", was.KeysCommand, now.KeysCommand},
		{"AuthorizedKeysCommandUser", was.KeysCommandUser, now.KeysCommandUser},
	} {
		if d[1] != d[2] {
			r.changed = true
			fmt.Fprintf(r.errw, "labgrid-bouncer: remove: warning: sshd's %s is %s now and was %s before setup: its configuration was changed since setup, and remove does not undo that\n",
				d[0], none(d[2]), none(d[1]))
		}
	}
	return nil
}

// unitGone reports a systemctl error saying that the unit or its file
// does not exist.
func unitGone(err error) bool {
	msg := err.Error()
	for _, s := range []string{"not loaded", "not found", "does not exist", "No such file"} {
		if strings.Contains(msg, s) {
			return true
		}
	}
	return false
}

func (r *remover) unitStep() removeStep {
	s := r.s
	return removeStep{Step: install.Step{
		Name: "disable and stop " + unitName + ", delete " + install.UnitPath + " and reload systemd",
		Do: func(ctx context.Context) error {
			if !install.Systemd(s) {
				return fmt.Errorf("systemd is not running; stop the daemon yourself, delete %s if it is there, then %s", install.UnitPath, runAgain)
			}
			_, statErr := os.Lstat(s.Root + install.UnitPath)
			fileThere := statErr == nil
			// A daemon running as root must not outlive remove, even
			// when its unit file was deleted by hand.
			if err := install.Systemctl(ctx, s, "disable", "--now", unitName); err != nil {
				if !unitGone(err) {
					return fmt.Errorf("%v; %s was kept", err, install.UnitPath)
				}
				if err := install.Systemctl(ctx, s, "stop", unitName); err != nil && !unitGone(err) {
					return err
				}
				if err := install.RemoveUnitLinks(s); err != nil {
					return err
				}
			}
			if fileThere {
				text, err := install.Unit(r.rec.Binary, "")
				if err != nil {
					return err
				}
				if err := install.RemoveUnit(s, text); err != nil {
					return fmt.Errorf("%v; the daemon is stopped and disabled: delete the file yourself, then %s", err, runAgain)
				}
			}
			if err := install.Systemctl(ctx, s, "daemon-reload"); err != nil {
				return err
			}
			return r.save(func(rec *install.Record) { rec.WroteUnit = false })
		},
	}}
}

func (r *remover) userStep() removeStep {
	rec := r.rec
	what := "user and group " + install.ServiceUser + " (setup created them)"
	switch {
	case !rec.CreatedUser && !rec.CreatedGroup:
		what = "user " + install.ServiceUser + ", and recreate its group with gid " + rec.GroupGID
	case !rec.CreatedGroup:
		what = "user " + install.ServiceUser + " (setup created it; its group was there before)"
	case !rec.CreatedUser:
		what = "group " + install.ServiceUser + " (setup created it; the user was there before)"
	}
	return removeStep{Step: install.Step{
		Name: "remove the " + what,
		Do: func(ctx context.Context) error {
			s := r.s
			if gid := r.rec.GroupGID; gid != "" {
				if err := install.RestoreGroup(ctx, s, gid); err != nil {
					return fmt.Errorf("WARNING: recreating the group %s with gid %s: %v; recreate it yourself (groupadd --system --gid %s %s), then %s", install.ServiceUser, gid, err, gid, install.ServiceUser, runAgain)
				}
			}
			// userdel can take a group setup did not create with it: its
			// gid is in the record before, so a later run can restore it.
			if r.rec.CreatedUser && !r.rec.CreatedGroup && r.rec.GroupGID == "" {
				if gid, ok := install.GroupGID(s); ok {
					if err := r.save(func(rec *install.Record) { rec.GroupGID = gid }); err != nil {
						return err
					}
				}
			}
			err := install.RemoveUser(ctx, s, r.rec.CreatedUser, r.rec.CreatedGroup)
			switch {
			case errors.Is(err, install.ErrGroupRestored):
				fmt.Fprintf(r.out, "note: %v\n", err)
			case errors.Is(err, install.ErrGroupLost):
				return fmt.Errorf("WARNING: %v; the setup record keeps its gid: %s to recreate it", err, runAgain)
			case err != nil:
				return err
			}
			return r.save(func(rec *install.Record) {
				rec.CreatedUser, rec.CreatedGroup, rec.GroupGID = false, false, ""
			})
		},
	}}
}

func (r *remover) stateStep() removeStep {
	s := r.s
	created := r.rec.CreatedStateDir
	var name string
	var do func() error
	switch {
	case created && (r.purge || r.unfinishedSetup()):
		name = "delete " + install.StateDir + " with everything in it (setup created it)"
		do = func() error { return install.RemoveStateDir(s) }
	case r.purge:
		name = "delete the setup record, the daemon's journal and state from " + install.StateDir + ", and the directory if nothing else is in it"
		do = func() error {
			if err := install.RemoveStateFiles(s); err != nil {
				return err
			}
			return removeIfEmpty(s, install.StateDir)
		}
	default:
		name = "delete the setup record " + install.RecordPath
		if created {
			name += ", and " + install.StateDir + " if nothing else is in it"
		}
		do = func() error {
			if err := install.DeleteRecord(s); err != nil {
				return err
			}
			if created {
				if err := removeIfEmpty(s, install.StateDir); err != nil {
					return err
				}
			}
			return r.keepRemoved()
		}
	}
	return removeStep{Step: install.Step{Name: name, Do: func(context.Context) error {
		if r.failed {
			return fmt.Errorf("skipped: some steps failed, and the record says what is left; fix what is named above, then %s", runAgain)
		}
		return do()
	}}}
}

// keepRemoved leaves what a later remove --purge needs to delete what
// this remove kept, while the state directory is still there. It is
// rewritten every time: an older one would describe another setup.
func (r *remover) keepRemoved() error {
	rec := r.rec
	if _, err := os.Lstat(r.s.Root + rec.ConfigPath); err != nil {
		rec.WroteConfig = false
	}
	if fi, err := os.Lstat(r.s.Root + install.StateDir); err != nil || !fi.IsDir() {
		return nil
	}
	return install.SaveRemoved(r.s, install.Record{Version: rec.Version, Status: "removed",
		ConfigPath: rec.ConfigPath, WroteConfig: rec.WroteConfig,
		CreatedConfigDir: rec.CreatedConfigDir, CreatedStateDir: rec.CreatedStateDir})
}

// afterRemove handles a host an earlier remove without --purge left:
// --purge deletes what that remove kept.
func (r *remover) afterRemove(ctx context.Context, rm install.Record, dry bool) int {
	if rm.ConfigPath == "" {
		rm.ConfigPath = config.DefaultPath
	}
	r.rec = rm
	if !r.purge {
		what := "the daemon's journal and state in " + install.StateDir
		if _, err := os.Lstat(r.s.Root + rm.ConfigPath); err == nil && rm.WroteConfig {
			what = rm.ConfigPath + " and " + what
		}
		fmt.Fprintf(r.out, "already removed; \"labgrid-bouncer remove --purge\" deletes %s\n", what)
		return 0
	}
	steps := r.steps(false)
	if dry {
		r.dryRun(ctx, steps)
		return 0
	}
	if code, done := r.run(ctx, steps); done {
		return code
	}
	if r.failed {
		r.fail("some steps failed (see above); %s keeps what is left: fix what is named above, then %s", install.RemovedPath, runAgain)
		return 1
	}
	fmt.Fprintln(r.out, "purged what the earlier remove kept")
	return 0
}

// purgeHint says how what remove kept is deleted. Run by the deb's
// prerm, the program is about to go with the package, whose purge
// deletes it.
func (r *remover) purgeHint() string {
	if r.e.Getenv != nil && r.e.Getenv("DPKG_MAINTSCRIPT_PACKAGE") == "labgrid-bouncer" {
		return `"apt purge labgrid-bouncer" deletes it`
	}
	return `"labgrid-bouncer remove --purge" would have deleted it; delete it by hand when it is no longer needed`
}

func removeIfEmpty(s sshdconf.Sys, dir string) error {
	if emptyDir(s.Root + dir) {
		return install.RemoveDir(s, dir)
	}
	return nil
}

func emptyDir(path string) bool {
	ents, err := os.ReadDir(path)
	return err == nil && len(ents) == 0
}

// summary says what was kept and where.
func (r *remover) summary() {
	if r.failed {
		r.fail("some steps failed (see above); the setup record %s is kept: fix what is named above, then %s", install.RecordPath, runAgain)
		return
	}
	root := r.s.Root
	if _, err := os.Lstat(root + r.rec.ConfigPath); err == nil {
		why := r.purgeHint()
		if !r.rec.WroteConfig {
			why = "setup did not write it"
		}
		fmt.Fprintf(r.out, "kept %s: %s\n", r.rec.ConfigPath, why)
	}
	if ents, err := os.ReadDir(root + install.StateDir); err == nil && len(ents) > 0 {
		why := "(the daemon's journal and state): " + r.purgeHint()
		if r.purge {
			why = "(it holds files that are not the bouncer's)"
		}
		fmt.Fprintf(r.out, "kept %s %s\n", install.StateDir, why)
	}
	if install.SELinuxModuleLoaded(r.e.selinux()) {
		fmt.Fprintf(r.out, "kept the SELinux module: setup did not load it; semodule -r %s removes it when it was loaded from %s.cil, as setup says (semodule names a module after the file it was loaded from)\n", install.SELinuxModule, install.SELinuxModule)
	}
	if !r.rec.WroteUnit && !install.Systemd(r.s) {
		fmt.Fprintln(r.out, `if you started "labgrid-bouncer serve" with your service manager, stop "labgrid-bouncer serve" there and remove its entry`)
	}
	if r.changed || !r.found {
		fmt.Fprintln(r.out, "removed; sshd decides logins without the bouncer, by the settings it has now (see above). Open ssh sessions were not touched")
		return
	}
	fmt.Fprintln(r.out, "removed; sshd decides logins as it did before setup. Open ssh sessions were not touched")
}

// withoutRecord handles a host with no setup record: only the
// bouncer's own drop-in (its settings exactly the block setup writes
// for this binary, comments aside) and its own directories when empty
// are removed.
func (r *remover) withoutRecord(ctx context.Context, dry bool) int {
	s := r.s
	r.rec = install.Record{Block: sshdconf.Block{Binary: r.e.Binary, User: install.ServiceUser}}
	// setup names the path it was invoked by when sshd may run it.
	if inv := r.e.Invoked; inv != "" {
		if _, ours := sshdconf.PresentOurs(s, sshdconf.Block{Binary: inv, User: install.ServiceUser}); ours {
			r.rec.Block.Binary = inv
		}
	}
	exists, ours := sshdconf.PresentOurs(s, r.rec.Block)
	if exists && !ours {
		r.fail("not set up: there is no setup record %s, and %s does not set exactly the bouncer's settings for %s (comments aside); it was left alone. If it is the bouncer's, delete it yourself, check the configuration with \"sshd -t\" and reload sshd", install.RecordPath, dropInFile, r.e.Binary)
		return 1
	}
	var steps []removeStep
	if exists {
		steps = append(steps, r.sshdStep(true))
	}
	// An interrupted remove can leave these behind; only the bouncer
	// uses them.
	for _, d := range []string{install.StateDir, install.ConfigDir} {
		if emptyDir(s.Root + d) {
			steps = append(steps, removeStep{Step: install.Step{
				Name: "delete the empty directory " + d,
				Do:   func(context.Context) error { return install.RemoveDir(s, d) },
			}})
		}
	}
	if !exists {
		fmt.Fprintf(r.out, "not set up: there is no setup record %s and no drop-in %s\n", install.RecordPath, dropInFile)
	}
	if dry {
		r.dryRun(ctx, steps)
		return 0
	}
	if code, done := r.run(ctx, steps); done {
		return code
	}
	if r.failed {
		return 1
	}
	if exists {
		fmt.Fprintf(r.out, "there is no setup record %s, so nothing else was touched\n", install.RecordPath)
	} else if len(steps) == 0 {
		fmt.Fprintln(r.out, "nothing to remove")
	}
	r.leftovers()
	return 0
}

// leftovers lists what setup may have made, for removal by hand.
func (r *remover) leftovers() {
	s := r.s
	var found []string
	if user, group := install.UserExists(s); user || group {
		found = append(found, "the user or group "+install.ServiceUser+" (userdel "+install.ServiceUser+"; groupdel "+install.ServiceUser+")")
	}
	if _, err := os.Lstat(s.Root + install.UnitPath); err == nil {
		found = append(found, install.UnitPath+" (systemctl disable --now "+unitName+", delete the file, systemctl daemon-reload)")
	}
	for _, o := range unitOverrides(s.Root) {
		found = append(found, o+" (overrides of the unit; delete it if nothing else needs it)")
	}
	for _, p := range []string{config.DefaultPath, install.StateDir} {
		if _, err := os.Lstat(s.Root + p); err == nil {
			found = append(found, p)
		}
	}
	if len(found) == 0 {
		return
	}
	fmt.Fprintln(r.out, "still on this host, and removed only by hand if setup made them:")
	for _, f := range found {
		fmt.Fprintf(r.out, "  %s\n", f)
	}
}
