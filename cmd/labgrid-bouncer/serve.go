// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Linutronix/labgrid-bouncer/internal/config"
	"github.com/Linutronix/labgrid-bouncer/internal/daemon"
	"github.com/Linutronix/labgrid-bouncer/internal/follow"
	"github.com/Linutronix/labgrid-bouncer/internal/observe"
	"github.com/Linutronix/labgrid-bouncer/internal/picture"
	"github.com/Linutronix/labgrid-bouncer/internal/sessions"
)

// exitConfig is EX_CONFIG: the unit lists it in RestartPreventExitStatus
// so that a bad configuration file is not restarted in a loop.
const exitConfig = 78

const serveUsage = "usage: labgrid-bouncer serve [--config path]"

// geteuid is replaced in tests.
var geteuid = os.Geteuid

// journalMax is the size at which the observation journal rotates.
const journalMax = 4 << 20

// stateFlush bounds the wait for the state files' last writes when the
// daemon stops.
const stateFlush = 5 * time.Second

// callerUID is the uid of the process a request must name (sshd's
// privileged monitor); only tests change it.
var callerUID = 0

// runServe starts the daemon. Nothing is written to stdout.
func runServe(args []string, stderr io.Writer) int {
	cfgPath := config.DefaultPath
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "--config":
			if i+1 == len(args) {
				fmt.Fprintln(stderr, serveUsage)
				return 2
			}
			i++
			cfgPath = args[i]
		case strings.HasPrefix(a, "--config="):
			cfgPath = strings.TrimPrefix(a, "--config=")
		default:
			fmt.Fprintln(stderr, serveUsage)
			return 2
		}
	}
	// Ending a session means signalling another user's sshd process.
	if geteuid() != 0 {
		fmt.Fprintln(stderr, "labgrid-bouncer: serve must run as root to end sessions")
		return 1
	}
	// A closed terminal must not stop the daemon.
	signal.Ignore(syscall.SIGHUP)
	log := slog.New(slog.NewTextHandler(stderr, nil))
	err := configFileSafe(cfgPath)
	if err != nil {
		err = fmt.Errorf("configuration file %s %s: %w", cfgPath, fileWhy(err), err)
	}
	var cfg config.Config
	if err == nil {
		cfg, err = config.Load(cfgPath)
	}
	if err == nil && cfg.Host == "" {
		if h, herr := hostname(); herr != nil || h == "" {
			err = fmt.Errorf("host is not set and the machine name could not be determined")
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "labgrid-bouncer: %v\n", err)
		return exitConfig
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if err := serve(ctx, cfg, log); err != nil {
		fmt.Fprintf(stderr, "labgrid-bouncer: %v\n", err)
		return 1
	}
	return 0
}

// hostname and lookupCNAME are replaced in tests.
var (
	hostname    = os.Hostname
	lookupCNAME = net.DefaultResolver.LookupCNAME
)

// hostLookup bounds one DNS lookup of the host's full name and spaces
// the retries; after hostLookupFor the hostname is used, as when DNS
// says no.
var (
	hostLookup    = 10 * time.Second
	hostLookupFor = time.Minute
)

// fullName is the machine's fully qualified name: the hostname when it
// has a dot, else the name DNS gives it, else the hostname. ok is false
// while DNS neither answers nor says no (a timeout or a temporary
// failure); name is then the hostname.
func fullName(ctx context.Context) (name string, ok bool) {
	h, err := hostname()
	if err != nil || h == "" {
		return "", false
	}
	if strings.Contains(h, ".") {
		return h, true
	}
	cn, err := lookupCNAME(ctx, h)
	if err == nil {
		if cn = strings.TrimSuffix(cn, "."); cn != "" {
			return cn, true
		}
		return h, true
	}
	var de *net.DNSError
	if ctx.Err() != nil || (errors.As(err, &de) && (de.IsTimeout || de.IsTemporary)) {
		return h, false
	}
	return h, true
}

// resolveHost asks for the full name until DNS answers or says no,
// for at most hostLookupFor; "" when ctx ends first.
func resolveHost(ctx context.Context, log *slog.Logger) string {
	give := time.Now().Add(hostLookupFor)
	for {
		c, cancel := context.WithTimeout(ctx, hostLookup)
		name, ok := fullName(c)
		cancel()
		switch {
		case ctx.Err() != nil:
			return ""
		case ok:
			return name
		case name != "" && !time.Now().Before(give):
			log.Warn("serve: DNS gave no answer for the host's full name; using the hostname", "host", name)
			return name
		}
		log.Warn("serve: the host's full name is not known yet; logins the daemon decides are refused until it is (observe mode: the previous rule)")
		select {
		case <-ctx.Done():
			return ""
		case <-time.After(hostLookup):
		}
	}
}

// serve runs the follower, the socket server and the reaper until ctx
// ends (nil) or one of them fails (that error). It never ends recorded
// sessions on the way out. With cfg.Host unset it listens first and
// resolves the name meanwhile: DNS can take long, and a check that
// finds no socket cannot even be recorded.
func serve(ctx context.Context, cfg config.Config, log *slog.Logger) error {
	gid := -1
	if cfg.SocketGroup != "" {
		g, err := user.LookupGroup(cfg.SocketGroup)
		if err != nil {
			return fmt.Errorf("socket_group: %w", err)
		}
		if gid, err = strconv.Atoi(g.Gid); err != nil {
			return fmt.Errorf("socket_group %q: bad gid %q", cfg.SocketGroup, g.Gid)
		}
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return fmt.Errorf("state dir: %w", err)
	}
	table := sessions.Open(filepath.Join(cfg.StateDir, "sessions.json"), log)

	l, err := listen(cfg.Socket, gid, log)
	if err != nil {
		return err
	}
	// Daemon.Serve closes l, which unlinks the socket; this covers an
	// early return before Serve starts.
	defer os.Remove(cfg.Socket)

	store := picture.NewStore()
	host := cfg.Host
	d := &daemon.Daemon{
		Cfg: cfg, Store: store, Table: table,
		Procs: sessions.OSProcs("/proc"), Log: log, Now: time.Now,
		SocketGID: gid, CallerUID: callerUID,
		Journal: observe.Open(filepath.Join(cfg.StateDir, observe.FileName),
			journalMax, log),
		Scopes:        sessionScopes(cfg, log),
		ExportersFile: filepath.Join(cfg.StateDir, daemon.ExportersFileName),
		Version:       version,
		Started:       time.Now(),
	}
	if host != "" {
		d.LoadExporters()
	}
	log.Info("serve: start", "host", cfg.Host, "coordinator", cfg.Coordinator,
		"socket", cfg.Socket, "sessions", len(table.List()))
	if cfg.SocketGroup == "" {
		log.Warn("serve: socket_group is not set: only root can open the socket, "+
			"so the unprivileged check refuses every login that is not exempt",
			"socket", cfg.Socket)
	}

	inner, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan error, 3)
	go func() { results <- d.Serve(inner, l) }()
	go func() {
		if host == "" {
			if host = resolveHost(inner, log); host == "" {
				results <- inner.Err()
				return
			}
			d.SetHost(host)
			d.LoadExporters()
			log.Info("serve: host name known", "host", host)
		}
		results <- newFollower(cfg, host, store, log).Run(inner)
	}()
	go func() { results <- d.Run(inner) }()
	metricsDone := writeMetrics(inner, d, cfg.MetricsFile, log)

	var first error
	for i := 0; i < 3; i++ {
		err := <-results
		if err != nil && first == nil && !(errors.Is(err, context.Canceled) && inner.Err() != nil) {
			first = err
		}
		cancel()
	}
	// The session table first: it decides which sessions a restarted
	// daemon ends; the metrics file only reports.
	if !d.FlushState(stateFlush) {
		log.Warn("serve: state files not written before stopping", "dir", cfg.StateDir)
	}
	select {
	case <-metricsDone:
	case <-time.After(stateFlush):
		log.Warn("serve: metrics file write still running at stop", "path", cfg.MetricsFile)
	}
	if ctx.Err() != nil && first == nil {
		log.Info("serve: stop")
		return nil
	}
	if first == nil {
		first = errors.New("a component stopped unexpectedly")
	}
	log.Error("serve: stop", "err", first)
	return first
}

// writeMetrics starts writing the metrics file when path is set; the
// channel closes once the writer has stopped. A stalled disk must not
// hold up the stop, so the caller waits for it a bounded time only.
func writeMetrics(ctx context.Context, d *daemon.Daemon, path string, log *slog.Logger) <-chan struct{} {
	done := make(chan struct{})
	if path == "" {
		close(done)
		return done
	}
	log.Info("serve: writing metrics", "path", path)
	go func() {
		defer close(done)
		d.WriteMetrics(ctx, path)
	}()
	return done
}

// lookLoginctl is replaced in tests.
var lookLoginctl = func() (string, error) { return exec.LookPath("loginctl") }

// sessionScopes returns the session scopes the reaper ends, or nil
// when that is switched off or the host has no loginctl.
func sessionScopes(cfg config.Config, log *slog.Logger) sessions.Scopes {
	if !cfg.EndSessionScope {
		log.Info("serve: session scopes are not ended (end_session_scope = false)")
		return nil
	}
	bin, err := lookLoginctl()
	if err != nil {
		log.Warn("serve: loginctl not found, session scopes are not ended", "err", err)
		return nil
	}
	log.Info("serve: session scopes are ended", "loginctl", bin)
	run := func(ctx context.Context, _ string, arg ...string) ([]byte, error) {
		return exec.CommandContext(ctx, bin, arg...).CombinedOutput()
	}
	return sessions.OSScopes("/proc", "/sys/fs/cgroup", run)
}

// listen creates the socket at path, refusing to run beside a live
// instance and replacing only a stale socket. A non-negative gid
// hands the socket to that group, which must be able to enter the
// socket's directory.
func listen(path string, gid int, log *slog.Logger) (net.Listener, error) {
	dir := filepath.Dir(path)
	if err := prepareDir(dir, gid); err != nil {
		return nil, err
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", path)
		}
		c, err := net.DialTimeout("unix", path, time.Second)
		if err == nil {
			_ = c.Close()
			return nil, fmt.Errorf("another instance is already running on %s", path)
		}
		if !errors.Is(err, syscall.ECONNREFUSED) {
			return nil, fmt.Errorf("cannot tell whether %s is stale: %w", path, err)
		}
		if err := os.Remove(path); err != nil {
			return nil, fmt.Errorf("remove stale socket: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	// The socket is born 0600 so it is never reachable by anyone else
	// before the chown and chmod below.
	old := syscall.Umask(0o177)
	var l net.Listener
	var prev error
	err := hostSockLabeler().create(log, func() error {
		// A labelled attempt refused after bind(2) leaves the path
		// bound; one refused at bind(2) found it someone else's.
		if prev != nil && !errors.Is(prev, syscall.EADDRINUSE) {
			_ = os.Remove(path)
		}
		l, prev = netListen("unix", path)
		return prev
	})
	syscall.Umask(old)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (net.Listener, error) {
		_ = l.Close()
		return nil, err
	}
	if gid >= 0 {
		if err := os.Chown(path, os.Getuid(), gid); err != nil {
			return fail(fmt.Errorf("chown %s: %w", path, err))
		}
	}
	if err := os.Chmod(path, 0o660); err != nil {
		return fail(err)
	}
	return l, nil
}

// prepareDir creates a missing socket directory (0750, owned by the
// daemon and the socket group). An existing directory is never changed:
// it must belong to the daemon, be writable by no one else, and let the
// socket group in.
func prepareDir(dir string, gid int) error {
	fi, err := os.Stat(dir)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return fmt.Errorf("socket dir: %w", err)
		}
		if err := os.Chmod(dir, 0o750); err != nil {
			return fmt.Errorf("socket dir: %w", err)
		}
		if gid >= 0 {
			if err := os.Chown(dir, os.Getuid(), gid); err != nil {
				return fmt.Errorf("chown %s: %w", dir, err)
			}
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("socket dir: %w", err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || !fi.IsDir() {
		return fmt.Errorf("socket dir %s is not a directory", dir)
	}
	if int(st.Uid) != os.Getuid() {
		return fmt.Errorf("socket dir %s is owned by uid %d, not the daemon", dir, st.Uid)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("socket dir %s is group- or world-writable (%v)", dir, fi.Mode().Perm())
	}
	if gid >= 0 {
		m := fi.Mode().Perm()
		enters := m&0o001 != 0
		if int(st.Gid) == gid {
			enters = m&0o010 != 0
		}
		if !enters {
			return fmt.Errorf("socket_group cannot enter %s (gid %d, mode %v): fix the directory", dir, st.Gid, m)
		}
	}
	return nil
}

// newFollower is the coordinator follower of the daemon on host. Its
// redial delay is bounded by coordinator_grace, so that a coordinator
// back within the grace is seen before the grace ends.
func newFollower(cfg config.Config, host string, store *picture.Store, log *slog.Logger) *follow.Follower {
	return &follow.Follower{
		Addr: cfg.Coordinator, Name: "bouncer/" + host, Store: store, Log: log,
		Grace: cfg.CoordinatorGrace.Duration,
	}
}
