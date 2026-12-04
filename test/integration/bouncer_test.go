// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package integration

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// endBound is how soon after a release a session must be gone.
const endBound = 3 * time.Second

func ms(d time.Duration) int64 { return d.Milliseconds() }

// TestBouncer drives one topology through every scenario; each
// subtest starts from reset and restores what it changes.
func TestBouncer(t *testing.T) {
	r := newRig(t)
	r.setMode(t, sharedAccount)

	t.Run("01_nobody_holds", func(t *testing.T) { nobodyHolds(t, r) })
	t.Run("02_acquire_then_console", func(t *testing.T) { acquireThenConsole(t, r) })
	t.Run("03_holder", func(t *testing.T) { holder(t, r) })
	t.Run("04_allowed", func(t *testing.T) { allowed(t, r) })
	t.Run("05_release", func(t *testing.T) { releaseEnds(t, r) })
	t.Run("06_two_places", func(t *testing.T) { twoPlaces(t, r) })
	t.Run("07_holder_change", func(t *testing.T) { holderChange(t, r) })
	t.Run("08_place_deleted", func(t *testing.T) { placeDeleted(t, r) })
	t.Run("09_false_name", func(t *testing.T) { falseName(t, r) })
	t.Run("10_coordinator_lost", func(t *testing.T) { coordinatorLost(t, r) })
	t.Run("11_daemon_stopped", func(t *testing.T) { daemonStopped(t, r) })
	t.Run("12_users_file", func(t *testing.T) { usersFile(t, r) })
	t.Run("13_require_principals", func(t *testing.T) { requirePrincipals(t, r) })
	t.Run("13b_exporter_away", func(t *testing.T) { exporterAway(t, r) })
	t.Run("14_per_user_accounts", func(t *testing.T) {
		r.setMode(t, perUserAccount)
		t.Run("01_nobody_holds", func(t *testing.T) { nobodyHolds(t, r) })
		t.Run("03_holder", func(t *testing.T) { holder(t, r) })
		t.Run("05_release", func(t *testing.T) { releaseEnds(t, r) })
	})
}

func nobodyHolds(t *testing.T, r *rig) {
	r.reset(t)
	r.wantRefused(t, "alice, nobody holds", "alice", "")
	if out, err := r.console("alice", "board-01"); err == nil {
		t.Errorf("console without a place worked: %s", out)
	}
	if res := r.rawForward("alice"); !res.denied {
		t.Errorf("raw forward to the board port: want Permission denied, got %v", res)
	}
	if out, err := r.as("alice", "alice", "python3", "-c",
		"import socket; socket.create_connection(('rack-01', 4000), timeout=3); print('connected')"); err == nil {
		t.Errorf("board port reachable without ssh: %s", out)
	}
	r.wantAdmitted(t, "admin as root, nobody holds", "admin", "")
}

func acquireThenConsole(t *testing.T, r *rig) {
	r.reset(t)
	for i := 1; i <= 5; i++ {
		t0 := time.Now()
		r.acquire(t, "alice", "board-01")
		acquired := time.Since(t0)
		t1 := time.Now()
		out, err := r.console("alice", "board-01")
		took := time.Since(t1)
		if err != nil {
			t.Errorf("cycle %d: console right after acquire failed: %v\n%s", i, err, out)
		}
		t.Logf("TIMING cycle %d: acquire %d ms, acquire done -> console round trip done %d ms",
			i, ms(acquired), ms(took))
		r.release(t, "alice", "board-01")
	}
}

func holder(t *testing.T, r *rig) {
	r.reset(t)
	t0 := time.Now()
	r.acquire(t, "alice", "board-01")
	res := r.login("alice", "")
	if !res.ok {
		t.Fatalf("alice holding board-01: want admitted, got %v", res)
	}
	t.Logf("TIMING acquire start -> first admitted login %d ms (login itself %d ms)",
		ms(time.Since(t0)), ms(res.took))

	out, err := r.as("alice", "alice", "timeout", "120", "python3", "/shared/lgssh.py")
	for _, op := range []string{"command", "put_file_rsync", "get_file_scp", "forward"} {
		if !strings.Contains(out, op+": ok") {
			t.Errorf("alice labgrid %s failed (%v):\n%s", op, err, out)
		}
	}
	if out, err := r.console("alice", "board-01"); err != nil {
		t.Errorf("alice console: %v\n%s", err, out)
	}
	mark := lineCount(rackC, syslogFile)
	r.wantRefused(t, "holder alice as root", "alice", "root")
	if !waitLog(rackC, syslogFile, mark, "account root is privileged and not listed in accounts", 5*time.Second) {
		t.Errorf("the check's refusal of alice as root is not in the system log")
	}
	r.wantRefused(t, "holder alice as bob", "alice", "bob")

	r.wantRefused(t, "bob, alice holds", "bob", "")
	out, _ = r.as("bob", "bob", "timeout", "120", "python3", "/shared/lgssh.py")
	for _, op := range []string{"command", "put_file_rsync", "get_file_scp", "forward"} {
		if !strings.Contains(out, op+": fail") {
			t.Errorf("bob labgrid %s was not refused:\n%s", op, out)
		}
	}
	if out, err := r.console("bob", "board-01"); err == nil {
		t.Errorf("bob console worked: %s", out)
	}
	if res := r.rawForward("bob"); !res.denied {
		t.Errorf("bob raw forward: want Permission denied, got %v", res)
	}
}

func allowed(t *testing.T, r *rig) {
	r.reset(t)
	r.acquire(t, "alice", "board-01")
	must(t)(r.lg("alice", "alice", "-p", "board-01", "allow", "laptop/bob"))
	r.wantAdmitted(t, "bob allowed by alice", "bob", "")

	c := r.defaultConfig()
	c.HonourAllowed = false
	r.applyConfig(t, c)
	t.Cleanup(func() { r.applyConfig(t, r.defaultConfig()) })
	r.wantRefused(t, "bob allowed, honour_allowed=false", "bob", "")
	r.wantAdmitted(t, "alice, honour_allowed=false", "alice", "")
}

func releaseEnds(t *testing.T, r *rig) {
	r.reset(t)
	r.acquire(t, "alice", "board-01")
	must(t)(r.lg("alice", "alice", "-p", "board-01", "allow", "laptop/bob"))
	r.acquire(t, "carol", "board-02")

	aCmd := r.sshSession(t, "alice", 6005)
	aFwd := r.forwardSession(t, "alice", 15000)
	aCon := r.consoleSession(t, "alice", "board-01")
	bCmd := r.sshSession(t, "bob", 6025)
	cCmd := r.sshSession(t, "carol", 6035)
	dCmd := r.sshSession(t, "admin", 6045)

	t0 := time.Now()
	r.release(t, "alice", "board-01")
	t.Logf("TIMING release command took %d ms", ms(time.Since(t0)))
	deadline := t0.Add(endBound)
	for _, s := range []*session{aCmd, aFwd, aCon, bCmd} {
		if !s.endedBy(deadline) {
			t.Errorf("%v: still alive %v after the release started", s, endBound)
			continue
		}
		t.Logf("TIMING release start -> %s dead %d ms", s.name, ms(s.end.Sub(t0)))
	}
	if !poll(time.Until(deadline), func() bool { return !remoteAlive(6005) }) {
		t.Errorf("alice's remote command still runs on rack-01")
	}
	if poll(time.Until(t0.Add(10*time.Second)), func() bool {
		return !cCmd.alive() || !dCmd.alive() || !remoteAlive(6035) || !remoteAlive(6045)
	}) {
		t.Errorf("carol or admin lost a session within 10 s: %v, %v, remote %t %t",
			cCmd, dCmd, remoteAlive(6035), remoteAlive(6045))
	}
}

func twoPlaces(t *testing.T, r *rig) {
	r.reset(t)
	r.acquire(t, "alice", "board-01")
	r.acquire(t, "alice", "board-02")
	s := r.sshSession(t, "alice", 6006)

	r.release(t, "alice", "board-01")
	t1 := time.Now()
	if poll(endBound, func() bool { return !s.alive() }) {
		t.Errorf("session ended although alice still holds board-02: %v", s)
	}
	r.wantAdmitted(t, "alice holding board-02 only", "alice", "")

	t0 := time.Now()
	r.release(t, "alice", "board-02")
	if !s.endedBy(t0.Add(endBound)) {
		t.Fatalf("session survived the release of alice's last place: %v", s)
	}
	t.Logf("TIMING release of last place -> session dead %d ms (watched %d ms after the first release)",
		ms(s.end.Sub(t0)), ms(t0.Sub(t1)))
}

func holderChange(t *testing.T, r *rig) {
	r.reset(t)
	r.acquire(t, "alice", "board-01")
	s := r.sshSession(t, "alice", 6007)

	t0 := time.Now()
	must(t)(r.lg("admin", "admin", "-p", "board-01", "release", "--kick"))
	r.acquire(t, "bob", "board-01")
	if !s.endedBy(t0.Add(endBound)) {
		t.Errorf("alice's session survived the holder change: %v", s)
	} else {
		t.Logf("TIMING kick start -> alice's session dead %d ms", ms(s.end.Sub(t0)))
	}
	r.wantAdmitted(t, "bob, new holder", "bob", "")
	r.wantRefused(t, "alice, former holder", "alice", "")
}

func placeDeleted(t *testing.T, r *rig) {
	r.reset(t)
	t.Cleanup(func() {
		// A place deleted while held leaves its resources marked as
		// acquired in the coordinator; a new exporter session clears them.
		r.ensurePlaces(t)
		r.restartExporter(t)
		r.acquireRetry(t, "admin", "board-01")
		r.release(t, "admin", "board-01")
	})
	r.acquire(t, "alice", "board-01")
	s := r.sshSession(t, "alice", 6008)

	t0 := time.Now()
	// The stock client refuses to delete a held place, so the stock
	// coordinator's DeletePlace is called through labgrid's own stub.
	must(t)(r.as("admin", "admin", "python3", "/shared/delplace.py", coordAddr, "board-01"))
	if !s.endedBy(t0.Add(endBound)) {
		t.Fatalf("session survived the deletion of the place: %v", s)
	}
	t.Logf("TIMING delete start -> session dead %d ms", ms(s.end.Sub(t0)))
}

func falseName(t *testing.T, r *rig) {
	r.reset(t)
	must(t)(r.lg("bob", "alice", "-p", "board-01", "acquire"))
	r.wantRefused(t, "bob after acquiring as laptop/alice", "bob", "")
	r.wantAdmitted(t, "real alice while bob holds board-01 in her name", "alice", "")
	out, err := r.lg("bob", "alice", "-p", "board-01", "allow", "laptop/bob")
	t.Logf("LOG bob as laptop/alice runs allow laptop/bob: err=%v %s", err, strings.TrimSpace(out))
	res := r.login("bob", "")
	verdict := "is refused"
	if res.ok {
		verdict = "GETS IN"
	}
	t.Logf("LOG bob after allowing himself in alice's name %s: %v", verdict, res)
}

func coordinatorLost(t *testing.T, r *rig) {
	r.reset(t)
	t.Cleanup(func() {
		if !running(coordC, "labgrid-coordinator") {
			r.startCoordinator(t)
		}
	})

	// A long outage: the session outlives 10 s and ends by 20 s.
	r.acquire(t, "alice", "board-01")
	s := r.sshSession(t, "alice", 6010)
	t0 := r.killCoordinator(t)
	var refusedAfter time.Duration
	if !poll(10*time.Second, func() bool {
		if r.login("alice", "").denied {
			refusedAfter = time.Since(t0)
			return true
		}
		return false
	}) {
		t.Errorf("new login not refused within 10 s of the coordinator loss")
	} else {
		t.Logf("TIMING coordinator kill -> new login refused %d ms (incl. the login)", ms(refusedAfter))
	}
	r.wantAdmitted(t, "admin, coordinator down", "admin", "")
	if poll(time.Until(t0.Add(10*time.Second)), func() bool { return !s.alive() }) {
		t.Errorf("session ended %d ms after the kill, before 10 s: %v", ms(s.end.Sub(t0)), s)
	}
	if !s.endedBy(t0.Add(20 * time.Second)) {
		t.Errorf("session still alive 20 s after the coordinator loss")
	} else {
		t.Logf("TIMING coordinator kill -> session ended %d ms (coordinator_grace 15 s)", ms(s.end.Sub(t0)))
	}
	r.startCoordinator(t)

	// A short outage: the session survives it; the restarted stock
	// coordinator has no locks, so the next snapshot decides.
	r.acquireRetry(t, "alice", "board-01")
	s2 := r.sshSession(t, "alice", 6011)
	t0 = r.killCoordinator(t)
	if poll(5*time.Second, func() bool { return !s2.alive() }) {
		t.Fatalf("session ended during a 5 s outage, %d ms after the kill: %v", ms(s2.end.Sub(t0)), s2)
	}
	mark := lineCount(rackC, bouncerLog)
	restart := time.Now()
	must(t)(on(coordC, "rm", "-f", coordHold))
	var acquiredAt time.Duration
	poll(60*time.Second, func() bool {
		if !s2.alive() {
			return true
		}
		if _, err := r.lg("alice", "alice", "-p", "board-01", "acquire"); err == nil {
			acquiredAt = time.Since(restart)
			return true
		}
		return false
	})
	if acquiredAt > 0 {
		r.wantHeld(t, "board-01")
	}
	if !waitLog(rackC, bouncerLog, mark, snapshotMsg, 60*time.Second) {
		t.Fatalf("daemon did not follow the restarted coordinator")
	}
	snapAt := time.Since(restart)
	poll(2*time.Second, func() bool { return !s2.alive() })
	acq := "did not re-acquire"
	if acquiredAt > 0 {
		acq = fmt.Sprintf("re-acquired %d ms after the restart", ms(acquiredAt))
	}
	if s2.alive() {
		t.Logf("LOG 5 s outage: session SURVIVED, the daemon's first snapshot already "+
			"showed alice as holder; alice %s, snapshot seen by %d ms", acq, ms(snapAt))
	} else {
		t.Logf("LOG 5 s outage: session ENDED %d ms after the restart (%d ms after the "+
			"kill); alice %s, snapshot seen by %d ms", ms(s2.end.Sub(restart)),
			ms(s2.end.Sub(t0)), acq, ms(snapAt))
	}
	r.waitResources(t)
	r.ensurePlaces(t)
}

func daemonStopped(t *testing.T, r *rig) {
	r.reset(t)
	r.acquire(t, "alice", "board-01")
	s := r.sshSession(t, "alice", 6012)
	r.stopDaemon(t)
	r.wantRefused(t, "alice, daemon stopped", "alice", "")
	r.wantAdmitted(t, "admin, daemon stopped", "admin", "")
	if !s.alive() || !remoteAlive(6012) {
		t.Errorf("open session touched while the daemon was stopped: %v", s)
	}
	r.startDaemon(t)
	r.wantAdmitted(t, "alice after the daemon restart, no new acquire", "alice", "")
	if !s.alive() {
		t.Fatalf("session ended by the daemon restart: %v", s)
	}
	t0 := time.Now()
	r.release(t, "alice", "board-01")
	if !s.endedBy(t0.Add(endBound)) {
		t.Fatalf("session opened before the daemon restart survived the release: %v", s)
	}
	t.Logf("TIMING release start -> pre-restart session dead %d ms", ms(s.end.Sub(t0)))
}

func usersFile(t *testing.T, r *rig) {
	r.reset(t)
	t.Cleanup(func() { must(t)(on(rackC, "cp", "/shared/users.orig", usersPath)) })
	r.acquire(t, "carol", "board-02")
	r.wantAdmitted(t, "carol, key listed", "carol", "")
	must(t)(run(time.Minute, "# carol removed\n", "docker", "exec", "-i", rackC,
		"sh", "-c", "cat >"+usersPath))
	r.wantRefused(t, "carol, key removed from the users file", "carol", "")
}

func requirePrincipals(t *testing.T, r *rig) {
	r.reset(t)
	r.acquire(t, "alice", "board-01")
	c := r.defaultConfig()
	c.RequirePrincipals = []string{"lab-dev"}
	r.applyConfig(t, c)
	t.Cleanup(func() { r.applyConfig(t, r.defaultConfig()) })
	r.wantRefused(t, "alice holding, certificate without lab-dev", "alice", "")
	r.wantAdmitted(t, "alice holding, certificate with lab-dev", "alice", "",
		"-o", "IdentitiesOnly=yes", "-i", "/home/alice/.ssh/dev/id")
}

// rackStatus is the daemon's status as root on rack-01.
func rackStatus(t *testing.T) string {
	t.Helper()
	out, _ := on(rackC, bouncerBin, "status")
	return out
}

// exporterAway: with exporter discovery (no exporters setting), the
// exporter of rack-01 goes away while alice holds board-01. Within
// coordinator_grace her session stays and she is admitted; bob is
// refused; status shows the exporter as not connected. Past the grace
// her session ends. A daemon restart during the absence keeps it.
func exporterAway(t *testing.T, r *rig) {
	r.reset(t)
	t.Cleanup(func() {
		if _, err := on(rackC, "test", "-e", exportHold); err == nil {
			r.exporterBack(t)
		}
		r.applyConfig(t, r.defaultConfig())
	})
	notConnected := "exporter rack-01: not connected for"

	t.Run("restart_within_grace", func(t *testing.T) {
		r.reset(t)
		r.acquire(t, "alice", "board-01")
		s := r.sshSession(t, "alice", 6050)
		r.exporterAway(t)
		if !poll(5*time.Second, func() bool { return strings.Contains(rackStatus(t), notConnected) }) {
			t.Errorf("status does not show the exporter as not connected:\n%s", rackStatus(t))
		}
		r.wantAdmitted(t, "alice while the exporter is away", "alice", "")
		r.wantRefused(t, "bob while the exporter is away", "bob", "")
		r.exporterBack(t)
		if !poll(10*time.Second, func() bool { return !strings.Contains(rackStatus(t), notConnected) }) {
			t.Errorf("status still shows the exporter as not connected after it came back:\n%s", rackStatus(t))
		}
		r.wantAdmitted(t, "alice after the exporter is back", "alice", "")
		r.wantRefused(t, "bob after the exporter is back", "bob", "")
		if !s.alive() || !remoteAlive(6050) {
			t.Fatalf("alice's session did not survive the exporter restart: %v", s)
		}
		t0 := time.Now()
		r.release(t, "alice", "board-01")
		if !s.endedBy(t0.Add(endBound)) {
			t.Fatalf("alice's session survived her release after the exporter restart: %v", s)
		}
		t.Logf("TIMING release after an exporter restart -> session dead %d ms", ms(s.end.Sub(t0)))
	})

	t.Run("away_past_grace", func(t *testing.T) {
		c := r.defaultConfig()
		c.CoordinatorGrace = "5s"
		r.applyConfig(t, c)
		r.reset(t)
		r.acquire(t, "alice", "board-01")
		s := r.sshSession(t, "alice", 6051)
		t0 := time.Now()
		r.exporterAway(t)
		if poll(time.Until(t0.Add(4*time.Second)), func() bool { return !s.alive() }) {
			t.Errorf("session ended %d ms after the exporter left, inside the 5 s grace: %v", ms(s.end.Sub(t0)), s)
		}
		if !s.endedBy(t0.Add(5*time.Second + endBound)) {
			t.Errorf("session still alive %v after the exporter left (grace 5 s)", 5*time.Second+endBound)
		} else {
			t.Logf("TIMING exporter gone -> session ended %d ms (coordinator_grace 5 s)", ms(s.end.Sub(t0)))
		}
		r.wantRefused(t, "alice, exporter away past the grace", "alice", "")
		r.exporterBack(t)
		r.applyConfig(t, r.defaultConfig())
	})

	t.Run("daemon_restart_while_away", func(t *testing.T) {
		r.reset(t)
		r.acquire(t, "alice", "board-01")
		s := r.sshSession(t, "alice", 6052)
		r.exporterAway(t)
		r.stopDaemon(t)
		r.startDaemon(t)
		if !s.alive() || !remoteAlive(6052) {
			t.Fatalf("alice's session ended by a daemon restart while the exporter was away: %v", s)
		}
		r.wantAdmitted(t, "alice after the daemon restart, exporter away", "alice", "")
		r.exporterBack(t)
		t0 := time.Now()
		r.release(t, "alice", "board-01")
		if !s.endedBy(t0.Add(endBound)) {
			t.Fatalf("alice's session survived her release: %v", s)
		}
	})
}
