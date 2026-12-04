// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Linutronix/labgrid-bouncer/internal/daemon"
	"github.com/Linutronix/labgrid-bouncer/internal/observe"
)

// reportCfg writes a configuration whose state directory is dir.
func reportCfg(t *testing.T, dir string) string {
	t.Helper()
	return writeCfg(t, "coordinator = \"127.0.0.1:1\"\nstate_dir = \""+dir+"\"\n")
}

func journal(t *testing.T, dir string, es ...observe.Entry) {
	t.Helper()
	j := observe.Open(filepath.Join(dir, observe.FileName), 1<<20, nil)
	for _, e := range es {
		j.Append(e)
	}
}

// withStatus answers report's status request; the default reaches no
// daemon.
func withStatus(t *testing.T, st daemon.Status, err error) {
	t.Helper()
	old := reportStatus
	reportStatus = func(string) (daemon.Status, error) { return st, err }
	t.Cleanup(func() { reportStatus = old })
}

func reportRun(args ...string) (string, string, int) {
	var out, errb bytes.Buffer
	code := run(append([]string{"report"}, args...), &out, &errb)
	return out.String(), errb.String(), code
}

func withNow(t *testing.T, at time.Time) {
	t.Helper()
	old := now
	now = func() time.Time { return at }
	t.Cleanup(func() { now = old })
}

func TestReportText(t *testing.T) {
	at := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	withNow(t, at)
	withStatus(t, daemon.Status{}, errors.New("no daemon"))
	dir := t.TempDir()
	const none = "holds no place on rack-01"
	mk := func(m int, ev, would, person, keyID, reason string) observe.Entry {
		return observe.Entry{Time: at.Add(time.Duration(-m) * time.Minute),
			Event: ev, Would: would, Login: "labgrid",
			Names:  []string{"lab-users", keyID[:strings.IndexByte(keyID, '@')]},
			Person: person, KeyID: keyID, Fingerprint: "SHA256:" + keyID, Reason: reason}
	}
	journal(t, dir,
		mk(25*60, "login", "deny", "", "bob@laptop", "old, outside the period"),
		mk(60, "login", "admit", "alice", "alice@laptop", "holds board-01"),
		mk(50, "login", "deny", "", "bob@laptop", none),
		mk(45, "login", "admit", "bob", "bob@laptop", "holds board-02"),
		mk(40, "login", "deny", "", "carol@desk", none),
		mk(30, "end", "end", "alice", "alice@laptop", "place released"),
	)
	out, errb, code := reportRun("--config", reportCfg(t, dir))
	if code != 0 || errb != "" {
		t.Fatalf("code %d, stderr %q", code, errb)
	}
	want := `covers 2026-11-17T11:00:00Z to 2026-11-17T11:30:00Z (asked for the last 24h, now 2026-11-17T12:00:00Z)
login attempts: 4
would be admitted: 2
would be refused: 2
would be ended: 1

login attempts by user:
    user        admitted  refused  last refused
    alice              1        0
  * bob                1        1  2026-11-17T11:10:00Z
  * carol@desk         0        1  2026-11-17T11:20:00Z

refused attempts of users also admitted:
  * bob  1 followed by an admitted attempt within 10m, 0 not

refused, by user and reason:
  * bob         1  holds no place on rack-01
  * carol@desk  1  holds no place on rack-01

ended, by user and reason:
    alice  1  place released

notes:
  counts are login attempts, not people.
  a user is the principal that matched a place holder or an allowed
  entry. a * in the column before the user marks a user named, for
  some of the line's attempts, by something else: the principal the
  same certificate matched most often elsewhere in the journal (ties:
  the first in the certificate, so the name does not change with the
  order of logins), else the certificate's key id, its first
  principal or the account. a refusal matches nothing, so its line
  always carries the mark.
  only certificate logins are seen, not logins by authorized_keys,
  passwords or Match blocks. certificates the previous rule accepts
  are counted as admitted, including a few sshd refuses afterwards
  for another reason (validity, from= option, no signature).
  switching to enforce ends nobody at once: it applies to new logins
  and to recorded sessions when their place is released.
  a user with refused attempts only would lose access in enforce
  mode. for a user with both, the journal shows how many refusals
  the same user followed with an admitted attempt at most 10 minutes
  later, not why; a refusal younger than that is too recent to tell.
  logins while the daemon was down are missing; the check logs
  "check: observation lost" for each. logins the running daemon
  could not write to the journal are missing too: status shows how
  many since it started ("observations: N lost").
`
	if out != want {
		t.Errorf("got:\n%s\nwant:\n%s", out, want)
	}
}

// Entries written before the matched principal was kept are named by
// their first principal, marked.
func TestReportOldEntriesMarked(t *testing.T) {
	at := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	withNow(t, at)
	dir := t.TempDir()
	journal(t, dir, observe.Entry{Time: at.Add(-time.Hour), Event: "login",
		Would: "deny", Login: "labgrid", Names: []string{"bob"}, Reason: "r"})
	out, _, _ := reportRun("--config", reportCfg(t, dir))
	if !strings.Contains(out, "\n  * bob  1  r\n") {
		t.Errorf("got:\n%s", out)
	}
}

func TestReportAbsentJournal(t *testing.T) {
	dir := t.TempDir()
	out, errb, code := reportRun("--config", reportCfg(t, dir))
	want := "no observation journal at " +
		filepath.Join(dir, observe.FileName) +
		": observe mode has not recorded anything on this host\n"
	if code != 0 || errb != "" || out != want {
		t.Errorf("code %d out %q err %q", code, out, errb)
	}
}

func TestReportEmptyPeriod(t *testing.T) {
	at := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	withNow(t, at)
	dir := t.TempDir()
	journal(t, dir, observe.Entry{Time: at.Add(-48 * time.Hour),
		Event: "login", Would: "admit", Login: "labgrid",
		Names: []string{"alice"}})
	out, errb, code := reportRun("--since", "1d12h", "--config", reportCfg(t, dir))
	want := "no observations in the last 1d12h (journal " +
		filepath.Join(dir, observe.FileName) + ")\n"
	if code != 0 || errb != "" || out != want {
		t.Errorf("code %d out %q err %q", code, out, errb)
	}
}

func TestReportSinceDays(t *testing.T) {
	at := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	withNow(t, at)
	dir := t.TempDir()
	journal(t, dir, observe.Entry{Time: at.Add(-30 * time.Hour),
		Event: "login", Would: "admit", Login: "labgrid",
		Names: []string{"alice"}})
	for since, n := range map[string]string{"1d": "no observations", "2d": "covers", "1d12h": "covers", "36h": "covers"} {
		out, _, code := reportRun("--since", since, "--config", reportCfg(t, dir))
		if code != 0 || !strings.HasPrefix(out, n) {
			t.Errorf("--since %s: code %d out %q", since, code, out)
		}
	}
}

func TestReportFlagErrors(t *testing.T) {
	cfg := reportCfg(t, t.TempDir())
	for name, args := range map[string][]string{
		"bad":                {"--since", "soon"},
		"bad day":            {"--since", "xd"},
		"zero":               {"--since", "0"},
		"zero days":          {"--since", "0d"},
		"negative":           {"--since", "-1h"},
		"negative days":      {"--since", "-1d"},
		"missing value":      {"--since"},
		"missing value eq":   {"--since="},
		"unknown flag":       {"--verbose"},
		"positional":         {"extra"},
		"config no value":    {"--config"},
		"config after since": {"--since", "1h", "--config"},
	} {
		out, errb, code := reportRun(args...)
		if code != 2 || out != "" || errb == "" {
			t.Errorf("%s: code %d out %q err %q", name, code, out, errb)
		}
	}
	_, errb, _ := reportRun("--since", "soon", "--config", cfg)
	want := `invalid --since "soon": use a duration such as 90m, 24h or 7d` + "\n"
	if errb != want {
		t.Errorf("err %q, want %q", errb, want)
	}
	_, errb, _ = reportRun("--since")
	if errb != `invalid --since "": use a duration such as 90m, 24h or 7d`+"\n" {
		t.Errorf("missing value err %q", errb)
	}
}

func TestReportJournalStarts(t *testing.T) {
	at := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	withNow(t, at)
	line := func(ago time.Duration) string {
		return `{"time":"` + at.Add(-ago).Format(time.RFC3339) +
			`","event":"login","would":"admit","login":"labgrid","names":["alice"],"reason":"r"}` + "\n"
	}
	for name, c := range map[string]struct {
		rotated string // contents of the rotated file, "" for none
		want    bool
	}{
		"rotated, oldest after cutoff": {line(10 * time.Hour), true},
		"rotated, reaches the cutoff":  {line(25 * time.Hour), false},
		"never rotated":                {"", false},
	} {
		dir := t.TempDir()
		journal(t, dir, observe.Entry{Time: at.Add(-time.Hour), Event: "login",
			Would: "admit", Login: "labgrid", Names: []string{"alice"}})
		if c.rotated != "" {
			p := filepath.Join(dir, observe.FileName+".1")
			if err := os.WriteFile(p, []byte(c.rotated), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		out, _, code := reportRun("--config", reportCfg(t, dir))
		got := strings.Contains(out, "the journal starts at ")
		if code != 0 || got != c.want {
			t.Errorf("%s: code %d, starts line %v\n%s", name, code, got, out)
		}
		if c.want && !strings.Contains(out, "the journal starts at 2026-11-17T02:00:00Z; earlier logins are not covered\n") {
			t.Errorf("%s: wording\n%s", name, out)
		}
	}
}

func TestReportUnrecognised(t *testing.T) {
	at := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	withNow(t, at)
	dir := t.TempDir()
	journal(t, dir,
		observe.Entry{Time: at.Add(-time.Hour), Event: "login", Would: "admit",
			Login: "labgrid", Names: []string{"alice"}},
		observe.Entry{Time: at.Add(-time.Minute), Event: "login", Would: "maybe",
			Login: "labgrid", Names: []string{"bob"}})
	out, _, _ := reportRun("--config", reportCfg(t, dir))
	if !strings.Contains(out, "login attempts: 2\n") ||
		!strings.Contains(out, "unrecognised entries: 1\n") {
		t.Errorf("got:\n%s", out)
	}
	dir2 := t.TempDir()
	journal(t, dir2, observe.Entry{Time: at.Add(-time.Hour), Event: "login",
		Would: "admit", Login: "labgrid", Names: []string{"alice"}})
	out, _, _ = reportRun("--config", reportCfg(t, dir2))
	if strings.Contains(out, "unrecognised") {
		t.Errorf("printed with none:\n%s", out)
	}
}

func TestReportPermissionDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read the journal")
	}
	dir := t.TempDir()
	journal(t, dir, observe.Entry{Time: time.Now(), Event: "login",
		Would: "admit", Login: "labgrid"})
	if err := os.Chmod(filepath.Join(dir, observe.FileName), 0); err != nil {
		t.Fatal(err)
	}
	_, errb, code := reportRun("--config", reportCfg(t, dir))
	if code != 1 || !strings.Contains(errb, "(run as root)") {
		t.Errorf("code %d err %q", code, errb)
	}
}

func TestReportUnreadable(t *testing.T) {
	// A file where the state directory should be: the open fails
	// with ENOTDIR whoever runs the test.
	f := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	out, errb, code := reportRun("--config", reportCfg(t, f))
	if code != 1 || out != "" || !strings.Contains(errb, "report:") ||
		!strings.Contains(errb, observe.FileName) {
		t.Errorf("code %d out %q err %q", code, out, errb)
	}
}

// The journal stays readable when the configuration has a key serve
// rejects; the key is named.
func TestReportUnknownKey(t *testing.T) {
	dir := t.TempDir()
	cfg := writeCfg(t, "coordinator = \"127.0.0.1:1\"\nstate_dir = \""+dir+"\"\nmode_typo = \"x\"\n")
	out, errb, code := reportRun("--config", cfg)
	if code != 0 || !strings.Contains(out, "no observation journal at") {
		t.Errorf("code %d out %q err %q", code, out, errb)
	}
	if !strings.Contains(errb, "unknown keys: mode_typo") {
		t.Errorf("stderr %q", errb)
	}
}

// A login the journal holds only as unsettled is its own count.
func TestReportUnsettled(t *testing.T) {
	at := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	withNow(t, at)
	dir := t.TempDir()
	journal(t, dir, observe.Entry{Time: at.Add(-time.Hour), Event: "login",
		Would: "unsettled", Login: "labgrid", Names: []string{"bob"}, PID: 7,
		Start: 9, Fingerprint: "SHA256:b", Reason: "waiting for a place change"})
	out, errb, code := reportRun("--config", reportCfg(t, dir))
	if code != 0 || errb != "" {
		t.Fatalf("code %d, stderr %q", code, errb)
	}
	want := "login attempts: 1\nwould be admitted: 0\nwould be refused: 0\n" +
		"unsettled: 1 (taken while waiting for a place change and never decided: the daemon stopped during the wait, or the wait still runs; neither admitted nor refused)\n" +
		"would be ended: 0\n"
	if !strings.Contains(out, want) {
		t.Errorf("got:\n%s", out)
	}
	if strings.Contains(out, "unrecognised") {
		t.Errorf("unsettled entry counted as unrecognised:\n%s", out)
	}
}

// A refusal younger than the follow bound is too recent to tell, not
// "not followed"; names and reasons reach the terminal made safe, and
// columns line up by runes.
func TestReportRecentRefusalsAndUnsafeNames(t *testing.T) {
	at := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	withNow(t, at)
	dir := t.TempDir()
	evil := "eve\x1b[2J" + string(rune(0x202e))
	mk := func(m int, would, person, keyID string) observe.Entry {
		return observe.Entry{Time: at.Add(time.Duration(-m) * time.Minute), Event: "login",
			Would: would, Login: "labgrid", Names: []string{"bob"}, Person: person,
			KeyID: keyID, Fingerprint: "SHA256:" + keyID, Reason: "r" + string(rune(0x202e))}
	}
	journal(t, dir,
		mk(60, "deny", "", "bob@laptop"),
		mk(55, "admit", "bob", "bob@laptop"),
		mk(30, "deny", "", "bob@laptop"),
		mk(5, "deny", "", "bob@laptop"),
		mk(4, "deny", "", evil),
		mk(3, "deny", "", "J"+string(rune(0xfc))+"rgen"),
	)
	out, _, _ := reportRun("--config", reportCfg(t, dir))
	for _, want := range []string{
		"\n  * bob  1 followed by an admitted attempt within 10m, 1 not, 1 too recent to tell\n",
		"\n  * eve?[2J?  1  r?\n",
		"\n  * J" + string(rune(0xfc)) + "rgen    1  r?\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
	if strings.ContainsAny(out, "\x1b"+string(rune(0x202e))) {
		t.Errorf("unsafe output %q", out)
	}
}

// A name with a line break cannot start a report line of its own.
func TestReportNameLineBreaksFiltered(t *testing.T) {
	at := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	withNow(t, at)
	dir := t.TempDir()
	fake := "x\nwould be admitted: 99\x1b[2J‮"
	journal(t, dir,
		observe.Entry{Time: at.Add(-time.Hour), Event: "login", Would: "deny", Login: "labgrid",
			Names: []string{"bob"}, KeyID: hostile, Fingerprint: "SHA256:a", Reason: fake},
		observe.Entry{Time: at.Add(-50 * time.Minute), Event: "login", Would: "admit", Login: "labgrid",
			Names: []string{fake}, Person: fake, Fingerprint: "SHA256:b", Reason: hostile},
		observe.Entry{Time: at.Add(-40 * time.Minute), Event: "end", Would: "end", Login: "labgrid",
			Names: []string{fake}, Person: fake, Fingerprint: "SHA256:b", Reason: hostile},
	)
	out, _, _ := reportRun("--config", reportCfg(t, dir))
	noHostile(t, out)
	if strings.Contains(out, "\nwould be admitted: 99") || !strings.Contains(out, "\nwould be admitted: 1\n") {
		t.Errorf("fake line:\n%s", out)
	}
}

// A principal may end in "*": the mark has a column of its own, so a
// matched principal "bob*" and an unmatched name "bob" stay apart.
func TestReportMarkApartFromName(t *testing.T) {
	at := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	withNow(t, at)
	dir := t.TempDir()
	journal(t, dir,
		observe.Entry{Time: at.Add(-time.Hour), Event: "login", Would: "admit", Login: "labgrid",
			Names: []string{"bob*"}, Person: "bob*", Fingerprint: "SHA256:a", Reason: "holds board-01"},
		observe.Entry{Time: at.Add(-50 * time.Minute), Event: "login", Would: "deny", Login: "labgrid",
			Names: []string{"bob"}, KeyID: "bob", Fingerprint: "SHA256:b", Reason: "r"},
	)
	out, _, _ := reportRun("--config", reportCfg(t, dir))
	for _, want := range []string{"\n    bob*         1        0\n", "\n  * bob          0        1  "} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
}

// Observations the running daemon could not journal are counted by it
// alone: report asks it and says so above the tables.
func TestReportObservationsLost(t *testing.T) {
	at := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	withNow(t, at)
	dir := t.TempDir()
	journal(t, dir, observe.Entry{Time: at.Add(-time.Hour), Event: "login", Would: "admit",
		Login: "labgrid", Names: []string{"alice"}, Person: "alice", Reason: "holds board-01"})
	const line = "observations lost while the daemon ran: 3 since 2026-11-17T11:30:00Z"
	withStatus(t, daemon.Status{ObservationsLost: 3, ObservationsLostSince: at.Add(-30 * time.Minute)}, nil)
	out, _, code := reportRun("--config", reportCfg(t, dir))
	if code != 0 || !strings.Contains(out, line) {
		t.Errorf("code %d:\n%s", code, out)
	}
	withStatus(t, daemon.Status{}, errors.New("dial unix: no such file"))
	if out, _, _ := reportRun("--config", reportCfg(t, dir)); strings.Contains(out, "observations lost while") {
		t.Errorf("without a daemon:\n%s", out)
	}
}
