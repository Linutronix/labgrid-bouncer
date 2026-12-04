// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Test files are the test user's and lie under /tmp: every path counts
// as root's and not writable unless a test says otherwise.
func init() {
	configStat = func(p string) (uint32, fs.FileMode, error) { return 0, 0o755, nil }
}

// unsafeConfig makes path count as group-writable.
func unsafeConfig(t *testing.T, path string) {
	t.Helper()
	old := configStat
	configStat = func(p string) (uint32, fs.FileMode, error) {
		if p == path {
			return 0, 0o664, nil
		}
		return old(p)
	}
	t.Cleanup(func() { configStat = old })
}

func runCheckCmd(args ...string) (stdout, stderr string) {
	var out, errb bytes.Buffer
	run(append([]string{"check"}, args...), &out, &errb)
	return out.String(), errb.String()
}

// An unsafe configuration is one that cannot be read: nothing it says
// is trusted, exempt principals and the mode included.
func TestCheckUnsafeConfigRefuses(t *testing.T) {
	// Safe, enforce admits the exempt principal and observe answers
	// with sshd's default rule, the login name.
	for mode, safe := range map[string]string{"enforce": "admin\n", "observe": "root\n"} {
		t.Run(mode, func(t *testing.T) {
			cfg := writeCfg(t, `mode = "`+mode+`"
coordinator = "127.0.0.1:1"
socket = "/nonexistent/check.sock"
bypass_principals = ["admin"]
exempt_accounts = ["root"]
`)
			typ, blob := testCert(t, "admin")
			if out, errs := runCheckCmd("principals", "root", typ, blob, "--config", cfg); out != safe {
				t.Fatalf("safe file: stdout %q\n%s", out, errs)
			}
			unsafeConfig(t, cfg)
			out, errs := runCheckCmd("principals", "root", typ, blob, "--config", cfg)
			if out != "" {
				t.Errorf("stdout %q", out)
			}
			if !strings.Contains(errs, cfg) || !strings.Contains(errs, "not safe") {
				t.Errorf("log does not name the file:\n%s", errs)
			}
		})
	}
}

// An unsafe users file is a users file that cannot be read.
func TestCheckUnsafeUsersFileIgnored(t *testing.T) {
	users := filepath.Join(t.TempDir(), "users.toml")
	if err := os.WriteFile(users, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := writeCfg(t, `coordinator = "127.0.0.1:1"
socket = "/nonexistent/check.sock"
users = "`+users+`"
`)
	unsafeConfig(t, users)
	_, errs := runCheckCmd("keys", "alice", "ssh-ed25519", "AAAA", "--config", cfg)
	if !strings.Contains(errs, users) || !strings.Contains(errs, "not safe") {
		t.Errorf("log does not name the users file:\n%s", errs)
	}
}

func TestProbeUnsafeConfigFails(t *testing.T) {
	cfg := writeCfg(t, `coordinator = "127.0.0.1:1"
socket = "/nonexistent/check.sock"
`)
	unsafeConfig(t, cfg)
	var errb bytes.Buffer
	if code := runProbe([]string{"--no-socket", "--config", cfg}, &errb); code == 0 || !strings.Contains(errb.String(), cfg) {
		t.Errorf("code %d: %s", code, errb.String())
	}
}

func TestServeUnsafeConfigExits(t *testing.T) {
	cfg := writeCfg(t, `coordinator = "127.0.0.1:1"
host = "rack-01"
`)
	unsafeConfig(t, cfg)
	withEUID(t, 0)
	var errb bytes.Buffer
	if code := runServe([]string{"--config", cfg}, &errb); code != exitConfig || !strings.Contains(errb.String(), cfg) {
		t.Errorf("code %d: %s", code, errb.String())
	}
}

// A users file that is not there is reported as missing, not as one
// someone else can change.
func TestCheckMissingUsersFileSaysMissing(t *testing.T) {
	users := filepath.Join(t.TempDir(), "users.toml")
	cfg := writeCfg(t, `coordinator = "127.0.0.1:1"
socket = "/nonexistent/check.sock"
users = "`+users+`"
`)
	_, errs := runCheckCmd("keys", "alice", "ssh-ed25519", "AAAA", "--config", cfg)
	if !strings.Contains(errs, "users file is missing") || strings.Contains(errs, "not safe") {
		t.Errorf("log:\n%s", errs)
	}
	var errb bytes.Buffer
	if code := runProbe([]string{"--no-socket", "--config", cfg}, &errb); code == 0 ||
		!strings.Contains(errb.String(), "missing") || strings.Contains(errb.String(), "not safe") {
		t.Errorf("probe: code %d: %s", code, errb.String())
	}
}

// The check waits longer for its log lines in enforce mode, where its
// decision line is the audit trail, than in observe mode, where the
// login must not wait on the log.
func TestCheckLogFlushByMode(t *testing.T) {
	var got time.Duration
	old := newCheckLogger
	newCheckLogger = func(stderr io.Writer) (*slog.Logger, func(time.Duration)) {
		return slog.New(slog.NewTextHandler(io.Discard, nil)), func(d time.Duration) { got = d }
	}
	t.Cleanup(func() { newCheckLogger = old })
	for mode, want := range map[string]time.Duration{"enforce": 400 * time.Millisecond, "observe": 100 * time.Millisecond} {
		cfg := writeCfg(t, `mode = "`+mode+`"
coordinator = "127.0.0.1:1"
socket = "/nonexistent/check.sock"
`)
		got = 0
		runCheckCmd("keys", "alice", "ssh-ed25519", "AAAA", "--config", cfg)
		if got != want {
			t.Errorf("%s: flush waited %v, want %v", mode, got, want)
		}
	}
	// A configuration that cannot be read: the mode is not known, and
	// the refusal's log line is kept as in enforce mode.
	got = 0
	runCheckCmd("keys", "alice", "ssh-ed25519", "AAAA", "--config", filepath.Join(t.TempDir(), "absent.toml"))
	if got != 400*time.Millisecond {
		t.Errorf("unreadable configuration: flush waited %v", got)
	}
}
