// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"net"
	"path/filepath"
	"testing"
	"time"
)

// hungDaemon accepts connections and never answers.
func hungDaemon(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "hung.sock")
	l, err := net.Listen("unix", p)
	if err != nil {
		t.Fatal(err)
	}
	var conns []net.Conn
	t.Cleanup(func() {
		_ = l.Close()
		for _, c := range conns {
			_ = c.Close()
		}
	})
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			conns = append(conns, c)
		}
	}()
	return p
}

// In observe mode the previous rule decides the login, so a hung
// daemon and a stuck system log together cost it a few hundred
// milliseconds at most.
func TestObserveHungDaemonAndStuckSyslogBounded(t *testing.T) {
	withSyslogPath(t, stuckSyslog(t))
	cfg := writeCfg(t, `mode = "observe"
coordinator = "127.0.0.1:1"
socket = "`+hungDaemon(t)+`"
`)
	typ, blob := testCert(t, "alice")
	t0 := time.Now()
	out, _ := runWithin(t, 2*time.Second, "check", "principals", "alice", typ, blob, "1000", "--config", cfg)
	if el := time.Since(t0); el > 600*time.Millisecond {
		t.Fatalf("took %v", el)
	}
	if out != "alice\n" {
		t.Fatalf("stdout %q", out)
	}
}
