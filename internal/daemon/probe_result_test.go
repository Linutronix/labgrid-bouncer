// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package daemon

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func nonceProbe(nonce string) string {
	b, _ := json.Marshal(Request{Probe: true, Nonce: nonce})
	return string(b) + "\n"
}

// probeResult sends a probe with nonce as the current peer, then asks
// root's status for its result.
func probeResult(t *testing.T, d *Daemon, setPeer func(Peer, bool), sock string, p Peer, known bool, nonce string) *StatusProbe {
	t.Helper()
	setPeer(p, known)
	denyNotCheck(t, d, ask(t, sock, nonceProbe(nonce)))
	setPeer(statusPeer, true)
	got, found, err := AskProbe(sock, nonce, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !found {
		return nil
	}
	return &got
}

var probePeer = Peer{PID: testPeerPID, UID: 998, GID: testGID}

// statusPeer is root asking status from a process other than the
// probe's, whose /proc entry a test may hide.
var statusPeer = Peer{PID: 1000, UID: 0, GID: 0}

// A probe whose process and parent the daemon can read is identified,
// and still refused.
func TestProbeIdentified(t *testing.T) {
	d, fp, _ := newDaemon(t)
	fp.parents[testPeerPID] = 1001
	d.RootNamedSelf = func(pid int) bool { return pid == 1001 }
	setPeer := switchPeer(d, probePeer, true)
	sock := startServe(t, d)
	got := probeResult(t, d, setPeer, sock, probePeer, true, "n-1")
	if got == nil || !got.Identified || got.Missing != "" || got.Nonce != "n-1" {
		t.Fatalf("result %+v", got)
	}
}

// Each thing the daemon reads for a real check, made unreadable, is
// named in the result.
func TestProbeNotIdentified(t *testing.T) {
	for _, c := range []struct {
		name  string
		peer  Peer
		known bool
		prep  func(fp *fakeProcs)
		want  string
	}{
		{"no peer credentials", Peer{}, false, nil, "peer credentials"},
		{"other primary group", Peer{PID: testPeerPID, UID: 998, GID: 7}, true, nil, "primary group (gid 7)"},
		{"own process hidden", probePeer, true, func(fp *fakeProcs) { delete(fp.starts, testPeerPID) }, fmt.Sprintf("process (pid %d)", testPeerPID)},
		{"parent unknown", probePeer, true, func(fp *fakeProcs) { delete(fp.parents, testPeerPID) }, "parent"},
		{"parent hidden", probePeer, true, func(fp *fakeProcs) { delete(fp.starts, 1001) }, "parent (pid 1001)"},
	} {
		t.Run(c.name, func(t *testing.T) {
			d, fp, _ := newDaemon(t)
			fp.parents[testPeerPID] = 1001
			if c.prep != nil {
				c.prep(fp)
			}
			setPeer := switchPeer(d, probePeer, true)
			sock := startServe(t, d)
			got := probeResult(t, d, setPeer, sock, c.peer, c.known, "n-2")
			if got == nil || got.Identified || !strings.Contains(got.Missing, c.want) {
				t.Fatalf("result %+v, want missing %q", got, c.want)
			}
		})
	}
}

// Only root learns a probe's result; a probe without a nonce, or with
// one too long, leaves none; the daemon keeps a bounded number.
func TestProbeResultBounded(t *testing.T) {
	d, fp, _ := newDaemon(t)
	fp.parents[testPeerPID] = 1001
	setPeer := switchPeer(d, probePeer, true)
	sock := startServe(t, d)

	setPeer(probePeer, true)
	line := `{"op":"status","nonce":"x"}` + "\n"
	denyNotCheck(t, d, ask(t, sock, line))

	if got := probeResult(t, d, setPeer, sock, probePeer, true, strings.Repeat("a", maxNonce+1)); got != nil {
		t.Errorf("over-long nonce kept: %+v", got)
	}
	for i := range maxProbes + 3 {
		probeResult(t, d, setPeer, sock, probePeer, true, fmt.Sprint("n", i))
	}
	if n := len(d.probes.list); n != maxProbes {
		t.Errorf("%d results kept, want %d", n, maxProbes)
	}
	setPeer(statusPeer, true)
	if _, found, _ := AskProbe(sock, "n0", time.Second); found {
		t.Error("oldest result not dropped")
	}
	if _, found, _ := AskProbe(sock, fmt.Sprint("n", maxProbes+2), time.Second); !found {
		t.Error("newest result missing")
	}
}

// Results expire.
func TestProbeResultExpires(t *testing.T) {
	d, fp, ck := newDaemon(t)
	fp.parents[testPeerPID] = 1001
	setPeer := switchPeer(d, probePeer, true)
	sock := startServe(t, d)
	probeResult(t, d, setPeer, sock, probePeer, true, "old")
	ck.Advance(probeKeep + time.Second)
	setPeer(statusPeer, true)
	if _, found, _ := AskProbe(sock, "old", time.Second); found {
		t.Error("expired result still answered")
	}
}
