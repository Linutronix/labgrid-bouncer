// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package daemon

import (
	"bufio"
	"encoding/json"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// replyThenClose serves one connection: reply, close without reading,
// then signal.
func replyThenClose(t *testing.T, reply string) (string, <-chan struct{}) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "r.sock")
	l, err := net.Listen("unix", p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	closed := make(chan struct{})
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		if reply != "" {
			c.Write([]byte(reply))
		}
		c.Close()
		close(closed)
	}()
	return p, closed
}

func TestExchangeReplyAfterPeerClosed(t *testing.T) {
	p, closed := replyThenClose(t, `{"allow":false,"reason":"no"}`+"\n")
	c, err := net.Dial("unix", p)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	<-closed
	_ = c.SetDeadline(time.Now().Add(time.Second))
	line, extra, err := Exchange(c, []byte(`{"op":"status"}`), 1024)
	if err != nil || extra || string(line) != `{"allow":false,"reason":"no"}`+"\n" {
		t.Errorf("line %q extra %v err %v", line, extra, err)
	}
}

func TestExchangeNoReplyKeepsWriteError(t *testing.T) {
	p, closed := replyThenClose(t, "")
	c, err := net.Dial("unix", p)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	<-closed
	_ = c.SetDeadline(time.Now().Add(time.Second))
	if _, _, err := Exchange(c, []byte(`{}`), 1024); err == nil || !strings.Contains(err.Error(), "broken pipe") {
		t.Errorf("err = %v", err)
	}
}

// The request outgrows the socket buffer, so the write is still
// blocked when the daemon replies and closes, and fails.
func TestAskStatusRefusalAfterPeerClosed(t *testing.T) {
	p, _ := replyThenClose(t, `{"allow":false,"reason":"caller is not root"}`+"\n")
	_, err := AskStatus(p, strings.Repeat("x", 4<<20), 2*time.Second)
	if err == nil || !strings.Contains(err.Error(), "caller is not root") {
		t.Fatalf("err = %v", err)
	}
}

// A refused caller whose request arrives after the daemon decided
// still gets the reply, not a broken pipe.
func TestRefusedCallerGetsReplyAfterLateRequest(t *testing.T) {
	d, _, _ := newDaemon(t)
	peerAs(d, Peer{PID: testPeerPID, UID: 1500, GID: testGID + 1}, true)
	sock := startServe(t, d)
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	time.Sleep(100 * time.Millisecond)
	if _, err := c.Write([]byte(req([]string{"alice"}, 1000, 77) + "\n")); err != nil {
		t.Fatalf("write: %v", err)
	}
	var r Reply
	line, err := bufio.NewReader(c).ReadBytes('\n')
	if err != nil || json.Unmarshal(line, &r) != nil {
		t.Fatalf("read %q: %v", line, err)
	}
	denyNotCheck(t, d, r)
}

// A refused caller that sends nothing is answered within the read
// deadline, with the same reply.
func TestSilentRefusedCallerBounded(t *testing.T) {
	d, _, _ := newDaemon(t)
	peerAs(d, Peer{}, false)
	sock := startServe(t, d)
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	begin := time.Now()
	_ = c.SetDeadline(begin.Add(readDeadline + time.Second))
	var r Reply
	line, err := bufio.NewReader(c).ReadBytes('\n')
	if err != nil || json.Unmarshal(line, &r) != nil {
		t.Fatalf("read %q: %v", line, err)
	}
	if time.Since(begin) > readDeadline+500*time.Millisecond {
		t.Errorf("held %v", time.Since(begin))
	}
	denyNotCheck(t, d, r)
}
