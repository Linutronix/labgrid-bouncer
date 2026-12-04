// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package daemon

import (
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCompatible(t *testing.T) {
	for _, c := range []struct {
		a, b int
		want bool
	}{
		{0, 0, true}, {0, 1, true}, {1, 0, true}, {1, 1, true},
		{1, 2, false}, {2, 1, false}, {0, 2, false}, {2, 2, true}, {-1, 1, false},
	} {
		if got := Compatible(c.a, c.b); got != c.want {
			t.Errorf("Compatible(%d, %d) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
	if ProtocolVersion != 1 {
		t.Fatalf("ProtocolVersion %d: extend the pairs above", ProtocolVersion)
	}
}

// A check without a version (version 0) and one with this version are
// both answered as before, and every reply states the daemon's version.
func TestRequestVersionPairs(t *testing.T) {
	d, _, _ := newDaemon(t)
	setPlaces(d, board("board-01", "laptop/alice"))
	sock := startServe(t, d)
	for _, line := range []string{
		`{"names":["alice"],"fingerprint":"SHA256:x","pid":1000,"start":77}` + "\n",
		`{"names":["alice"],"fingerprint":"SHA256:x","pid":1000,"start":77,"version":1}` + "\n",
	} {
		r := ask(t, sock, line)
		if !r.Allow || r.Version != ProtocolVersion {
			t.Errorf("%s: reply %+v", line, r)
		}
	}
	r := ask(t, sock, `{"names":["alice"],"fingerprint":"SHA256:x","pid":1000,"start":77,"version":2}`+"\n")
	if r.Allow || r.Version != ProtocolVersion ||
		!strings.Contains(r.Reason, "protocol version 2") || !strings.Contains(r.Reason, "restart") {
		t.Errorf("version 2: reply %+v", r)
	}
	if n := len(d.Table.List()); n != 1 {
		t.Errorf("%d sessions recorded, want 1 (the refusal records none)", n)
	}
}

func TestRootRequestVersions(t *testing.T) {
	d, _, _ := newDaemon(t)
	setPlaces(d)
	peerAs(d, rootPeer, true)
	sock := startServe(t, d)
	st, err := AskStatus(sock, "", time.Second)
	if err != nil || st.Version != ProtocolVersion {
		t.Fatalf("status: %+v, %v", st, err)
	}
	var m MetricsReply
	if err := askRoot(sock, Request{Op: "metrics", Version: ProtocolVersion}, time.Second, &m); err != nil ||
		m.Version != ProtocolVersion {
		t.Fatalf("metrics: %+v, %v", m, err)
	}
	r := ask(t, sock, `{"op":"status","version":2}`+"\n")
	if r.Allow || !strings.Contains(r.Reason, "protocol version 2") {
		t.Errorf("status version 2: reply %+v", r)
	}
}

// fakeRoot answers every connection with reply.
func fakeRoot(t *testing.T, reply string) string {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "f.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_, _ = readRequest(c)
			_, _ = c.Write([]byte(reply + "\n"))
			c.Close()
		}
	}()
	return sock
}

// An unversioned daemon is version 0 and answers root's requests as
// before; a daemon of an incompatible version is an error naming both.
func TestAskRootAgainstDaemonVersions(t *testing.T) {
	st, err := AskStatus(fakeRoot(t, `{"mode":"enforce","host":"rack-01"}`), "", time.Second)
	if err != nil || st.Host != "rack-01" || st.Version != 0 {
		t.Fatalf("unversioned: %+v, %v", st, err)
	}
	_, err = AskStatus(fakeRoot(t, `{"mode":"enforce","host":"rack-01","version":2}`), "", time.Second)
	var ve *VersionError
	if !errors.As(err, &ve) || ve.Daemon != 2 || ve.Client != ProtocolVersion ||
		!strings.Contains(err.Error(), "restart") {
		t.Fatalf("version 2: %v", err)
	}
	_, err = AskMetrics(fakeRoot(t, `{"metrics":"x","version":2}`), time.Second)
	if !errors.As(err, &ve) {
		t.Fatalf("metrics version 2: %v", err)
	}
	if want := fmt.Sprintf("protocol version 2, this program %d", ProtocolVersion); !strings.Contains(err.Error(), want) {
		t.Errorf("err %q lacks %q", err, want)
	}
}

// While the host's name is pending, a request of another protocol
// version still gets the version refusal, which names the fix; one of
// this version gets the name-pending refusal, with the daemon's version.
func TestVersionWhileHostPending(t *testing.T) {
	d, _, _ := newDaemon(t)
	d.Cfg.Host = ""
	setPlaces(d, board("board-01", "laptop/alice"))
	sock := startServe(t, d)
	r := ask(t, sock, `{"names":["alice"],"fingerprint":"SHA256:x","pid":1000,"start":77,"version":2}`+"\n")
	if r.Allow || !strings.Contains(r.Reason, "protocol version 2") {
		t.Errorf("version 2: reply %+v", r)
	}
	r = ask(t, sock, `{"names":["alice"],"fingerprint":"SHA256:x","pid":1000,"start":77,"version":1}`+"\n")
	if r.Allow || r.Reason != HostPending || r.Version != ProtocolVersion {
		t.Errorf("version 1: reply %+v", r)
	}
	if n := len(d.Table.List()); n != 0 {
		t.Errorf("%d sessions recorded", n)
	}
}
