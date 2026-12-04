// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package check

import (
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Linutronix/labgrid-bouncer/internal/daemon"
)

// The request outgrows the socket buffer, so the write is still
// blocked when the daemon replies and closes; the reply must win over
// the broken pipe.
func TestAskReplyDespiteFailedWrite(t *testing.T) {
	p := filepath.Join(t.TempDir(), "r.sock")
	l, err := net.Listen("unix", p)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		c.Write([]byte(`{"allow":false,"reason":"caller is not the check"}` + "\n"))
		c.Close()
	}()
	e := Env{Dial: func(d time.Duration) (net.Conn, error) { return net.DialTimeout("unix", p, d) }}
	rep, err := ask(e, time.Now().Add(2*time.Second), daemon.Request{Names: []string{strings.Repeat("x", 4<<20)}})
	if err != nil || rep.Allow || rep.Reason != "caller is not the check" {
		t.Errorf("rep %+v err %v", rep, err)
	}
}
