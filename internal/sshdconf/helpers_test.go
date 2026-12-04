// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package sshdconf

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// fakeHost is a Sys over a temp root with a scripted Run.
type fakeHost struct {
	Sys
	mu    sync.Mutex
	calls []string
	// reply maps a full command line to its result; a missing
	// entry succeeds with no output.
	reply map[string]fakeReply
	// hook, when set, is asked first.
	hook func(line string) (fakeReply, bool)
}

type fakeReply struct {
	out string
	err error
}

func newHost(t *testing.T, sshdConf string) *fakeHost {
	t.Helper()
	root := t.TempDir()
	h := &fakeHost{reply: map[string]fakeReply{}}
	h.Sys = Sys{Root: root, Run: func(_ context.Context, name string, arg ...string) ([]byte, error) {
		line := strings.Join(append([]string{name}, arg...), " ")
		h.mu.Lock()
		h.calls = append(h.calls, line)
		r := h.reply[line]
		if h.hook != nil {
			if hr, ok := h.hook(line); ok {
				r = hr
			}
		}
		h.mu.Unlock()
		return []byte(r.out), r.err
	}}
	h.write(t, "/usr/sbin/sshd", "")
	h.write(t, "/etc/ssh/sshd_config", sshdConf)
	if err := os.MkdirAll(filepath.Join(root, DropInDir), 0o755); err != nil {
		t.Fatal(err)
	}
	return h
}

func (h *fakeHost) write(t *testing.T, p, content string) {
	t.Helper()
	full := h.Root + p
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func (h *fakeHost) ran(prefix string) int {
	n := 0
	for _, c := range h.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

var testBlock = Block{Binary: "/usr/local/bin/labgrid-bouncer", User: "lgbouncer"}

const stdConf = "Include /etc/ssh/sshd_config.d/*.conf\nPort 22\n"
