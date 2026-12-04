// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Linutronix/labgrid-bouncer/internal/install"
)

// fakeLabeler records the contexts set and the ones in force when the
// socket is made.
type fakeLabeler struct {
	valid  bool
	setErr map[string]error
	cur    string
	sets   []string
}

func (f *fakeLabeler) labeler() sockLabeler {
	return sockLabeler{
		valid: func(ctx string) bool { return f.valid && ctx == install.SELinuxSocketContext },
		set: func(ctx string) error {
			f.sets = append(f.sets, ctx)
			if err := f.setErr[ctx]; err != nil {
				return err
			}
			f.cur = ctx
			return nil
		},
	}
}

func TestSockLabelerCreate(t *testing.T) {
	for _, c := range []struct {
		name    string
		f       fakeLabeler
		failRun int // the mk call that fails, 1-based; 0 none
		made    []string
		sets    []string
		warn    string
	}{
		{name: "no module", f: fakeLabeler{}, made: []string{""}},
		{name: "labelled", f: fakeLabeler{valid: true},
			made: []string{install.SELinuxSocketContext}, sets: []string{install.SELinuxSocketContext, ""}},
		{name: "cannot set", f: fakeLabeler{valid: true, setErr: map[string]error{install.SELinuxSocketContext: errors.New("EACCES")}},
			made: []string{""}, sets: []string{install.SELinuxSocketContext}, warn: "cannot give the socket its SELinux type"},
		{name: "labelled socket refused", f: fakeLabeler{valid: true}, failRun: 1,
			made: []string{install.SELinuxSocketContext, ""}, sets: []string{install.SELinuxSocketContext, ""}, warn: "created without"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var made []string
			log, buf := capLogger()
			err := c.f.labeler().create(log, func() error {
				made = append(made, c.f.cur)
				if len(made) == c.failRun {
					return errors.New("permission denied")
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if strings.Join(made, "|") != strings.Join(c.made, "|") || strings.Join(c.f.sets, "|") != strings.Join(c.sets, "|") {
				t.Errorf("made %q sets %q, want %q %q", made, c.f.sets, c.made, c.sets)
			}
			if c.f.cur != "" {
				t.Errorf("context left set: %q", c.f.cur)
			}
			if (c.warn == "") != (buf.String() == "") || !strings.Contains(buf.String(), c.warn) {
				t.Errorf("log %q, want %q", buf.String(), c.warn)
			}
		})
	}
}

// A labelled attempt refused after it bound the path does not keep
// the plain one from binding it.
func TestListenRetriesPlain(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "check.sock")
	labelled := false
	old, oldListen := hostSockLabeler, netListen
	hostSockLabeler = func() sockLabeler {
		return sockLabeler{valid: func(string) bool { return true },
			set: func(ctx string) error { labelled = ctx != ""; return nil }}
	}
	netListen = func(network, addr string) (net.Listener, error) {
		if !labelled {
			return net.Listen(network, addr)
		}
		// What listen(2) refused after bind(2) leaves behind.
		l, err := net.Listen(network, addr)
		if err != nil {
			return nil, err
		}
		l.(*net.UnixListener).SetUnlinkOnClose(false)
		l.Close()
		return nil, errors.New("listen: permission denied")
	}
	t.Cleanup(func() { hostSockLabeler, netListen = old, oldListen })
	l, err := listen(path, -1, testLogger())
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
}

func capLogger() (*slog.Logger, *bytes.Buffer) {
	var b bytes.Buffer
	return slog.New(slog.NewTextHandler(&b, nil)), &b
}

// A context that cannot be reset ends the thread that holds it: no
// other goroutine runs there with sockets of the bouncer's type.
func TestSockLabelerResetFails(t *testing.T) {
	var tid int
	var made int
	l := sockLabeler{
		valid: func(string) bool { return true },
		set: func(ctx string) error {
			if ctx == "" {
				return errors.New("EINVAL")
			}
			tid = syscall.Gettid()
			return nil
		},
	}
	log, buf := capLogger()
	err := l.create(log, func() error {
		made++
		if syscall.Gettid() != tid {
			t.Error("socket made on another thread than the labelled one")
		}
		return nil
	})
	if err != nil || made != 1 || !strings.Contains(buf.String(), "its thread is retired") {
		t.Fatalf("err %v, made %d, log %q", err, made, buf.String())
	}
	// The runtime cannot end the process's main thread; it parks it
	// for good instead.
	task := fmt.Sprintf("/proc/self/task/%d", tid)
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(task); errors.Is(err, os.ErrNotExist) || tid == os.Getpid() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("thread %d still runs", tid)
		}
		time.Sleep(10 * time.Millisecond)
	}
	// A failed reset after a failed labelled attempt is not retried
	// plainly on the same thread: the error stands.
	made = 0
	err = l.create(log, func() error { made++; return errors.New("permission denied") })
	if err == nil || made != 1 {
		t.Errorf("err %v, made %d", err, made)
	}
}
