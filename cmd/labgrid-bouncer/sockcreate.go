// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"log/slog"
	"net"
	"os"
	"runtime"
	"syscall"

	"github.com/Linutronix/labgrid-bouncer/internal/install"
	"github.com/Linutronix/labgrid-bouncer/internal/sshdconf"
)

// sockLabeler gives the daemon's listening socket the SELinux module's
// socket type, which is what sshd's check is allowed to connect to.
type sockLabeler struct {
	// valid reports whether the loaded policy has the context.
	valid func(ctx string) bool
	// set writes the calling thread's socket creation context; ""
	// resets it.
	set func(ctx string) error
}

// hostSockLabeler is replaced in tests.
var hostSockLabeler = func() sockLabeler {
	se := install.HostSELinux(sshdconf.Sys{})
	return sockLabeler{valid: se.Valid, set: setSockCreate}
}

func setSockCreate(ctx string) error {
	f, err := os.OpenFile("/proc/thread-self/attr/sockcreate", os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	// A write of zero bytes resets the context; os.File may skip it.
	_, err = syscall.Write(int(f.Fd()), []byte(ctx))
	return err
}

// create runs mk with the socket type set for this thread, and plainly
// when the policy lacks the type or the labelled socket cannot be made
// (a daemon in a domain the module does not name): check-setup then
// reports what sshd's check is refused.
func (s sockLabeler) create(log *slog.Logger, mk func() error) error {
	ctx := install.SELinuxSocketContext
	if s.valid == nil || !s.valid(ctx) {
		return mk()
	}
	setErr, mkErr, resetErr := s.labelled(ctx, mk)
	switch {
	case setErr != nil:
		log.Warn("serve: cannot give the socket its SELinux type", "context", ctx, "err", setErr)
		return mk()
	case resetErr != nil:
		log.Warn("serve: cannot reset the socket creation context; its thread is retired", "err", resetErr)
		return mkErr
	case mkErr != nil:
		log.Warn("serve: cannot create the socket with its SELinux type; created without", "context", ctx, "err", mkErr)
		return mk()
	}
	return nil
}

// labelled runs mk on a thread of its own with the socket creation
// context set. The context stays with the thread: if it cannot be
// reset, the goroutine ends still locked, and the runtime retires the
// thread (ends it, or parks it for good if it is the main thread).
func (s sockLabeler) labelled(ctx string, mk func() error) (setErr, mkErr, resetErr error) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread()
		if setErr = s.set(ctx); setErr != nil {
			runtime.UnlockOSThread()
			return
		}
		defer func() {
			if resetErr = s.set(""); resetErr == nil {
				runtime.UnlockOSThread()
			}
		}()
		mkErr = mk()
	}()
	<-done
	return setErr, mkErr, resetErr
}

// netListen is net.Listen; tests replace it.
var netListen = net.Listen
