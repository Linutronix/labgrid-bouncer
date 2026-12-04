// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"sync"
	"time"
)

// syslogPath is the local syslog socket; replaced in tests.
var syslogPath = "/dev/log"

// syslogTimeout bounds opening the socket and every write. A log sink
// must never decide or delay a login: a line that cannot be sent in
// time is dropped.
const syslogTimeout = 200 * time.Millisecond

// The check waits this long, after its answer is written, for its log
// lines to be sent. In enforce mode (or with the mode unknown) its
// decision line is the audit trail; in observe mode the login must not
// wait on the log.
const (
	logFlushEnforce = 400 * time.Millisecond
	logFlushObserve = 100 * time.Millisecond
)

// logQueue bounds the lines waiting to be sent; more are dropped.
const logQueue = 64

const (
	facilityAuth = 4
	sevErr       = 3
	sevWarning   = 4
	sevInfo      = 6
)

// dialSyslog connects to the socket at path, datagram first, then
// stream, each within syslogTimeout.
func dialSyslog(path string) (net.Conn, error) {
	c, err := net.DialTimeout("unixgram", path, syslogTimeout)
	if err == nil {
		return c, nil
	}
	return net.DialTimeout("unix", path, syslogTimeout)
}

// syslogHandler formats records as slog text and queues each as one
// RFC 3164 local message, "<pri>tag[pid]: msg", facility auth. A
// goroutine opens the socket and sends them, so neither the open nor
// a stalled write ever holds the caller; with no socket the lines go
// to the fallback writer instead.
type syslogHandler struct {
	inner slog.Handler
	s     *syslogSink
}

type logLine struct {
	pri  int
	text []byte
}

type syslogSink struct {
	mu        sync.Mutex
	tag       string
	buf       bytes.Buffer // the inner handler's output for one record
	queue     chan logLine
	closed    bool
	abandoned bool // flush gave up: the fallback is no longer written
	fallback  io.Writer
	done      chan struct{}
}

// newSyslogHandler starts sending to the connection dial returns.
func newSyslogHandler(dial func() (net.Conn, error), fallback io.Writer, tag string) *syslogHandler {
	s := &syslogSink{tag: tag, queue: make(chan logLine, logQueue), fallback: fallback,
		done: make(chan struct{})}
	go s.run(dial)
	// syslog stamps each message itself.
	noTime := func(groups []string, a slog.Attr) slog.Attr {
		if len(groups) == 0 && a.Key == slog.TimeKey {
			return slog.Attr{}
		}
		return a
	}
	return &syslogHandler{
		inner: slog.NewTextHandler(&s.buf, &slog.HandlerOptions{ReplaceAttr: noTime}),
		s:     s,
	}
}

func (s *syslogSink) run(dial func() (net.Conn, error)) {
	defer close(s.done)
	c, err := dial()
	if err == nil {
		defer c.Close()
	}
	broken := false
	for l := range s.queue {
		if err != nil {
			s.mu.Lock()
			if !s.abandoned {
				_, _ = s.fallback.Write(l.text)
			}
			s.mu.Unlock()
			continue
		}
		if broken {
			continue
		}
		msg := fmt.Sprintf("<%d>%s[%d]: %s", l.pri, s.tag, os.Getpid(), l.text)
		_ = c.SetWriteDeadline(time.Now().Add(syslogTimeout))
		if _, werr := c.Write([]byte(msg)); werr != nil {
			broken = true // a write timed out or failed: drop the rest
		}
	}
}

// flush stops taking lines and waits up to d for the queued ones.
func (s *syslogSink) flush(d time.Duration) {
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		close(s.queue)
	}
	s.mu.Unlock()
	select {
	case <-s.done:
	case <-time.After(d):
		s.mu.Lock()
		s.abandoned = true
		s.mu.Unlock()
	}
}

func severity(l slog.Level) int {
	switch {
	case l >= slog.LevelError:
		return sevErr
	case l >= slog.LevelWarn:
		return sevWarning
	}
	return sevInfo
}

func (h *syslogHandler) Enabled(ctx context.Context, l slog.Level) bool {
	return h.inner.Enabled(ctx, l)
}

func (h *syslogHandler) Handle(ctx context.Context, r slog.Record) error {
	s := h.s
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.buf.Reset()
	if err := h.inner.Handle(ctx, r); err != nil {
		return err
	}
	l := logLine{pri: facilityAuth*8 + severity(r.Level), text: bytes.Clone(s.buf.Bytes())}
	select {
	case s.queue <- l:
	default: // full: dropped
	}
	return nil
}

func (h *syslogHandler) WithAttrs(as []slog.Attr) slog.Handler {
	return &syslogHandler{inner: h.inner.WithAttrs(as), s: h.s}
}

func (h *syslogHandler) WithGroup(name string) slog.Handler {
	return &syslogHandler{inner: h.inner.WithGroup(name), s: h.s}
}
