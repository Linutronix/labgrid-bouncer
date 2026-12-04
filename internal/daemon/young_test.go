// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package daemon

import (
	"slices"
	"testing"
	"time"
)

// sshd's second call for a login must not restart the record's age:
// the scope is looked up from it.
func TestSecondCallKeepsSince(t *testing.T) {
	d, _, ck := newDaemon(t)
	setPlaces(d, board("board-01", "laptop/alice"))
	t0 := ck.Now()
	d.decideAndRecord(Request{Names: []string{"alice"}, PID: 1000, Start: 77})
	ck.Advance(1500 * time.Millisecond)
	d.decideAndRecord(Request{Names: []string{"alice"}, PID: 1000, Start: 77})
	if l := d.Table.List(); len(l) != 1 || !l[0].Since.Equal(t0) {
		t.Fatalf("table = %+v, want since %v", l, t0)
	}
}

// A session ended before the routine scope lookup still has its scope
// found first, so what it detached is ended too.
func TestYoungSessionScopeFoundBeforeEnding(t *testing.T) {
	d, _, ck := newDaemon(t)
	fs := withScopes(d)
	setPlaces(d, board("board-01", "laptop/alice"))
	d.decideAndRecord(Request{Names: []string{"alice"}, PID: 1000, Start: 77})
	ck.Advance(time.Second)
	setPlaces(d, board("board-01", ""))
	d.reapOnce() // ends the login: its tree gets TERM
	d.reapOnce() // its process is gone: the scope gets TERM
	if got := fs.killed(); !slices.Contains(got, "11:TERM") {
		t.Fatalf("scope signals %v, want 11:TERM", got)
	}
}
