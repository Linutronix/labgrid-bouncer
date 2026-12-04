// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package daemon

import (
	"encoding/json"
	"testing"
	"time"
)

func obsReqKeyID(names []string, pid int, start uint64, keyID string) string {
	b, _ := json.Marshal(Request{
		Names: names, Fingerprint: "SHA256:x", PID: pid, Start: start,
		Login: "labgrid", Observe: true, KeyID: keyID,
	})
	return string(b) + "\n"
}

// The journal names the person by the principal that matched the
// place, also when the certificate carries a role first, and keeps the
// key id; the end of the session names the same person.
func TestJournalNamesMatchedPrincipalAndKeyID(t *testing.T) {
	d, _, ck := newDaemon(t)
	path, _ := observing(t, d)
	d.soon = 10 * time.Millisecond
	setPlaces(d, board("board-01", "laptop/alice"))
	sock := startServe(t, d)
	if r := ask(t, sock, obsReqKeyID([]string{"ci", "alice"}, 1000, 77, "alice@laptop")); !r.Allow {
		t.Fatalf("reply = %+v", r)
	}
	if l := d.Table.List(); len(l) != 1 || l[0].Person != "alice" || l[0].KeyID != "alice@laptop" {
		t.Fatalf("table = %+v", l)
	}
	d.reapOnce()
	setPlaces(d, board("board-01", ""))
	d.reapOnce()
	ck.Advance(time.Second)
	d.reapOnce()
	es := journal(t, path)
	if len(es) != 2 || es[0].Would != "admit" || es[1].Would != "end" {
		t.Fatalf("journal = %+v", es)
	}
	for _, e := range es {
		if e.Person != "alice" || e.KeyID != "alice@laptop" {
			t.Errorf("entry %+v", e)
		}
	}
}

// A refusal matched nobody: it keeps the key id, the unsettled entry
// too, and names no person.
func TestJournalRefusalKeepsKeyIDOnly(t *testing.T) {
	d, _, _ := newDaemon(t)
	path, _ := observing(t, d)
	d.soon = 10 * time.Millisecond
	setPlaces(d, board("board-01", "laptop/bob"))
	sock := startServe(t, d)
	wantPending(t, ask(t, sock, obsReqKeyID([]string{"ci", "alice"}, 1000, 77, "alice@laptop")))
	d.settling.Wait()
	es := rawJournal(t, path)
	if len(es) != 2 {
		t.Fatalf("journal = %+v", es)
	}
	for _, e := range es {
		if e.Person != "" || e.KeyID != "alice@laptop" {
			t.Errorf("entry %+v", e)
		}
	}
}
