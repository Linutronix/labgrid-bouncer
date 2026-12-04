// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package follow

import (
	"testing"
	"time"

	"github.com/Linutronix/labgrid-bouncer/internal/picture"
)

// Every message from the coordinator stamps the picture; losing the
// connection does not.
func TestUpdatedStamped(t *testing.T) {
	c, st := start(t)
	if p, _ := st.Snapshot(); !p.Updated.IsZero() {
		t.Fatal("stamped before any message")
	}
	s := c.accept(t)
	t0 := time.Now()
	s.SendSync(1, placeUpdate("board-01", ""))
	p := waitFor(t, st, func(p picture.Picture) bool { return p.Complete })
	if p.Updated.Before(t0) || p.Updated.After(time.Now()) {
		t.Fatalf("updated = %v", p.Updated)
	}
	s.Drop()
	lost := waitFor(t, st, func(p picture.Picture) bool { return !p.Complete })
	if !lost.Updated.Equal(p.Updated) {
		t.Fatalf("loss changed the stamp: %v -> %v", p.Updated, lost.Updated)
	}
}
