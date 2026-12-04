// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package picture

import (
	"context"
	"errors"
	"testing"
	"time"
)

func seed(s *Store) {
	s.Apply(func(p *Picture) {
		p.Complete = true
		p.Places["board-01"] = Place{
			Name:      "board-01",
			Holder:    "laptop/alice",
			Allowed:   []string{"laptop/bob"},
			Resources: []string{"rack-01/g/Cls/r"},
		}
		p.Resources["rack-01/g/r"] = Resource{Exporter: "rack-01", Group: "g", Name: "r"}
	})
}

func TestSnapshotIsCopy(t *testing.T) {
	s := NewStore()
	seed(s)
	snap, _ := s.Snapshot()
	snap.Complete = false
	snap.Places["board-01"].Allowed[0] = "x"
	snap.Places["board-01"].Resources[0] = "x"
	snap.Places["board-02"] = Place{Name: "board-02"}
	delete(snap.Resources, "rack-01/g/r")

	next, _ := s.Snapshot()
	if !next.Complete {
		t.Error("Complete changed")
	}
	if len(next.Places) != 1 || len(next.Resources) != 1 {
		t.Fatalf("maps changed: %+v", next)
	}
	pl := next.Places["board-01"]
	if pl.Allowed[0] != "laptop/bob" || pl.Resources[0] != "rack-01/g/Cls/r" {
		t.Errorf("slices changed: %+v", pl)
	}
}

func TestApplyBumpsVersion(t *testing.T) {
	s := NewStore()
	p, v := s.Snapshot()
	if v != 0 || p.Complete || p.Places == nil || p.Resources == nil {
		t.Fatalf("fresh store: %+v v=%d", p, v)
	}
	if got := s.Apply(func(*Picture) {}); got != 1 {
		t.Fatalf("Apply = %d, want 1", got)
	}
	if _, v := s.Snapshot(); v != 1 {
		t.Fatalf("version = %d, want 1", v)
	}
}

func TestWaitReturnsOnApply(t *testing.T) {
	s := NewStore()
	_, v := s.Snapshot()
	got := make(chan uint64, 1)
	go func() {
		nv, err := s.Wait(context.Background(), v)
		if err != nil {
			t.Error(err)
		}
		got <- nv
	}()
	time.Sleep(20 * time.Millisecond)
	s.Apply(func(*Picture) {})
	select {
	case nv := <-got:
		if nv != v+1 {
			t.Fatalf("got %d, want %d", nv, v+1)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Wait did not return")
	}
}

func TestWaitReturnsImmediatelyWhenBehind(t *testing.T) {
	s := NewStore()
	s.Apply(func(*Picture) {})
	nv, err := s.Wait(context.Background(), 0)
	if err != nil || nv != 1 {
		t.Fatalf("got %d, %v", nv, err)
	}
}

func TestWaitHonoursContext(t *testing.T) {
	s := NewStore()
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { _, err := s.Wait(ctx, 0); errc <- err }()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case err := <-errc:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Wait did not return")
	}
}
