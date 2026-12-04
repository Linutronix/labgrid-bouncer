// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package follow

import (
	"errors"

	"context"
	"google.golang.org/grpc"
	"testing"
	"time"

	"github.com/Linutronix/labgrid-bouncer/internal/pb"
	"github.com/Linutronix/labgrid-bouncer/internal/picture"
)

func start(t *testing.T) (*fakeCoord, *picture.Store) {
	t.Helper()
	c := newFakeCoord(t)
	st := picture.NewStore()
	f := &Follower{
		Addr: "fake", Name: "bouncer/rack-01", Store: st, Dial: c.dial,
		minDelay: 5 * time.Millisecond, maxDelay: 20 * time.Millisecond,
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != context.Canceled {
			t.Errorf("Run returned %v, want context.Canceled", err)
		}
	})
	return c, st
}

// waitFor blocks until cond holds for the picture.
func waitFor(t *testing.T, st *picture.Store, cond func(picture.Picture) bool) picture.Picture {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var v uint64
	for {
		p, ver := st.Snapshot()
		if cond(p) {
			return p
		}
		v = ver
		if _, err := st.Wait(ctx, v); err != nil {
			t.Fatalf("condition not reached: %+v", p)
		}
	}
}

func TestSnapshotThenComplete(t *testing.T) {
	c, st := start(t)
	s := c.accept(t)
	s.Send(resUpdate("rack-01", "board-01", "ttyUSB0", "rack-01.example"),
		resUpdate("rack-01", "board-02", "ttyUSB0", ""))
	s.Send(placeUpdate("board-01", "laptop/alice", "laptop/bob"))
	p := waitFor(t, st, func(p picture.Picture) bool {
		return len(p.Resources) == 2 && len(p.Places) == 1
	})
	if p.Complete {
		t.Fatal("complete before the sync echo")
	}
	if got := p.Resources["rack-01/board-01/ttyUSB0"].Proxy; got != "rack-01.example" {
		t.Errorf("proxy = %q", got)
	}
	if got := p.Resources["rack-01/board-02/ttyUSB0"].Proxy; got != "" {
		t.Errorf("proxy = %q, want empty", got)
	}
	pl := p.Places["board-01"]
	if pl.Holder != "laptop/alice" || len(pl.Allowed) != 1 ||
		pl.Allowed[0] != "laptop/bob" || len(pl.Resources) != 1 {
		t.Errorf("place = %+v", pl)
	}
	s.SendSync(1)
	waitFor(t, st, func(p picture.Picture) bool { return p.Complete })
}

func TestSyncWithOtherIDIgnored(t *testing.T) {
	c, st := start(t)
	s := c.accept(t)
	s.SendSync(2, placeUpdate("board-01", ""))
	p := waitFor(t, st, func(p picture.Picture) bool { return len(p.Places) == 1 })
	if p.Complete {
		t.Fatal("complete on a foreign sync id")
	}
}

func TestPlaceUpdateAndDelete(t *testing.T) {
	c, st := start(t)
	s := c.accept(t)
	s.SendSync(1, placeUpdate("board-01", ""), placeUpdate("board-02", ""))
	waitFor(t, st, func(p picture.Picture) bool { return p.Complete })
	s.Send(placeUpdate("board-01", "laptop/alice"))
	waitFor(t, st, func(p picture.Picture) bool {
		return p.Places["board-01"].Holder == "laptop/alice"
	})
	s.Send(delPlaceUpdate("board-02"))
	p := waitFor(t, st, func(p picture.Picture) bool { return len(p.Places) == 1 })
	if _, ok := p.Places["board-02"]; ok {
		t.Error("board-02 still present")
	}
}

func TestResourceDelete(t *testing.T) {
	c, st := start(t)
	s := c.accept(t)
	s.SendSync(1, resUpdate("rack-01", "board-01", "ttyUSB0", ""),
		resUpdate("rack-01", "board-02", "ttyUSB0", ""))
	waitFor(t, st, func(p picture.Picture) bool { return len(p.Resources) == 2 })
	s.Send(delResUpdate("rack-01", "board-01", "ttyUSB0"))
	p := waitFor(t, st, func(p picture.Picture) bool { return len(p.Resources) == 1 })
	if _, ok := p.Resources["rack-01/board-02/ttyUSB0"]; !ok {
		t.Errorf("wrong resource kept: %+v", p.Resources)
	}
}

func TestStreamDropMarksIncompleteAndRedials(t *testing.T) {
	c, st := start(t)
	s := c.accept(t)
	s.SendSync(1, placeUpdate("board-01", ""), placeUpdate("board-02", ""))
	waitFor(t, st, func(p picture.Picture) bool { return p.Complete })
	s.Drop()
	p := waitFor(t, st, func(p picture.Picture) bool { return !p.Complete })
	if len(p.Places) != 2 {
		t.Errorf("places dropped on loss: %+v", p.Places)
	}
	s2 := c.accept(t)
	s2.Send(placeUpdate("board-01", "laptop/bob"))
	p = waitFor(t, st, func(p picture.Picture) bool {
		return p.Places["board-01"].Holder == "laptop/bob"
	})
	if p.Complete {
		t.Error("complete before the new sync echo")
	}
	if _, ok := p.Places["board-02"]; ok {
		t.Error("stale place survived the resync")
	}
	s2.SendSync(1)
	waitFor(t, st, func(p picture.Picture) bool { return p.Complete })
}

func TestSendsStartupSubscribeSync(t *testing.T) {
	c, _ := start(t)
	m := c.accept(t).Received(t, 4)
	if st := m[0].GetStartup(); st == nil || st.Version != "26.0.1" ||
		st.Name != "bouncer/rack-01" {
		t.Errorf("msg 0 = %v", m[0])
	}
	if s := m[1].GetSubscribe(); s == nil || !s.GetAllPlaces() {
		t.Errorf("msg 1 = %v", m[1])
	}
	if s := m[2].GetSubscribe(); s == nil || !s.GetAllResources() {
		t.Errorf("msg 2 = %v", m[2])
	}
	if s := m[3].GetSync(); s == nil || s.Id != 1 {
		t.Errorf("msg 3 = %v", m[3])
	}
}

func TestDialFailureRetries(t *testing.T) {
	c := newFakeCoord(t)
	st := picture.NewStore()
	calls := make(chan struct{}, 16)
	f := &Follower{
		Addr: "fake", Name: "bouncer/rack-01", Store: st,
		Dial: func(ctx context.Context, addr string) (*grpc.ClientConn, error) {
			calls <- struct{}{}
			if len(calls) < 3 {
				return nil, errors.New("refused")
			}
			return c.dial(ctx, addr)
		},
		minDelay: time.Millisecond, maxDelay: 4 * time.Millisecond,
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = f.Run(ctx) }()
	c.accept(t)
}

func TestProxyRequiredFromExtra(t *testing.T) {
	withExtra := func(name string, v *pb.MapValue) *pb.UpdateResponse {
		u := resUpdate("rack-01", "g", name, "rack-01.example")
		if v != nil {
			u.GetResource().Extra["proxy_required"] = v
		}
		return u
	}
	c, st := start(t)
	s := c.accept(t)
	s.SendSync(1,
		withExtra("yes", &pb.MapValue{Kind: &pb.MapValue_BoolValue{BoolValue: true}}),
		withExtra("no", &pb.MapValue{Kind: &pb.MapValue_BoolValue{BoolValue: false}}),
		withExtra("absent", nil),
		withExtra("string", &pb.MapValue{Kind: &pb.MapValue_StringValue{StringValue: "true"}}),
	)
	p := waitFor(t, st, func(p picture.Picture) bool { return p.Complete })
	for name, want := range map[string]bool{"yes": true, "no": false, "absent": false, "string": false} {
		if got := p.Resources["rack-01/g/"+name].ProxyRequired; got != want {
			t.Errorf("%s: ProxyRequired = %v, want %v", name, got, want)
		}
	}
}

func TestRedialDelayLeavesMostOfTheGrace(t *testing.T) {
	for _, c := range []struct{ grace, want time.Duration }{
		{0, 10 * time.Second},
		{15 * time.Second, 3 * time.Second},
		{2 * time.Second, time.Second},
		{2 * time.Minute, 10 * time.Second},
	} {
		if got := maxRedialDelay(c.grace); got != c.want {
			t.Errorf("maxRedialDelay(%v) = %v, want %v", c.grace, got, c.want)
		}
	}
}
