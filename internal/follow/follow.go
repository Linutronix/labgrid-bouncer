// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

// Package follow keeps a picture.Store current by following a stock
// labgrid coordinator as an ordinary client.
package follow

import (
	"context"
	"io"
	"log/slog"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/keepalive"

	"github.com/Linutronix/labgrid-bouncer/internal/pb"
	"github.com/Linutronix/labgrid-bouncer/internal/picture"
)

const (
	labgridVersion = "26.0.1"
	syncID         = 1
	minBackoff     = time.Second
	maxBackoff     = 10 * time.Second
)

// Follower mirrors the coordinator's places and resources into Store.
type Follower struct {
	Addr  string
	Name  string // session name, "bouncer/<host>"
	Store *picture.Store
	Log   *slog.Logger
	// Dial connects to the coordinator; nil dials Addr in plaintext.
	Dial func(ctx context.Context, addr string) (*grpc.ClientConn, error)

	// Grace is the daemon's coordinator_grace; it bounds the delay
	// between redials while the coordinator is lost.
	Grace time.Duration

	// Backoff bounds; zero means the defaults. Tests shrink them.
	minDelay, maxDelay time.Duration
}

// maxRedialDelay keeps redials at most a fifth of grace apart, so that
// a coordinator back within most of the grace is seen before sessions
// end; zero grace keeps the default bound.
func maxRedialDelay(grace time.Duration) time.Duration {
	if grace <= 0 {
		return maxBackoff
	}
	return min(maxBackoff, max(minBackoff, grace/5))
}

// defaultDial uses keepalive pings every 10 s: the stock coordinator
// closes clients that ping more often than every 5 s.
func defaultDial(_ context.Context, addr string) (*grpc.ClientConn, error) {
	return grpc.NewClient(addr,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{
			Time:                10 * time.Second,
			Timeout:             10 * time.Second,
			PermitWithoutStream: true,
		}))
}

// Run follows the coordinator until ctx ends, redialing with backoff.
// It returns ctx.Err().
func (f *Follower) Run(ctx context.Context) error {
	lo, hi := f.minDelay, f.maxDelay
	if lo == 0 {
		lo = minBackoff
	}
	if hi == 0 {
		hi = maxRedialDelay(f.Grace)
	}
	log := f.Log
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	delay := lo
	for {
		complete, err := f.session(ctx, log)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		f.Store.Apply(func(p *picture.Picture) { p.Complete = false })
		log.Warn("coordinator connection lost", "addr", f.Addr, "err", err)
		if complete {
			delay = lo
		}
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return ctx.Err()
		}
		delay = min(delay*2, hi)
	}
}

// session runs one connection and reports whether it reached a
// complete snapshot.
func (f *Follower) session(ctx context.Context, log *slog.Logger) (bool, error) {
	dial := f.Dial
	if dial == nil {
		dial = defaultDial
	}
	conn, err := dial(ctx, f.Addr)
	if err != nil {
		return false, err
	}
	defer conn.Close()
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stream, err := pb.NewCoordinatorClient(conn).ClientStream(sctx)
	if err != nil {
		return false, err
	}
	log.Info("coordinator connected", "addr", f.Addr)
	msgs := []*pb.ClientInMessage{
		{Kind: &pb.ClientInMessage_Startup{Startup: &pb.StartupDone{
			Version: labgridVersion, Name: f.Name}}},
		{Kind: &pb.ClientInMessage_Subscribe{Subscribe: &pb.Subscribe{
			Kind: &pb.Subscribe_AllPlaces{AllPlaces: true}}}},
		{Kind: &pb.ClientInMessage_Subscribe{Subscribe: &pb.Subscribe{
			Kind: &pb.Subscribe_AllResources{AllResources: true}}}},
		{Kind: &pb.ClientInMessage_Sync{Sync: &pb.Sync{Id: syncID}}},
	}
	for _, m := range msgs {
		if err := stream.Send(m); err != nil {
			return false, err
		}
	}
	complete, first := false, true
	for {
		out, err := stream.Recv()
		if err != nil {
			return complete, err
		}
		reset := first
		first = false
		done := out.Sync != nil && out.Sync.Id == syncID
		now := time.Now()
		f.Store.Apply(func(p *picture.Picture) {
			p.Updated = now
			if reset {
				clear(p.Places)
				clear(p.Resources)
			}
			for _, u := range out.Updates {
				applyUpdate(p, u)
			}
			if done {
				p.Complete = true
			}
		})
		if done && !complete {
			complete = true
			log.Info("coordinator snapshot complete", "addr", f.Addr)
		}
	}
}

func resourceKey(p *pb.Resource_Path) string {
	return p.GetExporterName() + "/" + p.GetGroupName() + "/" +
		p.GetResourceName()
}

func applyUpdate(p *picture.Picture, u *pb.UpdateResponse) {
	switch k := u.Kind.(type) {
	case *pb.UpdateResponse_Resource:
		r := k.Resource
		path := r.GetPath()
		res := picture.Resource{
			Exporter: path.GetExporterName(),
			Group:    path.GetGroupName(),
			Name:     path.GetResourceName(),
		}
		if v, ok := r.GetExtra()["proxy"]; ok {
			res.Proxy = v.GetStringValue()
		}
		// Only a real bool counts; anything else is false.
		if v, ok := r.GetExtra()["proxy_required"]; ok {
			if _, isBool := v.GetKind().(*pb.MapValue_BoolValue); isBool {
				res.ProxyRequired = v.GetBoolValue()
			}
		}
		p.Resources[resourceKey(path)] = res
	case *pb.UpdateResponse_DelResource:
		delete(p.Resources, resourceKey(k.DelResource))
	case *pb.UpdateResponse_Place:
		pl := k.Place
		p.Places[pl.GetName()] = picture.Place{
			Name:      pl.GetName(),
			Holder:    pl.GetAcquired(),
			Allowed:   append([]string(nil), pl.GetAllowed()...),
			Resources: append([]string(nil), pl.GetAcquiredResources()...),
		}
	case *pb.UpdateResponse_DelPlace:
		delete(p.Places, k.DelPlace)
	}
}
