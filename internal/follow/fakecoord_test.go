// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package follow

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	"github.com/Linutronix/labgrid-bouncer/internal/pb"
)

// fakeCoord is an in-process coordinator whose ClientStream hands each
// accepted stream to the test.
type fakeCoord struct {
	pb.UnimplementedCoordinatorServer
	lis     *bufconn.Listener
	srv     *grpc.Server
	streams chan *fakeStream
}

type fakeStream struct {
	out  chan *pb.ClientOutMessage
	drop chan struct{}

	mu   sync.Mutex
	recv []*pb.ClientInMessage
	got  chan struct{} // signalled on every received message
}

func newFakeCoord(t *testing.T) *fakeCoord {
	t.Helper()
	c := &fakeCoord{
		lis:     bufconn.Listen(1 << 16),
		srv:     grpc.NewServer(),
		streams: make(chan *fakeStream, 8),
	}
	pb.RegisterCoordinatorServer(c.srv, c)
	go func() { _ = c.srv.Serve(c.lis) }()
	t.Cleanup(c.srv.Stop)
	return c
}

func (c *fakeCoord) dial(ctx context.Context, _ string) (*grpc.ClientConn, error) {
	return grpc.NewClient("passthrough:///fake",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return c.lis.DialContext(ctx)
		}))
}

// accept waits for the next client stream.
func (c *fakeCoord) accept(t *testing.T) *fakeStream {
	t.Helper()
	select {
	case s := <-c.streams:
		return s
	case <-time.After(2 * time.Second):
		t.Fatal("no client stream")
		return nil
	}
}

func (c *fakeCoord) ClientStream(srv grpc.BidiStreamingServer[pb.ClientInMessage, pb.ClientOutMessage]) error {
	s := &fakeStream{
		out:  make(chan *pb.ClientOutMessage, 64),
		drop: make(chan struct{}),
		got:  make(chan struct{}, 64),
	}
	c.streams <- s
	go func() {
		for {
			m, err := srv.Recv()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.recv = append(s.recv, m)
			s.mu.Unlock()
			s.got <- struct{}{}
		}
	}()
	for {
		select {
		case m := <-s.out:
			if err := srv.Send(m); err != nil {
				return err
			}
		case <-s.drop:
			return nil
		case <-srv.Context().Done():
			return nil
		}
	}
}

// Send queues one message made of the given updates.
func (s *fakeStream) Send(updates ...*pb.UpdateResponse) {
	s.out <- &pb.ClientOutMessage{Updates: updates}
}

// SendSync queues the sync echo, optionally with updates.
func (s *fakeStream) SendSync(id uint64, updates ...*pb.UpdateResponse) {
	s.out <- &pb.ClientOutMessage{Sync: &pb.Sync{Id: id}, Updates: updates}
}

// Drop ends the stream from the server side.
func (s *fakeStream) Drop() { close(s.drop) }

// Received waits for n client messages and returns them.
func (s *fakeStream) Received(t *testing.T, n int) []*pb.ClientInMessage {
	t.Helper()
	deadline := time.After(2 * time.Second)
	for {
		s.mu.Lock()
		if len(s.recv) >= n {
			r := append([]*pb.ClientInMessage(nil), s.recv...)
			s.mu.Unlock()
			return r
		}
		s.mu.Unlock()
		select {
		case <-s.got:
		case <-deadline:
			t.Fatalf("client sent fewer than %d messages", n)
		}
	}
}

func resUpdate(exporter, group, name, proxy string) *pb.UpdateResponse {
	r := &pb.Resource{Path: &pb.Resource_Path{
		ExporterName: &exporter, GroupName: group, ResourceName: name}}
	if proxy != "" {
		r.Extra = map[string]*pb.MapValue{
			"proxy": {Kind: &pb.MapValue_StringValue{StringValue: proxy}}}
	}
	return &pb.UpdateResponse{Kind: &pb.UpdateResponse_Resource{Resource: r}}
}

func delResUpdate(exporter, group, name string) *pb.UpdateResponse {
	return &pb.UpdateResponse{Kind: &pb.UpdateResponse_DelResource{
		DelResource: &pb.Resource_Path{
			ExporterName: &exporter, GroupName: group, ResourceName: name}}}
}

func placeUpdate(name, holder string, allowed ...string) *pb.UpdateResponse {
	p := &pb.Place{Name: name, Allowed: allowed,
		AcquiredResources: []string{"rack-01/" + name + "/NetworkSerialPort/ttyUSB0"}}
	if holder != "" {
		p.Acquired = &holder
	}
	return &pb.UpdateResponse{Kind: &pb.UpdateResponse_Place{Place: p}}
}

func delPlaceUpdate(name string) *pb.UpdateResponse {
	return &pb.UpdateResponse{Kind: &pb.UpdateResponse_DelPlace{DelPlace: name}}
}
