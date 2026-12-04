// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

// Package picture holds the in-memory view of the coordinator's places
// and resources.
package picture

import (
	"context"
	"maps"
	"slices"
	"sync"
	"time"
)

// Place is a coordinator place.
type Place struct {
	Name      string
	Holder    string   // "host/user", empty when free
	Allowed   []string // "host/user" entries
	Resources []string // "exporter/group/cls/name"
}

// Resource is an exported resource.
type Resource struct {
	Exporter, Group, Name string
	Proxy                 string // exporting host's fqdn
	// ProxyRequired is the exporter's extra["proxy_required"]: clients
	// must reach the resource through Proxy.
	ProxyRequired bool
}

// Picture is the full view; Complete is false until the first full
// sync from the coordinator.
type Picture struct {
	Complete  bool
	Places    map[string]Place
	Resources map[string]Resource // key "exporter/group/name"
	// Updated is when the coordinator last sent anything; zero before
	// its first message.
	Updated time.Time
}

// Store is a versioned picture safe for concurrent use.
type Store struct {
	mu      sync.Mutex
	pic     Picture
	version uint64
	changed chan struct{} // closed and replaced on every Apply
}

// NewStore returns an incomplete, empty store at version 0.
func NewStore() *Store {
	return &Store{
		pic: Picture{
			Places:    map[string]Place{},
			Resources: map[string]Resource{},
		},
		changed: make(chan struct{}),
	}
}

// Snapshot returns a deep copy of the picture and its version.
func (s *Store) Snapshot() (Picture, uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := Picture{
		Complete:  s.pic.Complete,
		Updated:   s.pic.Updated,
		Places:    make(map[string]Place, len(s.pic.Places)),
		Resources: maps.Clone(s.pic.Resources),
	}
	for k, pl := range s.pic.Places {
		pl.Allowed = slices.Clone(pl.Allowed)
		pl.Resources = slices.Clone(pl.Resources)
		cp.Places[k] = pl
	}
	return cp, s.version
}

// Apply runs fn on the store's own picture under the lock, bumps the
// version and wakes waiters. fn must not retain p.
func (s *Store) Apply(fn func(p *Picture)) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(&s.pic)
	s.version++
	close(s.changed)
	s.changed = make(chan struct{})
	return s.version
}

// Wait blocks until the version exceeds after or ctx is done.
func (s *Store) Wait(ctx context.Context, after uint64) (uint64, error) {
	for {
		s.mu.Lock()
		v, ch := s.version, s.changed
		s.mu.Unlock()
		if v > after {
			return v, nil
		}
		select {
		case <-ch:
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
}
