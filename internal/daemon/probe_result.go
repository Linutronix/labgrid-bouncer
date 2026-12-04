// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package daemon

import (
	"encoding/json"
	"fmt"
	"slices"
	"sync"
	"time"
)

const (
	maxNonce  = 64              // longer nonces leave no result
	maxProbes = 8               // results kept, oldest dropped first
	probeKeep = 5 * time.Minute // a result is answered this long
)

// StatusProbe is what the daemon could read of a probe's caller, as
// it reads it for a real check: the peer's credentials, a primary
// group equal to the socket group, the caller's process and its
// parent in /proc. The probe is refused either way; Missing names the
// first thing that could not be read.
type StatusProbe struct {
	Nonce      string `json:"nonce"`
	Identified bool   `json:"identified"`
	Missing    string `json:"missing,omitempty"`
}

type probeEntry struct {
	at time.Time
	StatusProbe
}

// probeMemo keeps the last few probe results, keyed by nonce.
type probeMemo struct {
	mu   sync.Mutex
	list []probeEntry
}

func (m *probeMemo) put(now time.Time, p StatusProbe) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.list = slices.DeleteFunc(m.list, func(e probeEntry) bool {
		return e.Nonce == p.Nonce || now.Sub(e.at) > probeKeep
	})
	if len(m.list) >= maxProbes {
		m.list = m.list[len(m.list)-maxProbes+1:]
	}
	m.list = append(m.list, probeEntry{now, p})
}

func (m *probeMemo) get(now time.Time, nonce string) *StatusProbe {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range m.list {
		if e.Nonce == nonce && now.Sub(e.at) <= probeKeep {
			p := e.StatusProbe
			return &p
		}
	}
	return nil
}

// noteProbe records a probe's result when the request carries a
// usable nonce; missing "" means identified.
func (d *Daemon) noteProbe(req Request, missing string) {
	if !req.Probe || req.Nonce == "" || len(req.Nonce) > maxNonce {
		return
	}
	d.probes.put(d.now(), StatusProbe{Nonce: req.Nonce, Identified: missing == "", Missing: missing})
}

// noteRefusedProbe records a probe refused before its request was
// parsed.
func (d *Daemon) noteRefusedProbe(line []byte, missing string) {
	var req Request
	if json.Unmarshal(line, &req) == nil {
		d.noteProbe(req, missing)
	}
}

// probeParentRead records whether the probe's parent, the process a
// real check names, can be read as a real check's is.
func (d *Daemon) probeParentRead(req Request, peer Peer, parent int, parentOK bool) {
	if !req.Probe {
		return
	}
	switch {
	case !parentOK:
		d.noteProbe(req, fmt.Sprintf("the parent of the caller's process (pid %d) could not be read in /proc", peer.PID))
	case !d.readable(parent):
		d.noteProbe(req, fmt.Sprintf("the caller's parent (pid %d) could not be read in /proc", parent))
	default:
		d.noteProbe(req, "")
	}
}

func (d *Daemon) readable(pid int) bool {
	_, uidOK := d.Procs.UID(pid)
	_, startOK := d.Procs.Start(pid)
	return uidOK && startOK
}

// AskProbe asks root's status for the result of the probe that sent
// nonce; found is false when the daemon has none.
func AskProbe(socket, nonce string, timeout time.Duration) (p StatusProbe, found bool, err error) {
	st, err := askStatus(socket, Request{Op: "status", Nonce: nonce, Version: ProtocolVersion}, timeout)
	if err != nil || st.Probe == nil {
		return StatusProbe{}, false, err
	}
	return *st.Probe, true, nil
}
