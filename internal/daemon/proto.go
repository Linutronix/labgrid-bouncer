// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package daemon

import "fmt"

// ProtocolVersion is the version of the request and reply lines this
// program speaks; a line without one is version 0. Two versions are
// compatible when equal, and 0 with 1, as 1 only adds the version
// field. A change to what a field means needs a version compatible
// with no earlier one.
const ProtocolVersion = 1

// Compatible reports whether two sides speaking versions a and b
// understand each other.
func Compatible(a, b int) bool {
	if a == b {
		return true
	}
	return min(a, b) == 0 && max(a, b) == 1
}

// VersionError is a reply from a daemon whose protocol version is not
// compatible with this program's.
type VersionError struct{ Client, Daemon int }

func (e *VersionError) Error() string {
	return fmt.Sprintf("the daemon speaks protocol version %d, this program %d: restart the daemon",
		e.Daemon, e.Client)
}

// Request is one line of JSON sent by the check command.
type Request struct {
	Names       []string `json:"names"` // from principals or users file
	Fingerprint string   `json:"fingerprint"`
	PID         int      `json:"pid"`                  // sshd per-connection process
	Start       uint64   `json:"start"`                // its start time; 0: not supplied
	Login       string   `json:"login,omitempty"`      // account sshd passes as %u
	Observe     bool     `json:"observe,omitempty"`    // check ran in observe mode
	CheckDeny   string   `json:"check_deny,omitempty"` // the check's own refusal
	KeyID       string   `json:"key_id,omitempty"`     // the certificate's, printable
	Op          string   `json:"op,omitempty"`         // "" check, "status"
	User        string   `json:"user,omitempty"`       // status: explain this name
	// Probe: check --probe run by setup or check-setup. It is refused
	// like any caller that sshd did not start.
	Probe bool `json:"probe,omitempty"`
	// Nonce: a probe's, under which root's status reports what the
	// daemon could read of the caller (StatusProbe); a status
	// request's, asking for that result.
	Nonce string `json:"nonce,omitempty"`
	// Version is the protocol version the sender speaks; 0: none sent.
	Version int `json:"version,omitempty"`
}

// Reply is the one line of JSON sent back.
type Reply struct {
	Allow  bool   `json:"allow"`
	Reason string `json:"reason"`
	Mode   string `json:"mode,omitempty"` // the daemon's mode
	// Pending: an observation the daemon decides after replying, so
	// Allow and Reason say nothing about it.
	Pending bool `json:"pending,omitempty"`
	// Version is the daemon's ProtocolVersion; 0: an unversioned daemon.
	Version int `json:"version,omitempty"`

	code  string  // reason label for the metrics, never sent
	count countAs // which counter the reply goes to
}
