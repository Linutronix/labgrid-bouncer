// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
)

// validNonce is what --nonce accepts, within the daemon's bound.
var validNonce = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

func newNonce() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// probeIdentified asks root's status what the daemon could read of
// the probe that sent nonce. The probe is refused either way; a
// daemon that could not read what it reads for a real check refuses
// every login sshd sends it.
func probeIdentified(e setupEnv, socket, nonce string) error {
	p, found, err := e.ProbeResult(socket, nonce)
	if err != nil {
		return fmt.Errorf("could not ask the daemon what it read of the probe: %s", oneLine(err))
	}
	if !found {
		return fmt.Errorf("the daemon on %s has no result for the probe (is it another version of labgrid-bouncer?); it cannot be shown to identify the check", socket)
	}
	if p.Identified {
		return nil
	}
	return fmt.Errorf("the daemon could not identify the probe's process: %s; %s, so it would refuse every login the check asks about", p.Missing, probeCause(p.Missing))
}

func probeCause(missing string) string {
	switch {
	case strings.Contains(missing, "/proc"):
		return "the daemon cannot read /proc as a real check needs: likely it does not run as root, or it runs outside the unit setup writes (whose /proc is its own) without CAP_SYS_PTRACE on a host whose /proc is mounted with hidepid and a gid= group the daemon's process is not in; run it as root under that unit"
	case strings.Contains(missing, "primary group"):
		return "the command user's primary group must be the group named by socket_group in the configuration"
	case strings.Contains(missing, "peer credentials"):
		return "the check and the daemon must run in the same pid namespace"
	}
	return "the cause is not known"
}
