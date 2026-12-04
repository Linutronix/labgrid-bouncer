// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"unicode"
)

// DefaultCoordinatorPort is labgrid's; its client and exporter add it
// to an address given without a port.
const DefaultCoordinatorPort = "20408"

// NormalizeCoordinator returns addr as HOST:PORT, adding
// DefaultCoordinatorPort when addr has no port. An IPv6 literal, with
// or without brackets, is bracketed. gRPC would otherwise read a bare
// host with its own default port.
func NormalizeCoordinator(addr string) (string, error) {
	if addr == "" || strings.IndexFunc(addr, unicode.IsSpace) >= 0 {
		return "", errors.New("empty or contains blanks")
	}
	if strings.ContainsAny(addr, "/") {
		return "", errors.New("must be HOST or HOST:PORT")
	}
	if h, ok := strings.CutPrefix(addr, "["); ok && strings.HasSuffix(h, "]") {
		if _, err := netip.ParseAddr(strings.TrimSuffix(h, "]")); err != nil {
			return "", errors.New("brackets must hold an IPv6 address")
		}
		return addr + ":" + DefaultCoordinatorPort, nil
	}
	if a, err := netip.ParseAddr(addr); err == nil {
		return net.JoinHostPort(a.String(), DefaultCoordinatorPort), nil
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		if strings.ContainsAny(addr, ":[]") {
			return "", errors.New("must be HOST or HOST:PORT, with an IPv6 address in brackets")
		}
		return addr + ":" + DefaultCoordinatorPort, nil
	}
	n, err := strconv.Atoi(port)
	if host == "" || err != nil || n < 1 || n > 65535 {
		return "", errors.New("needs a host and a port from 1 to 65535")
	}
	if strings.Contains(host, ":") {
		if _, err := netip.ParseAddr(host); err != nil {
			return "", errors.New("brackets must hold an IPv6 address")
		}
	}
	return addr, nil
}
