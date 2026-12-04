// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/Linutronix/labgrid-bouncer/internal/config"
	"github.com/Linutronix/labgrid-bouncer/internal/daemon"
	"github.com/Linutronix/labgrid-bouncer/internal/identity"
)

const probeUsage = "usage: labgrid-bouncer check --probe [--no-socket] [--config path] [--nonce N]"

const probeTimeout = 2 * time.Second

// runProbe tells setup whether the check, run as the service user,
// can load its configuration and talk to the daemon. Any reply counts:
// the daemon refuses a caller that sshd did not start, and logs it at
// info as a probe when its parent is a root run of this program.
// Whether the daemon could identify the caller is asked of root's
// status by the --nonce sent here. It never writes to stdout, which
// sshd would read as an answer.
func runProbe(args []string, stderr io.Writer) int {
	cfgPath := config.DefaultPath
	socket := true
	nonce := ""
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "--no-socket":
			socket = false
		case a == "--config" && i+1 < len(args):
			i++
			cfgPath = args[i]
		case strings.HasPrefix(a, "--config="):
			cfgPath = strings.TrimPrefix(a, "--config=")
		case a == "--nonce" && i+1 < len(args) && validNonce.MatchString(args[i+1]):
			i++
			nonce = args[i]
		default:
			fmt.Fprintln(stderr, probeUsage)
			return 2
		}
	}
	fail := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "probe: "+format+"\n", a...)
		return 1
	}
	if err := configFileSafe(cfgPath); err != nil {
		return fail("configuration: %s %s, so the check refuses every login it decides: %s", cfgPath, fileWhy(err), oneLine(err))
	}
	cfg, _, err := config.LoadLenient(cfgPath)
	if err != nil {
		return fail("configuration: %s", oneLine(err))
	}
	if cfg.Users != "" {
		if err := configFileSafe(cfg.Users); err != nil {
			return fail("users file: %s %s, so the check does not read it: %s", cfg.Users, fileWhy(err), oneLine(err))
		}
		if _, err := identity.LoadUsers(cfg.Users); err != nil {
			return fail("users file: %s", oneLine(err))
		}
	}
	if !socket {
		return 0
	}
	c, err := net.DialTimeout("unix", cfg.Socket, probeTimeout)
	if err != nil {
		return fail("socket %s: %s", cfg.Socket, oneLine(err))
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(probeTimeout))
	b, _ := json.Marshal(daemon.Request{Probe: true, Nonce: nonce, Version: daemon.ProtocolVersion})
	line, _, err := daemon.Exchange(c, b, 64<<10)
	if err != nil && !errors.Is(err, daemon.ErrNoReply) {
		return fail("socket %s: %s", cfg.Socket, oneLine(err))
	}
	var rep daemon.Reply
	if err != nil || json.Unmarshal(line, &rep) != nil {
		return fail("socket %s: no reply from the daemon", cfg.Socket)
	}
	if !daemon.Compatible(daemon.ProtocolVersion, rep.Version) {
		return fail("socket %s: %s", cfg.Socket,
			(&daemon.VersionError{Client: daemon.ProtocolVersion, Daemon: rep.Version}).Error())
	}
	return 0
}

func oneLine(err error) string {
	return strings.Join(strings.Fields(err.Error()), " ")
}
