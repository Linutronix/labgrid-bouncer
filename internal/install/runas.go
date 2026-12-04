// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/Linutronix/labgrid-bouncer/internal/sshdconf"
)

// RunAsTool returns setpriv, or else runuser, or an error naming the
// package that provides them.
func RunAsTool(s sshdconf.Sys) (string, error) {
	for _, name := range []string{"setpriv", "runuser"} {
		if p, ok := findToolIn(s, name); ok {
			return p, nil
		}
	}
	return "", errors.New("install: neither setpriv nor runuser was found; install util-linux (on Debian 11 and older, the setpriv package)")
}

// RunAs runs argv as user with its primary and supplementary
// groups, as sshd's subprocess() runs the command user (initgroups,
// then setresgid and setresuid), so that a permission problem shows as
// sshd would meet it. setpriv gets numeric ids: older util-linux takes
// no names. The command is stopped after timeout.
func RunAs(ctx context.Context, s sshdconf.Sys, user string, timeout time.Duration, argv ...string) error {
	if s.Run == nil {
		return errors.New("install: no command runner configured")
	}
	tool, err := RunAsTool(s)
	if err != nil {
		return err
	}
	var args []string
	if filepath.Base(tool) == "setpriv" {
		uid, ok1 := colonField(s, "/etc/passwd", user, 2)
		gid, ok2 := colonField(s, "/etc/passwd", user, 3)
		if !ok1 || !ok2 {
			return fmt.Errorf("install: user %s not found in /etc/passwd", user)
		}
		args = []string{"--reuid=" + uid, "--regid=" + gid, "--init-groups", "--"}
	} else {
		args = []string{"-u", user, "--"}
	}
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	_, err = s.Run(tctx, tool, append(args, argv...)...)
	switch {
	case err == nil:
		return nil
	case errors.Is(tctx.Err(), context.DeadlineExceeded) && ctx.Err() == nil:
		return fmt.Errorf("as %s: %s did not finish within %v; it was stopped", user, argv[0], timeout)
	default:
		return fmt.Errorf("as %s: %w", user, err)
	}
}

// findToolIn is findTool over the usual bin and sbin directories.
func findToolIn(s sshdconf.Sys, name string) (string, bool) {
	if p, ok := findTool(s, name); ok {
		return p, true
	}
	for _, d := range []string{"/usr/bin/", "/bin/", "/sbin/"} {
		if _, err := os.Stat(s.Root + d + name); err == nil {
			return s.Root + d + name, true
		}
	}
	return "", false
}
