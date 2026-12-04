// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/Linutronix/labgrid-bouncer/internal/sshdconf"
)

// ErrNoUserTools is returned where groupadd or useradd is missing.
var ErrNoUserTools = errors.New("install: groupadd and useradd not found")

// colonField returns field idx of the line of file whose first
// field is name.
func colonField(s sshdconf.Sys, file, name string, idx int) (string, bool) {
	data, err := os.ReadFile(s.Root + file)
	if err != nil {
		return "", false
	}
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Split(line, ":")
		if len(f) > idx && f[0] == name {
			return f[idx], true
		}
	}
	return "", false
}

// UserExists reports what is there, so that setup can put the
// flags in the record before it creates anything.
func UserExists(s sshdconf.Sys) (user, group bool) {
	_, user = colonField(s, "/etc/passwd", ServiceUser, 3)
	_, group = colonField(s, "/etc/group", ServiceUser, 2)
	return user, group
}

// findTool looks for a command the way sshdconf looks for sshd: on
// PATH for a real host, under Root/usr/sbin otherwise. It returns
// the path to run: PATH may lack the sbin directories (plain su).
func findTool(s sshdconf.Sys, name string) (string, bool) {
	if s.Root == "" {
		if p, err := exec.LookPath(name); err == nil {
			return p, true
		}
	}
	p := s.Root + "/usr/sbin/" + name
	_, err := os.Stat(p)
	return p, err == nil
}

func run(ctx context.Context, s sshdconf.Sys, tool string, arg ...string) error {
	if s.Run == nil {
		return errors.New("install: no command runner configured")
	}
	path, ok := findTool(s, tool)
	if !ok {
		return fmt.Errorf("install: %s not found", tool)
	}
	if _, err := s.Run(ctx, path, arg...); err != nil {
		return fmt.Errorf("%s: %w", tool, err)
	}
	return nil
}

func has(s sshdconf.Sys, name string) bool { _, ok := findTool(s, name); return ok }

// EnsureUser creates the group and the user ServiceUser if
// missing. The group is the user's primary group (--gid, not
// --groups): the daemon's socket rule compares the caller's
// primary gid with the socket group. Without groupadd or useradd
// it returns ErrNoUserTools. An existing user whose primary group
// is not the group of that name is an error.
func EnsureUser(ctx context.Context, s sshdconf.Sys) error {
	hasUser, hasGroup := UserExists(s)
	if hasUser {
		ugid, _ := colonField(s, "/etc/passwd", ServiceUser, 3)
		ggid, ok := colonField(s, "/etc/group", ServiceUser, 2)
		if !ok || ggid != ugid {
			return fmt.Errorf("install: user %s exists but its primary group is not the group %s", ServiceUser, ServiceUser)
		}
		return nil
	}
	if (!hasGroup && !has(s, "groupadd")) || !has(s, "useradd") {
		return ErrNoUserTools
	}
	if !hasGroup {
		if err := run(ctx, s, "groupadd", "--system", ServiceUser); err != nil {
			return err
		}
	}
	return run(ctx, s, "useradd", "--system", "--gid", ServiceUser,
		"--no-create-home", "--home-dir", "/nonexistent",
		"--shell", "/usr/sbin/nologin", ServiceUser)
}

// ErrGroupRestored is returned (wrapped, after the work is done)
// when userdel removed a group setup had not created and RemoveUser
// recreated it.
var ErrGroupRestored = errors.New("install: userdel removed a pre-existing group; it was recreated")

// ErrGroupLost is returned when userdel removed a group setup had
// not created and recreating it failed.
var ErrGroupLost = errors.New("install: pre-existing group lost")

// RemoveUser deletes the user, then the group if it still exists
// (some userdel remove the user's own group); what is already gone
// is not an error. The flags say what setup created. userdel with
// USERGROUPS_ENAB also removes a same-named group nobody else uses,
// including one setup did not create: that group is recreated with
// its gid and ErrGroupRestored is returned.
func RemoveUser(ctx context.Context, s sshdconf.Sys, user, group bool) error {
	hasUser, hasGroup := UserExists(s)
	gid, _ := colonField(s, "/etc/group", ServiceUser, 2)
	if user && hasUser {
		if err := run(ctx, s, "userdel", ServiceUser); err != nil {
			return err
		}
		_, still := colonField(s, "/etc/group", ServiceUser, 2)
		if hasGroup && !group && !still {
			if err := run(ctx, s, "groupadd", "--system", "--gid", gid, ServiceUser); err != nil {
				return fmt.Errorf("%w: group %s (gid %s) was removed together with the user and could not be recreated: %w",
					ErrGroupLost, ServiceUser, gid, err)
			}
			return ErrGroupRestored
		}
		hasGroup = still
	}
	if group && hasGroup {
		return run(ctx, s, "groupdel", ServiceUser)
	}
	return nil
}

// GroupGID returns the gid of the group ServiceUser.
func GroupGID(s sshdconf.Sys) (string, bool) {
	return colonField(s, "/etc/group", ServiceUser, 2)
}

// RestoreGroup creates the group ServiceUser with gid when it is
// missing.
func RestoreGroup(ctx context.Context, s sshdconf.Sys, gid string) error {
	if _, ok := GroupGID(s); ok {
		return nil
	}
	return run(ctx, s, "groupadd", "--system", "--gid", gid, ServiceUser)
}
