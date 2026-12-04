// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Linutronix/labgrid-bouncer/internal/sshdconf"
)

type userHost struct {
	sshdconf.Sys
	calls []string
	put   func(p, c string)
}

// newUserHost makes a root with the given tools and passwd and
// group files; Run only records.
func newUserHost(t *testing.T, tools []string, passwd, group string) *userHost {
	t.Helper()
	h := &userHost{}
	h.Root = t.TempDir()
	h.Run = func(_ context.Context, name string, arg ...string) ([]byte, error) {
		h.calls = append(h.calls, strings.Join(append([]string{name}, arg...), " "))
		return nil, nil
	}
	put := func(p, c string) {
		full := h.Root + p
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, tool := range tools {
		put("/usr/sbin/"+tool, "")
	}
	put("/etc/passwd", passwd)
	put("/etc/group", group)
	h.put = put
	return h
}

var allTools = []string{"groupadd", "useradd", "userdel", "groupdel"}

const (
	rootPasswd = "root:x:0:0:root:/root:/bin/sh\n"
	rootGroup  = "root:x:0:\n"
	svcPasswd  = rootPasswd + "labgrid-bouncer:x:998:998::/nonexistent:/usr/sbin/nologin\n"
	svcGroup   = rootGroup + "labgrid-bouncer:x:998:\n"
)

func TestEnsureUserCommands(t *testing.T) {
	ctx := context.Background()
	t.Run("both created", func(t *testing.T) {
		h := newUserHost(t, allTools, rootPasswd, rootGroup)
		if u, g := UserExists(h.Sys); u || g {
			t.Fatalf("exists %v %v", u, g)
		}
		if err := EnsureUser(ctx, h.Sys); err != nil {
			t.Fatal(err)
		}
		want := []string{
			h.Root + "/usr/sbin/groupadd --system labgrid-bouncer",
			h.Root + "/usr/sbin/useradd --system --gid labgrid-bouncer --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin labgrid-bouncer",
		}
		if strings.Join(h.calls, "\n") != strings.Join(want, "\n") {
			t.Errorf("calls = %q", h.calls)
		}
	})
	t.Run("group only", func(t *testing.T) {
		h := newUserHost(t, allTools, rootPasswd, svcGroup)
		if u, g := UserExists(h.Sys); u || !g {
			t.Fatalf("exists %v %v", u, g)
		}
		if err := EnsureUser(ctx, h.Sys); err != nil {
			t.Fatal(err)
		}
		if len(h.calls) != 1 || !strings.HasPrefix(h.calls[0], h.Root+"/usr/sbin/useradd --system --gid labgrid-bouncer ") {
			t.Errorf("calls = %q", h.calls)
		}
	})
	t.Run("both exist", func(t *testing.T) {
		h := newUserHost(t, nil, svcPasswd, svcGroup)
		if u, g := UserExists(h.Sys); !u || !g {
			t.Fatalf("exists %v %v", u, g)
		}
		if err := EnsureUser(ctx, h.Sys); err != nil {
			t.Fatal(err)
		}
		if len(h.calls) != 0 {
			t.Errorf("calls = %q", h.calls)
		}
	})
	t.Run("no tools", func(t *testing.T) {
		h := newUserHost(t, []string{"groupadd"}, rootPasswd, rootGroup)
		if err := EnsureUser(ctx, h.Sys); !errors.Is(err, ErrNoUserTools) {
			t.Errorf("err = %v", err)
		}
		if len(h.calls) != 0 {
			t.Errorf("calls = %q", h.calls)
		}
	})
	t.Run("another primary group", func(t *testing.T) {
		pw := rootPasswd + "labgrid-bouncer:x:998:100::/nonexistent:/usr/sbin/nologin\n"
		h := newUserHost(t, allTools, pw, svcGroup)
		err := EnsureUser(ctx, h.Sys)
		if err == nil || !strings.Contains(err.Error(), "primary group") {
			t.Errorf("err = %v", err)
		}
		if len(h.calls) != 0 {
			t.Errorf("calls = %q", h.calls)
		}
	})
	t.Run("user without its group", func(t *testing.T) {
		h := newUserHost(t, allTools, svcPasswd, rootGroup)
		if err := EnsureUser(ctx, h.Sys); err == nil {
			t.Error("accepted")
		}
	})
	t.Run("no runner", func(t *testing.T) {
		h := newUserHost(t, allTools, rootPasswd, rootGroup)
		h.Run = nil
		if err := EnsureUser(ctx, h.Sys); err == nil {
			t.Error("ran without a runner")
		}
	})
}

func TestRemoveUserIdempotent(t *testing.T) {
	ctx := context.Background()
	t.Run("both there", func(t *testing.T) {
		h := newUserHost(t, allTools, svcPasswd, svcGroup)
		if err := RemoveUser(ctx, h.Sys, true, true); err != nil {
			t.Fatal(err)
		}
		want := "/usr/sbin/userdel labgrid-bouncer|/usr/sbin/groupdel labgrid-bouncer"
		if got := strings.Join(h.calls, "|"); got != strings.ReplaceAll(want, "/usr/sbin", h.Root+"/usr/sbin") {
			t.Errorf("calls = %q", got)
		}
	})
	t.Run("group gone with the user", func(t *testing.T) {
		h := newUserHost(t, allTools, svcPasswd, rootGroup)
		if err := RemoveUser(ctx, h.Sys, true, true); err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(h.calls, "|"); got != h.Root+"/usr/sbin/userdel labgrid-bouncer" {
			t.Errorf("calls = %q", got)
		}
	})
	t.Run("nothing there", func(t *testing.T) {
		h := newUserHost(t, nil, rootPasswd, rootGroup)
		if err := RemoveUser(ctx, h.Sys, true, true); err != nil || len(h.calls) != 0 {
			t.Errorf("err %v calls %q", err, h.calls)
		}
	})
	t.Run("not created by setup", func(t *testing.T) {
		h := newUserHost(t, allTools, svcPasswd, svcGroup)
		if err := RemoveUser(ctx, h.Sys, false, false); err != nil || len(h.calls) != 0 {
			t.Errorf("err %v calls %q", err, h.calls)
		}
	})
}

func TestRunsToolByFoundPath(t *testing.T) {
	h := newUserHost(t, allTools, rootPasswd, rootGroup)
	if err := EnsureUser(context.Background(), h.Sys); err != nil {
		t.Fatal(err)
	}
	for _, c := range h.calls {
		if !strings.HasPrefix(c, h.Root+"/usr/sbin/") {
			t.Errorf("call %q does not use the found path", c)
		}
	}
}

// userdel with USERGROUPS_ENAB removes a same-named group that
// setup did not create; RemoveUser puts it back.
func TestRemoveUserRestoresForeignGroup(t *testing.T) {
	h := newUserHost(t, allTools, svcPasswd, svcGroup)
	inner := h.Run
	h.Run = func(ctx context.Context, name string, arg ...string) ([]byte, error) {
		if strings.HasSuffix(name, "userdel") {
			h.put("/etc/passwd", rootPasswd)
			h.put("/etc/group", rootGroup)
		}
		return inner(ctx, name, arg...)
	}
	err := RemoveUser(context.Background(), h.Sys, true, false)
	if !errors.Is(err, ErrGroupRestored) {
		t.Fatalf("err = %v", err)
	}
	last := h.calls[len(h.calls)-1]
	if !strings.HasSuffix(last, "groupadd --system --gid 998 labgrid-bouncer") {
		t.Errorf("calls = %q", h.calls)
	}
}

func TestRemoveUserGroupLostWhenRecreateFails(t *testing.T) {
	h := newUserHost(t, allTools, svcPasswd, svcGroup)
	boom := errors.New("groupadd broke")
	h.Run = func(_ context.Context, name string, arg ...string) ([]byte, error) {
		if strings.HasSuffix(name, "userdel") {
			h.put("/etc/passwd", rootPasswd)
			h.put("/etc/group", rootGroup)
			return nil, nil
		}
		return nil, boom
	}
	err := RemoveUser(context.Background(), h.Sys, true, false)
	if !errors.Is(err, ErrGroupLost) || !errors.Is(err, boom) || errors.Is(err, ErrGroupRestored) {
		t.Fatalf("err = %v", err)
	}
	if !strings.Contains(err.Error(), "labgrid-bouncer") || !strings.Contains(err.Error(), "998") {
		t.Errorf("err = %v", err)
	}
}

func TestGroupGIDAndRestoreGroup(t *testing.T) {
	ctx := context.Background()
	h := newUserHost(t, allTools, rootPasswd, svcGroup)
	if gid, ok := GroupGID(h.Sys); !ok || gid != "998" {
		t.Errorf("gid %q %v", gid, ok)
	}
	if err := RestoreGroup(ctx, h.Sys, "998"); err != nil || len(h.calls) != 0 {
		t.Errorf("existing group: %v %q", err, h.calls)
	}
	h2 := newUserHost(t, allTools, rootPasswd, rootGroup)
	if _, ok := GroupGID(h2.Sys); ok {
		t.Error("absent group found")
	}
	if err := RestoreGroup(ctx, h2.Sys, "998"); err != nil {
		t.Fatal(err)
	}
	if want := h2.Root + "/usr/sbin/groupadd --system --gid 998 labgrid-bouncer"; len(h2.calls) != 1 || h2.calls[0] != want {
		t.Errorf("calls %q", h2.calls)
	}
}
