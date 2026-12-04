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
	"time"

	"github.com/Linutronix/labgrid-bouncer/internal/sshdconf"
)

func runAsHost(t *testing.T, run func(ctx context.Context) error) (sshdconf.Sys, *[]string, func(string)) {
	t.Helper()
	var calls []string
	s := sshdconf.Sys{Root: t.TempDir()}
	s.Run = func(ctx context.Context, name string, arg ...string) ([]byte, error) {
		calls = append(calls, strings.Join(append([]string{name}, arg...), " "))
		return nil, run(ctx)
	}
	put := func(p string) {
		if err := os.MkdirAll(filepath.Dir(s.Root+p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(s.Root+p, []byte(svcPasswd), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	put("/etc/passwd")
	return s, &calls, put
}

func TestRunAs(t *testing.T) {
	refused := errors.New("exit status 1: probe: socket /run/x: refused")
	s, calls, put := runAsHost(t, func(context.Context) error { return refused })
	ctx := context.Background()
	if _, err := RunAsTool(s); err == nil || !strings.Contains(err.Error(), "util-linux") {
		t.Errorf("no tools: %v", err)
	}
	if err := RunAs(ctx, s, ServiceUser, time.Second, "/bin/x", "check", "--probe"); err == nil {
		t.Error("ran without a tool")
	}
	if len(*calls) != 0 {
		t.Fatalf("ran %q", *calls)
	}
	put("/usr/sbin/runuser")
	if tool, err := RunAsTool(s); err != nil || tool != s.Root+"/usr/sbin/runuser" {
		t.Errorf("tool %q %v", tool, err)
	}
	err := RunAs(ctx, s, ServiceUser, time.Second, "/bin/x", "check", "--probe")
	if err == nil || !strings.Contains(err.Error(), "probe: socket /run/x: refused") {
		t.Errorf("err = %v", err)
	}
	put("/usr/bin/setpriv")
	_ = RunAs(ctx, s, ServiceUser, time.Second, "/bin/x", "check", "--probe")
	want := []string{
		s.Root + "/usr/sbin/runuser -u labgrid-bouncer -- /bin/x check --probe",
		s.Root + "/usr/bin/setpriv --reuid=998 --regid=998 --init-groups -- /bin/x check --probe",
	}
	if strings.Join(*calls, "\n") != strings.Join(want, "\n") {
		t.Errorf("calls %q", *calls)
	}
}

func TestRunAsNeedsTheUser(t *testing.T) {
	s, calls, put := runAsHost(t, func(context.Context) error { return nil })
	put("/usr/bin/setpriv")
	if err := os.WriteFile(s.Root+"/etc/passwd", []byte(rootPasswd), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := RunAs(context.Background(), s, ServiceUser, time.Second, "/bin/x"); err == nil || len(*calls) != 0 {
		t.Errorf("err %v calls %q", err, *calls)
	}
}

func TestRunAsTimeout(t *testing.T) {
	s, _, put := runAsHost(t, func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	})
	put("/usr/bin/setpriv")
	begin := time.Now()
	err := RunAs(context.Background(), s, ServiceUser, 50*time.Millisecond, "/bin/x", "check", "--probe")
	if err == nil || !strings.Contains(err.Error(), "did not finish within 50ms") {
		t.Errorf("err = %v", err)
	}
	if time.Since(begin) > 2*time.Second {
		t.Errorf("took %v", time.Since(begin))
	}
}
