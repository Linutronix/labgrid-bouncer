// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package integration

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// quickstart runs a script of examples/quickstart from nothing and
// returns what it printed. The lab is removed before and after.
func quickstart(t *testing.T, script string) string {
	t.Helper()
	needSandbox(t)
	dir, err := filepath.Abs("../../examples/quickstart")
	if err != nil {
		t.Fatal(err)
	}
	compose := func(args ...string) {
		cmd := exec.Command("docker", append([]string{"compose"}, args...)...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Logf("docker compose %v: %v\n%s", args, err, out)
		}
	}
	compose("down", "-v")
	t.Cleanup(func() {
		if t.Failed() {
			compose("ps", "-a")
			compose("logs", "--tail", "200")
		}
		compose("down", "-v")
	})

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	var out bytes.Buffer
	cmd := exec.CommandContext(ctx, "sh", script)
	cmd.Dir = dir
	cmd.Stdout = io.MultiWriter(os.Stdout, &out)
	cmd.Stderr = os.Stderr
	t0 := time.Now()
	if err := cmd.Run(); err != nil {
		t.Fatalf("%s: %v", script, err)
	}
	t.Logf("TIMING %s: %v", script, time.Since(t0).Round(time.Second))
	return out.String()
}

// TestQuickstart runs examples/quickstart/walkthrough.sh, which runs
// every command of the quickstart's README and checks its output.
func TestQuickstart(t *testing.T) {
	quickstart(t, "walkthrough.sh")
}

// TestQuickstartTry runs examples/quickstart/try.sh, the first thing
// the main README asks a reader to run: it must show the refusal, the
// login with a place and the session ended on release, in that order.
func TestQuickstartTry(t *testing.T) {
	out := quickstart(t, "try.sh")
	rest := out
	for _, want := range []string{
		"  alice@rack-01: Permission denied (publickey).\n",
		"  acquired place board-01\n",
		"  $ ssh rack-01 hostname\n  rack-01\n",
		"  released place board-01\n",
		"  Connection to rack-01 closed by remote host.\n",
		"  docker compose exec -u alice laptop bash\n",
	} {
		i := strings.Index(rest, want)
		if i < 0 {
			t.Fatalf("try.sh did not print %q after the lines before it:\n%s", want, out)
		}
		rest = rest[i+len(want):]
	}
}
