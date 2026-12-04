// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func metricsRun(args ...string) (string, string, int) {
	var out, errb bytes.Buffer
	code := run(append([]string{"metrics"}, args...), &out, &errb)
	return out.String(), errb.String(), code
}

const metricsText = "# HELP labgrid_bouncer_places_held Places.\n# TYPE labgrid_bouncer_places_held gauge\nlabgrid_bouncer_places_held 2\n"

func TestMetricsPrintsDaemonText(t *testing.T) {
	b, _ := json.Marshal(map[string]string{"metrics": metricsText})
	sock, seen := cannedDaemon(t, string(b))
	out, errb, code := metricsRun("--config", socketCfg(t, sock))
	if code != 0 || errb != "" || out != metricsText {
		t.Fatalf("code %d, stderr %q, out:\n%s", code, errb, out)
	}
	if got := <-seen; !strings.Contains(got, `"op":"metrics"`) {
		t.Errorf("request = %q", got)
	}
}

// Without a daemon nothing goes to stdout, so a file collected from it
// is never replaced by an empty one.
func TestMetricsNoDaemon(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "none.sock")
	out, errb, code := metricsRun("--config", socketCfg(t, sock))
	if code != 1 || out != "" || !strings.Contains(errb, "daemon not reachable at "+sock) {
		t.Fatalf("code %d, out %q, stderr %q", code, out, errb)
	}
}

func TestMetricsRefused(t *testing.T) {
	for reply, want := range map[string]string{
		`{"allow":false,"reason":"caller is not the check started by the named process"}`: "metrics is for root",
		`{"allow":false,"reason":"unknown request"}`:                                      "restart it",
	} {
		sock, _ := cannedDaemon(t, reply)
		out, errb, code := metricsRun("--config", socketCfg(t, sock))
		if code != 1 || out != "" || !strings.Contains(errb, want) {
			t.Errorf("%s: code %d, out %q, stderr %q", reply, code, out, errb)
		}
	}
}

func TestMetricsUsage(t *testing.T) {
	for _, args := range [][]string{{"--help"}, {"extra"}, {"--config"}} {
		out, errb, code := metricsRun(args...)
		if code != 2 || out != "" || !strings.Contains(errb, "usage: labgrid-bouncer metrics ") {
			t.Errorf("%q: code %d, out %q, stderr %q", args, code, out, errb)
		}
	}
	var out, errb bytes.Buffer
	run([]string{"help"}, &out, &errb)
	if !strings.Contains(out.String(), "\n  metrics ") {
		t.Errorf("not in the command list:\n%s", out.String())
	}
}

// A metrics file that cannot be written leaves the daemon answering;
// the failure is logged once.
func TestServeMetricsFileMissingDirectory(t *testing.T) {
	cfg := testCfg(t)
	cfg.MetricsFile = filepath.Join(t.TempDir(), "missing", "labgrid-bouncer.prom")
	var buf syncBuffer
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, cfg, slog.New(slog.NewTextHandler(&buf, nil))) }()
	waitSocket(t, cfg.Socket)
	if rep := ask(t, cfg.Socket); rep.Allow || !strings.Contains(rep.Reason, "caller is not the check") {
		t.Errorf("reply = %+v", rep)
	}
	deadline := time.Now().Add(2 * time.Second)
	for !strings.Contains(buf.String(), "cannot write the metrics file") {
		if time.Now().After(deadline) {
			t.Fatalf("not logged:\n%s", buf.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("serve did not stop")
	}
	if n := strings.Count(buf.String(), "cannot write the metrics file"); n != 1 {
		t.Errorf("logged %d times:\n%s", n, buf.String())
	}
}

// A daemon of an incompatible protocol version is named, with the
// restart, by both root commands.
func TestRootCommandsDaemonVersion(t *testing.T) {
	sock, _ := cannedDaemon(t, `{"metrics":"x","mode":"enforce","version":2}`)
	cfg := socketCfg(t, sock)
	want := "labgrid-bouncer: the daemon speaks protocol version 2, this program 1: restart the daemon\n"
	if out, errb, code := metricsRun("--config", cfg); code != 1 || out != "" || errb != want {
		t.Errorf("metrics: code %d stdout %q stderr %q", code, out, errb)
	}
	if out, errb, code := statusRun("--config", cfg); code != 1 || out != "" || errb != want {
		t.Errorf("status: code %d stdout %q stderr %q", code, out, errb)
	}
}

// An unversioned daemon is version 0, which this program understands.
func TestRootCommandsUnversionedDaemon(t *testing.T) {
	sock, seen := cannedDaemon(t, `{"metrics":"labgrid_bouncer_up 1\n"}`)
	out, _, code := metricsRun("--config", socketCfg(t, sock))
	if code != 0 || out != "labgrid_bouncer_up 1\n" {
		t.Errorf("code %d stdout %q", code, out)
	}
	if got := <-seen; !strings.Contains(got, `"version":1`) {
		t.Errorf("request %q", got)
	}
}
