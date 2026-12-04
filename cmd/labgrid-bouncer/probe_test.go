// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"net"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Linutronix/labgrid-bouncer/internal/daemon"
)

func probeRun(args ...string) (string, string, int) {
	var out, errb bytes.Buffer
	code := run(append([]string{"check"}, args...), &out, &errb)
	return out.String(), errb.String(), code
}

func TestProbeRefusalCounts(t *testing.T) {
	sock, seen := cannedDaemon(t, `{"allow":false,"reason":"caller is not the check started by the named process"}`)
	out, errb, code := probeRun("--probe", "--config", socketCfg(t, sock))
	if code != 0 || out != "" || errb != "" {
		t.Fatalf("code %d stdout %q stderr %q", code, out, errb)
	}
	// The probe says what it is, so the daemon can log it as a probe
	// once it has verified who started it.
	var req daemon.Request
	if got := <-seen; json.Unmarshal([]byte(got), &req) != nil || !req.Probe || req.PID != 0 {
		t.Errorf("request %q", got)
	}
}

func TestProbeNoDaemon(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "none.sock")
	out, errb, code := probeRun("--probe", "--config="+socketCfg(t, sock))
	if code != 1 || out != "" {
		t.Fatalf("code %d stdout %q", code, out)
	}
	if strings.Count(errb, "\n") != 1 || !strings.Contains(errb, sock) {
		t.Errorf("stderr %q", errb)
	}
	if _, _, code := probeRun("--probe", "--no-socket", "--config", socketCfg(t, sock)); code != 0 {
		t.Errorf("--no-socket: code %d", code)
	}
}

func TestProbeNoReply(t *testing.T) {
	p := filepath.Join(t.TempDir(), "mute.sock")
	l, err := net.Listen("unix", p)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	// Read the request, then close without a reply: the probe's write
	// always succeeds and only the reply is missing.
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_, _ = bufio.NewReader(c).ReadString('\n')
			c.Close()
		}
	}()
	out, errb, code := probeRun("--probe", "--config", socketCfg(t, p))
	if code != 1 || out != "" || !strings.Contains(errb, "no reply from the daemon") {
		t.Errorf("code %d stdout %q stderr %q", code, out, errb)
	}
}

func TestProbeBadConfig(t *testing.T) {
	cfg := writeCfg(t, "socket = \"/x\"\n") // no coordinator
	out, errb, code := probeRun("--probe", "--config", cfg)
	if code != 1 || out != "" || strings.Count(errb, "\n") != 1 || !strings.Contains(errb, "coordinator") {
		t.Errorf("code %d stdout %q stderr %q", code, out, errb)
	}
	if _, _, code := probeRun("--probe", "--config", filepath.Join(t.TempDir(), "missing.toml")); code != 1 {
		t.Errorf("missing config: code %d", code)
	}
}

func TestProbeUsage(t *testing.T) {
	for _, args := range [][]string{{"--probe", "extra"}, {"--probe", "--config"}} {
		if _, _, code := probeRun(args...); code != 2 {
			t.Errorf("%q: code %d", args, code)
		}
	}
}

// sshd's form never reaches the probe: --probe counts only first.
func TestProbeOnlyAsFirstArgument(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "none.sock")
	cfg := socketCfg(t, sock)
	_, _, code := probeRun("keys", "--probe", "ssh-ed25519", "AAAA", "--config", cfg)
	if code != 0 {
		t.Errorf("check form: code %d", code)
	}
	_, _, code = probeRun("--config", cfg, "--probe")
	if code != 2 {
		t.Errorf("--probe after --config: code %d", code)
	}
}

// A daemon that refuses before reading the request replies and closes
// at once; the probe's write may then fail, but the reply counts.
func TestProbeReplyBeforeRequestCounts(t *testing.T) {
	for i := 0; i < 50; i++ {
		p := filepath.Join(t.TempDir(), "r.sock")
		l, err := net.Listen("unix", p)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Write([]byte(`{"allow":false,"reason":"caller is not the check"}` + "\n"))
			c.Close()
		}()
		_, errb, code := probeRun("--probe", "--config", socketCfg(t, p))
		l.Close()
		if code != 0 {
			t.Fatalf("round %d: code %d stderr %q", i, code, errb)
		}
	}
}
