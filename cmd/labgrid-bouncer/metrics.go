// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strings"

	"github.com/Linutronix/labgrid-bouncer/internal/config"
	"github.com/Linutronix/labgrid-bouncer/internal/daemon"
)

const metricsUsage = "usage: labgrid-bouncer metrics [--config path]"

// runMetrics prints the daemon's metrics in Prometheus's text format.
// Without an answer from the daemon nothing is printed and it exits 1,
// so "metrics > tmp && mv tmp file.prom" never publishes an empty file.
func runMetrics(args []string, stdout, stderr io.Writer) int {
	cfgPath := config.DefaultPath
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "--config" && i+1 < len(args):
			i++
			cfgPath = args[i]
		case strings.HasPrefix(a, "--config="):
			cfgPath = strings.TrimPrefix(a, "--config=")
		default:
			fmt.Fprintln(stderr, metricsUsage)
			return 2
		}
	}
	cfg, ok := loadForReading("metrics", cfgPath, stderr)
	if !ok {
		return 1
	}
	text, err := daemon.AskMetrics(cfg.Socket, statusTimeout)
	var ve *daemon.VersionError
	switch {
	case err == nil:
		fmt.Fprint(stdout, text)
		return 0
	case errors.Is(err, fs.ErrPermission):
		fmt.Fprintf(stderr, "labgrid-bouncer: permission denied on %s (metrics is for root)\n", cfg.Socket)
	case errors.As(err, &ve):
		fmt.Fprintf(stderr, "labgrid-bouncer: %v\n", err)
	case isNoDaemon(err):
		fmt.Fprintf(stderr, "labgrid-bouncer: daemon not reachable at %s\n", cfg.Socket)
	case err.Error() == "unknown request":
		fmt.Fprintln(stderr, "labgrid-bouncer: the running daemon does not know the metrics request: restart it")
	default:
		fmt.Fprintf(stderr, "labgrid-bouncer: metrics is for root: %v\n", err)
	}
	return 1
}
