// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// systemctlTimeout bounds each systemctl call of setup and remove: a
// hung service manager must not hold their lock for ever.
var systemctlTimeout = 90 * time.Second

type runFunc = func(ctx context.Context, name string, arg ...string) ([]byte, error)

// timedSystemctl gives every systemctl call run makes the timeout.
func timedSystemctl(run runFunc) runFunc {
	if run == nil {
		return nil
	}
	return func(ctx context.Context, name string, arg ...string) ([]byte, error) {
		if name != "systemctl" {
			return run(ctx, name, arg...)
		}
		tctx, cancel := context.WithTimeout(ctx, systemctlTimeout)
		defer cancel()
		out, err := run(tctx, name, arg...)
		if err != nil && ctx.Err() == nil && errors.Is(tctx.Err(), context.DeadlineExceeded) {
			err = fmt.Errorf("did not finish within %s: the service manager does not answer (%w)", systemctlTimeout, err)
		}
		return out, err
	}
}
