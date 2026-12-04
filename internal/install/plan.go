// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

// Package install holds the primitives setup and remove are built
// from. It is the only code that creates users, units and
// directories.
package install

import (
	"context"
	"errors"
	"fmt"
	"io"
)

// ErrKeepRest, wrapped in an undo's error, stops the undos of the
// steps before it: what they made is still in use by what could not
// be undone.
var ErrKeepRest = errors.New("install: older changes kept")

// A Step is one change to the machine, with its undo.
type Step struct {
	Name string // one line, shown by --dry-run
	Do   func(ctx context.Context) error
	Undo func(ctx context.Context) error // nil: nothing to undo
}

// Apply runs the steps in order. When a step's Do fails it runs
// that step's own Undo (a Do may have got half way) and then the
// Undo of every step before it, newest first, and returns the
// first error; errors of undos are printed to out. An undo error
// wrapping ErrKeepRest ends the undos, and the result wraps
// ErrKeepRest as well. With dry it
// prints "would: <Name>" for each and does nothing.
func Apply(ctx context.Context, steps []Step, dry bool, out io.Writer) error {
	if dry {
		for _, st := range steps {
			fmt.Fprintf(out, "would: %s\n", st.Name)
		}
		return nil
	}
	for i, st := range steps {
		if st.Do == nil {
			continue
		}
		err := st.Do(ctx)
		if err == nil {
			continue
		}
		// An interrupt must not stop the undos from running commands.
		uctx := context.WithoutCancel(ctx)
		for j := i; j >= 0; j-- {
			u := steps[j].Undo
			if u == nil {
				continue
			}
			if uerr := u(uctx); uerr != nil {
				fmt.Fprintf(out, "undo %q: %v\n", steps[j].Name, uerr)
				if errors.Is(uerr, ErrKeepRest) {
					return fmt.Errorf("%s: %w (%w)", st.Name, err, ErrKeepRest)
				}
			}
		}
		return fmt.Errorf("%s: %w", st.Name, err)
	}
	return nil
}
