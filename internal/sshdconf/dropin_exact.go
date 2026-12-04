// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package sshdconf

import (
	"bytes"
	"errors"
	"os"
)

// Content is the drop-in as Install writes it for b.
func (b Block) Content() []byte { return b.content() }

// PresentExact reports whether the drop-in exists and holds exactly
// data; empty data never matches.
func PresentExact(s Sys, data []byte) bool {
	got, err := os.ReadFile(s.dropIn())
	return err == nil && len(data) > 0 && bytes.Equal(got, data)
}

// UninstallExact deletes the drop-in when it holds exactly data, as
// the version that ran setup wrote it; otherwise it changes nothing and
// returns ErrModified. A file already gone is not an error.
func UninstallExact(s Sys, data []byte) error {
	got, err := os.ReadFile(s.dropIn())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(data) == 0 || !bytes.Equal(got, data) {
		return ErrModified
	}
	if err := os.Remove(s.dropIn()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
