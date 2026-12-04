// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"fmt"
	"io/fs"
	"os"
	"syscall"

	"github.com/Linutronix/labgrid-bouncer/internal/config"
	"github.com/Linutronix/labgrid-bouncer/internal/sshdconf"
)

// Stat is the ownership lookup SafePath uses; tests replace it.
type Stat func(path string) (uid uint32, mode fs.FileMode, err error)

// OSStat is the Stat of the running system.
func OSStat(path string) (uint32, fs.FileMode, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return 0, 0, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, fmt.Errorf("%s: no ownership information", path)
	}
	return st.Uid, fi.Mode(), nil
}

// SafePath applies the strict rule to path and every directory
// above it: owned by root, not writable by group or others. The
// directories above the path as given are checked as well as the
// chain of the resolved target, because the link itself can be
// replaced by whoever may write its directory. The error names the
// first offender.
func SafePath(s sshdconf.Sys, st Stat, path string) error {
	return config.SafeFile(s.Root, config.OwnerStat(st), path)
}
