// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"io/fs"
	"path/filepath"

	"github.com/Linutronix/labgrid-bouncer/internal/config"
)

// configStat is the ownership lookup for the configuration file rule;
// tests replace it.
var configStat config.OwnerStat = config.OSOwnerStat

// configFileSafe applies the configuration file rule (config.SafeFile)
// to path as the check, the probe and the daemon read it. A file
// someone other than root can change is treated as one that cannot be
// read: its settings, the mode included, are not known.
func configFileSafe(path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	return config.SafeFile("", configStat, abs)
}

// fileWhy says what configFileSafe's error means: "is missing", "is
// not safe" (someone other than root can change it) or "cannot be
// checked".
func fileWhy(err error) string {
	var u *config.UnsafeError
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "is missing"
	case errors.As(err, &u):
		return "is not safe"
	}
	return "cannot be checked"
}
