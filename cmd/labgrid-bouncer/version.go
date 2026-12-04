// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"runtime"
	"runtime/debug"
)

// versionLine is what "labgrid-bouncer version" prints: the version,
// the Go toolchain and the target the binary was built for.
func versionLine() string {
	bi, _ := debug.ReadBuildInfo()
	return "labgrid-bouncer " + version + " " + runtime.Version() + " " + target(runtime.GOOS, runtime.GOARCH, bi)
}

// target is GOOS/GOARCH, with the ARM variant (linux/arm/v7) when the
// build recorded one: armel and armhf binaries differ only there.
func target(goos, goarch string, bi *debug.BuildInfo) string {
	t := goos + "/" + goarch
	if goarch != "arm" || bi == nil {
		return t
	}
	for _, s := range bi.Settings {
		if s.Key == "GOARM" && s.Value != "" {
			return t + "/v" + s.Value
		}
	}
	return t
}
