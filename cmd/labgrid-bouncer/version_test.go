// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"runtime"
	"runtime/debug"
	"testing"
)

func TestVersionNamesToolchainAndTarget(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"version"}, &out, &errb); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errb.String())
	}
	want := "labgrid-bouncer " + version + " " + runtime.Version() + " " + runtime.GOOS + "/" + runtime.GOARCH
	if runtime.GOARCH == "arm" {
		want += "/v7"
	}
	if got := out.String(); got != want+"\n" {
		t.Fatalf("got %q, want %q", got, want+"\n")
	}
}

func TestTargetARMVariant(t *testing.T) {
	bi := &debug.BuildInfo{Settings: []debug.BuildSetting{
		{Key: "GOOS", Value: "linux"}, {Key: "GOARCH", Value: "arm"}, {Key: "GOARM", Value: "7"},
	}}
	if got := target("linux", "arm", bi); got != "linux/arm/v7" {
		t.Errorf("arm with GOARM=7: %q", got)
	}
	if got := target("linux", "arm", nil); got != "linux/arm" {
		t.Errorf("arm without build information: %q", got)
	}
	if got := target("linux", "arm64", bi); got != "linux/arm64" {
		t.Errorf("arm64: %q", got)
	}
}
