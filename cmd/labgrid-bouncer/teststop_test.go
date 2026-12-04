// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import "testing"

// Release builds ignore the test-stop variable: it kills setup.
func TestHostEnvIgnoresTestStop(t *testing.T) {
	t.Setenv(testStopVar, "3")
	e, err := hostSetupEnv()
	if err != nil {
		t.Fatal(err)
	}
	got := e.Getenv(testStopVar)
	if testStopHonoured && got != "3" || !testStopHonoured && got != "" {
		t.Errorf("honoured %v, got %q", testStopHonoured, got)
	}
	t.Setenv("LG_COORDINATOR", "coordinator.example:20408")
	if e.Getenv("LG_COORDINATOR") != "coordinator.example:20408" {
		t.Error("other variables hidden")
	}
}
