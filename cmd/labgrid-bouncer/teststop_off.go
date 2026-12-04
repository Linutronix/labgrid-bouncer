// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

//go:build !teststop

package main

// testStopHonoured: only binaries built with -tags teststop (the
// integration rig's) let LABGRID_BOUNCER_TEST_STOP kill setup.
const testStopHonoured = false
