#!/bin/sh

# SPDX-FileCopyrightText: 2026 Linutronix GmbH
#
# SPDX-License-Identifier: Apache-2.0

# check-log.sh LOG MIN_PASS: counts the PASS, FAIL and SKIP lines of a
# "go test -v" log and fails when any test failed or was skipped, or
# fewer than MIN_PASS passed. The suites skip themselves when their
# environment variable is missing, and go test then still exits 0.
set -eu
log=$1 min=$2
if ! test -r "$log"; then
	echo "::error::check-log.sh: no test log $log"
	exit 1
fi
count() { grep -c -E "^[[:space:]]*--- $1" "$log" || true; }
pass=$(count PASS) fail=$(count FAIL) skip=$(count SKIP)
{
	echo "### ${GITHUB_JOB:-$log}"
	echo "passed: $pass (at least $min wanted)"
	echo "failed: $fail"
	echo "skipped: $skip"
} | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
# The make step fails on a failed test only through pipefail; this
# check does not depend on it.
if test "$fail" -gt 0; then
	echo "::error::$fail tests failed"
	exit 1
fi
if test "$skip" -gt 0; then
	echo "::error::$skip tests skipped; the suite must run in full here"
	grep -E '^[[:space:]]*--- SKIP' "$log"
	exit 1
fi
if test "$pass" -lt "$min"; then
	echo "::error::$pass tests passed, fewer than the floor of $min"
	exit 1
fi
