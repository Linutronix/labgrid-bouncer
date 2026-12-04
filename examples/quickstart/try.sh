#!/bin/sh

# SPDX-FileCopyrightText: 2026 Linutronix GmbH
#
# SPDX-License-Identifier: Apache-2.0

# Starts the quickstart lab in enforce mode and shows what a user
# sees: refused without a place, admitted with one, and the session
# ended on release. It leaves the lab running; "docker compose down
# -v" removes it. walkthrough.sh is the complete, checked run.
set -u
cd "$(dirname "$0")" || exit 1

if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
	echo "try.sh: needs Docker with Compose v2 (\"docker compose version\")" >&2
	exit 1
fi

LOG=/tmp/try-ssh.log

rack() { docker compose exec -T rack-01 "$@"; }
alice() { docker compose exec -T -u alice laptop "$@"; }

die() {
	echo >&2
	echo "try.sh: $*" >&2
	echo "The lab is left running for a look (docker compose logs rack-01)." >&2
	exit 1
}

# indent prints its input indented, without the carriage returns ssh
# ends its own messages with.
indent() { tr -d '\r' | sed 's/^/  /'; }

# shown COMMAND...: runs the command as alice on the laptop and prints
# it with its output, indented. Returns the command's status.
shown() {
	printf '  $ %s\n' "$*"
	out=$(alice "$@" 2>&1)
	status=$?
	[ -z "$out" ] || printf '%s\n' "$out" | indent
	return $status
}

# until_ok SECONDS COMMAND...: retries the command once a second.
until_ok() {
	n=$1
	shift
	while ! "$@" >/dev/null 2>&1; do
		n=$((n - 1))
		[ "$n" -gt 0 ] || return 1
		sleep 1
	done
}

enforcing() { rack labgrid-bouncer status | grep -qx 'mode: enforce'; }
connected() { rack labgrid-bouncer status | grep -qx 'coordinator: connected'; }
session_open() { rack labgrid-bouncer status | grep -q '^  alice (alice) pid'; }
session_over() { docker compose exec -T laptop grep -q '^ssh exited' $LOG; }

echo "Starting the lab: a coordinator, the exporter host rack-01 and"
echo "the client laptop. The first build takes a few minutes."
echo
docker compose up -d --build --wait || die "the lab did not start"

if ! enforcing; then
	rack sed -i 's/^mode = "observe"/mode = "enforce"/' /etc/labgrid-bouncer/config.toml ||
		die "could not switch rack-01 to enforce mode"
	rack pkill -f 'labgrid-bouncer serve'
fi
until_ok 30 enforcing || die "rack-01 is not in enforce mode"
until_ok 30 connected || die "the bouncer on rack-01 has no connection to the coordinator"

# A place or a session left by an earlier run.
alice labgrid-client -p board-01 release >/dev/null 2>&1
docker compose exec -T laptop rm -f $LOG

echo
echo "The lab is up, and rack-01 is in enforce mode."
echo
echo "alice holds no place and tries to log in to rack-01:"
echo
shown ssh rack-01 hostname && die "alice was admitted without a place"

echo
echo "She acquires board-01, which rack-01 exports, and tries again:"
echo
shown labgrid-client -p board-01 acquire || die "alice could not acquire board-01"
until_ok 10 alice ssh rack-01 true || die "alice was refused although she holds board-01"
shown ssh rack-01 hostname || die "alice was refused although she holds board-01"

echo
echo "She opens a session that stays open, then releases board-01:"
echo
echo '  $ ssh rack-01 sleep 600 &'
docker compose exec -d -u alice laptop sh -c \
	"ssh rack-01 sleep 600 >$LOG 2>&1; echo \"ssh exited with status \$?\" >>$LOG" ||
	die "could not start alice's session"
until_ok 15 session_open || die "the bouncer does not list alice's session"
shown labgrid-client -p board-01 release || die "alice could not release board-01"
until_ok 15 session_over || die "alice's session did not end within 15 s of the release"

echo
echo "The bouncer ended her session:"
echo
docker compose exec -T laptop cat $LOG | indent

cat <<'EOF'

The lab is still running. To try it yourself as alice:

  docker compose exec -u alice laptop bash

To remove it:

  docker compose down -v
EOF
