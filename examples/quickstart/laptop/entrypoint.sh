#!/bin/sh

# SPDX-FileCopyrightText: 2026 Linutronix GmbH
#
# SPDX-License-Identifier: Apache-2.0

# laptop: the labgrid client and the ssh client for alice and bob,
# with the keys and certificates rack-01 issued, and the places
# board-01 and board-02. "laptop-entrypoint health" is the health
# check: healthy once both places exist with their match and the
# exporter's resources are there.
set -eu

PLACES="board-01 board-02"

match() { echo "rack-01/$1/NetworkSerialPort"; }

ready() {
	res=$(labgrid-client resources 2>/dev/null) || return 1
	for p in $PLACES; do
		echo "$res" | grep -qx "$(match "$p")" || return 1
		labgrid-client -p "$p" show 2>/dev/null | grep -q "$(match "$p")" || return 1
	done
}

if [ "${1:-}" = health ]; then
	ready
	exit
fi

say() { echo "laptop: $*"; }
fail() {
	echo "laptop: ERROR: $*" >&2
	exit 1
}

for u in alice bob; do
	[ -f "/keys/$u-cert.pub" ] || fail "no certificate for $u in the keys volume; rack-01 creates them at its start (docker compose logs rack-01)"
	d=/home/$u/.ssh
	install -d -m 0700 -o "$u" -g "$u" "$d"
	install -m 0600 -o "$u" -g "$u" "/keys/$u" "$d/id_ed25519"
	install -m 0644 -o "$u" -g "$u" "/keys/$u.pub" "$d/id_ed25519.pub"
	install -m 0644 -o "$u" -g "$u" "/keys/$u-cert.pub" "$d/id_ed25519-cert.pub"
	# rack-01's host certificate is signed by the same authority.
	echo "@cert-authority rack-01 $(cat /keys/ca.pub)" >"$d/known_hosts"
	chown "$u:$u" "$d/known_hosts"
done

# The places, created once; a place that lost its match (the
# coordinator saves its places only every few seconds) gets it back.
n=0
until labgrid-client places >/dev/null 2>&1; do
	n=$((n + 1))
	[ $n -lt 60 ] || fail "cannot reach the labgrid coordinator at $LG_COORDINATOR"
	sleep 0.5
done
for p in $PLACES; do
	if ! labgrid-client places | grep -qx "$p"; then
		say "creating place $p"
		labgrid-client -p "$p" create
	fi
	if ! labgrid-client -p "$p" show | grep -q "$(match "$p")"; then
		labgrid-client -p "$p" add-match "$(match "$p")"
	fi
done

n=0
until ready; do
	n=$((n + 1))
	[ $n -lt 120 ] || fail "rack-01's exporter did not publish its boards within 60 s (docker compose logs rack-01)"
	sleep 0.5
done
say "ready"
trap 'exit 0' TERM INT
sleep infinity &
while :; do wait || true; done
