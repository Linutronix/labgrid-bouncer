#!/bin/sh

# SPDX-FileCopyrightText: 2026 Linutronix GmbH
#
# SPDX-License-Identifier: Apache-2.0

# One board's exporter host, without an init system: a packet filter
# that lets only ssh in, and that only once the bouncer decides the
# logins; sshd, the stock exporter with --isolated and the bouncer's
# daemon. /gateway (read-only) holds what differs per
# board: exporter.yaml, user_ca.pub and the host key
# ssh_host_ed25519_key with its .pub and, optionally, -cert.pub.
#
# LG_COORDINATOR  the coordinator's address (required)
# BOUNCER_MODE    enforce (default) or observe
# BOUNCER_CHECK   strict (default): ssh is not let in unless
#                 "labgrid-bouncer check-setup --strict" passes;
#                 warn: its findings are printed and ssh is let in
set -eu
# As process 1 the shell ignores TERM unless it has a trap: without
# one here, "docker stop" during the start waits for its kill.
trap 'exit 0' TERM INT

: "${LG_COORDINATOR:?set LG_COORDINATOR to the coordinator address}"
MODE=${BOUNCER_MODE:-enforce}
CHECK=${BOUNCER_CHECK:-strict}
RECORD=/var/lib/labgrid-bouncer/setup.json
CONFIG=/etc/labgrid-bouncer/config.toml

say() { echo "$(hostname): $*"; }
fail() {
	echo "$(hostname): ERROR: $*" >&2
	exit 1
}

case $MODE in enforce | observe) ;; *) fail "BOUNCER_MODE is $MODE, not enforce or observe" ;; esac
case $CHECK in strict | warn) ;; *) fail "BOUNCER_CHECK is $CHECK, not strict or warn" ;; esac
for f in exporter.yaml user_ca.pub ssh_host_ed25519_key ssh_host_ed25519_key.pub; do
	[ -f "/gateway/$f" ] || fail "/gateway/$f is missing"
done
# /gateway is the host's directory. A host key that an account of
# this container can read there would let a holder take the
# container's place towards other users.
case $(stat -c '%u %a' /gateway/ssh_host_ed25519_key) in
"0 600" | "0 400") ;;
*) fail "/gateway/ssh_host_ed25519_key must belong to root with mode 0600 on the host" ;;
esac

# The exporter's ser2net ports listen on every address. Only ssh may
# come in from outside, so that the boards are reached through sshd,
# which asks the bouncer. Nothing is started if this fails. Ssh
# itself is let in at the end, when the bouncer is set up: until then
# sshd would admit every certificate with the account's name.
nft -f - <<'F' || fail "the packet filter could not be loaded (the container needs NET_ADMIN)"
table inet gateway
delete table inet gateway
table inet gateway {
	chain input {
		type filter hook input priority filter; policy drop;
		iifname "lo" accept
		ct state established,related accept
		meta l4proto { icmp, ipv6-icmp } accept
	}
}
F

install -m 0600 /gateway/ssh_host_ed25519_key /etc/ssh/ssh_host_ed25519_key
install -m 0644 /gateway/ssh_host_ed25519_key.pub /etc/ssh/ssh_host_ed25519_key.pub
install -m 0644 /gateway/user_ca.pub /etc/ssh/user_ca.pub
{
	echo 'TrustedUserCAKeys /etc/ssh/user_ca.pub'
	echo 'HostKey /etc/ssh/ssh_host_ed25519_key'
	echo 'PasswordAuthentication no'
	# The shared account can write its own home directory: a key
	# file there would be a way in that never asks the bouncer.
	echo 'AuthorizedKeysFile none'
	if [ -f /gateway/ssh_host_ed25519_key-cert.pub ]; then
		install -m 0644 /gateway/ssh_host_ed25519_key-cert.pub /etc/ssh/ssh_host_ed25519_key-cert.pub
		echo 'HostCertificate /etc/ssh/ssh_host_ed25519_key-cert.pub'
	fi
} >/etc/ssh/sshd_config.d/50-gateway.conf
install -m 0644 /gateway/exporter.yaml /etc/labgrid/exporter.yaml
mkdir -p /run/sshd
/usr/sbin/sshd -t || fail "sshd -t refuses the configuration"
/usr/sbin/sshd -E /var/log/sshd.log || fail "sshd did not start; see /var/log/sshd.log"

# A minimal system log: the check logs every decision to /dev/log.
rm -f /dev/log
setsid socat -u UNIX-RECV:/dev/log,perm=0666 OPEN:/var/log/auth.log,creat,append \
	</dev/null >/dev/null 2>&1 &

while :; do
	PYTHONUNBUFFERED=1 labgrid-exporter --isolated -c "$LG_COORDINATOR" /etc/labgrid/exporter.yaml || true
	sleep 1
done </dev/null >>/var/log/exporter.log 2>&1 &

# The bouncer's daemon, in place of a service manager. The loop is a
# subshell, so that ending "labgrid-bouncer serve" restarts the daemon
# and leaves the loop.
while :; do
	if [ -f "$RECORD" ] && [ -f "$CONFIG" ]; then labgrid-bouncer serve || true; fi
	sleep 1
done </dev/null >>/var/log/labgrid-bouncer.log 2>&1 &

if [ ! -f "$RECORD" ]; then
	say "running labgrid-bouncer setup --coordinator $LG_COORDINATOR --accounts labgrid"
	labgrid-bouncer setup --coordinator "$LG_COORDINATOR" --accounts labgrid >/var/log/setup.log 2>&1 || true
	grep -q '"Status": *"complete"' "$RECORD" 2>/dev/null || {
		cat /var/log/setup.log >&2
		fail "setup did not complete"
	}
fi
# Without systemd, setup installs observe mode. The mode this
# container is to run in is set here at every start.
sed -i "s/^mode = \"[a-z]*\"/mode = \"$MODE\"/" "$CONFIG"
grep -qx "mode = \"$MODE\"" "$CONFIG" || fail "$CONFIG has no mode line to set"
# A daemon that is ending still answers "status" and then removes its
# socket: wait until the one started before the mode was set is gone.
old=$(pgrep -f 'labgrid-bouncer serve' || true)
n=0
for p in $old; do
	kill "$p" 2>/dev/null || true
	while kill -0 "$p" 2>/dev/null; do
		n=$((n + 1))
		[ "$n" -le 300 ] || fail "the bouncer's daemon (pid $p) does not end"
		sleep 0.1
	done
done

n=0
until labgrid-bouncer status >/dev/null 2>&1; do
	n=$((n + 1))
	[ "$n" -le 30 ] || fail "the bouncer's daemon does not answer; see /var/log/labgrid-bouncer.log"
	sleep 1
done
if ! labgrid-bouncer check-setup --strict >/var/log/check-setup.log 2>&1; then
	cat /var/log/check-setup.log >&2
	[ "$CHECK" = warn ] || fail "check-setup --strict found a way in that does not ask the bouncer (BOUNCER_CHECK=warn starts anyway)"
	say "WARNING: check-setup --strict did not pass; starting because BOUNCER_CHECK=warn"
fi
nft add rule inet gateway input tcp dport 22 accept || fail "ssh could not be let in"

say "ready, mode $MODE"
# As process 1, waiting also reaps what sshd and the daemon leave.
sleep infinity &
while :; do wait || true; done
