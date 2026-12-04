#!/bin/sh

# SPDX-FileCopyrightText: 2026 Linutronix GmbH
#
# SPDX-License-Identifier: Apache-2.0

# rack-01: an exporter host without an init system. Starts sshd, two
# simulated boards, the stock exporter with --isolated and the
# bouncer's daemon, and runs "labgrid-bouncer setup" once.
# "rack-01-entrypoint health" is the container's health check.
set -eu

COORDINATOR=coordinator:20408
RECORD=/var/lib/labgrid-bouncer/setup.json
CONFIG=/etc/labgrid-bouncer/config.toml

# exported: the coordinator lists both boards of this host.
exported() {
	[ "$(labgrid-client -x "$COORDINATOR" resources 2>/dev/null |
		grep -c '^rack-01/board-0[12]/NetworkSerialPort$')" = 2 ]
}

if [ "${1:-}" = health ]; then
	# Healthy once setup has completed, the daemon has its picture of
	# the coordinator and the boards are published.
	grep -q '"Status": *"complete"' "$RECORD" 2>/dev/null || exit 1
	labgrid-bouncer status 2>/dev/null | grep -qx 'coordinator: connected' || exit 1
	exported
	exit
fi

say() { echo "rack-01: $*"; }
fail() {
	echo "rack-01: ERROR: $*" >&2
	exit 1
}

# wait_port HOST PORT WHAT LOG: wait up to 30 s for a TCP listener.
wait_port() {
	if ! python3 - "$1" "$2" <<'P'; then
import socket, sys, time
end = time.time() + 30
while True:
    try:
        socket.create_connection((sys.argv[1], int(sys.argv[2])), 1).close()
        break
    except OSError as e:
        if time.time() > end:
            sys.exit(1)
        time.sleep(0.2)
P
		[ -z "${4:-}" ] || tail -n 20 "$4" >&2 || true
		fail "$3 is not listening on $1:$2 after 30 s"
	fi
}

# The throwaway certificate authority and the users' keys, created on
# the first start in the volumes "ca" (only rack-01 sees it) and
# "keys" (the laptop reads the users' keys from it).
if [ ! -f /ca/ca ]; then
	say "creating a throwaway certificate authority"
	ssh-keygen -q -t ed25519 -N '' -C quickstart-ca -f /ca/ca
fi
cp /ca/ca.pub /keys/ca.pub
for u in alice bob; do
	if [ ! -f "/keys/$u-cert.pub" ]; then
		say "issuing a certificate for $u (principal $u)"
		rm -f "/keys/$u" "/keys/$u.pub"
		ssh-keygen -q -t ed25519 -N '' -C "$u" -f "/keys/$u"
		ssh-keygen -q -s /ca/ca -I "$u" -n "$u" -V -5m:+52w "/keys/$u.pub"
	fi
done
chmod 0644 /keys/*

# sshd, with a host certificate so that the laptop trusts rack-01
# through the same authority.
install -m 0644 /ca/ca.pub /etc/ssh/quickstart_ca.pub
ssh-keygen -A >/dev/null
ssh-keygen -q -s /ca/ca -h -I rack-01 -n rack-01 /etc/ssh/ssh_host_ed25519_key.pub
mkdir -p /run/sshd
/usr/sbin/sshd -t || fail "sshd -t refuses the configuration"
/usr/sbin/sshd -E /var/log/sshd.log || fail "sshd did not start; see /var/log/sshd.log"
wait_port 127.0.0.1 22 sshd /var/log/sshd.log

# A minimal system log: the check logs every decision to /dev/log.
rm -f /dev/log
setsid socat -u UNIX-RECV:/dev/log,perm=0666 OPEN:/var/log/auth.log,creat,append \
	</dev/null >/dev/null 2>&1 &

# Two simulated boards, each on a pty behind ser2net, which listens on
# loopback only: from outside rack-01 the boards are reached through
# ssh to rack-01, as the exporter's --isolated makes labgrid do.
for b in 1 2; do
	rm -f "/run/board-0$b"
	setsid socat "PTY,link=/run/board-0$b,raw,echo=0" \
		"EXEC:/usr/local/bin/board board-0$b,pty,setsid,ctty,stderr" \
		</dev/null >"/var/log/board-0$b.log" 2>&1 &
done
for b in 1 2; do
	n=0
	while [ ! -e "/run/board-0$b" ] && [ $n -lt 50 ]; do sleep 0.1; n=$((n + 1)); done
	[ -e "/run/board-0$b" ] || fail "simulated board-0$b did not start; see /var/log/board-0$b.log"
done
cat >/etc/ser2net.yaml <<'Y'
connection: &board01
  accepter: telnet(rfc2217),tcp,127.0.0.1,4001
  connector: serialdev,/run/board-01,115200n81,local
  options:
    kickolduser: true
connection: &board02
  accepter: telnet(rfc2217),tcp,127.0.0.1,4002
  connector: serialdev,/run/board-02,115200n81,local
  options:
    kickolduser: true
Y
setsid ser2net -n -c /etc/ser2net.yaml </dev/null >/var/log/ser2net.log 2>&1 &
wait_port 127.0.0.1 4001 "ser2net (board-01)" /var/log/ser2net.log
wait_port 127.0.0.1 4002 "ser2net (board-02)" /var/log/ser2net.log

# The stock exporter; --isolated makes clients reach the boards
# through ssh to rack-01.
wait_port coordinator 20408 "the labgrid coordinator"
while :; do
	labgrid-exporter --isolated -c "$COORDINATOR" /etc/labgrid/exporter.yaml || true
	sleep 1
done </dev/null >>/var/log/exporter.log 2>&1 &
n=0
until exported; do
	n=$((n + 1))
	if [ $n -ge 60 ]; then
		tail -n 20 /var/log/exporter.log >&2
		fail "the exporter did not publish board-01 and board-02 to the coordinator within 60 s"
	fi
	sleep 1
done

# The bouncer's daemon, in place of a service manager: it runs while
# setup's record and configuration exist, and a "pkill -f
# 'labgrid-bouncer serve'" restarts it. serve runs as root, as the
# unit setup prints does: ending sessions needs root. The loop is a
# subshell, so that its command line does not match that pattern.
while :; do
	if [ -f "$RECORD" ] && [ -f "$CONFIG" ]; then labgrid-bouncer serve || true; fi
	sleep 1
done </dev/null >>/var/log/labgrid-bouncer.log 2>&1 &

if [ ! -f "$RECORD" ]; then
	say "running labgrid-bouncer setup --coordinator $COORDINATOR"
	labgrid-bouncer setup --coordinator "$COORDINATOR" 2>&1 | tee /var/log/setup.log
	grep -q '"Status": *"complete"' "$RECORD" 2>/dev/null ||
		fail "setup did not complete (output above, also in /var/log/setup.log)"
else
	say "setup was done before ($RECORD); not running it again"
fi

say "ready"
trap 'exit 0' TERM INT
# As process 1, waiting also reaps what sshd and the daemon leave
# behind; the sleep keeps one job to wait for.
sleep infinity &
while :; do wait || true; done
