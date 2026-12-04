#!/bin/sh

# SPDX-FileCopyrightText: 2026 Linutronix GmbH
#
# SPDX-License-Identifier: Apache-2.0

# One Rocky Linux 9 virtual machine with SELinux enforcing, for trying
# labgrid-bouncer on the RHEL family by hand. Separate from rig.sh: its
# own cache directory, pid file and forwards (127.0.0.1:2240 to ssh).
#
# Needs QEMU with KVM, qemu-img, xorriso, curl, ssh and ssh-keygen;
# never root. LB_ROCKY_RELEASE picks the image (default 9.9; older
# minors come from Rocky's vault).
set -eu

CACHE=${LB_REALHOST_CACHE:-$HOME/.cache/labgrid-bouncer}/rocky
REL=${LB_ROCKY_RELEASE:-9.9}
SSH_PORT=2240

case $REL in
9.9) BUILD=20261112.0 URL=https://dl.rockylinux.org/pub/rocky/9/images/x86_64 ;;
9.6) BUILD=20250531.0 URL=https://dl.rockylinux.org/vault/rocky/9.6/images/x86_64 ;;
9.5) BUILD=20241118.0 URL=https://dl.rockylinux.org/vault/rocky/9.5/images/x86_64 ;;
9.4) BUILD=20240609.1 URL=https://dl.rockylinux.org/vault/rocky/9.4/images/x86_64 ;;
*)
	echo "rocky: unknown LB_ROCKY_RELEASE=$REL (9.4, 9.5, 9.6, 9.9)" >&2
	exit 2
	;;
esac
FILE=Rocky-9-GenericCloud-Base-$REL-$BUILD.x86_64.qcow2
NAME=rocky-$REL
PID=$CACHE/$NAME.pid

die() {
	echo "rocky: $*" >&2
	exit 1
}

fetch() {
	mkdir -p "$CACHE"
	[ -f "$CACHE/$FILE" ] && return
	echo "rocky: downloading $FILE" >&2
	curl -sSfL -o "$CACHE/$FILE.part" "$URL/$FILE"
	curl -sSfL -o "$CACHE/$FILE.CHECKSUM" "$URL/$FILE.CHECKSUM"
	want=$(sed -n "s/^SHA256 ($FILE) = //p" "$CACHE/$FILE.CHECKSUM")
	got=$(sha256sum "$CACHE/$FILE.part" | cut -d' ' -f1)
	[ -n "$want" ] && [ "$want" = "$got" ] || die "$FILE: checksum does not match"
	mv "$CACHE/$FILE.part" "$CACHE/$FILE"
	chmod a-w "$CACHE/$FILE"
}

key() {
	[ -f "$CACHE/key" ] || ssh-keygen -q -t ed25519 -N '' -C rocky -f "$CACHE/key"
}

seed() {
	d=$CACHE/seed-$NAME
	rm -rf "$d"
	mkdir -p "$d"
	printf 'instance-id: %s-1\nlocal-hostname: rack-01\n' "$NAME" >"$d/meta-data"
	cat >"$d/user-data" <<EOF
#cloud-config
hostname: rack-01
fqdn: rack-01
disable_root: false
ssh_pwauth: false
users:
  - name: root
    ssh_authorized_keys:
      - $(cat "$CACHE/key.pub")
EOF
	xorriso -as mkisofs -quiet -output "$CACHE/seed-$NAME.iso" -volid cidata -joliet -rock \
		"$d/user-data" "$d/meta-data" 2>/dev/null
}

running() { [ -f "$PID" ] && kill -0 "$(cat "$PID")" 2>/dev/null; }

rssh() {
	ssh -i "$CACHE/key" -p $SSH_PORT -o UserKnownHostsFile=/dev/null \
		-o StrictHostKeyChecking=no -o LogLevel=ERROR -o ConnectTimeout=10 \
		-o ServerAliveInterval=5 -o ServerAliveCountMax=6 -o BatchMode=yes root@127.0.0.1 "$@"
}

up() {
	running && return
	fetch
	key
	disk=$CACHE/$NAME.qcow2
	[ -f "$disk" ] || qemu-img create -q -f qcow2 -b "$CACHE/$FILE" -F qcow2 "$disk" 12G
	seed
	qemu-system-x86_64 -machine q35,accel=kvm -cpu host -m 3072 -smp 4 \
		-name "$NAME" -display none -daemonize -pidfile "$PID" \
		-serial "file:$CACHE/$NAME.console.log" \
		-drive "file=$disk,if=virtio,format=qcow2,discard=unmap" \
		-drive "file=$CACHE/seed-$NAME.iso,if=virtio,format=raw,readonly=on" \
		-netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$SSH_PORT-:22" \
		-device virtio-net-pci,netdev=n0 || die "qemu did not start"
	end=$(($(date +%s) + 300))
	until rssh true 2>/dev/null; do
		[ "$(date +%s)" -lt "$end" ] || die "no ssh after 300 s ($CACHE/$NAME.console.log)"
		running || die "qemu exited ($CACHE/$NAME.console.log)"
		sleep 3
	done
	echo "rocky: $NAME is up ($0 ssh)" >&2
}

down() {
	running || {
		rm -f "$PID"
		return 0
	}
	rssh 'systemctl poweroff' >/dev/null 2>&1 || true
	end=$(($(date +%s) + 60))
	while running; do
		[ "$(date +%s)" -lt "$end" ] || kill "$(cat "$PID")" 2>/dev/null || true
		sleep 1
	done
	rm -f "$PID"
}

cmd=${1:-}
[ $# -eq 0 ] || shift
case $cmd in
up) up ;;
down) down ;;
reset)
	down
	rm -f "$CACHE/$NAME.qcow2"
	up
	;;
ssh) rssh "$@" ;;
# put LOCAL REMOTE: copies a file to the machine.
put) rssh "cat > '$2'" <"$1" ;;
status) if running; then echo "$NAME: running (pid $(cat "$PID"))"; else echo "$NAME: stopped"; fi ;;
*)
	echo "usage: rocky.sh up|down|reset|status|ssh [COMMAND]|put LOCAL REMOTE" >&2
	exit 2
	;;
esac
