#!/bin/sh

# SPDX-FileCopyrightText: 2026 Linutronix GmbH
#
# SPDX-License-Identifier: Apache-2.0

# Trial rig on real hosts: two QEMU virtual machines, rack-01 (an
# exporter host with emulated USB devices) and laptop (the stock
# labgrid coordinator and client). See README.md in this directory.
#
# Needs QEMU, qemu-img, xorriso, curl, ssh and ssh-keygen; never root.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
CACHE=${LB_REALHOST_CACHE:-$HOME/.cache/labgrid-bouncer}
ARCH=${LB_REALHOST_ARCH:-amd64}
IMG=$CACHE/images
PREP=$CACHE/prepared
RUN=$CACHE/run
KEYS=$CACHE/keys

# Forwards and the link between the two machines, on 127.0.0.1 only.
RACK_SSH=2230
LAPTOP_SSH=2231
RACK_LINK=2236
LAPTOP_LINK=2237

LABGRID_VERSION=26.0.1

die() {
	echo "rig: $*" >&2
	exit 1
}
say() { echo "rig: $*" >&2; }

# image_of NAME: the distribution image a machine boots from.
image_of() {
	case "$1:$ARCH" in
	laptop:* | rack-01:amd64) echo "trixie debian-13-generic-amd64.qcow2" ;;
	rack-01:arm64) echo "bookworm debian-12-generic-arm64.qcow2" ;;
	rack-01:armhf) echo "installer debian-12-armhf-installed.qcow2" ;;
	*) die "unknown machine $1 or LB_REALHOST_ARCH=$ARCH (amd64, arm64, armhf)" ;;
	esac
}

# arch_of NAME: the laptop is always amd64.
arch_of() { if [ "$1" = laptop ]; then echo amd64; else echo "$ARCH"; fi; }

fetch_one() {
	set -- $(image_of "$1")
	rel=$1 file=$2
	mkdir -p "$IMG"
	if [ "$rel" = installer ]; then
		[ -f "$IMG/$file" ] || install_armhf "$IMG/$file"
	elif [ ! -f "$IMG/$file" ]; then
		say "downloading $file"
		curl -sSfL -o "$IMG/$file.part" "https://cloud.debian.org/images/cloud/$rel/latest/$file"
		curl -sSfL -o "$IMG/$file.sums" "https://cloud.debian.org/images/cloud/$rel/latest/SHA512SUMS"
		want=$(awk -v f="$file" '$2 == f { print $1 }' "$IMG/$file.sums")
		got=$(sha512sum "$IMG/$file.part" | cut -d' ' -f1)
		[ -n "$want" ] && [ "$want" = "$got" ] || die "$file: checksum does not match SHA512SUMS"
		mv "$IMG/$file.part" "$IMG/$file"
		chmod a-w "$IMG/$file"
	fi
	echo "$IMG/$file"
}

# install_armhf FILE: Debian publishes no armhf cloud image, so the base
# is made with Debian 12's own installer, preseeded, under emulation.
# The installer is started through the UEFI firmware so that it
# installs GRUB for EFI; the firmware's variables stay with the image.
install_armhf() {
	out=$1
	d=$IMG/armhf-netboot
	b=https://deb.debian.org/debian/dists/bookworm/main/installer-armhf/current/images
	mkdir -p "$d"
	for f in vmlinuz initrd.gz; do
		[ -f "$d/$f" ] || curl -sSfL -o "$d/$f" "$b/netboot/$f"
	done
	curl -sSfL -o "$d/SHA256SUMS" "$b/SHA256SUMS"
	for f in vmlinuz initrd.gz; do
		want=$(awk -v f="./netboot/$f" '$2 == f { print $1 }' "$d/SHA256SUMS")
		got=$(sha256sum "$d/$f" | cut -d' ' -f1)
		[ -n "$want" ] && [ "$want" = "$got" ] || die "armhf installer $f: checksum does not match"
	done
	keys
	w=$RUN/armhf-install
	rm -rf "$w"
	mkdir -p "$w/cpio"
	pw=$(openssl rand -hex 16 | openssl passwd -6 -stdin)
	cat >"$w/cpio/preseed.cfg" <<EOF
d-i debian-installer/locale string en_US.UTF-8
d-i keyboard-configuration/xkb-keymap select us
d-i netcfg/choose_interface select auto
d-i netcfg/get_hostname string rack-01
d-i netcfg/get_domain string
d-i netcfg/hostname string rack-01
d-i mirror/country string manual
d-i mirror/http/hostname string deb.debian.org
d-i mirror/http/directory string /debian
d-i mirror/http/proxy string
d-i passwd/root-login boolean true
d-i passwd/make-user boolean false
d-i passwd/root-password-crypted password $pw
d-i clock-setup/utc boolean true
d-i time/zone string UTC
d-i clock-setup/ntp boolean false
d-i partman-auto/method string regular
d-i partman-auto/choose_recipe select atomic
d-i partman-partitioning/confirm_write_new_label boolean true
d-i partman/choose_partition select finish
d-i partman/confirm boolean true
d-i partman/confirm_nooverwrite boolean true
d-i apt-setup/non-free-firmware boolean false
d-i apt-setup/services-select multiselect security, updates
tasksel tasksel/first multiselect ssh-server
d-i pkgsel/include string cloud-init
d-i pkgsel/upgrade select none
popularity-contest popularity-contest/participate boolean false
d-i grub-installer/force-efi-extra-removable boolean true
d-i finish-install/reboot_in_progress note
d-i debian-installer/exit/poweroff boolean true
d-i preseed/late_command string in-target sh -c 'install -d -m 700 /root/.ssh && echo "$(cat "$KEYS/rig.pub")" >/root/.ssh/authorized_keys && chmod 600 /root/.ssh/authorized_keys'
EOF
	(cd "$w/cpio" && echo preseed.cfg | cpio -o -H newc --quiet) | gzip >"$w/preseed.cpio.gz"
	cat "$d/initrd.gz" "$w/preseed.cpio.gz" >"$w/initrd.gz"
	qemu-img create -q -f qcow2 "$out.part" 8G
	cp /usr/share/AAVMF/AAVMF32_VARS.fd "$out.vars.part"
	say "rack-01: armhf base image through the Debian installer (log: $w/console.log)"
	t0=$(date +%s)
	qemu-system-arm -machine virt -cpu cortex-a15 -m 2048 -smp 4 -display none -no-reboot \
		-drive "if=pflash,format=raw,readonly=on,file=/usr/share/AAVMF/AAVMF32_CODE.fd" \
		-drive "if=pflash,format=raw,file=$out.vars.part" \
		-kernel "$d/vmlinuz" -initrd "$w/initrd.gz" \
		-append "auto=true priority=critical console=ttyAMA0" \
		-drive "file=$out.part,if=virtio,format=qcow2" \
		-netdev user,id=n0 -device virtio-net-pci,netdev=n0,mac=52:54:00:12:34:02 \
		-serial "file:$w/console.log" -monitor none ||
		die "armhf installer: qemu failed"
	grep -q "Installation complete" "$w/console.log" ||
		grep -q "finish-install" "$w/console.log" ||
		die "armhf installer did not finish (log: $w/console.log)"
	mv "$out.vars.part" "$out.vars"
	mv "$out.part" "$out"
	chmod a-w "$out"
	say "rack-01: armhf base image installed in $(($(date +%s) - t0)) s"
}

keys() {
	[ -f "$KEYS/done" ] && return
	rm -rf "$KEYS"
	mkdir -p "$KEYS"
	(
		cd "$KEYS"
		ssh-keygen -q -t ed25519 -N '' -C rig -f rig
		ssh-keygen -q -t ed25519 -N '' -C test-ca -f ca
		for u in alice bob carol admin; do
			ssh-keygen -q -t ed25519 -N '' -C "$u" -f "$u"
			ssh-keygen -q -s ca -I "$u" -n "$u" -V -5m:+520w "$u.pub"
		done
		for h in rack-01 laptop; do
			ssh-keygen -q -t ed25519 -N '' -C "$h" -f "host-$h"
			ssh-keygen -q -s ca -h -I "$h" -n "$h" -V -5m:+520w "host-$h.pub"
		done
	)
	touch "$KEYS/done"
}

# seed NAME DIR: a NoCloud seed that lets the rig's key in as root and
# names the machine; everything else is done over ssh by provision.
seed() {
	d=$2/seed-$1
	rm -rf "$d"
	mkdir -p "$d"
	printf 'instance-id: %s-1\nlocal-hostname: %s\n' "$1" "$1" >"$d/meta-data"
	cat >"$d/user-data" <<EOF
#cloud-config
hostname: $1
fqdn: $1
manage_etc_hosts: false
disable_root: false
ssh_pwauth: false
users:
  - name: root
    ssh_authorized_keys:
      - $(cat "$KEYS/rig.pub")
EOF
	xorriso -as mkisofs -quiet -output "$2/seed-$1.iso" -volid cidata -joliet -rock \
		"$d/user-data" "$d/meta-data" 2>/dev/null
	echo "$2/seed-$1.iso"
}

ssh_port() { if [ "$1" = laptop ]; then echo $LAPTOP_SSH; else echo $RACK_SSH; fi; }

# rssh NAME ARGS: ssh as root into a machine through its forward.
rssh() {
	n=$1
	shift
	LC_ALL=C.UTF-8 LANG=C.UTF-8 ssh -i "$KEYS/rig" -p "$(ssh_port "$n")" -o UserKnownHostsFile=/dev/null \
		-o StrictHostKeyChecking=no -o LogLevel=ERROR -o ConnectTimeout=10 \
		-o ServerAliveInterval=5 -o ServerAliveCountMax=6 -o BatchMode=yes root@127.0.0.1 "$@"
}

# wait_ssh NAME SECONDS
wait_ssh() {
	end=$(($(date +%s) + $2))
	until rssh "$1" true 2>/dev/null; do
		[ "$(date +%s)" -lt "$end" ] || die "$1: no ssh after $2 s (console log: $RUN/$1.console.log)"
		running "$1" || die "$1: qemu exited (console log: $RUN/$1.console.log)"
		sleep 2
	done
}

running() {
	[ -f "$RUN/$1.pid" ] && kill -0 "$(cat "$RUN/$1.pid")" 2>/dev/null
}

# boot NAME DISK [SEED]: starts the machine in the background.
boot() {
	n=$1 disk=$2 seediso=${3:-}
	running "$n" && die "$n is running already"
	mkdir -p "$RUN"
	rm -f "$RUN/$n.console" "$RUN/$n.monitor"
	a=$(arch_of "$n")
	set -- -name "$n" -display none -daemonize -pidfile "$RUN/$n.pid" \
		-monitor "unix:$RUN/$n.monitor,server=on,wait=off" \
		-chardev "socket,id=con0,path=$RUN/$n.console,server=on,wait=off,logfile=$RUN/$n.console.log,logappend=on" \
		-drive "file=$disk,if=virtio,format=qcow2,discard=unmap"
	[ -z "$seediso" ] || set -- "$@" -drive "file=$seediso,if=virtio,format=raw,readonly=on"
	if [ "$n" = laptop ]; then
		set -- "$@" -m 1536 -smp 2 \
			-netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$LAPTOP_SSH-:22" \
			-device virtio-net-pci,netdev=n0,mac=52:54:00:12:34:01 \
			-netdev "dgram,id=n1,local.type=inet,local.host=127.0.0.1,local.port=$LAPTOP_LINK,remote.type=inet,remote.host=127.0.0.1,remote.port=$RACK_LINK" \
			-device virtio-net-pci,netdev=n1,mac=52:54:00:77:00:01
	else
		usbdisk "$RUN/board-01-stick.raw" 512
		set -- "$@" \
			-netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$RACK_SSH-:22" \
			-device virtio-net-pci,netdev=n0,mac=52:54:00:12:34:02 \
			-netdev "dgram,id=n1,local.type=inet,local.host=127.0.0.1,local.port=$RACK_LINK,remote.type=inet,remote.host=127.0.0.1,remote.port=$LAPTOP_LINK" \
			-device virtio-net-pci,netdev=n1,mac=52:54:00:77:00:02 \
			-device qemu-xhci,id=xhci \
			-chardev "socket,id=b1,path=$RUN/board-01.serial,server=on,wait=off" \
			-device usb-serial,chardev=b1,bus=xhci.0,serial=BOARD01CON,always-plugged=on \
			-chardev "socket,id=b2,path=$RUN/board-02.serial,server=on,wait=off" \
			-device usb-serial,chardev=b2,bus=xhci.0,serial=BOARD02CON,always-plugged=on \
			-drive "if=none,id=stick1,format=raw,file=$RUN/board-01-stick.raw,throttling.bps-write=16777216" \
			-device usb-storage,drive=stick1,bus=xhci.0,serial=BOARD01SD,removable=on
	fi
	case $a in
	amd64)
		set -- qemu-system-x86_64 -machine q35,accel=kvm -cpu host "$@" \
			-serial chardev:con0
		[ "$n" = laptop ] || set -- "$@" -m 2048 -smp 4
		;;
	arm64)
		[ -f "$RUN/$n.vars" ] || cp /usr/share/AAVMF/AAVMF_VARS.fd "$RUN/$n.vars"
		set -- qemu-system-aarch64 -machine virt -cpu max,pauth-impdef=on -m 3072 -smp 4 \
			-drive "if=pflash,format=raw,readonly=on,file=/usr/share/AAVMF/AAVMF_CODE.no-secboot.fd" \
			-drive "if=pflash,format=raw,file=$RUN/$n.vars" \
			"$@" -serial chardev:con0
		;;
	armhf)
		[ -f "$RUN/$n.vars" ] || cp /usr/share/AAVMF/AAVMF32_VARS.fd "$RUN/$n.vars"
		set -- qemu-system-arm -machine virt -cpu cortex-a15 -m 2048 -smp 4 \
			-drive "if=pflash,format=raw,readonly=on,file=/usr/share/AAVMF/AAVMF32_CODE.fd" \
			-drive "if=pflash,format=raw,file=$RUN/$n.vars" \
			"$@" -serial chardev:con0
		;;
	esac
	"$@" || die "$n: qemu did not start"
}

# usbdisk FILE MIB: the emulated USB stick's medium, created once.
usbdisk() { [ -f "$1" ] || truncate -s "${2}M" "$1"; }

prepared() { echo "$PREP/$1-$(arch_of "$1").qcow2"; }
overlay() { echo "$RUN/$1-$(arch_of "$1").qcow2"; }

# prepare NAME: boots the distribution image once, provisions it and
# keeps the result as the base of every later run.
prepare() {
	n=$1
	p=$(prepared "$n")
	stamp=$( (echo "$LABGRID_VERSION"; cat "$HERE/guest/common.sh" "$HERE/guest/$n.sh") | sha256sum | cut -c1-16)
	if [ -f "$p" ] && [ "$(cat "$p.stamp" 2>/dev/null)" = "$stamp" ]; then
		return
	fi
	base=$(fetch_one "$n")
	keys
	mkdir -p "$PREP" "$RUN"
	stop "$n"
	rm -f "$p" "$p.stamp" "$RUN/$n.vars"
	qemu-img create -q -f qcow2 -b "$base" -F qcow2 "$p.part" 8G
	[ ! -f "$base.vars" ] || cp "$base.vars" "$RUN/$n.vars"
	s=$(seed "$n" "$RUN")
	say "$n: first boot and provisioning (log: $RUN/$n.provision.log)"
	t0=$(date +%s)
	boot "$n" "$p.part" "$s"
	if [ "$(arch_of "$n")" = amd64 ]; then wait_ssh "$n" 300; else wait_ssh "$n" 1800; fi
	# cloud-init's first boot (host keys, apt) must be over first.
	rssh "$n" 'cloud-init status --wait >/dev/null 2>&1 || true'
	tar -C "$HERE/guest" -cf - common.sh "$n.sh" | rssh "$n" 'rm -rf /root/guest && mkdir /root/guest && tar -C /root/guest -xf -'
	tar -C "$KEYS" -cf - . | rssh "$n" 'rm -rf /root/keys && mkdir -m 700 /root/keys && tar -C /root/keys -xf -'
	if ! rssh "$n" "LABGRID_VERSION=$LABGRID_VERSION sh /root/guest/$n.sh" >"$RUN/$n.provision.log" 2>&1; then
		echo "ssh exit status $?" >>"$RUN/$n.provision.log"
		tail -n 30 "$RUN/$n.provision.log" >&2
		stop "$n"
		die "$n: provisioning failed"
	fi
	rssh "$n" 'rm -rf /root/keys /root/guest; sync; poweroff' || true
	waitdown "$n" 600
	mv "$p.part" "$p"
	[ ! -f "$RUN/$n.vars" ] || mv "$RUN/$n.vars" "$p.vars"
	echo "$stamp" >"$p.stamp"
	say "$n: prepared in $(($(date +%s) - t0)) s"
}

waitdown() {
	end=$(($(date +%s) + $2))
	while running "$1"; do
		if [ "$(date +%s)" -ge "$end" ]; then
			kill "$(cat "$RUN/$1.pid")" 2>/dev/null || true
			sleep 2
		fi
		sleep 1
	done
	rm -f "$RUN/$1.pid"
}

# up NAME: a fresh run overlay on the prepared image, unless one exists.
up() {
	n=$1
	running "$n" && return
	prepare "$n"
	p=$(prepared "$n")
	o=$(overlay "$n")
	[ -f "$o" ] || qemu-img create -q -f qcow2 -b "$p" -F qcow2 "$o"
	[ ! -f "$p.vars" ] || [ -f "$RUN/$n.vars" ] || cp "$p.vars" "$RUN/$n.vars"
	boot "$n" "$o"
	if [ "$(arch_of "$n")" = amd64 ]; then wait_ssh "$n" 180; else wait_ssh "$n" 1200; fi
	say "$n is up (ssh: $0 ssh $n)"
}

# stop NAME: powers off cleanly, then kills after a minute.
stop() {
	n=$1
	running "$n" || {
		rm -f "$RUN/$n.pid"
		return 0
	}
	rssh "$n" 'systemctl poweroff' >/dev/null 2>&1 || true
	waitdown "$n" 60
}

# reset NAME: back to the prepared state.
reset() {
	stop "$1"
	rm -f "$(overlay "$1")" "$RUN/$1.vars" "$RUN/$1.console.log"
	[ "$1" = laptop ] || rm -f "$RUN/board-01-stick.raw"
	up "$1"
}

names() { if [ $# -gt 0 ]; then echo "$@"; else echo laptop rack-01; fi; }

cmd=${1:-}
[ $# -eq 0 ] || shift
case $cmd in
fetch) for n in $(names "$@"); do fetch_one "$n" >/dev/null; done ;;
prepare) for n in $(names "$@"); do prepare "$n"; done ;;
up) for n in $(names "$@"); do up "$n"; done ;;
down) for n in $(names "$@"); do stop "$n"; done ;;
reset) for n in $(names "$@"); do reset "$n"; done ;;
ssh)
	[ $# -ge 1 ] || die "usage: rig.sh ssh NAME [COMMAND]"
	n=$1
	shift
	rssh "$n" "$@"
	;;
status)
	for n in laptop rack-01; do
		if running "$n"; then echo "$n: running (pid $(cat "$RUN/$n.pid"))"; else echo "$n: stopped"; fi
	done
	;;
env)
	echo "LB_REALHOST_CACHE=$CACHE"
	echo "LB_REALHOST_ARCH=$ARCH"
	echo "RUN=$RUN"
	echo "KEYS=$KEYS"
	;;
*)
	cat >&2 <<'U'
usage: rig.sh COMMAND [NAME...]
  fetch    download the distribution images (checked against SHA512SUMS)
  prepare  provision each machine once; kept as the base of every run
  up       boot laptop and rack-01 (each on a fresh overlay unless one exists)
  down     power them off (killed after a minute)
  reset    back to the prepared state, then boot
  ssh NAME [COMMAND]   root shell or command on a machine
  status   which machines run
  env      the cache and run directories
NAME is laptop or rack-01; without names, both.
LB_REALHOST_ARCH=arm64 makes rack-01 Debian 12 arm64 under emulation,
LB_REALHOST_ARCH=armhf Debian 12 armhf (installed with Debian's installer).
U
	exit 2
	;;
esac
