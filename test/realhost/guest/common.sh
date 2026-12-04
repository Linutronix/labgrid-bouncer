# SPDX-FileCopyrightText: 2026 Linutronix GmbH
#
# SPDX-License-Identifier: Apache-2.0

# Sourced by the provisioning scripts; runs as root in the machine.
set -eux
export DEBIAN_FRONTEND=noninteractive
K=/root/keys

# base NAME LINKADDR: the name, the link to the other machine on
# 192.168.77.0/24 and the packages both machines use.
base() {
	hostnamectl set-hostname "$1"
	cat >/etc/hosts <<'H'
127.0.0.1 localhost
::1 localhost ip6-localhost ip6-loopback
192.168.77.1 laptop
192.168.77.2 rack-01
H
	mac=52:54:00:77:00:0$2
	cat >/etc/systemd/network/05-link.network <<N
[Match]
MACAddress=$mac

[Network]
Address=192.168.77.$2/24
LinkLocalAddressing=no
IPv6AcceptRA=no
N
	systemctl enable systemd-networkd
	systemctl restart systemd-networkd
	# The host key the rig's certificate authority signed.
	install -m 0600 "$K/host-$1" /etc/ssh/ssh_host_ed25519_key
	install -m 0644 "$K/host-$1.pub" /etc/ssh/ssh_host_ed25519_key.pub
	install -m 0644 "$K/host-$1-cert.pub" /etc/ssh/ssh_host_ed25519_key-cert.pub
	install -m 0644 "$K/ca.pub" /etc/ssh/user_ca.pub
	apt-get update -q
	apt-get install -y -q --no-install-recommends python3-venv rsync tmux psmisc socat
	# Every later boot is the same machine: cloud-init would otherwise
	# take it for a new instance on some images and replace the host
	# keys, and with them what the certificate signs.
	touch /etc/cloud/cloud-init.disabled
}

# venv: the stock labgrid from PyPI, pinned.
venv() {
	python3 -m venv /opt/labgrid
	/opt/labgrid/bin/pip install -q --disable-pip-version-check "labgrid==$LABGRID_VERSION"
	/opt/labgrid/bin/python3 -c "import importlib.metadata as m; print(m.version(\"labgrid\"))"
}
