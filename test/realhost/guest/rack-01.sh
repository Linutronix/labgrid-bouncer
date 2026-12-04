# SPDX-FileCopyrightText: 2026 Linutronix GmbH
#
# SPDX-License-Identifier: Apache-2.0

# rack-01: an exporter host as a lab would have it before the bouncer:
# sshd trusting the user certificate authority, a shared account
# labgrid, two boards on emulated USB serial adapters, board-01's
# storage on an emulated USB stick and its ssh service, and the stock
# labgrid exporter with --isolated behind a host firewall.
. /root/guest/common.sh

base rack-01 2
apt-get install -y -q --no-install-recommends ser2net dropbear-bin nftables

# Which certificate may log in to which account: the shared account
# takes every user's principal, root and admin take admin's.
cat >/etc/ssh/sshd_config.d/50-lab.conf <<'C'
TrustedUserCAKeys /etc/ssh/user_ca.pub
HostCertificate /etc/ssh/ssh_host_ed25519_key-cert.pub
AuthorizedPrincipalsFile /etc/ssh/auth_principals/%u
PasswordAuthentication no
C
install -d -m 0755 /etc/ssh/auth_principals
printf 'alice\nbob\ncarol\n' >/etc/ssh/auth_principals/labgrid
echo admin >/etc/ssh/auth_principals/root
echo admin >/etc/ssh/auth_principals/admin
chmod 0644 /etc/ssh/auth_principals/*
sshd -t
systemctl reload ssh

# labgrid: the shared account holders log in to. admin: a local
# administrator with a password, for the machine's own serial console.
useradd -m -s /bin/bash -G plugdev labgrid
usermod -p '*' labgrid
useradd -m -s /bin/bash -G sudo admin
echo 'admin:console-only' | chpasswd
install -d -m 1777 /var/cache/labgrid

# After 60-persistent-storage, which sets ID_SERIAL_SHORT. The stick
# of board-01 is writable by the shared account, as labgrid's
# documentation suggests for USB storage.
cat >/etc/udev/rules.d/70-lab.rules <<'R'
SUBSYSTEM=="block", ENV{ID_SERIAL_SHORT}=="BOARD01SD", GROUP="plugdev", MODE="0660"
R

# board-01's network service: an ssh server on loopback that plays the
# board's. Its keys live outside every home, so sshd never reads them;
# only the service's own mount namespace sees them in board's home
# (dropbear before 2024 has no -D for a keys directory).
useradd -m -s /bin/sh board
usermod -p '*' board
install -d -m 0700 -o board -g board /home/board/.ssh
install -m 0600 -o board -g board /dev/null /home/board/.ssh/authorized_keys
install -d -m 0755 /etc/board-01
dropbearkey -t ed25519 -f /etc/board-01/dropbear_ed25519_host_key >/dev/null
for u in alice bob carol admin; do cut -d' ' -f1,2 "$K/$u.pub"; done >/etc/board-01/authorized_keys
chmod 0644 /etc/board-01/authorized_keys
cat >/etc/systemd/system/board-01-ssh.service <<'U'
[Unit]
Description=board-01's ssh service (simulated on loopback)

[Service]
BindReadOnlyPaths=/etc/board-01/authorized_keys:/home/board/.ssh/authorized_keys
ExecStart=/usr/sbin/dropbear -F -E -s -w -p 127.0.0.1:2201 -r /etc/board-01/dropbear_ed25519_host_key
Restart=always

[Install]
WantedBy=multi-user.target
U

venv
mkdir -p /etc/labgrid
cat >/etc/labgrid/exporter.yaml <<'Y'
board-01:
  USBSerialPort:
    match:
      ID_SERIAL_SHORT: BOARD01CON
    speed: 115200
  USBMassStorage:
    match:
      ID_SERIAL_SHORT: BOARD01SD
  NetworkService:
    address: 127.0.0.1
    port: 2201
    username: board
board-02:
  USBSerialPort:
    match:
      ID_SERIAL_SHORT: BOARD02CON
    speed: 115200
Y
cat >/etc/systemd/system/labgrid-exporter.service <<'U'
[Unit]
Description=labgrid exporter
After=network-online.target
Wants=network-online.target

[Service]
Environment=PYTHONUNBUFFERED=1
ExecStart=/opt/labgrid/bin/labgrid-exporter --isolated -c laptop:20408 /etc/labgrid/exporter.yaml
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
U

# --isolated makes clients go through ssh; the firewall keeps the
# exporter's ser2net ports and the rest from the network.
cat >/etc/nftables.conf <<'F'
#!/usr/sbin/nft -f
flush ruleset
table inet filter {
	chain input {
		type filter hook input priority filter; policy drop;
		iifname "lo" accept
		ct state established,related accept
		tcp dport 22 accept
		meta l4proto { icmp, ipv6-icmp } accept
	}
}
F
systemctl daemon-reload
systemctl enable nftables board-01-ssh labgrid-exporter
systemctl restart nftables board-01-ssh
udevadm control --reload
udevadm trigger
