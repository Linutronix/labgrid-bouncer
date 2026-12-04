# SPDX-FileCopyrightText: 2026 Linutronix GmbH
#
# SPDX-License-Identifier: Apache-2.0

# laptop: the stock labgrid coordinator and client, and the users
# alice, bob, carol and admin, each with a certificate from the test
# authority and the client set up to reach rack-01 as the shared
# account labgrid.
. /root/guest/common.sh

base laptop 1
apt-get install -y -q --no-install-recommends microcom

cat >/etc/ssh/sshd_config.d/50-lab.conf <<'C'
HostCertificate /etc/ssh/ssh_host_ed25519_key-cert.pub
C
sshd -t
systemctl reload ssh

venv
cat >/etc/systemd/system/labgrid-coordinator.service <<'U'
[Unit]
Description=labgrid coordinator
After=network-online.target
Wants=network-online.target

[Service]
Environment=PYTHONUNBUFFERED=1
StateDirectory=labgrid-coordinator
WorkingDirectory=/var/lib/labgrid-coordinator
ExecStart=/opt/labgrid/bin/labgrid-coordinator --listen 0.0.0.0:20408
Restart=always
RestartSec=1

[Install]
WantedBy=multi-user.target
U
systemctl daemon-reload
systemctl enable --now labgrid-coordinator

cat >/etc/profile.d/labgrid.sh <<'P'
PATH=/opt/labgrid/bin:$PATH
LG_COORDINATOR=laptop:20408
export PATH LG_COORDINATOR
P
cat >/etc/ssh/ssh_config.d/50-lab.conf <<'S'
Host rack-01
    User labgrid
S
for u in alice bob carol admin; do
	useradd -m -s /bin/bash "$u"
	d=/home/$u/.ssh
	install -d -m 0700 -o "$u" -g "$u" "$d"
	install -m 0600 -o "$u" -g "$u" "$K/$u" "$d/id_ed25519"
	install -m 0644 -o "$u" -g "$u" "$K/$u.pub" "$d/id_ed25519.pub"
	install -m 0644 -o "$u" -g "$u" "$K/$u-cert.pub" "$d/id_ed25519-cert.pub"
	echo "@cert-authority rack-01 $(cat "$K/ca.pub")" >"$d/known_hosts"
	chown "$u:$u" "$d/known_hosts"
done
