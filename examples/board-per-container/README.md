# One container per board

labgrid-bouncer decides who may log in to an exporter host. It does
not separate the boards of one host from each other: a holder of
`board-01` with a shell on the host can open `board-02`'s serial
device. This example shows a way to get that separation on a host
with several boards without any change to the bouncer or to labgrid:
every board gets a container that is an exporter host of its own.

It is an example to start from, not a supported part of
labgrid-bouncer. It was tried on one virtual machine with emulated
USB devices, not on real hardware; see [Known gaps](#known-gaps)
before you rely on it.

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../../docs/images/board-containers-dark.svg">
  <img src="../../docs/images/board-containers-light.svg" width="840" alt="On the exporter host rack-01 the program board-devices runs as root. It makes each board's device nodes in that board's container and repeats udev's events there. The containers gw-board-01 (192.0.2.11) and gw-board-02 (192.0.2.12) each run sshd with labgrid-bouncer and labgrid-exporter, and each has only its own board's devices: /dev/ttyUSB0 and /dev/sda in the first, /dev/ttyUSB1 in the second.">
</picture>

- Each container has its own address on the lab network (an ipvlan
  network on the host's interface), its own host key and name, the
  host's stock sshd package, the stock `labgrid-exporter --isolated`
  and the bouncer in enforce mode. To labgrid and to the bouncer it
  is an ordinary exporter host with one board.
- A user who holds `board-01` is admitted to `gw-board-01` and to
  nothing else. The container has device nodes for its own board
  only, and nobody inside can make more: the container runs without
  `CAP_MKNOD`. The other boards' ser2net ports are in other
  containers, each behind a packet filter that lets only ssh in.
- `board-devices` runs as root on the host. Two things do not work in
  a container with its own network namespace, and it supplies both:
  the container has none of the host's device nodes, and udev's
  events do not reach it, so the stock exporter would open nothing
  and miss every replug. For each tty and block device on a USB port
  listed in `boards.json` it makes the node in that board's container
  and repeats udev's event in the container's network namespace. It
  brings the nodes in line when it starts, when a container starts,
  every 30 seconds and at once after anything failed, because a node
  left behind after a replug can belong to another board's device.
  Where such a pass, other than the one at a container's start, has
  to change a node, the container's exporter missed an event: it is
  restarted there, and reads the devices anew.
- A container lets ssh in only after the bouncer is set up and
  `labgrid-bouncer check-setup --strict` has passed in it, and its
  sshd reads no `authorized_keys` files: the shared account could
  write one and keep a way in after its release.
- Devices are told apart by `ID_PATH`, the physical USB port, so a
  replug keeps a device with its board even when its name changes
  (`ttyUSB0` becoming `ttyUSB1`).

## Files

- `Dockerfile`, `entrypoint.sh`: the image all board containers run.
- `docker-compose.yml`: two boards, `gw-board-01` and `gw-board-02`.
- `gw-board-01/`, `gw-board-02/`: what differs per board, mounted
  read-only at `/gateway`: `exporter.yaml`, and the files you add
  below.
- `board-devices`, `board-devices.service`, `boards.json`: the host's
  part.

## Set it up

You need Docker Engine with Compose 2 on the exporter host, Python
3.8 or later, an address and a DNS name per board on the lab network,
and the certificate authority your users' ssh certificates are signed
by. Run everything as root on the exporter host, from this directory.

1. Per board, put into `gw-board-NN/`:
   - `user_ca.pub`: the public key of the users' certificate
     authority;
   - `ssh_host_ed25519_key` and `ssh_host_ed25519_key.pub`: a host key
     for this container (`ssh-keygen -t ed25519 -N '' -f
     gw-board-01/ssh_host_ed25519_key`), and, if your users trust
     hosts through a certificate authority,
     `ssh_host_ed25519_key-cert.pub`. The private key must belong
     to root with mode 0600, or the container does not start: the
     directory is mounted into the container, where another owner
     could be the shared account;
   - `exporter.yaml`: the board's part of your exporter
     configuration.

2. Write `.env`:

   ```
   LAB_PARENT=eth0
   LAB_SUBNET=192.0.2.0/24
   LAB_GATEWAY=192.0.2.1
   GW_BOARD_01_IP=192.0.2.11
   GW_BOARD_02_IP=192.0.2.12
   LG_COORDINATOR=coordinator.example:20408
   ```

   `LAB_PARENT` is the host's interface on the lab network. With an
   ipvlan network the host itself and its containers cannot reach
   each other over that interface; the coordinator must be on another
   machine or reached another way. `LG_COORDINATOR` is resolved in
   the containers, which do not read the host's `/etc/hosts`: use a
   name from DNS or an address.

3. List each board's USB ports in `boards.json`. A device's port is
   its `ID_PATH` up to the interface part:

   ```
   udevadm info -q property -n /dev/ttyUSB0 | grep ID_PATH=
   ID_PATH=pci-0000:00:04.0-usb-0:1:1.0
   ```

   gives the entry `"pci-0000:00:04.0-usb-0:1"`. A hub's port
   (`...-usb-0:2`) covers everything plugged in below it.

4. Stop an exporter that runs on the host itself for these boards:
   it would export the same devices. Then start the containers and
   the host's part:

   ```
   docker compose up -d --build
   install -m 0755 board-devices /usr/local/sbin/board-devices
   install -D -m 0644 boards.json /etc/board-devices/boards.json
   install -m 0644 board-devices.service /etc/systemd/system/
   systemctl daemon-reload
   systemctl enable --now board-devices
   ```

   `docker logs gw-board-01` ends with `ready, mode enforce`, and
   `journalctl -u board-devices` lists the nodes it made. If
   `check-setup --strict` does not pass, the log shows its findings
   and ssh stays closed; `BOUNCER_CHECK=warn` in `.env` lets ssh in
   all the same.

5. On the coordinator, match each place to its container's exporter,
   which is named like the container:

   ```
   labgrid-client -p board-01 create
   labgrid-client -p board-01 add-match 'gw-board-01/board-01/*'
   ```

6. Users log in to the shared account `labgrid`, as on a host with
   one shared account. Their ssh configuration needs `User labgrid`
   for these hosts. Their `known_hosts` needs each container's host
   key, or one `@cert-authority` line for all of them, because
   labgrid's client runs ssh with strict host key checking.

7. Take ordinary users' logins off the host itself. Whoever has a
   shell on the host sees every board, containers or not.

`BOUNCER_MODE=observe` in `.env` starts the containers in observe
mode. There the bouncer gives the answer sshd would give without it,
which in this image is sshd's default: a certificate must carry the
principal `labgrid`. It is of use for reading `labgrid-bouncer
report`, not for working, and was not tried in this example.

Administrators get in with `docker exec -it gw-board-01 bash` on the
host. The bouncer's commands run the same way: `docker exec
gw-board-01 labgrid-bouncer status`.

For more boards, copy a service in `docker-compose.yml` and its
directory, give it an address, and add it to `boards.json`.
`systemctl restart board-devices` reads the file again.

## Known gaps

The example was tried on a Debian 13 virtual machine with emulated
USB devices and labgrid 26.0.1. It was not tried on real hardware,
with a USB hub between the host and the boards, with runtimes other
than Docker, or on hosts with SELinux in enforcing mode.

- While `board-devices` is stopped, a replug leaves the old nodes in
  place. With the adapters' names swapped, a holder then reaches the
  other board. The unit restarts the program after 2 seconds, and it
  puts the nodes right.
- Only USB serial adapters and USB storage get nodes. A tool that
  talks to a USB device directly (`/dev/bus/usb`) or to a device of
  another kind finds none.
- Processes a login leaves behind (`tmux`, `nohup`) are not ended on
  release. The containers have no systemd-logind, which is what the
  bouncer uses to find them.
- sshd's `PerSourcePenalties` (on by default from OpenSSH 9.8) can
  refuse every connection from an address after several refused
  logins, a holder's included. Where users share an address (a jump
  host, NAT, a CI runner), exempt it or switch the penalties off in
  the image.
- Whoever is root in a container can change its packet filter. Keep
  root there to administrators.
- udev's database is mounted into every container read-only, so a
  user can read the properties of every device of the host, the
  other boards' included, but not open them.
- The device classes `docker-compose.yml` allows include every disk
  of the host with major number 8. What keeps a container from them
  is that it has no node and cannot make one.
- The bouncer's state lives in the container. `docker compose down`
  removes it; the next start sets it up again in the mode `.env`
  names.
