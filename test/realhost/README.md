# End-to-end test on virtual machines

`TestTrial` (build tag `realhost`) runs labgrid-bouncer through the
life of an installation on two virtual machines booted from the
distributions' own cloud images, with their own kernel, systemd as
init, logind and the stock sshd unit. Nothing runs in a container.

- `rack-01`: the exporter host. Debian 13 amd64 under KVM, or with
  `LB_REALHOST_ARCH=arm64` Debian 12 arm64 (the base of Raspberry Pi
  OS bookworm) under emulation, or with `LB_REALHOST_ARCH=armhf`
  Debian 12 armhf under emulation. Debian publishes no armhf cloud
  image, so that one is installed once with Debian's own installer,
  preseeded (`rig.sh fetch rack-01`, about an hour). Its boards are
  QEMU's emulated USB devices, which the stock exporter finds through
  udev: two USB serial
  adapters (`usb-serial`, FTDI), one per board, and board-01's USB
  stick (`usb-storage`, writes throttled to 16 MiB/s like an SD card).
  board-01 also has a network service: an ssh server (dropbear) on
  rack-01's loopback that plays the board's own. The stock labgrid
  exporter runs with `--isolated` under systemd, and nftables lets
  only ssh in.
- `laptop`: Debian 13 amd64 with the stock labgrid coordinator and
  client from PyPI in a virtual environment (the version the
  integration rig uses, 26.0.1), and the users alice, bob, carol and
  admin, each with a certificate from a test authority. They reach
  rack-01 as the shared account `labgrid`, which sshd opened through
  `AuthorizedPrincipalsFile /etc/ssh/auth_principals/%u` before the
  bouncer.

The test plays the boards' side of the serial adapters: it connects to
QEMU's chardev sockets and answers every line with
`board-01 says: LINE`, so a console round trip proves data both ways.

## What it needs

QEMU (`qemu-system-x86_64` with KVM, `qemu-system-aarch64` and the
AAVMF firmware for arm64, `qemu-system-arm`, AAVMF32 and `cpio` for
armhf), `qemu-img`, `xorriso`, `curl`, `ssh`, `ssh-keygen`, Go 1.26
or later and `dpkg-deb` (the test builds the debs with
`packaging/deb/build.sh`). Network access for the images, apt and
PyPI. No root on the machine that runs it.

Per machine: rack-01 2 GiB (3 GiB on arm64) and 4 CPUs, laptop
1.5 GiB and 2 CPUs; about 3 GiB of disk in the cache. Images and
state live in `LB_REALHOST_CACHE` (default `~/.cache/labgrid-bouncer`):
`images/` the downloads, checked against Debian's `SHA512SUMS`;
`prepared/` each machine provisioned once; `run/` the overlays of the
current run, pid files, the sockets of the serial consoles and boards,
and logs; `keys/` the test authority and the users' keys.

Networking: user-mode only. Forwards on 127.0.0.1: 2230 to rack-01's
ssh, 2231 to the laptop's. The two machines share a link
(192.168.77.0/24) over UDP datagrams on 127.0.0.1 ports 2236 and
2237. No display, no device of the machine running the test.

## Running

```
cd test/realhost
./rig.sh up                    # first time: downloads and provisions
LB_REALHOST=1 go test -tags realhost -count=1 -timeout 120m -v .
./rig.sh down
```

The test starts with `rig.sh reset` (both machines back to their
prepared state; `LB_REALHOST_KEEP=1` keeps them as they are) and leaves
them running for a look afterwards (`./rig.sh ssh rack-01`).
`LB_REALHOST_STEPS="setup observe,observe work"` runs only the named
steps; `trial_test.go` has their names. Lines starting with `TIMING`,
`VERSION`, `STEP` and `LOG` in the test output are measured times,
versions and observations.

`rig.sh` alone:

```
./rig.sh up|down|reset|prepare|fetch [laptop|rack-01]
./rig.sh ssh rack-01 [COMMAND]      # root, through the forward
./rig.sh status
```

Provisioning (`guest/*.sh`) is rerun when those scripts change.

## What it covers

The test installs the deb on rack-01 and goes from observe mode to
enforce mode, as an administrator would. In both modes the users do
real work through the stock client: a serial console in both
directions, an image written to the USB stick and read back, files
copied to the board and to rack-01. It then checks that a release
ends a console, a forward and an image write in progress, and what
happens to processes left behind after logout, on a reboot with a
place held, when the coordinator, the exporter or the daemon goes
away, and on upgrade, removal and purge of the package. The arm64
and armhf machines run a shorter set of these steps than amd64.

`rocky.sh` is separate from the test. It boots one Rocky Linux 9
machine with SELinux enforcing for trying the bouncer on the RHEL
family by hand (`./rocky.sh up`, `./rocky.sh ssh`, `./rocky.sh down`).

## Where it runs

On a developer's machine, by hand, as shown above. It is not part of
any GitHub workflow: the two machines ask for 6 CPUs and 3.5 GiB, and
the test measures login times and session ends that need CPUs of
their own, more than a standard GitHub-hosted runner can be relied
on to give besides the test itself.
