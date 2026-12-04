# Changelog

Each release has a section here, newest first. A section lists what
was added, changed and fixed since the release before it.

## 0.1.0

The first release.

labgrid-bouncer admits an ssh login to a labgrid exporter host only
while the person holds a labgrid place whose resources that host
exports, and ends their ssh sessions on the host when the place is
released, changes holder or is deleted. It plugs into the host's own
sshd as its principals and keys command and asks a daemon that
follows the stock labgrid coordinator; labgrid itself is not changed.
It works with ssh certificates and with plain keys, exempts
administrators and automation by principal or key, installs in an
observe mode that changes nobody's access and records what it would
have done, and is installed, checked and removed with `setup`,
`check-setup` and `remove`.

It is tested with labgrid 26.0.1 on Debian 12 and 13, Ubuntu 22.04
and 24.04 and Rocky Linux 9.9; `docs/reference.md` lists the systems.
It has not yet run in a lab with real users over time.

The release consists of static binaries for linux amd64, arm64 and
armv7, a deb for amd64, arm64 and armhf, and `SHA256SUMS`.

`examples/board-per-container` shows a way to keep the holders of
several boards on one host apart with the bouncer as it is: one
container per board, each an exporter host of its own, and a program
on the host that hands each board's devices and udev's events to its
container. It is an example, not a supported part of the bouncer;
see `docs/special-hosts.md`.

`examples/opentelemetry` sends the bouncer's log records and metrics
to a central collector with the OpenTelemetry Collector.

Known limits are listed in `docs/limits.md`. Among them: the daemon
follows the coordinator over plain gRPC, so a coordinator started with
TLS cannot be followed, and holders of different boards on one
exporter host are not separated from each other.
