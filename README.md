<!--
SPDX-FileCopyrightText: 2026 Linutronix GmbH

SPDX-License-Identifier: Apache-2.0
-->

# labgrid-bouncer

A drop-in ssh gatekeeper for labgrid exporter hosts, based on acquired
places.

## What does it do?

labgrid records who holds a place, but it does not stop anyone else
from logging in to the exporter host and using that place's board.
labgrid-bouncer adds that:

- A user can log in to an exporter host over ssh only while they
  have acquired a place on that host.
- When they release the place, their ssh sessions on that host end.

For a user it looks like this:

<img src="docs/images/demo.gif" width="640" alt="A terminal recording. alice runs ssh rack-01 and gets Permission denied. She acquires board-01 with labgrid-client and logs in to rack-01. In a second terminal she releases board-01, and her session on rack-01 ends with Connection to rack-01 closed by remote host. A new ssh rack-01 is refused again.">

Without a place the login is refused. With the place it works, and
when the user releases the place, the open session ends. The labgrid
commands stay the same, and they keep working for the holder, since
labgrid reaches the board through the same ssh login.

## How does it work?

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/how-it-works-dark.svg">
  <img src="docs/images/how-it-works-light.svg" width="840" alt="A user logs in over ssh, with an ssh certificate or with an ssh key. Both logins reach sshd on the exporter host. sshd asks the check, and the check asks the daemon. The daemon follows the coordinator, which knows who holds which place, and ends ssh sessions on release.">
</picture>

- sshd can ask a program whether a login is allowed. The bouncer
  sets itself up as that program, called the check.
- A daemon on the same host follows the labgrid coordinator, so it
  knows who holds which place.
- The check asks the daemon. A user who holds a place on this host
  is admitted, everyone else is refused.
- When a place is released, the daemon ends that user's ssh sessions
  on the host.

Coordinator, exporter and client stay stock. One command sets a host
up and one removes it again.

Every decision and every ended session is logged with the labgrid
user, so logins to a shared account can be audited
([records and audit](docs/operate.md#records-and-audit)). An example
sends these records and the metrics to a Grafana stack with
[OpenTelemetry](examples/opentelemetry/README.md).

## What do you need?

- A labgrid coordinator the exporter host can reach, and exporters
  started with `--isolated`, so that the way to a board goes through
  ssh.
- ssh certificates, or one ssh key per person. The name in the
  certificate must be the user's labgrid name
  ([certificates and keys](docs/install.md#certificates-and-keys)).
  [Single sign-on](docs/single-sign-on.md) shows one way to give
  users such certificates.
- A Debian or Ubuntu exporter host with systemd
  ([tested systems](docs/reference.md#tested-systems)).
- One exporter host per board. A machine with several boards can be
  split into one container per board, each an exporter host of its
  own. There is an [example](examples/board-per-container/README.md)
  for that
  ([several boards](docs/special-hosts.md#hosts-with-several-boards)).

## Try it on one host

A new installation runs in observe mode. It refuses nobody and only
writes down whom it would refuse, so nothing changes for your users.
Installing it on one exporter host is the way to try it.

As root on that host, download the deb for the host's architecture
from the
[releases page](https://github.com/Linutronix/labgrid-bouncer/releases).
Then install it and set it up, with your coordinator's address and
the unix account your users log in to:

```
apt install ./labgrid-bouncer_0.1.0-1_amd64.deb
labgrid-bouncer setup --coordinator coordinator:20408 --accounts labgrid
```

After some days of normal lab work, read whom it would have refused:

```
labgrid-bouncer report --since 7d
```

To undo the setup, run `labgrid-bouncer remove`.

## Switch to enforce mode

Enforce mode refuses everyone who holds no place on the host. Switch
when the report looks right, or leave the host observing.

- First give administrators a way in that needs no place.
- Then change one line of the configuration. One command takes you
  back.

The [install guide](docs/install.md) shows every step with its
commands and the output to expect.

<details>
<summary>All commands in short, for those who know the steps</summary>

```
apt install ./labgrid-bouncer_0.1.0-1_amd64.deb
labgrid-bouncer setup --coordinator coordinator:20408 --accounts labgrid

# the administrators' way in, in /etc/labgrid-bouncer/config.toml:
#   bypass_principals = ["admin"]
#   exempt_accounts   = ["root"]
systemctl restart labgrid-bouncer.service
labgrid-bouncer status --user admin

labgrid-bouncer report --since 7d

sed -i 's/^mode = "observe"/mode = "enforce"/' /etc/labgrid-bouncer/config.toml
systemctl restart labgrid-bouncer.service
labgrid-bouncer check-setup
```

</details>

## Status

Version 0.1 is tested with labgrid 26.0.1 and OpenSSH 8.9 to 10.0 on
hosts with systemd
([tested systems](docs/reference.md#tested-systems)). It comes as a
deb (amd64, arm64, armhf) and as static binaries (amd64, arm64,
armv7). It has not yet run in a lab with real users over time.

## Limits

It does not:

- separate boards on one host by itself. It gates the login to the
  host. One container per board gives that separation
  ([several boards](docs/special-hosts.md#hosts-with-several-boards));
  the [example](examples/board-per-container/README.md) for it is
  not a supported part and was tried on a virtual machine only;
- see logins that do not come with a certificate or a key from its
  own file, such as passwords and keys in an account's
  `authorized_keys`. `check-setup` lists them;
- protect resources reachable without ssh. Run the exporter with
  `--isolated` and filter the resources' ports;
- end everything a login started. Some background processes, and
  anything started on the board itself, survive the release;
- check who talks to the coordinator. It believes what the
  coordinator says, over an unencrypted connection, so that network
  must be trusted.

[Limits](docs/limits.md) has the full list.

## Documentation

- [Install](docs/install.md)
- [Operate](docs/operate.md): commands, upgrades, troubleshooting
- [Limits](docs/limits.md)
- [Single sign-on](docs/single-sign-on.md): certificates from a
  certificate authority after a single sign-on login
- [Reference](docs/reference.md): configuration, `check-setup`,
  metrics, tested systems
- [Special hosts](docs/special-hosts.md): plain keys, hosts without
  systemd, rescue access, configuration management, several boards,
  SELinux
- Examples: [a lab in three containers](examples/quickstart/README.md)
  to try it without a labgrid lab,
  [one container per board](examples/board-per-container/README.md),
  [logs and metrics with OpenTelemetry](examples/opentelemetry/README.md)
- Background: [design](docs/design.md),
  [making a release](docs/releasing.md)
- Vulnerabilities: [`SECURITY.md`](SECURITY.md)

## Relation to labgrid

labgrid-bouncer is an independent project, not affiliated with
labgrid. It is a client of labgrid's public coordinator protocol,
like `labgrid-client`.

## Licence

Apache-2.0, see `LICENSE`. The coordinator protocol file in
`internal/pb` is copied from labgrid 26.0.1 and stays under
LGPL-2.1-or-later. `REUSE.toml` states which licence covers which
file, and both texts are in `LICENSES/` and in the `LICENSES.txt`
file of each release. `NOTICE` has the attribution that copies must
keep.
