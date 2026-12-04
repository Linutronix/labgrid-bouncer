# Security policy

## Reporting a vulnerability

Report it privately through GitHub's private vulnerability reporting
of this repository: the "Security" tab, then "Report a vulnerability".
Please do not open a public issue for it.

Say which version you ran (`labgrid-bouncer version`), the
distribution and its OpenSSH version, the mode (observe or enforce),
the relevant part of `/etc/labgrid-bouncer/config.toml`, and the steps
that show the problem. The output of `labgrid-bouncer check-setup`
helps; remove host and user names you do not want to share.

There is no fixed response time. A report is answered in the same
private advisory, and a fix is published with the advisory once a
release carries it.

## Supported versions

Fixes go into the latest release only. There is no long-term
support branch.

## What counts as a vulnerability

- A login admitted that the rule refuses: in enforce mode, a
  certificate or key login that sshd asks the bouncer about, to an
  account the bouncer gates, admitted although the person holds no
  place on the host and is in no held place's `allowed` list, and
  without an exempt principal or key (`bypass_principals`,
  `bypass_keys`).
- A session that outlives its place beyond the documented bounds:
  `release_grace`, `coordinator_grace` and the cases that
  `docs/design.md` sections 7 and 13 describe.
- A way for a local user of the exporter host, other than root, to
  influence the bouncer's decisions: to make the daemon admit or
  refuse a login, keep or end a session, or record something it did
  not see.
- Anything in the check that sshd runs for every login
  (`labgrid-bouncer check`) that a client can trigger with what it
  sends (a certificate, a key, a user name): a crash, a hang, a file
  read or written, or a command run that the check should not.

## What is not a vulnerability

The bouncer has limits that are known and documented. They are
listed in `docs/design.md`, section 13, and in
[Limits](docs/limits.md). Among them:

- It controls the login to the host, not what a login may reach
  there: a holder of one board can reach another board on the same
  host by going around labgrid.
- The stock labgrid coordinator does not authenticate its users or
  exporters. Anyone who can reach it can release someone else's
  place, and so end that person's sessions, and, with exporter
  discovery, register an exporter that names the host.
- Logins that do not ask the principals or keys command
  (`authorized_keys` files, passwords, keyboard-interactive,
  hostbased and GSSAPI logins, `Match` blocks that set their own
  rule) are not gated. `check-setup` lists them.
- Resources reachable without ssh are not protected; the exporter
  must run with `--isolated` and the ports must be closed to the
  network by a packet filter.
- Exempt principals and keys are as strong as the lab's handling of
  them.
- Observe mode changes nobody's access by design.

Vulnerabilities in labgrid or OpenSSH themselves belong to those
projects.
