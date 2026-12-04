# Limits

This page lists what the bouncer does not cover or protect.
`check-setup` lists the logins that go around the bouncer on a host,
with how to close each. The bouncer has not yet run in a lab with
real users.

## What it controls

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/host-not-board-dark.svg">
  <img src="images/host-not-board-light.svg" width="840" alt="alice holds board-01 and is admitted to the exporter host rack-01. From her shell on the host she reaches board-01, and can also reach board-02, which is not her place, by going around labgrid.">
</picture>

- It gates the login, not what the login reaches. With several boards
  on one host, a holder of `board-01` with a shell on `rack-01`
  reaches `board-02` by going around labgrid. Use one host per board,
  or one container per board on the same machine
  ([Hosts with several boards](special-hosts.md#hosts-with-several-boards)).
- Resources that are not `proxy_required` (an exporter without
  `--isolated`) are reachable without ssh.
- Resource ports still listen with `--isolated`. Filter them to the
  host itself; `check-setup` cannot see the firewall.

## Logins that go around the bouncer

sshd asks the bouncer about two kinds of login only: one with an ssh
certificate, and one with a key from the bouncer's
[users file](special-hosts.md#plain-keys-instead-of-certificates).
Every other login that sshd accepts gets in without a place.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/ways-in-dark.svg">
  <img src="images/ways-in-light.svg" width="840" alt="sshd asks the bouncer about a login with an ssh certificate or with a key from the bouncer's users file: with a place the user is logged in, without one refused. A login with a password or with a key in an account's authorized_keys file goes around the bouncer and is logged in without a place.">
</picture>

`check-setup` finds these on your host. Under each one it prints a
`fix:` line that names the file to change. Close what you do not
need, and leave what you set up on purpose, such as root's own keys
for [rescue access](special-hosts.md#rescue-access-when-the-bouncer-is-broken).
Before you turn passwords off, make sure you can log in with a key or
an exempt certificate.

| What goes around the bouncer | How to close it |
|------------------------------|-----------------|
| Keys in an account's `authorized_keys` file | Remove the keys from the file. A user's key goes into the bouncer's [users file](special-hosts.md#plain-keys-instead-of-certificates) instead |
| `cert-authority` lines in such a file: certificates of that authority log in without the principals command | Delete the line. A certificate authority belongs in `TrustedUserCAKeys` |
| Passwords and keyboard-interactive logins | `PasswordAuthentication no` and `KbdInteractiveAuthentication no` in a file in `/etc/ssh/sshd_config.d` that sorts before the others, then reload sshd |
| Hostbased, GSSAPI and Kerberos logins | Set the method to `no` in the same file |
| `Match` blocks that set their own principals, keys or authentication settings, also those on the connection's address, which `sshd -T` cannot show for every address | Remove those settings from the block, or narrow the block to accounts the bouncer does not gate |
| Accounts with user id 0 besides root | Remove the account, or lock it: `usermod --expiredate 1 NAME` |
| System accounts with keys or a shell | Remove the keys, and `usermod -s /usr/sbin/nologin NAME` |
| Directory-service accounts `check-setup` is not told about. They are not examined; the finding is `open` where sshd lets such an account past the bouncer | Name the account: `check-setup --account NAME` |
| Directory passwords | The password settings above turn them off as well |

Observe mode sees certificate logins only. It counts as admitted what
the previous rule accepts, including a few logins sshd refuses
afterwards (validity, a `from=` option, no signature).

## What a release does not end

With systemd-logind and pam_systemd, a release also ends what the
login left in its session scope: processes started with `setsid` or
`nohup`, and a terminal multiplexer. This applies to a scope led by
the login's sshd process. With `KillUserProcesses=yes`, logind ends
the scope at logout.

These survive a release:

- Detached processes, when the scope is not ended. With
  `end_session_scope = false` only the login's own processes get
  TERM, then KILL every 10 s, at most six times.
- Processes started with `systemd-run --user`, also with `--scope`.
  They run under the per-user service manager, which logind stops
  only after the account's last session. On a shared account that
  may be never, and with lingering it is never.
- Processes in the login's tree that ignore TERM, while its recorded
  sshd process exists. With a scope, KILL reaches the leftovers only
  once that process is gone.
- Work on the board itself, started through its own network service.
  It is not on the host.

A multiplexer (tmux, screen) under the shared account belongs to
whoever started it and ends with that person's place. Windows other
people open in it run in the starter's session: they end with the
starter's place, not their own.

## What it trusts in labgrid

- User names. The stock coordinator (labgrid 26.0.1) believes the
  name a client states. Anyone who reaches it can release another
  person's place and so end their sessions. They can also put
  themselves on the `allowed` list of another person's place and then
  log in with their own certificate; `honour_allowed = false`
  prevents that.
- Exporters. With exporter discovery (the default), anyone who
  reaches the coordinator can run an exporter naming this host,
  define and acquire a place on it, and be admitted with their own
  certificate while holding no real board. To prevent it, list this
  host's exporters in `exporters`.
- The connection, which is plain gRPC without TLS. Whoever can change
  what the daemon receives decides who is admitted, so run it over a
  network you trust. A coordinator that requires TLS cannot be
  followed.

A restarted coordinator comes back with every place released:
holders' sessions end and they acquire again. Only a lost coordinator
is bridged, by `coordinator_grace`.

While the host's exporter is not connected to the coordinator, its
places do not count: holders are refused, also the one who wants to
repair the exporter. Only an administrator's way in
([install](install.md#3-keep-a-way-in-for-administrators)) gets in
then.

After a reboot this lasts until the exporter has registered. For
`coordinator_grace` after the daemon's first picture (its copy of the
coordinator's places, holders and resources), a holder is admitted
without the exporter. If the exporter is still missing
when that time is over, the session is ended. On a Raspberry Pi 5
with the exporter in a container the exporter registered about two
minutes after the daemon started. A larger `coordinator_grace`
carries holders over.

## Identity, exemptions and configuration

- A principal without `/` matches a holder on any client host:
  `alice` is admitted for `laptop/alice` and for `alice` on any other
  client host. `laptop/alice` matches only that holder.
- Exempt principals and keys are as strong as the lab's handling of
  them.
- An exemption opens every account sshd permits that is not root or a
  system account, not only the person's own, and skips
  `require_principals`. Root and system accounts need
  `exempt_accounts`.
- With a mistyped `mode` (`mode = "obsrve"`) the check acts as
  enforce mode with an unknown setting: only exempt principals and
  keys get in, also on a host meant to observe. The daemon refuses to
  start, and `check-setup` names the setting.
- A broken configuration refuses certificate logins, in observe mode
  too, until it is fixed.
- On a slow disk, enforce mode refuses logins while the session table
  cannot be written within 1 s. Exempt principals and keys still get
  in.
- With SELinux, `status`, `metrics` and `check-setup` reach the
  daemon only from root's `unconfined_t`.

## Records of logins that did not complete

sshd asks about a key before the client has proved that it holds the
private key. Two things follow:

- The daemon logs `check answered: allowed` at that point, so the line
  does not mean that a login completed, and `status` can list a
  session for a connection that never logged in. Anyone who has a
  holder's public key or certificate can cause such a line and
  record for their own connection, and in observe mode a journal
  entry. Ending that session affects only their own connection.
- A connection can offer an ordinary key that is admitted and never
  proved, and then log in with an exempt key. It keeps the ordinary
  key's record and ends when that key's owner loses the place.

## What it does guarantee

- It fails closed. In enforce mode an ordinary user is refused
  whenever the bouncer cannot decide: daemon down or without a current
  picture of the coordinator, an unreadable certificate, an unknown
  user id. Exempt principals and keys are admitted from the
  configuration alone.
- It decides by person, not by login name. The person is named by
  the certificate's principals, or for a plain key by the `users`
  file. The login name decides only which accounts are open.
- Privileges are split. sshd runs the check as the unprivileged user
  `labgrid-bouncer`; the daemon runs as root to end sshd's processes.
  It answers a check only from a caller whose primary group is
  `socket_group` and that is a child of the root-owned sshd process
  the request names. `status` and `metrics` are for root only.
- No reused process id is signalled: start times are compared first.
- `setup` and `remove` reload sshd only after their own `sshd -t`
  passes, verify with `sshd -T`, and never edit
  `/etc/ssh/sshd_config`.

The reasoning is in [`design.md`](design.md), sections 5, 7, 9 and
15. Section 5.1 has the timing of exporter absences and grace
periods.
