# Operate

This page covers day-to-day commands, upgrades and troubleshooting.
Run everything as root. Levels, exit status and metrics are in the
[reference](reference.md).

Two words used below: the check is the command sshd runs at every
login, and the daemon's picture is its copy of the coordinator's
places, holders and resources.

## Commands

| Command | What it does |
|---------|--------------|
| `status [--user alice]` | mode, coordinator, places held here, recorded sessions; with `--user`, the answer for one person. Exit 1 when the daemon is down |
| `check-setup [--strict] [--account NAME]` | whether the bouncer works, the logins that go around it, a fix for each. Changes nothing |
| `metrics` | Prometheus text format; nothing and exit 1 without the daemon. With `metrics_file`, the daemon writes that file |
| `remove [--purge] [--dry-run]` | deletes the drop-in, reloads sshd, removes unit and user. Keeps `config.toml` and the journal unless `--purge` |

Run `check-setup` after every change to sshd, the accounts or the
exporters. Status 0 means the bouncer works as configured, not that
nothing gets past it; `--strict` also fails on `open` findings. Name
accounts from a directory service with `--account NAME`.

`remove` never touches open ssh sessions. If it stops, run it again.
If the drop-in was changed by hand, delete that file yourself first.

## Upgrade and remove the package

Upgrade, then check:

```
apt install ./labgrid-bouncer_NEWER_amd64.deb
labgrid-bouncer status
```

The package restarts the daemon and waits up to 15 s for it. Until
it answers, enforce mode refuses the logins it gates; exempt
principals and keys still get in.

| Output says | Do |
|-------------|----|
| restart forbidden by `/usr/sbin/policy-rc.d` | `systemctl restart labgrid-bouncer.service` |
| daemon exits with status 78, upgrade fails | fix what `check-setup` names, then `dpkg --configure -a` |
| `the daemon runs but does not answer 15 s after the restart` | `journalctl -u labgrid-bouncer` |
| downgrade with `metrics_file` set | remove `metrics_file` first, or the old version refuses every non-exempt login in enforce mode |

`apt remove labgrid-bouncer` runs `labgrid-bouncer remove` first,
because an sshd whose drop-in names a deleted program refuses every
certificate login. `apt purge` also deletes what `remove --purge`
does.

If the removal fails, fix what it names, run `labgrid-bouncer remove`
and remove the package again. If dpkg aborts after `remove` ran,
logins follow sshd's rules from before setup; run the `setup` command
the package prints.

## Records and audit

The daemon writes a line for every login it decides and for every
session it ends. Each names the labgrid user, and an admitted login
also its place:

```
time=2026-12-03T11:09:12.535Z level=INFO msg="check answered: denied" names=[bob] reason="holds no place on this host" pid=27442
time=2026-12-03T11:09:15.807Z level=INFO msg="check answered: allowed" names=[alice] reason="holds board-01" pid=27529
time=2026-12-03T11:09:19.991Z level=INFO msg="session ended" names=[alice] pid=27529 scope=68
```

On a shared account this tells who was on the host, when, and with
which place. The lines are in the host's journal:

```
journalctl -u labgrid-bouncer
```

`pid` is the sshd process of that login. A login has one line, and
one more if its answer changes while the user is logging in.

What the lines do not cover:

- logins that go around the bouncer
  ([Limits](limits.md#logins-that-go-around-the-bouncer)); those are
  in sshd's log only;
- what a user did during a session;
- changes by root on the host: the journal is not protected against
  them. Send the lines off the host if that matters.

The bouncer sends nothing over the network itself.
[`examples/opentelemetry`](../examples/opentelemetry/README.md)
sends these lines and the [metrics](reference.md#metrics) to a
central collector with the OpenTelemetry Collector, for example for
a Grafana stack.

## Troubleshooting

Start with `labgrid-bouncer status` and `labgrid-bouncer check-setup`.
The daemon's log is `journalctl -u labgrid-bouncer`;
`journalctl -t labgrid-bouncer` also shows each decision of the check
with its reason in `why=`.

| What you see | What it means and what to do |
|--------------|------------------------------|
| A user gets `Permission denied (publickey)` | Usually the user holds no place on this host: `labgrid-client -p board-01 acquire`, then log in. The place needs an acquired resource that this host exports. A holder is also refused in the daemon's first seconds after a start, while the coordinator is lost, and while the host's exporter is not connected, as after a reboot. `labgrid-bouncer status --user NAME` gives the answer for one person |
| A refused login has nothing in the log | sshd refused it before asking, or it was a login that goes around the bouncer ([Limits](limits.md#logins-that-go-around-the-bouncer)). Look in `journalctl -u ssh` |
| The daemon will not start | Exit status 78 means the configuration cannot be loaded; `check-setup` names the setting. Fix it, then `systemctl restart labgrid-bouncer.service` |
| `status` shows `session table: not written since TIME` | Enforce mode refuses a login whose record is not on disk within 1 s. Fix the disk under `/var/lib/labgrid-bouncer` |
| `status` shows `host: not known yet` | The daemon is looking up its full name, which takes up to about 70 s with slow DNS; enforce mode refuses meanwhile. Set `host` in `config.toml` to the name the exporters report |
| `status` shows `coordinator: no picture yet` | Enforce mode refuses. If the daemon's log repeats a lookup error for the coordinator's name, fix the host's DNS, or put the coordinator's address in `coordinator` in `config.toml` |
| `check-setup` says the daemon runs another mode or version | The configuration or the package changed without a restart: `systemctl restart labgrid-bouncer.service` |
| `status` shows `observations: N lost`, or the log says `check: observation lost` | The daemon cannot write its journal, or is down. Logins go on by the previous rule, and `report` misses them |
