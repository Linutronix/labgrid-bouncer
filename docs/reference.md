# Reference

This page lists the configuration keys, the `check-setup` levels,
the metrics and the tested systems.

## Configuration

The file is `/etc/labgrid-bouncer/config.toml`. After the
[install](install.md) steps it usually looks like this:

```
mode = "enforce"
coordinator = "coordinator:20408"
socket_group = "labgrid-bouncer"
accounts = ["labgrid"]
bypass_principals = ["admin"]
exempt_accounts = ["root"]
```

`setup` writes the first four lines, with `mode = "observe"`; the
last two are the administrators' way in. Most labs change nothing
else: every other setting has a default. Leave `socket_group` as
`setup` wrote it.

After a change, restart the service
(`systemctl restart labgrid-bouncer.service`) and run
`labgrid-bouncer check-setup`, which names a line it cannot use. The
check reads the file at every login, the daemon at start. With an
unknown setting the daemon stops and the check admits exempt
principals and keys only. With a parse error, enforce mode refuses
every certificate login, exempt ones included.

| Setting | Default | Meaning |
|---------|---------|---------|
| `coordinator` | required | coordinator address, `HOST` or `HOST:PORT`; without a port 20408 |
| `mode` | `"enforce"` | `"observe"` or `"enforce"`; `setup` always writes it |
| `socket_group` | none | group allowed on the daemon's socket; must be the command user's primary group. `setup` writes `"labgrid-bouncer"`; unset: root only |
| `accounts` | `[]` | shared unix accounts every holder may log in to; also opens root or a system account to holders |
| `exempt_accounts` | `[]` | root or system accounts that exempt principals and keys may log in to |
| `bypass_principals` | `[]` | certificate principals always admitted, without the daemon |
| `bypass_keys` | `[]` | key fingerprints (`SHA256:...`) always admitted, without the daemon |
| `require_principals` | `[]` | principals every certificate must carry, unless it has an exempt principal; a role, never a user name |
| `users` | none | file of `name keytype base64 [comment]` lines naming plain-key users |
| `honour_allowed` | `true` | admit users in a held place's `allowed` list |
| `release_grace` | `"0s"` | delay from losing the last place to the end of the sessions |
| `coordinator_grace` | `"15s"` | how long sessions survive a lost coordinator, or a lost exporter of this host |
| `previous_principals_file` | none | the host's previous `AuthorizedPrincipalsFile`, answered in observe mode; absolute, tokens `%u`, `%U`, `%%` only |
| `end_session_scope` | `true` | also end what an ended login left in its logind session scope |
| `host` | the machine's full name | this host's name as its exporters report it; set it on hosts with slow DNS to skip the lookup at start |
| `exporters` | `[]` (discovered) | this host's exporter names: where discovery by host name does not fit, and where others can register exporters |
| `state_dir` | `"/var/lib/labgrid-bouncer"` | session records, the exporters seen for this host and the observe journal |
| `socket` | `"/run/labgrid-bouncer/check.sock"` | the daemon's socket |
| `metrics_file` | none | metrics file for node_exporter's textfile collector, written every 15 s. Absolute; an existing directory owned by root, writable by no one else, not under `/etc`, `/usr`, `/home`, `/root`, `/tmp` or `/var/tmp` |

## check-setup

| Level | Meaning |
|-------|---------|
| `ok` | as it should be |
| `info` | worth knowing: observe mode, or a login to an account the bouncer does not gate, such as root's own keys |
| `warn` | to look at; the bouncer still works |
| `open` | a login that goes around the bouncer, or a setting it cannot evaluate |
| `error` | the bouncer does not work as configured |

| Status | Without `--strict` | With `--strict` |
|--------|--------------------|-----------------|
| 0 | no `error` | no `error`, and no `open` for an account the bouncer gates |
| 1 | an `error` | an `error`, such an `open`, or sshd's start options could not be told |

## Metrics

No label carries a user or a place name. Every series exists from 0,
and counters restart at 0 with the daemon. Exempt logins are not
counted.

| Metric | Type | Meaning |
|--------|------|---------|
| `labgrid_bouncer_build_info{version,goversion}` | gauge | always 1 |
| `labgrid_bouncer_mode{mode}` | gauge | always 1; `observe` or `enforce` |
| `labgrid_bouncer_start_time_seconds` | gauge | when the daemon started |
| `labgrid_bouncer_coordinator_connected` | gauge | 1 while the daemon has a complete, current picture of the coordinator |
| `labgrid_bouncer_coordinator_last_update_timestamp_seconds` | gauge | when the coordinator last sent anything (only changes, so old is no fault) |
| `labgrid_bouncer_exporters_known` | gauge | this host's exporters the daemon knows |
| `labgrid_bouncer_exporters_connected` | gauge | those with resources in the current picture |
| `labgrid_bouncer_places_held` | gauge | places on this host someone holds |
| `labgrid_bouncer_sessions_open` | gauge | recorded sessions |
| `labgrid_bouncer_checks_total{outcome,reason}` | counter | logins the daemon decided, each once; a login whose answer changes while the user is logging in counts under both answers |
| `labgrid_bouncer_requests_refused_total{reason}` | counter | requests refused without a login decision: `caller_refused`, `bad_request`, `version_mismatch` (restart the daemon), `other` |
| `labgrid_bouncer_sessions_ended_total{reason}` | counter | sessions ended, in observe mode those that would have been: `no_place`, `coordinator_lost` |
| `labgrid_bouncer_observations_lost_total` | counter | observe-mode journal entries dropped |
| `labgrid_bouncer_state_write_failures_total` | counter | failed writes of the session table or the exporter memory |

| Outcome | Reasons |
|---------|---------|
| `allowed` | `holds_place`, `holds_place_exporter_absent` |
| `denied` (enforce), `would_deny` (observe) | `no_place`, `no_coordinator_picture`, `host_unknown`, `no_name`, `earlier_call_refused`, `process_mismatch`, `not_recorded`, `check_refused`, `other`; `denied` also `not_delivered` |
| `pending` | `awaiting_place_change` |

## Tested systems

With labgrid 26.0.1 and each distribution's own OpenSSH:

| System | OpenSSH | systemd | Tested in |
|--------|---------|---------|-----------|
| Debian 12 amd64 | 9.2p1 | 252 | containers |
| Debian 12 arm64 | 9.2p1 | 252 | emulated virtual machine; Raspberry Pi 5 in a running lab |
| Debian 13 amd64 | 10.0p2 | 257 | containers, virtual machine |
| Ubuntu 22.04 | 8.9p1 | - | containers |
| Ubuntu 24.04 | 9.6p1 | 255 | containers |
| Rocky Linux 9.9 | 9.9p1 | 252 | virtual machine, SELinux enforcing |

Not tested:

- a lab with real users over days, and real hardware beyond two
  short trials on the Raspberry Pi, in enforce mode with
  certificates;
- 32-bit ARM: the armhf deb has not been installed anywhere, and
  armv7 has only the unit tests under emulation;
- USB tools beyond serial adapters and storage (power switches, SD
  muxers, JTAG);
- RHEL 8, Rocky 8 and Alpine, and SELinux enforcing with a policy
  other than the RHEL family's targeted policy.
