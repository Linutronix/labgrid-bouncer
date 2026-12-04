# labgrid-bouncer: design

This document describes labgrid-bouncer 0.1.0: how it works and why.

labgrid-bouncer is an independent, third-party project, not
affiliated with labgrid.
Paths in this document name files of the source repository,
<https://github.com/Linutronix/labgrid-bouncer>.

## 1. Purpose

labgrid records who holds a place. It does not stop anyone else from
logging in to the exporter host and using that place's board, and it
does not end the holder's sessions when they release.
labgrid-bouncer adds exactly that: an exporter host is usable over
ssh only by a user who holds a place on it, and only while they hold
it.

It needs no change to labgrid. Coordinator, exporter, client and all
drivers stay stock. It adds one daemon per exporter host.

## 2. How labgrid behaves today (verified in the labgrid source)

- Drivers for hardware attached to the exporter host (USB SD mux,
  USB storage, flashing tools, digital I/O) run commands on that host
  over ssh, with the user's own ssh defaults. Files are copied the
  same way.
- `labgrid-exporter --isolated` marks every exported resource
  `proxy_required`. The client then reaches network resources
  (serial ports, the board's ssh) through ssh forwards to the
  exporter host instead of connecting to them directly.
- So ssh to the exporter host is the one path every kind of access
  can be made to take.
- Any client can follow the coordinator: subscribe to all places and
  resources and receive every change. A place carries its holder as
  `host/user`, an `allowed` set of further users, and the paths of
  its acquired resources.
- The coordinator trusts the `host/user` string a client states, and
  releases a place for any client that asks; only `labgrid-client`
  itself refuses to release someone else's place without `--kick`.
- labgrid's development branch, not in a release on 2026-11-24, adds
  TLS for the coordinator's connections with a server certificate
  only (`--tls`, pull request 1885) and sends the stated `host/user`
  with each call (pull request 1973). Neither authenticates users.
  Authentication and capabilities are proposed (discussion 1883) and
  partly implemented in an open pull request (1955).
  The proposal is about the coordinator. It does not cover logins
  to an exporter host.

## 3. Goals, non-goals, anti-goals

Goals

- A user can log in to an exporter host only while holding a place
  whose resources that host exports.
- Release, holder change or place deletion ends that user's sessions.
- Every stock labgrid driver keeps working for the holder.
- Works with ssh certificates and with plain keys.
- Administrators and automation can be exempted by configuration.
- One static binary, one config file. Fails closed for ordinary
  users; exemptions keep working when the coordinator is down.
- Installing and trying it takes minutes and cannot lock anyone out:
  one `setup` command, an observe mode that refuses nobody the host
  admitted before, and a `remove` command that restores the host.

Non-goals for version 0.1

- Separating several boards on one host from each other (section
  9).
- Remote reachability (VPN or mesh). A separate project may add it.
- Fixing the coordinator's trust in stated names.
- A web UI, a central server, a database.

Anti-goals

- Own locking or reservations. labgrid's place is the only lock.
- Patches to labgrid, or a wrapper users must run around its client.
- Writing into a user's `~/.ssh`.
- Replacing the host's ssh server for ordinary operation.

## 4. Architecture

```
user machine                    exporter host
+----------------+   ssh    +---------------------------+
| labgrid-client |--------->| sshd (the host's own)     |
| (stock)        |          |   asks at every login     |
+----------------+          |          v                |
        |                   | labgrid-bouncer check     |
        | gRPC              |          v (unix socket)  |
        v                   | labgrid-bouncer daemon    |
+----------------+   gRPC   |   follows the coordinator |
| coordinator    |<---------|   ends sessions on release|
| (stock)        |          +---------------------------+
+----------------+
```

Parts:

- follower: keeps a current picture of places and resources from the
  coordinator.
- rule: a pure function from (user, picture, config) to allow or deny
  with a reason.
- check: a short-lived command that sshd runs at login. It applies
  the exemptions and the account rules itself and asks the daemon for
  everything else.
- reaper: on every change of the picture, ends the sessions of users
  whose allow no longer holds.
- installer: `setup`, `remove` and `check-setup`, which change and
  verify sshd's configuration, the service and its account.

## 5. The login rule

sshd calls the check with the login name, the key or certificate and
the account's user id. In enforce mode the check answers in this
order:

1. Form. A certificate without principals, or with a principal that
   is not printable, is refused; a certificate in the keys command
   and a plain key in the principals command are refused.
2. Privileged account. If the account is root, has a user id below
   1000, is 65534 or has an unknown id, and is not listed in
   `accounts`, the login is refused, unless the certificate carries
   an exempt principal (or the key is exempt) and the account is
   listed in `exempt_accounts`.
3. Exemption. If the certificate carries one of `bypass_principals`
   (or the key is in `bypass_keys`), allow. This step uses only the
   local configuration, so administrators can log in when the daemon
   or the coordinator is down. Exempt sessions are never ended by the
   reaper.
4. Unknown settings. A configuration with a setting the bouncer does
   not know refuses everything that is not exempt (section 12).
5. Required principals. If `require_principals` is set, the
   certificate must carry all of them, otherwise deny. An exempt
   certificate was admitted at step 3 and is not held to them, so
   administrators can always get in. A required
   principal is a role, not a person: it is never taken as a user
   name and opens no account.
6. Identity. The labgrid user is derived from the certificate's
   principals or from the key (section 6). No name: deny.
7. Account. The unix account must be the person's own (its name
   equals their labgrid user name) or be listed in `accounts`,
   otherwise deny.
8. Holder. The daemon allows the login if that user is the holder of
   a place that has an acquired resource exported by one of this
   host's exporters, or is in the `allowed` set of such a place while
   it is held. Daemon unreachable, of an incompatible protocol
   version, picture incomplete, or the host's own name not known yet
   (the daemon looks it up after it starts listening, section 14):
   deny.
9. Record. In enforce mode the daemon admits the login only once its
   session record is on disk (section 7); a record not written within
   1 s of the login's arrival is a refusal.

Step 2 comes before the exemption on purpose: installing the bouncer
must not let an exempt certificate into root where it could not get
in before. Exempt users reach every other account sshd permits.

The `allowed` set is labgrid's own feature for working on a place
together (`labgrid-client allow`), so it is honoured by default. One
consequence follows from the stock coordinator, which accepts `allow`
from anyone who states the holder's name: a user can grant themselves
access to another user's place. `honour_allowed = false` turns the
feature off for labs that want to rule this out before the
coordinator authenticates clients.

A login that arrives just before the daemon has seen the acquire
waits up to 500 ms for a change before it is refused. That wait and
the record's write share the 1 s of step 9. The check gives the
daemon 2 s in all in enforce mode and 300 ms in observe mode. In
observe mode the daemon does not keep the check waiting: it replies
at once and settles the observation after the same wait (section 10.1).

### 5.1 Which exporters are "this host's"

This is discovered, not configured. Every exported resource carries
the name of the host that exports it (its `proxy` field, the host's
fully qualified name). The bouncer takes the exporters whose
resources name its own host. The `exporters` setting overrides the
discovery, for hosts whose name as seen by labgrid differs from their
own, and narrows what the daemon believes: the stock coordinator
accepts any exporter's statement of its proxy, so with discovery
anyone who can register an exporter can make a place count as this
host's. On coordinators that others can register exporters with, the
[configuration reference](reference.md#configuration)
recommends the setting.

When an exporter's connection to the coordinator ends, the coordinator
deletes its resources but keeps the place acquired, with the same
acquired resource paths marked orphaned, and re-attaches them when the
exporter returns (labgrid `remote/coordinator.py`,
`ExporterSession.set_resource` and `_synchronize_resources`). The
daemon therefore remembers this host's exporters (the discovered ones,
or the listed ones) and since when each is absent, and treats an
absence as uncertainty: the places of a remembered exporter without
resources keep counting for `coordinator_grace`. Holders keep their
sessions and, unlike during a lost coordinator, are also admitted.
When the grace runs out the places no longer count, so the normal rule
ends the sessions (after `release_grace`) and refuses logins; a
discovered exporter is then forgotten, a listed one counts again when
it returns. A release or a new holder shows in the place itself
(labgrid clears the acquired resources on release, orphaned ones
included) and is handled at once. A discovered exporter that is
connected with another host's proxy is forgotten at once. The memory
is `exporters.json` in the state directory, written in the background
and checked on load (same host, valid names, at most 256 entries, no
absence time in the future), so a daemon restart during an absence
keeps the grace counted from the drop, and a remembered absence whose
grace has run out by then ends its sessions at the first pass. With
discovery, an exporter the daemon never saw connected is not
remembered and its absence is not bridged; with a list every listed
name starts as connected, so a listed exporter not seen since the
daemon started gets one grace, as does one that left while the daemon
was down. The grace follows the wall clock: a backward step lengthens
it by the step. An exporter absence followed by a lost coordinator
stacks to about twice `coordinator_grace`. A coordinator client can
register up to 256 fake exporters naming this host, after which a real
exporter not yet remembered is not bridged; a list avoids this. An
exporter that is connected but exports nothing looks the same as one
that is away.

### 5.2 Telling a refused user why (tested, not adopted)

A refused login shows only ssh's "Permission denied", with no hint
that a place has to be acquired. The idea of admitting such a login
in a locked form that only prints a message was tested and dropped:
the message does not reach users of the labgrid client, a locked
connection kept by the client's connection sharing goes on refusing
work after the place is acquired, and every refused person appears
in sshd's log as an accepted login. The reason for each
refusal is in the logs, and `status --user NAME` shows it;
[Troubleshooting](operate.md#troubleshooting)
says what "Permission denied" on an exporter host means.

## 6. Who a user is

Two sources, usable together:

- Certificates. sshd verifies the certificate against the lab's
  authority as it does today. Every principal that is not a
  required one is a name of the person, in the form `user` or
  `host/user`.
- Keys. A users file of names and public keys, read by the check at
  every login, so an edit takes effect at once and one bad line
  refuses every plain-key user until it is fixed:

  ```
  alice    ssh-ed25519 AAAA... laptop
  bob      ssh-ed25519 AAAA...
  ```

The name must equal the user part labgrid records for that person
(LG_USERNAME, or their login name). The unix account they log in to
is whatever the lab uses, and the bouncer does not create accounts:

- One account per person: the account name equals the user name and
  nothing has to be configured.
- One shared account: it is listed in `accounts`, for example
  `accounts = ["labgrid"]`.

Privileged accounts are never a person's own: the name `root`, every
user id below 1000, 65534 (`nobody`), and an account whose id is
unknown. They are open only when listed: in `accounts` to every
holder the rule admits, in `exempt_accounts` to exempt principals and
keys only. A principal `root` or `laptop/root` alone opens nothing.
A lab whose holders log in as root says so with
`accounts = ["root"]`; a lab whose administrators log in as root
with exempt certificates says so with `exempt_accounts = ["root"]`.
Without either, nobody logs in as root with a certificate in enforce
mode; `setup` and `check-setup` warn about this.

The account's user id comes from sshd (`%U`, the id sshd itself
resolved, also for accounts outside `/etc/passwd`). The four-argument
form of the command line without it still works and looks the id up
in `/etc/passwd`; an account not found there counts as unknown, and
so as privileged.

The labgrid client logs in to the exporter host with the user's
local login name. With one account per person nothing has to be
configured on the user's machine. With one shared account every user
needs that account name in their own ssh configuration, as such labs
already do today; the bouncer neither adds nor removes that step.

The source sits behind a small interface so labgrid's own
authentication can be added once it is released.

## 7. Ending sessions

When a user stops being allowed on this host, the reaper ends the ssh
sessions that were admitted for that user, after `release_grace`
(default 0 s).

- The check records each admitted login with the daemon: user, key
  fingerprint, the account, and the sshd process serving the
  connection.
- The reaper terminates those processes and their descendants, which
  also closes their forwards.
- A user who still holds another place on the host keeps their
  sessions.
- Coordinator lost (a failed dial or a dropped stream): new logins
  are refused at once and ordinary users' sessions are ended after
  `coordinator_grace`. After the stream is back, the new snapshot
  decides as usual. The daemon dials again within a fifth of
  `coordinator_grace` (between 1 and 10 s), so that a coordinator
  back within the grace is seen before it ends. A restarted stock
  coordinator is back with every place released.
- Exporter of this host lost while the coordinator stays: the place's
  holders keep their sessions and may log in for `coordinator_grace`
  (section 5.1).
- Daemon start is not a loss: sessions recorded before a restart are
  kept and judged against the first complete snapshot. If no complete
  snapshot arrives, they are ended `coordinator_grace` plus 30 s
  after the daemon knows the host's name (section 14): the follower
  starts only then, and until then no restored session is ended for
  want of a picture. A release made while the daemon was down thus
  ends the session at the latest about 70 s (the longest name
  lookup) plus `coordinator_grace` plus 30 s plus `release_grace`
  plus one reaper tick after the start: about 116 s with the
  defaults, about 46 s with `host` configured. This delays an ending
  and admits nobody: every gated login is refused while the name is
  pending. Records from before the last boot are dropped. The
  records are in `sessions.json` in the state directory, replaced
  atomically after every change by a background writer that never
  holds the daemon's lock and always writes the newest state; the
  directory is synced after the rename, in the background. An
  enforce-mode allow waits for the write that carries its own record;
  a record not on disk within 1 s of the login's arrival (the acquire
  wait included), or a failed write, refuses the login, because a
  restarted daemon would never end a session it has no record of: an
  admitted session nobody ends is the worse error. The record such a
  refusal added is taken out again; a record an earlier call of the
  same login made stays. A refused login can try again at once, and a
  recovered disk admits the next one. The daemon logs such refusals
  once a minute at most, and `status` shows slow and failed writes.
  One narrow case remains: when the daemon is killed after a refusal
  but before the next write removes its record, and the same sshd
  connection then logs in by a means the bouncer is not asked about
  (an exempt key, a password, `authorized_keys`), the restarted daemon
  keeps the leftover record, and that session is ended when the
  refused person's place is released. Observe mode does not wait for
  writes. There is no fsync of the file's data: a power loss ends
  every session, and the next boot drops the records anyway. A
  record whose process is gone or was replaced is dropped
  without a signal, unless its session scope still has processes
  (section 7.1). The `release_grace` clock and the progress of
  ending a session scope are not stored: after a restart both start
  again, which can only delay an ending, never skip one.
- The stock coordinator closes a client that pings more often than
  every 5 s, so the keepalive interval is 10 s and a coordinator that
  hangs without closing the connection is noticed after about
  20 s (the interval plus the time allowed for the answer).
- A login is recorded when sshd first asks about its key, before the
  signature is proven. The reaper may therefore signal a connection
  that never completed its login; it can never admit one.

How a login is matched to its process: sshd runs the check as a child of
the root process that serves that one connection, and that process stays
for the life of the connection. The check names its parent's process id;
the daemon, which runs as root, reads that process's start time itself.
A `/proc` mounted with `hidepid` (1, 2 or invisible) on the host does
not hide these processes from the daemon under the unit: systemd
gives a unit with `ProtectKernelTunables=` or `ProtectControlGroups=`
a `/proc` of its own without the host's `hidepid`, and `hidepid`
without `gid=` lets group root see every process. Only a daemon run
outside the unit without `CAP_SYS_PTRACE`, on a host mounted `hidepid`
with a `gid=` group it is not in, is blind; check-setup's probe
reports it (section 11.2). The reaper terminates
that process and its descendants, after confirming the start time still
matches. This needs no option of sshd beyond the two check commands.

A test with real OpenSSH servers (8.0, 8.2, 8.9, 9.2, 9.6, 9.9 and
10.0, on five distributions), certificates and a plain key, one
shared unix account and one source address showed: terminating the
recorded processes of one user ended exactly that user's sessions,
including a forward-only session and two sessions multiplexed over
one connection, and left the other users' sessions and commands
running. sshd's connection-endpoints token is not used: versions
before 9.4 accept it in the configuration and then fail every login.

### 7.1 Session scopes

Where the host tracks logins as sessions (systemd with its login
manager and pam_systemd), processes a user detaches from the session
(`setsid`, `nohup`, a terminal multiplexer) survive the process
method; they stay in the login's session scope. With
`end_session_scope = true` (the default) and `loginctl` present, the
daemon also ends what is left there:

- The scope does not exist yet when the check runs, so the reaper
  looks it up from the recorded process's cgroup at least 2 s after
  the login's first call, and once more right before a younger login
  is ended, and uses it only when it is exactly
  `/user.slice/user-UID.slice/session-ID.scope`, logind names the
  recorded process as the session's leader, and no other record, the
  daemon or the process's parent is in it. A numeric session id must
  also equal the process's audit session. An id of the form `cN` is
  logind's own counter, used where it cannot use audit (seen in
  containers); there the leader alone ties the scope to the login.
  A record that never gets a scope stays with the process method:
  its tree gets TERM, and what still runs with the same start time
  gets KILL every 10 s, at most six times.
- Before every signal to a scope, logind's record of the session must
  still name the recorded process as leader, and that process id, if
  alive, must not be a later process leading the same scope. logind
  hands `cN` ids out again after it restarts, so an old record could
  otherwise name a later login's session. If the check fails, nothing
  is signalled and the scope leaves the record.
- When the rule ends a session, the process tree is signalled as
  before. Once the recorded process is gone and the scope still has
  processes, the daemon runs `loginctl kill-session ID
  --signal=TERM`, then `--signal=KILL` every 10 s while processes
  remain, at most six times. KILL is never sent while the recorded
  process exists. `terminate-session` is not used: on a session whose
  leader is gone it returns success and ends nothing.
- A login whose process is gone while its scope still has processes
  stays recorded (the person logged out and left processes behind)
  and is judged by the rule like any session; `status` shows it as
  `logged out, processes left`.
- Nothing is written under `/sys/fs/cgroup`.

Not covered: processes started under the per-user service manager
(`systemd-run --user`, also with `--scope`) are outside the scope;
logind stops them with that manager after the account's last session,
which on a shared account may be never. On a shared account a
multiplexer belongs to the session of the person who started it, so
it ends with that person's place, and windows others opened in it end
with it.

A login that ended before its scope was looked up (`ssh host 'nohup
job &'`) has no process left to read a cgroup from; its scope is
found through logind's session files, by the session whose leader is
the recorded process, under the same checks.

The process the commands see as parent is logind's leader on OpenSSH
9.2, 9.6 and 10.0 with systemd 252, 255 and 257. Leftovers from
`setsid`, `nohup` and `tmux` are gone within a second of the release.
With logind's `KillUserProcesses=yes` logind ends them at logout
itself.

## 8. Network resources

Commands and file copies always go through ssh, so the login rule
covers them. Network resources are different: without `--isolated`
the client connects to them directly and never meets sshd.

- The exporter should run with `--isolated`, and the host's packet
  filter should accept connections to resource ports from the host
  itself only. Both are static settings, documented in
  [Limits](limits.md).
- `check-setup` lists resources of this host's exporters that are not
  `proxy_required` as an error, and notes that even proxied resources
  still listen on their ports, which it cannot check.

## 9. Separating boards on one host

Version 0.1 decides who may log in to the host. It does not decide
what a login may touch. This section records why, and which ways
exist to separate boards.

### 9.1 Why the login is the unit in 0.1

- sshd asks the bouncer one question per login: may this key or
  certificate log in as this account. That question has a clear
  answer from the coordinator's data, and answering it needs nothing
  on the host beyond sshd's own two commands.
- Once a login is admitted, it is an ordinary login. The account can
  open every serial device its groups allow, talk to every port that
  listens on the host and reach every board network behind it. The
  operating system does not know which of these belong to which
  place.
- labgrid uses the ssh connection in two ways. It forwards
  connections to resources (serial consoles, network services), and
  its drivers run commands and copy files on the host (USB tools,
  flashing). A limit on forwards alone does not bind a login that
  may also run commands, so both have to be limited, or commands
  given up.
- "Every stock labgrid driver keeps working for the holder" is a
  goal of 0.1 (section 3). Any separation of boards either breaks
  some drivers or needs a sandbox per login, and neither fits an
  install that takes minutes and cannot lock anyone out.

With one board per host the login is the board, and nothing is
missing. The limit concerns hosts with several boards.

### 9.2 Ways to separate boards

A. One board per host. A small host, a virtual machine or a
   container per board, each with its own sshd, exporter and
   bouncer. Works with 0.1 as it is. Costs hardware or host setup,
   and devices must be handed to the right machine. For containers,
   `examples/board-per-container` does this with a program on the
   host that makes each board's device nodes in its container and
   repeats udev's events there; it was tried on a virtual machine
   only.

B. Strict mode: the bouncer's own ssh endpoint that carries forwards
   only and decides each one by place. A prototype outside this
   repository showed this with stock labgrid: connect straight after
   acquire, separation between boards, release cutting one forward
   and nothing else. It reuses
   the follower, the rule and the identity sources. Its cost is that
   nobody has a shell, so drivers that run commands on the host do
   not work.

C. Options on the answer to sshd. A line the principals or keys
   command prints may carry options, and sshd applies them to the
   login (`restrict`, `port-forwarding`, `permitopen="HOST:PORT"`).
   The bouncer could admit a holder for forwards to the ports of
   their places only, with no shell. This gives what B gives while
   staying inside the host's sshd. Its limits:
   - The options are fixed when the login is admitted. labgrid keeps
     one shared connection per host open for minutes, so a person
     who acquires a second place on the host would still be held to
     the first. The bouncer would have to end the connection whenever
     the person's set of places changes.
   - Like B, it gives up commands on the host.
   - It needs a table from each resource class to the port it means.
   - Whether every supported OpenSSH version applies these options
     from the principals command as it does from a key line has been
     read in the source, not tested.

D. A sandbox per login. The bouncer answers with a forced command
   that places the session where it sees only the devices and
   addresses of the places held, then runs what the client asked
   for. This is the only way that keeps commands and separates
   boards. It needs a helper running as root to build the sandbox, a
   table from each resource class to its device nodes and addresses,
   systemd or an equal means to limit devices and network per
   session, and a trial against real drivers, since some tools expect
   to see more of the host than their own device. It is a project of
   its own, with its own security audit: a mistake in the helper is
   a way to root.

### 9.3 Comparison

A works with 0.1 as it is and is documented. B and C suit labs that
can do without commands on the host; whether C holds depends on the
untested point above. D is the only way that keeps commands and
separates boards, at the cost of a root helper and a sandbox per
login.

## 10. Modes

`mode` has two values, `observe` and `enforce`. When the setting is
absent the mode is `enforce`, so a configuration written before
observe mode existed keeps its meaning; `setup` always writes the
setting, `observe` unless asked otherwise. A value other than these
two is a configuration error for the daemon, and the check treats it
like an unknown setting in enforce mode.

### 10.1 Observe mode

Every certificate login is answered exactly as the host's previous
rule answered it, and no session is ended. sshd allows only one
principals check, and the bouncer's drop-in always switches off a
principals file with `AuthorizedPrincipalsFile none` (otherwise a
file would admit logins before the bouncer is asked, and observe
mode would not see them), so the check reproduces the previous rule
itself:

- No principals setting before: it answers with the login name,
  which is sshd's own default rule for certificates.
- A principals file before: it is recorded in
  `previous_principals_file`, and the check answers with the file's
  content for the account. It does so only when the pattern is
  absolute with no token other than `%u`, `%U` and `%%`, and only
  when the file passes a rule at least as strict as any sshd's:
  owned by root or the account, not writable by group or others, the
  directories above likewise, readable by the account itself through
  every directory on the way (links followed), no access control
  list, and at most 64 KiB.
- A principals command before: it is not reproduced. It would have
  to run as its own command user, which an unprivileged check cannot
  become. Such a host goes to enforce directly (`setup --enforce`).
- Plain keys: the keys command answers nothing in observe mode;
  `authorized_keys` files admit their keys as before.

When the previous rule is not known for certain, the check answers
nothing, which refuses that certificate. This is the case when the
configuration file is broken in a way that hides
`previous_principals_file`, when it has a setting the bouncer does
not know and no valid `previous_principals_file`, when that setting is
not valid, and when the account's file fails the rule above. It never
answers with the login name in place of a file: admitting someone the
previous rule refused is the worse error. A broken host thus refuses
certificate logins in observe mode until the file is fixed.

Whatever else happens (the daemon down or hung, the journal not
writable, a bug in the bouncer's own code), the check prints the
previous rule's answer and exits 0. After answering, it computes the
decision enforce mode would make, sends it to the daemon as an
observation within 300 ms, and logs `observation lost` when it
cannot. Its log lines are sent by a goroutine, so a stalled system
log never delays the answer; after answering it waits at most 100 ms
for them in observe mode, and 400 ms in enforce mode (or with the
mode unknown), where its decision line is the audit trail.
It tells the daemon only about certificates the previous rule
admits; exempt ones are logged and not sent.

The daemon replies to an observation at once, so observe mode adds no
wait to a login. A login the rule would refuse only for want of a
place is settled afterwards, after the 500 ms enforce mode would wait
for an acquire in flight: the check logs `decision=pending`, the
daemon journals the login at once as `unsettled`, then logs the
outcome, writes a second entry marked `settles` with it, and records
the session if the acquire landed. A login whose daemon stopped or
crashed during the wait thus stays in the journal as unsettled, and
`report` counts it as an attempt that is neither admitted nor
refused. At most 128 observations settle at a time; beyond that a
login is decided at once, without the wait, and its journal entry
says so: waiting would outlast the check's 300 ms, and the check
would log as lost an observation the journal has. A daemon that
stops settles what is pending with the picture it has and adds
`(daemon stopped before the wait ended)` to the reason.

The daemon records exactly the sessions enforce mode would record:
logins the rule admits. A login the rule would refuse is written to
the journal and not recorded; a recorded session that enforce mode
would end is written to the journal and its record dropped, with no
signal. sshd calls the check twice for an accepted certificate; the
second call adds nothing to the journal. In enforce mode the first
call (the key query) decides: a refused query ends the attempt with
that key, so there is no second call. The first call's settled
outcome is therefore the one journalled, and after a refused first
call a later call is refused as well and records no session. A
second call that arrives while the first is still settling is decided
at once, on its own, journalled nowhere and counted in the metrics as
`pending`; its reason says so.

Entries carry the person as `report` names them (the principal that
matched a place or an `allowed` entry), the certificate's key id and
the start time of sshd's process, which with its pid ties a settling
entry to its login. `report` names a refusal, which matches
nothing, by the principal the same certificate matched most often
elsewhere in the journal, else by key id, first principal or account,
and marks such lines. For a user with both refusals and admissions it
counts the refusals the same user followed with an admission within
10 minutes, those not followed, and those younger than 10 minutes;
it does not guess why. When the running daemon reports observations
it could not journal, `report` prints their number and since when;
losses before the daemon's last start are only in the system log.

The journal is `observations.jsonl` in the state directory, one JSON
object per line, rotated at 4 MiB into one older file, read back by
`report`. It is not parsed out of the system log.

Observe mode sees certificate logins only: not logins admitted by
`authorized_keys`, passwords or keyboard-interactive, nor those a
`Match` block decides. It counts as admitted the certificates the
previous rule accepts, including a few sshd refuses afterwards for
another reason (validity, a `from=` option, no signature). `report`
and `check-setup` say this.

### 10.2 Enforce mode

The rule of section 5 decides logins and the reaper ends sessions. A
previous principals file is no longer consulted: the drop-in's
`AuthorizedPrincipalsFile none` already switched it off, so the switch
needs no edit of sshd's configuration. `remove` brings it back.

### 10.3 Switching

Switching is one setting and a restart of the daemon. The check reads
the file at every login; the daemon acts by the mode it read at
start. The check tells the daemon its mode and the daemon answers with
its own; a difference is logged by both and is an error in
`check-setup`. Until the restart, logins follow the file and the
ending of sessions follows the daemon.

The switch to enforce ends nobody at once. It applies to new logins,
and to sessions recorded in observe mode when their place is
released. Sessions of people who had no place, or lost it, before the
switch were never recorded or were dropped; they last until those
people log out, and `status` cannot list them. Going back to observe
ends nobody either.

## 11. Installation

The binary is the same for every distribution. All system
integration is done by the binary itself, so it does not matter how
it arrived.

```
labgrid-bouncer setup --coordinator coordinator:20408
```

`setup` takes the coordinator from `--coordinator`, else from
`LG_COORDINATOR` in its own environment, else from an existing
configuration file. It does not look in unit files. An address without
a port gets labgrid's default port 20408. The exporters are
discovered (section 5.1).

The steps for an administrator are in [Install](install.md), a
deployment by hand in
[Special hosts](special-hosts.md#hosts-under-configuration-management).
This section gives the decisions behind `setup`, `remove` and
`check-setup`; the code and its tests hold every single check.

### 11.1 Checks before any change

`setup` checks what it can before its first change. When a check
fails it changes nothing and says why. It looks at:

- another run: `setup` and `remove` hold one lock for their whole
  run, and an earlier run that did not finish stops a new one;
- the files root trusts (section 11.4.1): the configuration
  directory and file, the users file, the state directory;
- sshd as it is: `sshd -t` passes; `sshd_config` includes the
  drop-in directory before its first `Match`; nothing sshd reads
  earlier sets one of the five keywords the drop-in sets; no `Match`
  block that matches every connection sets one of them; the host has
  no `AuthorizedKeysCommand` of its own (not supported in 0.1: the
  bouncer's would take its place); an sshd is running and there is a
  way to reload it;
- the program: its path passes sshd's rule for a command file (owned
  by root, not writable by group or others, up to `/`), the service
  user can execute it, and `setpriv` or `runuser` exists;
- the mode: a previous principals rule that observe mode cannot
  reproduce (section 10.1), and `--enforce` without systemd, since
  enforce mode without a running daemon refuses every login it gates;
- systemd: the unit file, or a drop-in directory systemd would read
  for it, exists already;
- SELinux: the policy would keep sshd's check from the daemon's
  socket (section 11.6).

A host set up already gets `already set up` and no change.

The earlier-settings check reads sshd's files the way sshd's own
parser does: keywords in double quotes, `Keyword=value`, `Include`,
sshd's glob rule, and files included from inside a `Match` block.
`setup` and `check-setup` share this one reader, so they cannot
disagree about what a file says. A line before the drop-in that the
reader cannot read stops `setup`: what it cannot read it cannot rule
out. Settings inside `Match` blocks are left to the `sshd -T`
verification of section 11.2. That verification sees only a
connection from 127.0.0.1, so a block whose criteria depend on the
connection and that sets one of the five keywords gets a warning.

`sshd -t` fails while sshd's privilege separation directory is
missing, as on a socket-activated host whose sshd service has not
started. `setup`, `remove` and `check-setup` then create `/run/sshd`
with mode 0755, as Debian's init script does, and say so.

### 11.2 The steps

`setup` saves a record of what it may have done in
`/var/lib/labgrid-bouncer/setup.json` before each step, so that a
setup cut off at any point can be undone:

1. the state directory and the record (status `pending`);
2. the system group and user `labgrid-bouncer`;
3. `/etc/labgrid-bouncer/config.toml`, unless one exists;
4. with systemd: the unit, enabled and started, then a probe;
5. the sshd drop-in, verified, then a reload of sshd;
6. the record marked `complete`.

The decisions in this order:

- The drop-in comes last. With systemd, sshd is pointed at the check
  only after the daemon has answered, so no login meets a check that
  cannot be answered.
- The probe is `check --probe`, run as the service user with the
  groups sshd would set. It loads the configuration and reaches the
  socket as sshd's check will. The daemon refuses it like every
  caller sshd did not start, and tells root what it could establish
  of that caller: peer credentials, the primary group, the caller's
  process and its parent in `/proc`. Anything missing fails the step
  with the likely cause (`/proc` hidden from the daemon, a primary
  group that is not the socket group).
- The drop-in is verified before sshd reads it: `sshd -t`, then
  `sshd -T` globally and for root, the accounts in `accounts` and
  every account with a user id of 1000 or more and a login shell,
  each for a connection from this host and one from elsewhere,
  compared with what was written. From 200 accounts on, sshd is asked
  once per class of accounts that no `Match` block can tell apart.
- sshd is never reloaded without a passing `sshd -t` run by `setup`
  itself immediately before.
- A global difference in `sshd -T` fails the step: an earlier
  setting, or OpenSSH 9.0 to 9.3 dropping a principals command that
  follows a keys command. A difference for one account is a `Match`
  block and is printed as `NOT PROTECTED: account NAME is decided by
  a Match block` without failing.
- A failed step undoes the steps before it, newest first. If the
  undo cannot remove the drop-in or reload sshd after sshd may have
  loaded it, the older steps are kept, so that logins sshd sends to
  the bouncer keep working, and `remove` finishes the job.
- The reload follows the host: `systemctl reload` of the active sshd
  service, a restart if that fails (open sessions survive both),
  nothing when only the socket is active, a HUP to the master without
  systemd. The route is decided before any change, and `remove`
  decides it the same way.
- The drop-in and the unit name the binary by the path `setup` was
  invoked by, when that path passes sshd's ownership rule; otherwise
  by the file it resolves to. The record keeps the drop-in's exact
  text, so that a later version writing other lines still knows the
  file as setup's.

At the end `setup` prints the findings of `check-setup`; they do not
change its exit status.

On a socket-activated sshd whose service is not running, a connection
arriving between `setup` placing its file and rolling it back after a
failed verification reads that file. The file is always valid sshd
syntax; the window is accepted.

### 11.3 One drop-in, never sshd_config

`setup` writes exactly one file of its own and never edits
`sshd_config`. A host whose `sshd_config` does not include the
drop-in directory gets a message with the one line to add. This gives
one write path, and `remove` is the deletion of a file. The drop-in
sorts first (`00-`), because sshd takes the first value it reads, and
writes the principals command before the keys command, because
OpenSSH 9.0 to 9.3 silently drop a principals command that follows a
keys command.

### 11.4 remove

`remove` works from the record, whatever its status. The drop-in goes
first, so that sshd never calls a check whose daemon, configuration
or account is already gone: it deletes the file, runs `sshd -t` (on
failure it puts the file back and stops) and reloads sshd. Then it
stops and deletes the unit and removes the user and group setup
created. It compares sshd's principals and keys settings with those
before setup and warns about differences.

- Configuration and journal stay unless `--purge` is given; a
  configuration setup did not write always stays.
- A drop-in changed by hand stops `remove` before any change.
- Every step checks what is really there, so a stopped `remove` is
  run again and does what is left.
- Without a record it removes only a drop-in whose settings are
  exactly those `setup` writes for the running binary.
- Open sessions are never touched.

### 11.4.1 Files root trusts

The configuration file and the users file decide who logs in, so the
check and the daemon trust them only while they and every directory
above them are owned by root and not writable by group or others,
the rule sshd applies to the command itself. Otherwise the daemon
exits with status 78 and the check refuses every login it decides, in
observe mode too, and logs the file. `setup` stops on such a file
before any change and `check-setup` reports it as an error, each with
the `chown` or `chmod` that fixes it. Neither changes modes itself.
In the state directory root reads and deletes only after checking
that the directory is root's, not a link and not writable by others;
it opens the record without following links.

### 11.5 Configuration management

A host under configuration management can skip `setup`:
[Hosts under configuration management](special-hosts.md#hosts-under-configuration-management)
lists the files to deploy with their exact text. `check-setup`
verifies such an installation: without a record it reads the
bouncer's block back from sshd's effective principals command and
checks everything else against it.

The principles of `check-setup`:

- It runs the check as sshd would: `check --probe` as each user
  sshd's effective configuration names as command user, with that
  user's groups.
- It asks sshd itself. `sshd -T` is taken for root, the accounts in
  `accounts` and every account in `/etc/passwd`, twice: for a
  connection from 127.0.0.1 and for one from elsewhere, so that a
  `Match` block for the loopback address is not taken for every
  connection.
- A text scan never concludes `ok` from what it did not understand.
  An unreadable part, and a `Match` block that loosens a login
  setting for connections or accounts `sshd -T` cannot be asked
  about, are reported as `open` ("cannot be confirmed"). A block that
  only narrows what sshd accepts is `info`.
- Accounts of a directory service are examined as far as `getent
  passwd` lists them, and one by one when named with `--account`.
- The exit status is 1 only for an `error`, and with `--strict` also
  for an `open` finding about an account the bouncer gates. So it
  means "the bouncer works as configured" on an ordinary host, where
  administrators' keys and passwords exist, while a lab that wants a
  closed host can demand that.

### 11.6 Distributions

| Route                            | State                          |
|----------------------------------|--------------------------------|
| Static binary per architecture   | built by `make release`        |
| deb for amd64, arm64, armhf      | built by `make release` (11.7) |
| rpm, apk packages                | not built                      |
| Install script, pip wrapper      | not built                      |
| Container image                  | not built; would need the      |
|                                  | host's process namespace       |

The systems it ran on are listed in
[Reference](reference.md#tested-systems). Not supported in 0.1: RHEL
8 and Rocky 8 (no Include line in `sshd_config`), Alpine (no
`useradd` and `groupadd`), SELinux in enforcing mode with a policy
other than the RHEL family's targeted one, and hosts with an
`AuthorizedKeysCommand` of their own.

SELinux on the RHEL family. Under the targeted policy in enforcing
mode sshd runs the check in `sshd_t`, which may not connect to the
daemon's socket: every certificate login the check decides is refused
in enforce mode, and every observation is lost in observe mode.

- The binary carries a policy module in CIL, printed by
  `labgrid-bouncer selinux-module` and loaded with `semodule -i`,
  which needs no policy development package.
- The module adds types for the runtime directory and socket file,
  for the listening socket and for a version marker. It lets `sshd_t`
  write the socket file and connect, root's `unconfined_t` connect,
  and the daemon's `unconfined_service_t` create, bind, listen and
  accept. No rule names another service's type.
- `setup` asks the kernel whether each step of sshd's check is
  allowed with the labels in use, and stops in both modes when one is
  refused, naming the remedy.
- `setup` never loads a module itself, since that changes the policy
  for every sshd connection. `remove` leaves the module loaded and
  names the command that removes it.

Tested on Rocky 9.9 with the targeted policy.
[Special hosts](special-hosts.md#selinux-on-the-rhel-family) has the
steps.

Without systemd, `setup` prints the unit for the administrator to
install and installs in observe mode only.

### 11.7 The deb package

`make release` builds static binaries (`CGO_ENABLED=0`, `-trimpath`,
version from `git describe`) for linux amd64, arm64 and arm with
`GOARM=7`, a deb for each, a file with the licence texts and one
`SHA256SUMS`. Two builds of the same commit with the same toolchain
give the same files.

The deb installs `/usr/bin/labgrid-bouncer`, its documentation and
licences, and nothing else. It never runs `setup`: installing a
package must not change who can log in. Its scripts act only on a
setup made with the package's own program.

- Upgrade: the package restarts a running daemon and waits up to 15 s
  for it, so that the check sshd runs and the daemon are the same
  version. Open sessions survive, as for any restart (section 7). A
  new daemon that exits with status 78 fails the upgrade; one that
  does not answer after 15 s gives a warning. The protocol version
  (section 12) keeps a new check and an old daemon apart if they
  cannot understand each other.
- Removal: runs `labgrid-bouncer remove` first and fails when that
  fails, because an sshd that names a deleted program refuses every
  certificate login.
- Purge: deletes what `remove --purge` deletes.
- Downgrade: an older build rejects settings it does not know, which
  fails closed ([Operate](operate.md#upgrade-and-remove-the-package)).

## 12. Configuration and commands

The settings of `/etc/labgrid-bouncer/config.toml` are listed in
[Reference](reference.md#configuration), the commands in
[Operate](operate.md#commands) and [Install](install.md).

The daemon refuses a file with a setting it does not know or a value
it cannot use, and exits with status 78, which its unit does not
restart. The check logs such a setting, still honours the exemptions
and refuses every other login until the file is fixed, so that a slip
in the file can neither take the administrators' exemption away nor
drop a restriction (in observe mode: section 10.1). A file that does
not parse at all refuses every certificate login in enforce mode,
exempt ones included: a file that cannot be read cannot be trusted
to name who is exempt. This is why
[Keep a way in for administrators](install.md#3-keep-a-way-in-for-administrators)
describes rescue access that does not depend on the bouncer.
Settings are read by the check at every login and by the daemon at start; a change
to `accounts`, `require_principals` or the users file applies to new
logins and does not end a session already admitted.

sshd side, written by `setup` (the binary's full path is used):

```
AuthorizedPrincipalsCommand /usr/local/bin/labgrid-bouncer check principals %u %t %k %U
AuthorizedPrincipalsCommandUser labgrid-bouncer
AuthorizedKeysCommand /usr/local/bin/labgrid-bouncer check keys %u %t %k %U
AuthorizedKeysCommandUser labgrid-bouncer
AuthorizedPrincipalsFile none
```

The tokens are login name, key type, key and the account's user id,
which every tested OpenSSH version expands in both commands.

`status` is answered by the daemon over its socket, to root only. It
does not list a free place: the coordinator sends a place's resources
only while it is held, so the daemon cannot tell which host a free
place is on.

Names that come from the coordinator, exporters or certificates are
printed by `status` and `check-setup` with control, format and
line-break characters replaced by `?`.

The check, `status`, `metrics` and `check-setup` send a protocol
version with every request, and the daemon answers with its own; a
line without one is version 0. Versions are compatible when equal,
and 0 with 1, since 1 only adds the field; a change of meaning needs
a version compatible with no earlier one. The daemon refuses a
request of an incompatible version, and the check, finding an
incompatible daemon, refuses the logins it would ask about in enforce
mode and loses the observation in observe mode. This is what holds
after an upgrade whose daemon restart was held back (section 11.7).

There is no JSON output in 0.1.

## 13. Known limits of 0.1

The limits are listed in [Limits](limits.md). Sections 5, 7 and 9
give the reasoning for the larger ones: what counts as this host's
place, what a release can and cannot end, and why 0.1 gates the host
and not the board.

## 14. Operation

Day-to-day use is in [Operate](operate.md), the metrics in
[Reference](reference.md#metrics). The decisions behind them:

- Log: one text line per event with user and principals or key
  fingerprint. This is the audit trail; there is no database. The
  daemon logs to its standard error, which the service manager
  collects. The check logs to the system log (facility auth, tag
  `labgrid-bouncer`), because sshd discards what the check writes to
  its standard error. A write to the system log is given 200 ms and
  then dropped, so a stuck log can not delay a login.
- Metrics: every label value comes from a fixed set, and every series
  exists from 0. There is no network listener, which would be a new
  port on every exporter host; the daemon writes a file for
  node_exporter's textfile collector, to a temporary file that is
  then renamed. No label carries a user or a place name, which are
  unbounded and personal. A failed write never changes a decision.
  Alerts that fit: `coordinator_connected == 0` for longer than
  `coordinator_grace`; any increase of
  `checks_total{reason="not_recorded"}` or of
  `state_write_failures_total`; a textfile older than 60 s; no
  `start_time_seconds` series at all.
- The daemon needs the right to signal sshd's per-connection
  processes, which run as root; the check command runs as an
  unprivileged user and only talks to the daemon.
- Signals: TERM stops without ending sessions; HUP is ignored.
  Changed settings need a restart of the daemon.
- Exit status of `serve`: 78 for a configuration it cannot load, or
  no `host` and no machine name (the unit lists it in
  `RestartPreventExitStatus`, so a bad file is not restarted in a
  loop), 1 for other failures.
- Start: the daemon listens before it looks up the host's full name,
  so that a slow DNS cannot leave sshd's check without a socket.
  Without `host` it looks the name up in the background, 10 s per
  attempt, and takes the machine's plain name on a definite answer or
  after a minute; the name is thus known within about 70 s. The
  follower and the exporter memory start once it is known. Until then
  the daemon refuses the logins it decides in enforce mode, observe
  mode follows the previous rule, and `status` says `host: not known
  yet`. `setup` does not write `host`: the name is the one the
  exporters report, and a pinned name would go stale when the host is
  renamed. A host whose own name does not resolve quickly should set
  it (section 7 gives what the lookup costs restored sessions).

The unit runs the daemon as root with `NoNewPrivileges`,
`ProtectSystem=full`, `ProtectHome`, `PrivateTmp`,
`ProtectControlGroups` (it reads the cgroup tree and never writes
it), `ProtectKernelTunables`, `ProtectKernelModules`, the address
families it uses and the capabilities `CAP_KILL`, `CAP_CHOWN`,
`CAP_DAC_OVERRIDE` and `CAP_FOWNER`. It has no `CAP_SYS_PTRACE`,
which would let a compromised daemon attach to any process: reading
`/proc` needs none (section 7). The probe from setup and check-setup
is recognised by its parent's `/proc/PID/status` (root, the daemon's
process name), not by `/proc/PID/exe`, which would need it. Its
runtime directory is mode 0755: the service user must reach the
socket inside, which carries the group and mode 0660. With these
settings the daemon reads other users' `/proc` entries (also with
the host's `/proc` mounted `hidepid=2`), reaches the coordinator and
runs `loginctl kill-session`, which logind allows a root caller
without polkit.

## 15. Security notes

- The rule is a pure function with table tests.
- Ordinary users fail closed on every unknown in enforce mode: daemon
  down, incomplete picture, unparsable certificate, unknown account
  id.
- The check never trusts the login name for identity; it uses it
  only to refuse accounts that are neither the person's own nor
  listed.
- The daemon runs as root, because it ends sshd's processes. sshd
  runs the check as an unprivileged service user. The unix socket
  between them is created with access for its owner only and then
  opened to `socket_group`, the service user's group (left for root
  only, with a warning, when that setting is empty). The daemon
  changes owner and mode only of a socket directory it created
  itself.
- The daemon answers a check request only from a caller that is root
  or whose primary group is the socket group (from the socket's peer
  credentials), and only when that caller is a child of the process
  the request names and that process is owned by root, as sshd's
  per-connection process is. The caller's start time is read before
  and after the request, so a caller replaced in between is refused;
  the named process's start time is read before and after it is
  confirmed as the caller's parent, and a start time the check sends
  must equal it (0 means the check could not read it).
  sshd runs the check with the command user's supplementary groups as
  well; only the primary group counts, which is why the service
  user's primary group must be the socket group. Other members of
  the socket group could still make it their primary group, so
  `check-setup` reports every other member as an error.
- A refused caller is logged as a warning (`socket caller refused`),
  except the probe of `setup` and `check-setup`, whose request says
  it is one and whose parent is a root process running the daemon's
  own binary: that is logged at info. The reply is the same refusal
  in both cases.
- `status` is answered to root only; any other caller gets the same
  refusal as an invalid check caller and learns nothing.
- `serve` refuses to start without root rights, and a session whose
  process could not be signalled stays recorded and is logged as an
  error.
- Before a process is signalled, its start time is compared with the
  recorded one, so a reused process id is never signalled.
- An empty host or exporter name matches nothing, and the daemon
  refuses to start with an empty host name.
- `setup` and `remove` never reload sshd without a passing `sshd -t`
  of their own, never write `none` to undo a command keyword (sshd
  takes `AuthorizedPrincipalsCommand none` as a path), and verify the
  result with `sshd -T`.
- Vulnerabilities are reported through GitHub's private vulnerability
  reporting of the repository (`SECURITY.md`), which also says what
  counts as one; the known limits ([Limits](limits.md)) do not. Fixes
  go into the latest release only.

## 16. Repository

- Language: Go, chosen for the single static binary; installation
  effort on small exporter hosts weighed more than matching
  labgrid's Python. It builds with Go 1.26 or later, and releases are
  built with the toolchain that `go.mod` names.
- Packages: `cmd/labgrid-bouncer`, and under `internal/` `follow`
  and `picture` (the coordinator), `rule` and `identity` (the
  decision), `check` and `daemon` (the two parts), `sessions`,
  `config`, `observe` (journal and report), `sshdconf` (sshd's files,
  verification and reload), `install` (record, account, unit, the
  SELinux module), `metrics`, `statefile`, `termtext` and `pb` (the
  generated protocol code, committed).
- Dependencies: golang.org/x/crypto (certificate parsing),
  google.golang.org/grpc and protobuf, BurntSushi/toml.
- CI on GitHub's hosted runners: unit tests, vet, the arm builds, two
  release builds compared and lintian on every pull request and every
  push to `main`; the integration suites on the same events; the
  release files on a version tag, as a draft a person publishes
  ([making a release](releasing.md)). The privileged containers of
  the integration suites run only on the hosted runners, which are
  disposable virtual machines.

## 17. Tests

- Unit: the rule as a table, identity mapping, configuration, session
  bookkeeping, the check in both modes, journal and report, sshd's
  files with a fake root and fake commands, and `setup`, `remove` and
  `check-setup` against a fake host.
- Integration, in containers inside a disposable virtual machine,
  with stock labgrid coordinator, exporter and client and a real
  OpenSSH server: the login rule from refusal to release, `allowed`,
  outages of coordinator and daemon, certificates and keys, shared
  and per-user accounts, observe mode and the switch. Every refusal
  must be sshd's "Permission denied", never a failed connection.
- `setup` and `remove` on the stock openssh-server of Debian 12 and
  13 and Ubuntu 22.04: a login matrix gives the same answers before
  setup, in observe mode and after remove; setup is killed after each
  step; the trees under `/etc` and `/var/lib` are compared byte for
  byte after `remove --purge`.
- Under systemd as init (Debian 12 and 13, Ubuntu 24.04): the unit,
  restart and crash of the daemon, a socket-activated sshd, session
  scopes, and the deb's install, upgrade, removal and purge.
- The quickstart, whose walk-through script is the test.
- `make test-arm`: the unit tests of the arm64 and armv7 builds under
  user-mode emulation.
- An end-to-end test on virtual machines used as exporter hosts
  (`test/realhost`): the distributions' own cloud images, the deb,
  stock labgrid with stock drivers on emulated USB devices, both
  modes, leftovers of ended sessions, a reboot with a place held,
  outages, upgrade and removal; on Rocky 9.9 the SELinux cases.

Which system ran what, and what has not run anywhere, is in
[Reference](reference.md#tested-systems). Apart from two short trials
by hand on a Raspberry Pi 5 in a running lab, none of this has run on
real hardware or in a lab with real users.
