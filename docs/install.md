# Install on one host

Five steps, as root on the exporter host:

1. install the program;
2. set it up in observe mode, which refuses nobody;
3. give administrators a way in that needs no place;
4. watch for some days and read the report;
5. switch to enforce mode.

After step 2 nothing has changed for your users. Only step 5 starts
refusing logins, and [one command takes you back](#if-something-goes-wrong).

This page follows the most common case: a Debian or Ubuntu host with
systemd, the deb package, ssh certificates, and one shared unix
account `labgrid` that everyone logs in to. Details that not every
reader needs are folded; click a line with a triangle to open it.
Other cases are listed under [Other setups](#other-setups) at the
end.

<details>
<summary>Words used here</summary>

- Holder: the user who has acquired a place. `labgrid-client who`
  lists the holders.
- Principal: a name written into an ssh certificate.
  `ssh-keygen -L -f CERTIFICATE` lists them.
- Observe mode: the bouncer refuses nobody and writes down whom it
  would refuse.
- Enforce mode: the bouncer refuses everyone who holds no place on
  this host.
- Exempt: always admitted, with or without a place. This is for
  administrators.
- The check: the command sshd runs at every login to ask the bouncer.
- The daemon: the service that follows the coordinator, so that it
  knows who holds which place.
- Drop-in: a file in `/etc/ssh/sshd_config.d/`, which sshd reads in
  addition to `/etc/ssh/sshd_config`.

</details>

## Requirements

- A Debian or Ubuntu host with systemd and the distribution's own
  OpenSSH server (8.9 to 10.0 are tested).
- A labgrid coordinator the host can reach on its port, 20408 unless
  changed. Tested with labgrid 26.0.1.
- Exporters started with `--isolated`. labgrid then reaches the
  boards only through ssh to this host, which is the login the
  bouncer gates. Look for the option in the exporter's command line
  or service file.
- ssh certificates that carry the user's labgrid name as a principal.
  [Certificates and keys](#certificates-and-keys) shows how to check
  that. Observe mode refuses nobody, so this can wait until step 4.

`setup` checks the host itself and tells you what does not fit.

RHEL 8, Rocky 8 and Alpine are not supported, nor is SELinux in
enforcing mode with a policy other than the RHEL family's
([tested systems](reference.md#tested-systems),
[SELinux](special-hosts.md#selinux-on-the-rhel-family)).

## 1. Install the program

Download the deb and the file `SHA256SUMS`, check the download and
install it, here for `amd64`:

```
base=https://github.com/Linutronix/labgrid-bouncer/releases/download/v0.1.0
wget $base/labgrid-bouncer_0.1.0-1_amd64.deb $base/SHA256SUMS
grep ' labgrid-bouncer_0.1.0-1_amd64.deb$' SHA256SUMS | sha256sum -c
apt install ./labgrid-bouncer_0.1.0-1_amd64.deb
```

`sha256sum` prints the file name and `OK`.

`dpkg --print-architecture` prints the host's architecture. For
`arm64` or `armhf`, put that word in place of `amd64` in the file
name. All files are on the
[releases page](https://github.com/Linutronix/labgrid-bouncer/releases).

The deb installs the program `/usr/bin/labgrid-bouncer` and its
documentation. It changes nothing else: no service runs yet, and sshd
is untouched.

## 2. Set up in observe mode

Open a root shell on the host and keep it open until step 5 is done.
If anything goes wrong with ssh, you still have this shell.

First a trial run. `--dry-run` checks the host and changes nothing:

```
labgrid-bouncer setup --coordinator coordinator:20408 --accounts labgrid --dry-run
```

Replace two things in this command:

- `coordinator:20408` with your coordinator's address. It is the one
  your users have in `LG_COORDINATOR`.
- `labgrid` with the unix account your users log in to on this host.
  The account must exist; the bouncer creates none.

The trial run ends with `dry run: nothing was changed`. If the host
does not fit, it says why and what to change. Then run the same
command without `--dry-run`:

```
labgrid-bouncer setup --coordinator coordinator:20408 --accounts labgrid
```

```
set up in observe mode
...
check-setup:
info  mode: observe: nobody is refused and no session is ended
...
summary: 14 ok, 5 info, 1 warn, 0 open, 0 error
```

How to read this:

- `set up in observe mode`: it worked.
- `0 error` in the summary: the bouncer works. The other counts
  differ from host to host.
- An `open` line names a way to log in that the bouncer does not see,
  such as a password or a key in an `authorized_keys` file, and says
  how to close it. It does not block the next steps; ask whoever
  looks after ssh on this host whether it should be closed.
- A `warn` line that names root goes away in step 3.

Your users notice nothing. sshd still admits whom it admitted before;
the bouncer only writes down what it would have done. The exception
is a host whose configuration files get broken later; the third fold
below describes it.

<details>
<summary>What setup needs and what it changes on the host</summary>

`setup` checks the host first; a failed check changes nothing and
says why. It needs:

- an `sshd_config` that includes `sshd_config.d/*.conf` before its
  first `Match` line and sets no `AuthorizedKeysCommand` of its own,
  as Debian and Ubuntu ship it;
- `groupadd`, `useradd`, and `setpriv` or `runuser`.

Then it creates, in this order:

- `/var/lib/labgrid-bouncer`, for its records and the journal;
- the user and group `labgrid-bouncer`, which sshd runs the check as;
- `/etc/labgrid-bouncer/config.toml`;
- the unit `labgrid-bouncer.service`, started;
- the drop-in `/etc/ssh/sshd_config.d/00-labgrid-bouncer.conf`.

It tests the drop-in with `sshd -t` and `sshd -T` before sshd reloads.
`sshd_config` is never edited, and open sessions survive.

Options of `setup`: `--coordinator` defaults to `LG_COORDINATOR`,
which `sudo` drops; `--enforce` installs enforce mode at once;
`--dry-run` changes nothing.

</details>

<details>
<summary>If each person has their own unix account</summary>

Leave `--accounts` out of the `setup` command. A holder then logs in
to the account named like their labgrid user, and to no other.

</details>

<details>
<summary>When observe mode does refuse a login</summary>

In observe mode the check answers sshd as the host's previous rule
did. When it cannot be certain of that rule, it answers nothing and
sshd refuses the certificate login. `setup` stops before any change
on a host where it finds this. Later it happens when:

- `config.toml` hides `previous_principals_file`, or has an unknown
  setting and no valid `previous_principals_file`;
- `previous_principals_file` is not valid;
- the account's principals file is unsafe, unreadable by the account,
  larger than 64 KiB, or carries an access control list;
- `config.toml` or a directory above it can be changed by someone
  other than root.

</details>

## 3. Keep a way in for administrators

In enforce mode the bouncer refuses everyone who holds no place. That
includes you. It also includes every holder while the coordinator
cannot be reached or the exporter is not connected, for example in
the first minutes after a reboot. So administrators need a way in
that does not depend on a place.

First find the principal to use. On your own machine, list the
principals of the certificate you administer hosts with:

```
ssh-keygen -L -f ~/.ssh/id_ed25519-cert.pub
```

Pick a principal that only administrators' certificates carry; below
it is `admin`. If you have no such certificate, stop here and ask for
one, or use the
[rescue access](special-hosts.md#rescue-access-when-the-bouncer-is-broken).

Add two lines at the end of `/etc/labgrid-bouncer/config.toml`, with
your principal in place of `admin`:

```
bypass_principals = ["admin"]
exempt_accounts   = ["root"]
```

The first line makes every certificate with that principal exempt. It
is always admitted, and the bouncer never ends its sessions. The
second line lets an exempt login be root, which administrators
usually need. Without it nobody logs in as root with a certificate in
enforce mode.

Restart the service and ask the bouncer about the name:

```
systemctl restart labgrid-bouncer.service
labgrid-bouncer status --user admin
```

```
admin: exempt principal: always admitted, the daemon is not asked
```

If you see this line, the setting is in place. The login itself is
tested in step 5, with the root shell still open.

<details>
<summary>Which accounts a login may use</summary>

- A holder: the account named like their labgrid user, and the
  accounts in `accounts`.
- An exempt principal or key: every ordinary account sshd permits,
  and the accounts in `exempt_accounts`.
- Root and system accounts (user id below 1000, and 65534) are closed
  to everyone unless listed in `accounts` or `exempt_accounts`. List
  root in `accounts` only if every holder should be root.

An exempt key is named by its fingerprint:
`bypass_keys = ["SHA256:..."]`.

</details>

A mistake in `config.toml` can close this way in. For one that works
even then, see
[Rescue access when the bouncer is
broken](special-hosts.md#rescue-access-when-the-bouncer-is-broken).

## 4. Read the report

Leave the host in observe mode for some days of normal lab work. Then
read what enforce mode would have done, here for the last 7 days:

```
labgrid-bouncer report --since 7d
```

```
...
login attempts: 1
would be admitted: 0
would be refused: 1
would be ended: 0

login attempts by user:
    user   admitted  refused  last refused
  * alice         0        1  2026-11-26T10:15:02Z

refused, by user and reason:
  * alice  1  holds no place on this host
```

How to read this:

- `would be admitted`: logins by people who held a place. Enforce
  mode changes nothing for them.
- `would be refused`: logins by people who held no place on this
  host. In enforce mode they have to acquire a place first.
- A user under `refused` who did hold a place at that time most
  likely has a name that does not fit
  ([Certificates and keys](#certificates-and-keys)).

To ask about one person right now:

```
labgrid-bouncer status --user alice
```

The host is ready for enforce mode when every refused line is one you
expect: a person who logged in without holding a place. The report
shows certificate logins only. Logins with plain keys are not in it
([plain keys](special-hosts.md#plain-keys-instead-of-certificates)), nor are logins
made while the daemon was not running.

## 5. Switch to enforce

Check first: the root shell from step 2 is still open, and step 3
showed the `exempt principal` line.

Change the mode, restart the service and check the host. The first
command changes one line of `config.toml`, from `mode = "observe"`
to `mode = "enforce"`:

```
sed -i 's/^mode = "observe"/mode = "enforce"/' /etc/labgrid-bouncer/config.toml
systemctl restart labgrid-bouncer.service
labgrid-bouncer check-setup
```

`check-setup` now starts with `ok    mode: enforce`, and its summary
ends with `0 error`.

Then test from your own machine, in a second terminal:

- Log in with your administrator certificate. It must work.
- Log in as a user who holds no place. It must fail with
  `Permission denied (publickey)`.

If the first login fails, go back to observe mode as described below
and look at what `check-setup` says.

From now on a user acquires a place before logging in, and their
sessions on the host end when they release it.

<details>
<summary>What happens to sessions that were open before the switch</summary>

The switch to enforce mode ends nobody at once, and neither does the
restart.

- A holder's session, recorded in observe mode, ends when that place
  is released.
- Sessions of people who held no place before the switch, or had
  released it, were never recorded or were dropped. They last until
  those people log out, and `status` does not list them. Log them out
  by hand if that matters.

A new login follows the new mode as soon as the file is changed.
Switching back to observe ends nobody. A previous
`AuthorizedPrincipalsFile` is not consulted in enforce mode; `remove`
brings it back.

</details>

## If something goes wrong

First go back to observe mode in the root shell. Nobody is refused
any more:

```
sed -i 's/^mode = "enforce"/mode = "observe"/' /etc/labgrid-bouncer/config.toml
systemctl restart labgrid-bouncer.service
```

If that is not enough, remove the bouncer from the host. sshd then
works as before `setup`:

```
labgrid-bouncer remove
```

`remove` deletes the drop-in, reloads sshd and removes the service
and its user. Open ssh sessions stay. `config.toml` and the records
of observe mode are kept unless you add `--purge`.

`labgrid-bouncer check-setup` says what is wrong and how to fix it,
and [Troubleshooting](operate.md#troubleshooting) lists more cases.

## Certificates and keys

The bouncer has to know which labgrid user is behind an ssh login. It
takes the name from the ssh certificate's principals. That name must
be the same as the name labgrid has for the holder.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/names-match-dark.svg">
  <img src="images/names-match-light.svg" width="840" alt="An ssh certificate with the principal alice, and labgrid's list of holders with the user alice on the client host laptop. The principal alice fits from any client host, laptop/alice fits only from laptop, an email address fits nobody.">
</picture>

Compare the two before you switch to enforce mode. On a client, list
the principals of a user's certificate:

```
ssh-keygen -L -f ~/.ssh/id_ed25519-cert.pub
```

```
        Principals:
                alice
```

And list the holders labgrid knows:

```
labgrid-client who
```

```
User   Host    Place     Changed
alice  laptop  board-01  2026-11-26 10:15:02.123456
```

The user is `alice` and her client host is `laptop`. Her certificate
fits if one of its principals is:

- `alice`, which fits from any client host, or
- `laptop/alice`, which fits only from `laptop`.

A certificate whose principals are only an email address or a group
name fits nobody. In enforce mode its logins are refused. Such a lab
needs certificates with the user name in them, or the
[file for plain keys](special-hosts.md#plain-keys-instead-of-certificates).

[Single sign-on](single-sign-on.md) shows how a certificate authority
writes the user name into the certificate after a single sign-on
login.

## Other setups

[Special hosts](special-hosts.md) covers:

- [plain keys instead of certificates](special-hosts.md#plain-keys-instead-of-certificates);
- [the static binary instead of the deb](special-hosts.md#the-static-binary-instead-of-the-deb);
- [hosts without systemd](special-hosts.md#hosts-without-systemd);
- [hosts that already have a principals command](special-hosts.md#hosts-that-already-have-a-principals-command);
- [rescue access when the bouncer is broken](special-hosts.md#rescue-access-when-the-bouncer-is-broken);
- hosts under configuration management, several boards on one host,
  and SELinux.
