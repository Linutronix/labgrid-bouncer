# Special hosts

This page covers what [Install](install.md) leaves out: plain keys,
the static binary, hosts without systemd or with a principals command
of their own, rescue access, configuration management, several
boards and SELinux.

## Plain keys instead of certificates

Without certificates, a file tells the bouncer whose key is whose.
Name the file in `config.toml`:

```
users = "/etc/labgrid-bouncer/users"
```

The file has one line per key: the labgrid user name, then the public
key. It must be owned by root.

```
alice    ssh-ed25519 AAAA... laptop
bob      ssh-ed25519 AAAA...
```

Remove these keys from the accounts' `authorized_keys` files: sshd
admits a key it finds there without asking the bouncer. The file is
read at every login, and one bad line refuses every plain-key user.
Observe mode does not see plain-key logins, so the report cannot
cover them. Certificates and the file can be used together.

## The static binary instead of the deb

Download `labgrid-bouncer_0.1.0_linux_ARCH` (`amd64`, `arm64`,
`armv7`) and `SHA256SUMS`, check it as in
[step 1](install.md#1-install-the-program), and install it:

```
install -o root -g root -m 0755 labgrid-bouncer_0.1.0_linux_amd64 /usr/local/bin/labgrid-bouncer
```

The file and every directory above it must belong to root and not be
writable by group or others, or sshd does not run it. Call it by that
path: `setup` writes the path into sshd's configuration and the unit.
`labgrid-bouncer_0.1.0_LICENSES.txt` holds the licence texts.

## Hosts without systemd

`setup` installs observe mode only and prints the unit a systemd host
would get. Run `labgrid-bouncer serve` as root under your service
manager.

## Hosts that already have a principals command

Observe mode answers sshd as the host's previous rule did. It can do
that for sshd's default rule and for an `AuthorizedPrincipalsFile`,
not for an `AuthorizedPrincipalsCommand` of the host's own. `setup`
says so and stops. Such a host is installed in enforce mode at once,
with `setup --enforce`; set up the way in from
[step 3](install.md#3-keep-a-way-in-for-administrators) right after.

## Rescue access when the bouncer is broken

The exempt principal from
[step 3 of the install](install.md#3-keep-a-way-in-for-administrators)
needs the bouncer's program and a
valid `config.toml`. A syntax error in that file refuses every
certificate login in enforce mode, exempt ones included. These two
logins work even then.

The first is a key in root's own `authorized_keys`. sshd reads this
file beside the bouncer's command, so a key there is admitted without
the bouncer.
`check-setup` lists such files. For root, which is not gated unless
it is in `accounts`, the finding is `info`.

The second is a rescue `Match` block for certificates. sshd reads
the block's principals file first and accepts when either that file
or the bouncer admits:

```
# /etc/ssh/sshd_config, at the end
Match User root
    AuthorizedPrincipalsFile /etc/ssh/rescue_principals
```

Put `admin` in `/etc/ssh/rescue_principals`, owned by root, mode
0644. `setup` prints `NOT PROTECTED: account root is decided by a
Match block` and goes on. `check-setup` reports the block as `info`
for root: whoever it admits logs in as root without holding a place.
With `root` in `accounts`, the same findings are `open`.

## Hosts under configuration management

<!-- test/integration/setup_test.go installs a host from the fenced
blocks of this section; keep them in step with what setup writes. -->

Deploy by hand instead of `setup`. The texts below are exactly what
`setup --accounts labgrid` writes.

1.  Install the binary at `/usr/local/bin/labgrid-bouncer`, owned by
    root, mode 0755, with no directory above it writable by others.
    With the deb, use `/usr/bin/labgrid-bouncer` in the unit and the
    drop-in.

2.  Create the service account. Its group must be its primary group
    and have no other member: the daemon admits only a primary group
    of `socket_group`.

    ```
    groupadd --system labgrid-bouncer
    useradd --system --gid labgrid-bouncer --no-create-home \
        --home-dir /nonexistent --shell /usr/sbin/nologin labgrid-bouncer
    ```

3.  Write `/etc/labgrid-bouncer/config.toml`, owned by root, mode
    0644, in a directory of mode 0755. If others can write it, the
    users file or a directory above, the daemon does not start and
    the check refuses every login it decides, in observe mode too.

    ```
    mode = "observe"
    coordinator = "coordinator:20408"
    socket_group = "labgrid-bouncer"
    accounts = ["labgrid"]
    ```

    To reproduce that `AuthorizedPrincipalsFile` in observe mode, add
    `previous_principals_file = "/etc/ssh/auth_principals/%u"`.

4.  Write `/etc/systemd/system/labgrid-bouncer.service`:

    ```
    [Unit]
    Description=labgrid-bouncer: ssh logins follow labgrid places
    After=network-online.target
    Wants=network-online.target

    [Service]
    Type=simple
    ExecStart=/usr/local/bin/labgrid-bouncer serve
    Restart=on-failure
    RestartSec=5
    RestartPreventExitStatus=78
    RuntimeDirectory=labgrid-bouncer
    RuntimeDirectoryMode=0755
    StateDirectory=labgrid-bouncer
    StateDirectoryMode=0700
    NoNewPrivileges=yes
    ProtectSystem=full
    ProtectHome=yes
    PrivateTmp=yes
    ProtectControlGroups=yes
    ProtectKernelTunables=yes
    ProtectKernelModules=yes
    RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
    CapabilityBoundingSet=CAP_KILL CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER

    [Install]
    WantedBy=multi-user.target
    ```

    Add no drop-in for the unit: it can change any of these lines.
    Start it with `systemctl daemon-reload`, then
    `systemctl enable --now labgrid-bouncer.service`.

    Without systemd, create `/run/labgrid-bouncer` (mode 0755) and
    `/var/lib/labgrid-bouncer` (mode 0700), and run
    `/usr/local/bin/labgrid-bouncer serve` as root.

5.  Last, write `/etc/ssh/sshd_config.d/00-labgrid-bouncer.conf`,
    owned by root, mode 0644.

    ```
    # Written by "labgrid-bouncer setup"; undo with "labgrid-bouncer remove".
    AuthorizedPrincipalsCommand /usr/local/bin/labgrid-bouncer check principals %u %t %k %U
    AuthorizedPrincipalsCommandUser labgrid-bouncer
    AuthorizedKeysCommand /usr/local/bin/labgrid-bouncer check keys %u %t %k %U
    AuthorizedKeysCommandUser labgrid-bouncer
    AuthorizedPrincipalsFile none
    ```

    Keep the order of the lines. On OpenSSH 9.0 to 9.3 (Debian 12),
    sshd silently drops the principals command when the keys command
    line comes first. Reload with `sshd -t && systemctl reload ssh`
    (without systemd, a HUP).

6.  Run `labgrid-bouncer check-setup`. It needs no setup record, the
    file in which `setup` notes what it did.

Afterwards:

- Leave `00-labgrid-bouncer.conf` alone.
- Add no file sorting before it that sets
  `AuthorizedPrincipalsCommand`, `AuthorizedPrincipalsCommandUser`,
  `AuthorizedPrincipalsFile`, `AuthorizedKeysCommand` or
  `AuthorizedKeysCommandUser`: sshd takes the first value it reads.
- Without a setup record, `remove` deletes the drop-in only if its
  settings are exactly those above (or the same without `%U`).

## Hosts with several boards

A login on a host reaches every board there. The bouncer is made for
one exporter host per board: a small machine, or a container per
board with its own address, sshd, exporter and bouncer. Allow no
ordinary logins on the machine itself, because a shell there sees
every board.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/board-per-host-dark.svg">
  <img src="images/board-per-host-light.svg" width="840" alt="The machine rack-01 runs one container per board, gw-board-01 and gw-board-02. Each has its own address, sshd, bouncer and exporter, and reaches only its own board. alice holds board-01: she is admitted to gw-board-01 and refused at gw-board-02.">
</picture>

[`examples/board-per-container`](../examples/board-per-container/README.md)
does this with Docker; the steps are in its README. Its
`board-devices` program, run as root on the host, creates each
board's device nodes in that board's container only, by physical USB
port (`ID_PATH`), and repeats udev events there. The containers run
without `CAP_MKNOD` and let in only ssh.

It is an example, not supported, and was tried on a virtual machine
only. What a login leaves running is not ended on release there,
because the containers have no systemd-logind.

## SELinux on the RHEL family

With SELinux enforcing and the targeted policy, the shipped policy
keeps `sshd_t`, where the check runs, from the daemon's socket.
Without the module, enforce mode refuses the check's logins and
observe mode loses the observations; `setup` stops and names the
commands.

Load the module the binary carries, then run `setup` again:

```
labgrid-bouncer selinux-module > labgrid_bouncer.cil
semodule -i labgrid_bouncer.cil
```

`setup` never loads the module itself, because it changes the policy
for every sshd connection. Its rules name no other service's type.

When `check-setup` reports SELinux:

| Refused or wrong | Fix |
|------------------|-----|
| module missing or lacking a rule | load the module |
| socket directory or file with another label | `restorecon -Rv /run/labgrid-bouncer`, then restart the daemon |
| listening socket without the module's type | restart the daemon |
| sshd's domain may not run the program | `restorecon -v` of the program; outside `/usr/bin` and `/usr/local/bin` first `semanage fcontext -a -t bin_t PATH` |

`remove` leaves the module loaded. Unload it only after `remove`;
with the daemon running, the socket becomes `unlabeled_t` and the
check is refused:

```
semodule -r labgrid_bouncer
```

Notes:

- Tested on Rocky Linux 9.9 only: not on RHEL itself, AlmaLinux,
  CentOS Stream, Fedora, other Rocky releases, the MLS policy,
  confined SELinux users, or with `unconfined_login` off.
- The root commands (`status`, `metrics`, `report`'s count of lost
  observations, `check-setup`) reach the daemon only from
  `unconfined_t`: not from `staff_t`, `sysadm_t`, or a configuration
  management agent running as `unconfined_service_t`.
- For a confined daemon (`SELinuxContext=`, a relabelled binary),
  give its domain the socket permissions the module gives
  `unconfined_service_t` and keep the socket in
  `/run/labgrid-bouncer`.
- On the stock Rocky 9 image `check-setup --strict` exits 1 with true
  findings: accounts from sss, GSSAPI on in `50-redhat.conf`, and the
  system account `operator` sharing root's `authorized_keys`.
- Under another policy (Debian's reference policy) the module does
  not apply; `setup` warns in observe mode and refuses `--enforce`.
