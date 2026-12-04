# Integration tests against stock labgrid

The tests in this directory run labgrid-bouncer against an unmodified
labgrid 26.0.1 coordinator, exporter and client, and against the
distributions' own openssh-server. Nothing in labgrid or sshd is
patched or mocked. They need the `integration` build tag, so
`make check` does not build or run them.

They start containers. Run them only inside a disposable virtual
machine, never against a workstation's own Docker engine; see
[Running](#running).

## The suites

- `TestBouncer` runs a coordinator, an exporter host and a client
  machine. It checks who is admitted and refused, with a shared
  account and with one account per person, that sessions end when a
  place is released, changes holder or is deleted, and what happens
  when the coordinator, the exporter or the daemon goes away and
  comes back.
- `TestSetup` runs `setup`, `check-setup` and `remove` against the
  openssh-server of Debian 12, Debian 13 and Ubuntu 22.04 with many
  sshd configurations. A set of logins must give the same answers
  before setup, in observe mode and after remove, and `remove --purge`
  must leave `/etc` and `/var/lib` byte for byte as they were.
- `TestSystemd` (build tags `integration systemd`) runs the exporter
  host with systemd as init on Debian 12, Debian 13 and Ubuntu 24.04:
  the unit, restart and crash of the daemon, a socket-activated sshd,
  session scopes, and the deb's install, upgrade, removal and purge.
- `TestQuickstart` runs `examples/quickstart/walkthrough.sh`, the
  quickstart's README command by command, and `TestQuickstartTry`
  runs `try.sh` beside it.

`TIMING` lines in the test log are measured times, and `LOG` lines
are observations that are reported but not asserted.

## The machines

`TestBouncer` uses one image (`Dockerfile`) for every role, on one
Docker network:

- `coord`: the stock coordinator.
- `rack-01`: sshd with the two check commands, the stock exporter,
  two simulated boards (a shell behind ser2net) and
  `labgrid-bouncer serve`, built from this repository by the test.
- `laptop`: the users alice, bob, carol and admin, each with their
  own key or certificate, and the stock labgrid client.

`TestSetup` uses `host.Dockerfile`, with one build argument for the
base image, and a fresh container for every case. There is no init in
it: the test starts sshd and the daemon itself.

`TestSystemd` uses `systemd.Dockerfile` on top of the host image and
runs rack-01 as a privileged container with systemd as init, logind
and pam_systemd.

## Running

The tests create and remove containers and a network named `lb-it-*`,
and `quickstart*` for `TestQuickstart`. They skip themselves unless
`LB_SANDBOX=1` is set. Run them as root in a disposable virtual
machine that has Docker, Docker Compose v2 and Go 1.26 or later, with
network access for the image builds and the Go modules:

```
# in the virtual machine, with the repository copied to /src
cd /src && LB_SANDBOX=1 make integration
```

Do not run them in a nested-Docker container either: Docker in Docker
needs a privileged container, and a privileged container reaches the
devices of the machine underneath.

WARNING for `TestSystemd`: a privileged container with systemd as
init sees the devices and consoles of the machine it runs on. Its
login prompt can take over that machine's console and its device
services can disturb the display. The test refuses to start unless
`LB_VM=1` is set:

```
cd /src && LB_VM=1 make integration-systemd
```

It removes every container it starts. If `go test` kills the test
binary at its `-timeout`, no cleanup runs; the next run removes the
containers before it starts, or remove them by hand:

```
docker rm -f lb-it-coord lb-it-rack-01 lb-it-laptop
```

`TestBouncer` takes about four minutes and `TestSetup` about ten once
the images are built. When a test of `TestBouncer` fails, it logs the
tails of the daemon's, sshd's, the exporter's and the coordinator's
logs. With `LB_IT_LOGDIR=<dir>` it also copies the whole logs there.
When the Ubuntu archive is unreachable from the virtual machine, set
`LB_UBUNTU_MIRROR` to another Ubuntu mirror URL.

## Where the suites run

`.github/workflows/integration.yml` runs `make integration` and
`make integration-systemd` as two jobs on every pull request to
`main`, on every push to `main` and by hand. A GitHub-hosted runner
is a disposable virtual machine, which is why the privileged systemd
container is allowed there. A job fails when a test failed or was
skipped, or when fewer tests passed than the floor the workflow sets
(`check-log.sh`).
