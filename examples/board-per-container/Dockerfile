# One exporter host per board, as a container: Debian 13 with its
# OpenSSH server, the stock labgrid 26.0.1 exporter and
# labgrid-bouncer built from this repository.
# Build context: the repository root (see docker-compose.yml).

FROM golang:1.26-trixie AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -ldflags "-X main.version=board-per-container" \
      -o /out/labgrid-bouncer ./cmd/labgrid-bouncer

FROM python:3.12-slim-trixie
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      openssh-server ser2net socat procps libudev1 rsync nftables \
 && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir --root-user-action=ignore labgrid==26.0.1
# pam_loginuid needs CAP_AUDIT_CONTROL, which a container lacks. The
# shared account holders log in to; its groups open the board's serial
# and storage devices, as on an exporter host.
RUN sed -i 's/^session\s\+required\s\+pam_loginuid.so/session optional pam_loginuid.so/' /etc/pam.d/sshd \
 && useradd -m -s /bin/bash -G dialout,plugdev labgrid && usermod -p '*' labgrid \
 && mkdir -p /etc/labgrid && install -d -m 1777 /var/cache/labgrid
COPY --from=build /out/labgrid-bouncer /usr/local/bin/labgrid-bouncer
COPY examples/board-per-container/entrypoint.sh /usr/local/bin/gw-entrypoint
# sshd runs the bouncer only if group and others cannot write it.
RUN chmod 0755 /usr/local/bin/labgrid-bouncer /usr/local/bin/gw-entrypoint
