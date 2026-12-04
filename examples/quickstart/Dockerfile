# One image for the three quickstart containers: the stock labgrid
# 26.0.1 coordinator, exporter and client, Debian's OpenSSH, simulated
# boards, and labgrid-bouncer built from this repository.
# Build context: the repository root (see docker-compose.yml).

FROM golang:1.26-trixie AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -ldflags "-X main.version=quickstart" \
      -o /out/labgrid-bouncer ./cmd/labgrid-bouncer

# Debian 13 with the distribution's openssh-server and ser2net.
FROM python:3.12-slim-trixie
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      openssh-server openssh-client ser2net socat microcom procps \
 && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir --root-user-action=ignore labgrid==26.0.1
# pam_loginuid needs CAP_AUDIT_CONTROL, which a container lacks.
RUN sed -i 's/^session\s\+required\s\+pam_loginuid.so/session optional pam_loginuid.so/' /etc/pam.d/sshd \
 && for u in alice bob; do useradd -m -s /bin/bash "$u" && usermod -p '*' "$u"; done \
 && mkdir -p /var/lib/coordinator /etc/labgrid
COPY --from=build /out/labgrid-bouncer /usr/local/bin/labgrid-bouncer
COPY examples/quickstart/rack-01/sshd.conf /etc/ssh/sshd_config.d/50-quickstart.conf
COPY examples/quickstart/rack-01/exporter.yaml /etc/labgrid/exporter.yaml
COPY examples/quickstart/rack-01/board /usr/local/bin/board
COPY examples/quickstart/rack-01/entrypoint.sh /usr/local/bin/rack-01-entrypoint
COPY examples/quickstart/laptop/entrypoint.sh /usr/local/bin/laptop-entrypoint
