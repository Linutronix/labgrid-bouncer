# One image for every role of the integration test: the stock labgrid
# 26.0.1 coordinator, exporter and client, sshd, and simulated boards.
FROM python:3.12-slim-trixie
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      openssh-server openssh-client ser2net socat rsync procps \
 && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir labgrid==26.0.1
