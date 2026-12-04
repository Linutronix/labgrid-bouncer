# Logs and metrics with OpenTelemetry

labgrid-bouncer writes its records to the host's journal and its
metrics to a file. This example sends both to a central place with
the OpenTelemetry Collector, for example to a Grafana stack (Loki
for the logs, Mimir or Prometheus for the metrics). The bouncer
itself opens no connection for this.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../../docs/images/otel-pipeline-dark.svg">
  <img src="../../docs/images/otel-pipeline-light.svg" width="840" alt="On the exporter host, labgrid-bouncer writes its log records to the journal and its metrics to a file that node_exporter reads. A collector on the host reads both and sends them over OTLP to a central collector, for example for a Grafana stack.">
</picture>

[Records and audit](../../docs/operate.md#records-and-audit)
describes the records.

This is an example, not a supported part of labgrid-bouncer. It ran
on a Debian 13
virtual machine with otelcol-contrib 0.166.0 and node_exporter 1.9.0,
sending to a second collector on the same machine. Sending to another
machine with TLS, and a Loki or Mimir behind it, were not tried.

## Set it up

Run the steps as root on the exporter host, with the bouncer
installed.

1. Install the collector and node_exporter. The collector's deb
   `otelcol-contrib` is on the releases page of
   `open-telemetry/opentelemetry-collector-releases`:

   ```
   apt install ./otelcol-contrib_0.166.0_linux_amd64.deb
   apt install prometheus-node-exporter
   ```

2. Let the collector read the journal:

   ```
   usermod -aG systemd-journal otelcol-contrib
   ```

   Without this the collector runs and sends nothing. Its own log
   then says `No journal files were opened due to insufficient
   permissions`.

3. Tell the bouncer to write its metrics where node_exporter reads
   them. Add to `/etc/labgrid-bouncer/config.toml`:

   ```
   metrics_file = "/var/lib/prometheus/node-exporter/labgrid_bouncer.prom"
   ```

   Then restart the bouncer and check the setup:

   ```
   systemctl restart labgrid-bouncer.service
   labgrid-bouncer check-setup
   ```

4. Copy [`collector.yaml`](collector.yaml) to
   `/etc/otelcol-contrib/config.yaml` and set `endpoint` to your
   central collector. Then validate the file and restart the
   collector:

   ```
   otelcol-contrib validate --config /etc/otelcol-contrib/config.yaml
   systemctl restart otelcol-contrib
   ```

## What arrives

Every record carries the host's name (`host.name`) and the fields of
its line as attributes. The ones to build on:

| Record | Attributes |
|--------|------------|
| a login was decided | `msg` is `check answered: allowed` or `check answered: denied`, `names` the labgrid user, `reason` with the place, `pid` |
| a session was ended | `msg` is `session ended`, `names`, `pid` |
| something is wrong | severity `WARN` or `ERROR`, for example `msg` `coordinator connection lost` |

The metrics arrive under their names from the
[reference](../../docs/reference.md#metrics), plus
`node_textfile_mtime_seconds`: when that time stops moving, the
daemon no longer writes.

## Good to know

- Lines with `msg=check` come from the command sshd runs, several
  for one login. Use the `check answered:` records to tell who got
  in. An admitted login has one.
- `names` is one text such as `[alice]`, and all values are text.
- The records name users. Sending them off the host moves those
  names with them. The metrics name nobody.
- The collector needs about 230 MB of memory.
- Without the `file_storage` lines, records written while the
  collector is stopped are lost.
