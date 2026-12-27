# FTD NetFlow Prometheus exporter

Collect Cisco FTD NetFlow v9 NSEL from a local samplicator destination and expose internet-facing IPv4 and IPv6 octets at `/metrics`. The collector uses Python 3.10+ and the official `prometheus_client` library. It keeps counters and a bounded template cache in memory. Prometheus stores the time series, so the FreeBSD VM does not need a flow database.

## Deployment on FreeBSD

1. Copy this directory to the VM. Copy `exporters.example.json` to `exporters.json` and edit it. Each key is the source IP **as seen by the collector**. Each entry has a unique metric label `name` and one or more `outside_ifindexes`. Replace the example ifIndex `42` with the firewall's outside ifIndex. Match it against IF-MIB `ifName` or verify it in a decoded NetFlow capture for a known outside connection. Cisco NSEL uses fields 10 and 14 for the ingress and egress ifIndexes of the initiating direction. [Cisco NSEL field reference](https://www.cisco.com/c/en/us/td/docs/security/asa/special/netflow/asa_netflow.html)
2. Install the dependency and start the collector from the copied directory. You can also use the Python environment for your other exporters if it already has the version in `requirements.txt`.

   ```sh
   python3 -m venv .venv
   .venv/bin/python -m pip install -r requirements.txt
   .venv/bin/python -m netflow_exporter --config exporters.json
   ```

   This listens on UDP `127.0.0.1:2056` and serves HTTP on `127.0.0.1:9821`. For a remote Prometheus, set `--http-address` to the VM's monitoring IP and restrict TCP access to the scraper. Once validated, run the same command as an unprivileged user under your service supervisor with the project directory as its working directory.
3. Append `127.0.0.1/2056` to the existing samplicator receiver list for the FTD source. Use an unsampled copy, including templates. If samplicator already preserves source addresses with `-S`, configure the original FTD address and verify that the VM delivers the forwarded packets to the listener. If samplicator rewrites sources, use the observed relay IP and route only one FTD export stream to this listener. Forwarding several exporters from a shared relay socket can collapse their template identities. The collector keys templates by sender IP, UDP source port, observation domain, and template ID. [samplicator receiver syntax](https://github.com/sleinen/samplicator#usage) · [NetFlow v9](https://datatracker.ietf.org/doc/html/rfc3954)
4. Confirm that the FTD policy exports `flow-teardown` for the relevant traffic. Wait for a template refresh after starting the collector, then close known IPv4 and IPv6 connections across the outside interface and check that the expected ingress and egress counters advance. On a sustained transfer, check that your FTD release reports lifetime octets at teardown and compare against a reference capture or transfer measurement before relying on the totals. [Cisco FTD export configuration](https://www.cisco.com/c/en/us/support/docs/quality-of-service-qos/netflow/216126-configure-netflow-secure-event-logging-o.html)

```sh
curl -fsS http://127.0.0.1:9821/metrics
```

### Restart recovery

Enable checkpointing by adding `--state-file /var/db/netflow-exporter/state.json` to the service command. Create the parent directory with write access for the service account and use a separate file for each collector instance. The collector saves aggregate counters and cached templates every five seconds while receiving datagrams and on a graceful shutdown. It atomically replaces one file, with disk use bounded by the template cache and configured exporters.

On startup, counters and unexpired templates are restored when the exporter configuration matches. A saved template keeps its original age and sender identity. If a template has expired or the firewall starts exporting with a different sender identity, decoding for that stream resumes when its next template arrives. The first run still has to receive templates from the firewalls.

NetFlow is carried over UDP, so datagrams sent while the collector is down can be lost. An abrupt crash can also lose changes since the last successful checkpoint. Without `--state-file`, counters and templates start empty on every launch. Prometheus keeps earlier samples according to its retention policy.

## Prometheus and Grafana

Add a scrape job to your existing configuration. Replace `freebsd-vm` with the monitoring address, or use `127.0.0.1:9821` when Prometheus runs on the same host.

```yaml
scrape_configs:
  - job_name: ftd_netflow
    scrape_interval: 30s
    static_configs:
      - targets: ['freebsd-vm:9821']
```

Keep enough Prometheus history for the full event and any later review. If this metrics instance is dedicated to the collector and one day is sufficient, set `storage.tsdb.retention.time: 24h` in its Prometheus YAML, or use `--storage.tsdb.retention.time=24h` on older versions. This setting applies to every scraped job on the instance. [Prometheus retention settings](https://prometheus.io/docs/prometheus/latest/configuration/configuration/#tsdb)

### Event volume Stat panels

Set the dashboard time picker to the event's start and end. Create two Stat panels with Prometheus query type **Instant** and unit **bytes (SI)**. Each query sums inbound and outbound octets across `core1-ftd` and `core2-ftd`. Adjust the `exporter` selector if you use different names in `exporters.json`.

**Total IPv4 Volume**

```promql
sum(increase(netflow_internet_octets_total{exporter=~"core[12]-ftd",ip_version="4"}[$__range]))
```

**Total IPv6 Volume**

```promql
sum(increase(netflow_internet_octets_total{exporter=~"core[12]-ftd",ip_version="6"}[$__range]))
```

These totals reflect teardowns observed during the selected range. A connection that closes after the event ends contributes its bytes after the cutoff. One that started before the event and closes during it can contribute bytes from before the start.

### NAT64 and native IPv4

For the IPv4-facing side of NAT64, the NSEL template identifies an IPv6 family on one side of the firewall and an IPv4 family on the other. The exporter counts both request and reply octets on the monitored IPv4 side as `translation="nat64"`. IPv4 on both sides is `translation="native"`, including IPv4-to-IPv4 NAT. When the WAN side is known to be IPv4 and the other side is ambiguous, the exporter uses `translation="unknown"`. [Cisco NSEL address fields](https://www.cisco.com/c/en/us/td/docs/security/asa/special/netflow/asa_netflow.html)

Use this instant Stat query to show event volume across both firewalls and both directions, grouped by translation. For separate Stat panels, add `translation="nat64"` or `translation="native"` to the selector and use plain `sum`.

```promql
sum by (translation) (
  increase(netflow_internet_ipv4_octets_total{exporter=~"core[12]-ftd"}[$__range])
)
```

These series start collecting when you deploy the updated exporter. The original IPv4 volume series includes both native IPv4 and the IPv4 side of NAT64.

### Throughput and protocol share

Set the time-series unit to bits/sec and the legend to `{{ip_version}} {{direction}}` for this query. A wider rate window smooths teardown bursts.

```promql
8 * sum by (ip_version, direction) (
  rate(netflow_internet_octets_total[$__rate_interval])
)
```

For a Grafana instant query showing the last 24 hours in bytes per IP version and direction:

```promql
sum by (ip_version, direction) (
  increase(netflow_internet_octets_total[24h])
)
```

For the IPv6 percentage in each direction over the last 24 hours:

```promql
100 *
sum by (direction) (increase(netflow_internet_octets_total{ip_version="6"}[24h]))
/
sum by (direction) (increase(netflow_internet_octets_total[24h]))
```

The percentage is undefined when the direction has zero measured traffic. Prometheus handles observed counter resets in `rate` and `increase`.

## Accounting and diagnostics

- The collector counts firewall event 2 (teardown) and sums the forward and reverse octets from fields 231 and 232. Updates are excluded because some Cisco ASA versions repeat those bytes in the teardown total. A long-lived flow contributes its lifetime octets at close, so a 24-hour result reflects teardowns observed in that window and can include older traffic. UDP loss, export coverage, and differences in how the firewall counts bytes can affect comparison with interface counters. [Cisco NSEL event fields](https://www.cisco.com/c/en/us/td/docs/security/asa/special/netflow/asa_netflow.html) · [Observed teardown/update overlap](https://github.com/phaag/nfdump/issues/116)
- When the flow initiator enters an outside interface, forward octets count as inbound and reverse octets as outbound. When it exits an outside interface, the mapping reverses. For cross-family NAT the collector uses the original family on the ingress side and the translated destination family on the egress side when the template identifies it. Octet values are the ones exported by the firewall. A flow that crosses outside interfaces twice contributes at both crossings.
- `netflow_last_datagram_timestamp_seconds` reports the last well-formed v9 datagram per exporter. Check it alongside Prometheus `up` to distinguish a quiet or broken feed from a failed scrape.
- `netflow_missing_template_flowsets_total` reports skipped data sets. A rise after startup can indicate that data arrived before the templates. Persistent increases warrant checking sender identity, template forwarding, and whether `--template-ttl` exceeds the refresh interval. `netflow_datagrams_total` tracks malformed datagrams and unconfigured senders. `netflow_records_total` tracks accounting results and makes it possible to distinguish outside traffic from unsupported records and other events.
- `netflow_template_updates_total` reports accepted template cache updates per exporter. If missing-template sets increase and no new templates arrive, leave the collector running through the FTD's template refresh interval. Cisco documents a 30-minute default for NSEL. [Cisco NSEL template refresh](https://www.cisco.com/c/en/us/td/docs/security/asa/special/netflow/asa_netflow.html)
- Support is scoped to fixed-width NetFlow v9 Cisco NSEL. To add a metric, extend the accounting layer in `netflow_exporter/accounting.py`. The decoder exposes template field IDs and widths independently of the accounting policy.

If records stay at zero through a refresh, capture on the collector side of samplicator using `tcpdump -ni lo0 -s 0 -w netflow-local.pcap 'udp dst port 2056'`. In Wireshark, use **Decode As** for Cisco NetFlow on that UDP port and filter on `cflow.template_id` to locate templates. If they are absent, compare a capture on the VM's ingress interface at the samplicator input port. If templates reach the collector, compare their sender IP, UDP source port, NetFlow source ID, and template ID with those of data FlowSets. [Wireshark NetFlow display fields](https://www.wireshark.org/docs/dfref/c/cflow.html)

Run the tests with `python3 -m unittest discover -s tests -v`.
