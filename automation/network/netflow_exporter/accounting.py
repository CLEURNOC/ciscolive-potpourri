"""Attribute Cisco NSEL teardown octets to the monitored interface."""

from collections import Counter
from threading import Lock
from time import time

from prometheus_client.core import CounterMetricFamily, GaugeMetricFamily

from .netflow import DecodeError, Decoder

SOURCE_INTERFACE = 10
DESTINATION_INTERFACE = 14
FORWARD_OCTETS = 231
REVERSE_OCTETS = 232
FIREWALL_EVENT = 233
TEARDOWN = 2
ORIGINAL_DESTINATION = {4: (12, 4), 6: (28, 16)}
ORIGINAL_SOURCE = {4: (8, 4), 6: (27, 16)}
TRANSLATED_DESTINATION = {4: (226, 4), 6: (282, 16)}


def has_field(template, field, widths):
    return field in template.fields and template.fields[field][1] in widths


def address_family(template, addresses):
    families = [version for version, (field, width) in addresses.items()
                if has_field(template, field, (width,))]
    return families[0] if len(families) == 1 else None


def account(template, body, count, outside, octets, records):
    """Compile the template's accounting rules once per data set."""
    if not has_field(template, FIREWALL_EVENT, (1,)):
        records["unsupported"] += count
        return

    source = address_family(template, ORIGINAL_SOURCE)
    destination = address_family(template, ORIGINAL_DESTINATION)
    translated = address_family(template, TRANSLATED_DESTINATION)
    has_translated = any(field in template.fields
                         for field, _ in TRANSLATED_DESTINATION.values())
    egress_version = translated if has_translated else destination
    has_interfaces = all(has_field(template, field, (2, 4))
                         for field in (SOURCE_INTERFACE, DESTINATION_INTERFACE))
    has_octets = all(has_field(template, field, (4, 8))
                     for field in (FORWARD_OCTETS, REVERSE_OCTETS))

    for offset in range(0, count * template.width, template.width):
        record = body[offset:offset + template.width]
        if template.read(record, FIREWALL_EVENT) != TEARDOWN:
            records["other_event"] += 1
            continue
        if not (has_interfaces and has_octets and source and source == destination):
            records["unsupported"] += 1
            continue

        ingress = template.read(record, SOURCE_INTERFACE) in outside
        egress = template.read(record, DESTINATION_INTERFACE) in outside
        if not (ingress or egress):
            records["other_interface"] += 1
            continue

        forward = template.read(record, FORWARD_OCTETS)
        reverse = template.read(record, REVERSE_OCTETS)
        crossings = (
            (ingress, source, egress_version, forward, reverse),
            (egress, egress_version, source, reverse, forward),
        )
        for is_outside, version, other_version, inbound, outbound in crossings:
            if not is_outside or not version:
                continue
            translation = {4: "native", 6: "nat64", None: "unknown"}[other_version]
            octets[version, "in", translation] += inbound
            octets[version, "out", translation] += outbound
        records["unsupported" if egress and not egress_version else "counted"] += 1


class Collector:
    def __init__(self, exporters, template_ttl):
        self.exporters = exporters
        self.decoder = Decoder(template_ttl)
        self.lock = Lock()
        self.octets = Counter({(name, version, direction): 0
                               for name, _ in exporters.values()
                               for version in (4, 6) for direction in ("in", "out")})
        self.ipv4_octets = Counter({(name, direction, translation): 0
                                    for name, _ in exporters.values()
                                    for direction in ("in", "out")
                                    for translation in ("native", "nat64", "unknown")})
        self.datagrams = Counter(dict.fromkeys(
            ("decoded", "malformed", "unconfigured_sender"), 0))
        self.records = Counter({(name, result): 0 for name, _ in exporters.values()
                                for result in ("counted", "other_event",
                                               "other_interface", "unsupported")})
        self.missing = Counter({name: 0 for name, _ in exporters.values()})
        self.template_updates = self.missing.copy()
        self.last_datagram = self.missing.copy()

    def ingest(self, packet, peer):
        exporter = self.exporters.get(peer[0])
        if exporter is None:
            with self.lock:
                self.datagrams["unconfigured_sender"] += 1
            return

        name, outside = exporter
        try:
            sets, missing, template_updates = self.decoder.decode(packet, peer)
        except DecodeError:
            with self.lock:
                self.datagrams["malformed"] += 1
            return

        octets, records = Counter(), Counter()
        for template, body, count in sets:
            account(template, body, count, outside, octets, records)
        with self.lock:
            self.datagrams["decoded"] += 1
            self.missing[name] += missing
            self.template_updates[name] += template_updates
            self.last_datagram[name] = time()
            for (version, direction, translation), value in octets.items():
                self.octets[name, version, direction] += value
                if version == 4:
                    self.ipv4_octets[name, direction, translation] += value
            self.records.update({(name, key): value for key, value in records.items()})

    def collect(self):
        with self.lock:
            families = [
                (CounterMetricFamily, "netflow_internet_octets_total",
                 "NSEL teardown octets across monitored interfaces.",
                 ("exporter", "ip_version", "direction"), self.octets.copy()),
                (CounterMetricFamily, "netflow_internet_ipv4_octets_total",
                 "NSEL teardown IPv4 octets across monitored interfaces by translation.",
                 ("exporter", "direction", "translation"), self.ipv4_octets.copy()),
                (CounterMetricFamily, "netflow_datagrams_total", "UDP datagrams by decode result.",
                 ("result",), self.datagrams.copy()),
                (CounterMetricFamily, "netflow_records_total", "Flow records by accounting result.",
                 ("exporter", "result"), self.records.copy()),
                (CounterMetricFamily, "netflow_missing_template_flowsets_total",
                 "Data FlowSets skipped due to missing or expired templates.",
                 ("exporter",), self.missing.copy()),
                (CounterMetricFamily, "netflow_template_updates_total",
                 "NetFlow v9 template cache updates from valid datagrams.",
                 ("exporter",), self.template_updates.copy()),
                (GaugeMetricFamily, "netflow_last_datagram_timestamp_seconds",
                 "Unix time of last valid NetFlow v9 datagram.",
                 ("exporter",), self.last_datagram.copy()),
            ]
        for metric_type, name, help_text, labels, samples in families:
            metric = metric_type(name, help_text, labels=labels)
            for key, value in sorted(samples.items()):
                values = key if isinstance(key, tuple) else (key,)
                metric.add_metric([str(item) for item in values], value)
            yield metric
