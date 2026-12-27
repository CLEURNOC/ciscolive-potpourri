"""Persist aggregate counters and template definitions without storing flow records."""

import json
import logging
import os
from tempfile import NamedTemporaryFile
from time import monotonic, time

from .netflow import Template

COUNTERS = ("octets", "ipv4_octets", "datagrams", "records", "missing",
            "template_updates", "last_datagram")


def exporter_config(collector):
    return {ip: [name, sorted(indexes)] for ip, (name, indexes) in collector.exporters.items()}


def restore(path, collector):
    try:
        state = json.loads(path.read_text())
    except FileNotFoundError:
        return
    if state["version"] != 1:
        raise ValueError("unsupported checkpoint version")
    if state["exporters"] != exporter_config(collector):
        logging.warning("Checkpoint exporter configuration differs from current configuration")
        return

    now = monotonic()
    elapsed = time() - state["saved_at"]
    for name in COUNTERS:
        counter = getattr(collector, name)
        for key, value in state["counters"].get(name, ()):
            key = tuple(key) if isinstance(key, list) else key
            if key in counter:
                counter[key] = value
    if elapsed >= 0:
        decoder = collector.decoder
        for key, age, width, fields in state["templates"]:
            remaining = min(decoder.template_ttl, state["template_ttl"]) - age - elapsed
            if remaining > 0:
                decoder.templates[tuple(key)] = (
                    now + remaining, Template(width, {field: tuple(spec) for field, spec in fields})
                )
    logging.info("Restored counters and %d NetFlow templates from %s",
                 len(collector.decoder.templates), path)


def save(path, collector):
    # The UDP loop owns writes to these structures, including the checkpoint.
    now = monotonic()
    decoder = collector.decoder
    state = {
        "version": 1,
        "exporters": exporter_config(collector),
        "saved_at": time(),
        "template_ttl": decoder.template_ttl,
        "counters": {name: list(getattr(collector, name).items()) for name in COUNTERS},
        "templates": [
            (key, max(0, now - expires + decoder.template_ttl), template.width,
             list(template.fields.items()))
            for key, (expires, template) in decoder.templates.items() if expires > now
        ],
    }
    temporary = NamedTemporaryFile(mode="w", dir=path.parent, delete=False)
    try:
        with temporary:
            json.dump(state, temporary, separators=(",", ":"))
            temporary.flush()
            os.fsync(temporary.fileno())
        os.replace(temporary.name, path)
    finally:
        if os.path.exists(temporary.name):
            os.unlink(temporary.name)
