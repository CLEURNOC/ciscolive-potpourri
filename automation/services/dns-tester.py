#!/usr/bin/env python3.12
#
# Copyright (c) 2017-2026  Joe Clarke <jclarke@cisco.com>
# All rights reserved.
#
# Redistribution and use in source and binary forms, with or without
# modification, are permitted provided that the following conditions
# are met:
# 1. Redistributions of source code must retain the above copyright
#    notice, this list of conditions and the following disclaimer.
# 2. Redistributions in binary form must reproduce the above copyright
#    notice, this list of conditions and the following disclaimer in the
#    documentation and/or other materials provided with the distribution.
#
# THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
# ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
# IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
# ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
# FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
# DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
# OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
# HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
# LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
# OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
# SUCH DAMAGE.

from __future__ import annotations

import fcntl
import json
import logging
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from tempfile import NamedTemporaryFile

import CLEUCreds  # type: ignore
import dns.exception
import dns.message
import dns.rcode
import dns.resolver
from cleu.config import Config as C  # type: ignore
from sparker import MessageType, Sparker  # type: ignore

logger = logging.getLogger(__name__)

SPARK_ROOM = "DNS Alarms"
CACHE_FILE = Path.home() / "dns_cache.dat"
DNS_TIMEOUT = 3
DNS_LIFETIME = 3
MAX_WORKERS = 12

type QueryError = dns.message.Message | dns.exception.DNSException
type Alert = tuple[str, MessageType]


@dataclass(frozen=True)
class DNSTestConfig:
    """Configuration for DNS testing."""

    servers: list[str]
    targets: list[str]
    query_types: tuple[str, ...] = ("A", "AAAA")


@dataclass
class DNSState:
    """DNS test state tracking."""

    results: dict[str, dict[str, dict[str, bool]]] = field(default_factory=dict)

    def get_status(self, server: str, target: str, query_type: str) -> bool | None:
        """Get the status for a specific DNS query."""
        return self.results.get(server, {}).get(target, {}).get(query_type)

    def set_status(self, server: str, target: str, query_type: str, status: bool) -> None:
        """Set the status for a specific DNS query."""
        self.results.setdefault(server, {}).setdefault(target, {})[query_type] = status


def report_transitions(alerts: list[Alert]) -> None:
    """Send transition alerts sequentially, reusing the Webex session."""
    if alerts:
        with Sparker(token=CLEUCreds.SPARK_TOKEN) as spark:
            for message, message_type in alerts:
                if not spark.post_to_spark(C.WEBEX_TEAM, SPARK_ROOM, message, message_type):
                    logger.error("Failed to post DNS transition to Webex: %s", message.splitlines()[0])


def load_previous_state() -> DNSState:
    """Load previous DNS test state from cache file."""
    try:
        with CACHE_FILE.open(encoding="utf-8") as fd:
            data = json.load(fd)
        if not isinstance(data, dict) or not all(
            isinstance(targets, dict)
            and all(
                isinstance(records, dict) and all(isinstance(status, bool) for status in records.values())
                for records in targets.values()
            )
            for targets in data.values()
        ):
            raise ValueError("expected server/target/query type mappings with boolean statuses")
    except FileNotFoundError:
        return DNSState()
    except ValueError as exc:
        logger.warning("Failed to load previous state from %s: %s", CACHE_FILE, exc)
        return DNSState()
    return DNSState(results=data)


def save_current_state(state: DNSState) -> None:
    """Save the current state via an atomic rename in the cache directory."""
    temp_file = None
    try:
        with NamedTemporaryFile(mode="w", encoding="utf-8", dir=CACHE_FILE.parent, prefix=f".{CACHE_FILE.name}.", delete=False) as fd:
            temp_file = Path(fd.name)
            json.dump(state.results, fd, indent=2)
        temp_file.replace(CACHE_FILE)
    finally:
        if temp_file is not None:
            temp_file.unlink(missing_ok=True)


def create_resolver(nameserver: str) -> dns.resolver.Resolver:
    """Create a DNS resolver with specified configuration."""
    resolver = dns.resolver.Resolver(configure=False)
    resolver.timeout = DNS_TIMEOUT
    resolver.lifetime = DNS_LIFETIME
    resolver.nameservers = [nameserver]
    return resolver


def probe_query(resolver: dns.resolver.Resolver, target: str, query_type: str) -> QueryError | None:
    """Return the DNS failure, or None when the requested record resolves."""
    try:
        response = resolver.resolve(target, query_type).response
    except (dns.exception.Timeout, dns.resolver.NXDOMAIN, dns.resolver.YXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers) as exc:
        return exc
    return None if response.rcode() == dns.rcode.NOERROR else response


def probe_server(server: str, config: DNSTestConfig) -> list[tuple[str, str, QueryError | None]]:
    resolver = create_resolver(server)
    return [
        (target, query_type, probe_query(resolver, target, query_type))
        for target in config.targets
        for query_type in config.query_types
    ]


def test_dns_servers(configs: tuple[DNSTestConfig, ...], prev_state: DNSState) -> tuple[DNSState, list[Alert]]:
    """Probe servers concurrently and compare results on the calling thread."""
    curr_state = DNSState()
    alerts: list[Alert] = []

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        jobs = [(server, pool.submit(probe_server, server, config)) for config in configs for server in config.servers]
        for server, job in jobs:
            for target, query_type, error in job.result():
                success = error is None
                curr_state.set_status(server, target, query_type, success)
                previous = prev_state.get_status(server, target, query_type)
                if error is not None and previous is True:
                    message = f"DNS failure to {server} for {query_type} query for {target}\n\n```\n{error}\n```"
                    alerts.append((message, MessageType.BAD))
                elif success and previous is False:
                    message = f"{server} is now resolving a {query_type} record for {target} correctly"
                    alerts.append((message, MessageType.GOOD))

    return curr_state, alerts


def main() -> None:
    """Main execution function."""
    # DNS server configurations
    dns_servers = [
        "10.100.253.6",
        "10.100.254.6",
        "2a12:fac0:c1c0:64fd::6",
        "2a12:fac0:c1c0:64fe::6",
    ]

    public_dns_servers = [
        "10.128.0.3",
        "10.128.0.4",
        "2a12:fac0:c1c0:8000::3",
        "2a12:fac0:c1c0:8000::4",
    ]

    dns64_servers = [
        "10.128.0.5",
        "10.128.0.6",
        "2a12:fac0:c1c0:8000::5",
        "2a12:fac0:c1c0:8000::6",
    ]

    # Target configurations
    regular_targets = [f"cl-freebsd.{C.DNS_DOMAIN}", "google.com"]
    public_targets = ["google.com", "cloudflare.com"]
    dns64_targets = ["github.com", "slack.com"]

    configs = (
        DNSTestConfig(dns_servers, regular_targets),
        DNSTestConfig(public_dns_servers, public_targets),
        DNSTestConfig(dns64_servers, dns64_targets, ("AAAA",)),
    )

    lock_path = CACHE_FILE.with_suffix(".lock")
    with lock_path.open("a") as lock_file:
        try:
            fcntl.flock(lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            logger.warning("Skipping DNS tests: another run holds %s", lock_path)
            return
        curr_state, alerts = test_dns_servers(configs, load_previous_state())
        report_transitions(alerts)
        save_current_state(curr_state)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s")
    main()
