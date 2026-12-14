#!/usr/bin/env python3.12
#
# Copyright (c) 2017-2019  Joe Clarke <jclarke@cisco.com>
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

import argparse
import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

import requests
import urllib3
from urllib3.exceptions import InsecureRequestWarning

import CLEUCreds  # type: ignore
from cleu.config import Config as C  # type: ignore

urllib3.disable_warnings(InsecureRequestWarning)

logger = logging.getLogger(__name__)

DHCP_BASE = f"{C.DHCP_BASE}/Reservation"
HEADERS = {"accept": "application/json", "content-type": "application/json"}
BASIC_AUTH = (CLEUCreds.CPNR_USERNAME, CLEUCreds.CPNR_PASSWORD)
MAX_WORKERS = 12
REQUEST_TIMEOUT = 30


def positive_int(value: str) -> int:
    """Parse a positive integer for the worker count."""
    try:
        workers = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a positive integer") from exc
    if workers < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return workers


def get_reservation_ips() -> list[str]:
    """Fetch reservation IP addresses from CPNR."""
    response = requests.get(DHCP_BASE, headers=HEADERS, auth=BASIC_AUTH, verify=False, timeout=REQUEST_TIMEOUT)
    response.raise_for_status()
    reservations: Any = response.json()
    if not isinstance(reservations, list):
        raise ValueError("expected the reservation response to be a JSON list")

    ips = []
    for reservation in reservations:
        if not isinstance(reservation, dict) or not isinstance(reservation.get("ipaddr"), str) or not reservation["ipaddr"]:
            raise ValueError("reservation response contains an entry without a valid ipaddr")
        ips.append(reservation["ipaddr"])
    return ips


def delete_reservation(ipaddr: str) -> None:
    """Delete one CPNR reservation."""
    response = requests.delete(f"{DHCP_BASE}/{ipaddr}", headers=HEADERS, auth=BASIC_AUTH, verify=False, timeout=REQUEST_TIMEOUT)
    response.raise_for_status()


def clean_reservations(ip_addresses: list[str], workers: int = MAX_WORKERS) -> int:
    """Delete reservations concurrently and return the number of failed requests."""
    failures = 0
    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {executor.submit(delete_reservation, ipaddr): ipaddr for ipaddr in ip_addresses}
        for future in as_completed(futures):
            ipaddr = futures[future]
            try:
                future.result()
            except requests.RequestException as exc:
                logger.error("Error deleting reservation for %s: %s", ipaddr, exc)
                failures += 1
            else:
                logger.info("Deleted reservation for %s.", ipaddr)
    return failures


def main() -> int:
    """Confirm and remove all CPNR reservations."""
    parser = argparse.ArgumentParser(description="Delete all DHCP reservations from CPNR.")
    parser.add_argument("--workers", type=positive_int, default=MAX_WORKERS, help=f"Concurrent requests (default: {MAX_WORKERS}).")
    parser.add_argument("--yes", action="store_true", help="Skip the confirmation prompt.")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    if not args.yes and not input("Are you sure you want to clean reservations (y/N): ").strip().lower().startswith("y"):
        logger.info("Exiting without deleting reservations.")
        return 0

    try:
        ip_addresses = get_reservation_ips()
    except (requests.RequestException, ValueError) as exc:
        logger.error("Failed to get list of reservations: %s", exc)
        return 1

    if not ip_addresses:
        logger.info("No reservations found.")
        return 0

    failures = clean_reservations(ip_addresses, workers=args.workers)
    logger.info("Finished deleting reservations: %d succeeded, %d failed.", len(ip_addresses) - failures, failures)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
