#!/usr/bin/env python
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

import ipaddress
from collections.abc import Callable

from elemental_utils.cpnr.models.model import Record  # type: ignore
from netbox2cpnr import (
    Alias,
    Change,
    Host,
    apply_changes,
    canonical_cname_target,
    canonical_name,
    desired_records,
    forward_owner,
    items,
    logger,
    netbox_txt,
    plan_changes,
    protected_host,
    protected_name,
    ptr_location,
    reverse_zones,
    run,
    save_rrset,
    zone_rrsets,
)


def record_key(rr: dict, zone: str) -> tuple[str, str, str]:
    kind, data = rr["rrType"], rr["rdata"]
    if kind == "CNAME":
        data = canonical_cname_target(data, zone)
    elif kind == "PTR":
        data = canonical_name(data)
    elif kind in ("A", "AAAA"):
        data = str(ipaddress.ip_address(data))
    return kind, rr.get("rrClass", "IN"), data


def plan_removals(
    edns,
    rrset: Record,
    keep: Callable[[dict], bool],
    *,
    preserve_rrset: Callable[[Record], bool] | None = None,
    preserve_record: Callable[[dict], bool] | None = None,
) -> list[Change]:
    name, zone = rrset.name, rrset.zoneOrigin
    removals = [rr for rr in items(rrset) if not keep(rr)]
    if not removals:
        return []
    owner = zone if name == "@" else f"{name}.{zone}"
    planned_keys = {record_key(rr, zone) for rr in removals}
    detail = ", ".join(f"{rr['rrType']} {rr['rdata']}" for rr in removals)

    def remove() -> bool:
        live = edns.rrset.get(name, zoneOrigin=zone)
        if live is None or (preserve_rrset and preserve_rrset(live)):
            return False
        live_records = items(live)
        remaining = [
            rr for rr in live_records if record_key(rr, zone) not in planned_keys or (preserve_record and preserve_record(rr))
        ]
        if len(remaining) == len(live_records):
            return False
        if remaining:
            save_rrset(live, remaining)
        else:
            live.delete()
        return True

    return [Change(f"DELETE from {owner}: {detail}", remove)]


def plan_forward(edns, rrset: Record, domain: str, hosts: dict[str, Host], aliases: dict[str, Alias]) -> list[Change]:
    if protected_name(rrset.name, domain) or protected_host(rrset):
        return []
    owner = forward_owner(rrset, domain)
    host = hosts.get(owner)
    alias = aliases.get(owner)

    def keep(rr):
        match rr["rrType"]:
            case "A" | "AAAA":
                return host is not None and str(ipaddress.ip_address(rr["rdata"])) in host.addresses
            case "CNAME":
                return alias is not None and canonical_cname_target(rr["rdata"], domain) == alias.host.target
            case _:
                return host is not None or not netbox_txt(rr)

    return plan_removals(edns, rrset, keep, preserve_rrset=protected_host)


def plan_reverse(edns, rrset: Record, domain: str, desired: dict[tuple[str, str], str], protected: set[str]) -> list[Change]:
    target = desired.get((rrset.name.lower(), canonical_name(rrset.zoneOrigin)))

    def keep(rr):
        if rr["rrType"] != "PTR":
            return True
        ptr_target = canonical_name(rr["rdata"])
        return ptr_target == target or ptr_target in protected

    def preserve_record(rr):
        target = canonical_name(rr["rdata"])
        suffix = "." + domain
        return target.endswith(suffix) and protected_host(edns.rrset.get(target.removesuffix(suffix), zoneOrigin=domain))

    return plan_removals(edns, rrset, keep, preserve_record=preserve_record)


def reconcile(args, pnb, edns, tenants, domain) -> int:
    if len(tenants) != 1:
        logger.error("⛔️ Authoritative cleanup requires exactly one tenant; use --tenant")
        return 1
    hosts, aliases = desired_records(pnb, tenants, domain)
    forward = list(zone_rrsets(edns, domain))
    zones = reverse_zones()
    protected = {forward_owner(rrset, domain) for rrset in forward if protected_host(rrset) or protected_name(rrset.name, domain)}
    desired_ptrs = {
        location: host.target
        for host in hosts.values()
        if not host.forward_only
        for address in host.addresses
        if (location := ptr_location(address, zones))
    }

    def check_forward(client, rrset):
        return plan_forward(client, rrset, domain, hosts, aliases)

    def check_reverse(client, rrset):
        return plan_reverse(client, rrset, domain, desired_ptrs, protected)

    forward_changes = plan_changes(forward, check_forward, edns)
    ptr_changes = plan_changes((rrset for zone in sorted(zones) for rrset in zone_rrsets(edns, zone)), check_reverse, edns)
    return apply_changes(args, edns, forward_changes, ptr_changes)


def main() -> int:
    return run("Clean up stale tenant DNS records in CPNR", reconcile)


if __name__ == "__main__":
    raise SystemExit(main())
