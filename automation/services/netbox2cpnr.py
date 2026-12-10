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

from __future__ import annotations

import argparse
import ipaddress
import logging
import logging.config
import os
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
from pathlib import Path
from queue import Empty, SimpleQueue
from typing import TypeVar

import CLEUCreds  # type: ignore
import pynetbox
import requests
from cleu.config import Config as C  # type: ignore
from colorama import Fore, Style
from elemental_utils import ElementalDns  # type: ignore
from elemental_utils.cpnr.models.model import Record  # type: ignore
from pynetbox.models.ipam import IpAddresses
from requests.adapters import HTTPAdapter

from utils import dedup_cnames, launch_parallel_task, lock_cpnr_sync, restart_dns_servers

logger = logging.getLogger(__name__)
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
DDNS_HARDWARE_ID = re.compile(r"[0-9a-f]{2}(?::[0-9a-f]{2})+|[0-9:]+", re.IGNORECASE)
TTL_COMPONENT = re.compile(r"([0-9]{1,10})([wdhms])")
TTL_UNIT_SECONDS = {"w": 604800, "d": 86400, "h": 3600, "m": 60, "s": 1}
RecordT = TypeVar("RecordT")
CPNR_WORKERS = 10


@dataclass(frozen=True)
class Host:
    name: str
    domain: str
    addresses: frozenset[str]
    ip: IpAddresses
    tenant_id: int
    ttl: int | None
    forward_only: bool = False
    legacy_alias_target: str | None = None

    @property
    def target(self) -> str:
        return f"{self.name}.{self.domain}"


@dataclass(frozen=True)
class Alias:
    name: str
    domain: str
    host: Host

    @property
    def owner(self) -> str:
        return f"{self.name}.{self.domain}"


@dataclass(frozen=True)
class Change:
    name: str
    apply: Callable[[], bool | None]


class TimeoutHTTPAdapter(HTTPAdapter):
    def send(self, request, **kwargs):
        if kwargs.get("timeout") is None:
            kwargs["timeout"] = 15
        return super().send(request, **kwargs)


def parse_args(description: str, *, sync: bool = False) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=description)
    selector = parser.add_mutually_exclusive_group(required=True)
    selector.add_argument("--site", help="Site whose tenants to process")
    selector.add_argument("--tenant", help="Tenant to process")
    parser.add_argument("--dry-run", action="store_true", help="Print planned DNS changes without applying them")
    parser.add_argument("--dummy", help="Override the DNS server (requires --tenant)")
    if sync:
        parser.add_argument("--dump-hosts", action="store_true", help="Dump records to a hosts file")
        parser.add_argument("--hosts-output", type=Path, help="Path to the hosts file")

    args = parser.parse_args()
    if args.dummy and not args.tenant:
        parser.error("--dummy requires --tenant")
    if sync and args.dump_hosts and args.hosts_output is None:
        parser.error("--dump-hosts requires --hosts-output")
    return args


def run(description, reconcile, *, sync=False) -> int:
    args = parse_args(description, sync=sync)
    logging.config.fileConfig(Path(__file__).with_name("dns_logger.conf"), disable_existing_loggers=False)
    os.environ["CPNR_USERNAME"] = CLEUCreds.CPNR_USERNAME
    os.environ["CPNR_PASSWORD"] = CLEUCreds.CPNR_PASSWORD
    with lock_cpnr_sync(), requests.Session() as session:
        adapter = TimeoutHTTPAdapter()
        session.mount("http://", adapter)
        session.mount("https://", adapter)
        pnb = pynetbox.api(C.NETBOX_SERVER, token=CLEUCreds.NETBOX_API_TOKEN)
        pnb.http_session = session

        tenants = [
            tenant
            for tenant in pnb.tenancy.tenants.all()
            if (args.tenant and tenant.name.casefold() == args.tenant.casefold())
            or (args.site and tenant.group and str(tenant.group.parent).casefold() == args.site.casefold())
        ]
        if not tenants:
            logger.error("⛔️ No NetBox tenants matched the requested selector")
            return 1

        server = args.dummy or C.DNS_SERVER
        edns = ElementalDns(url=f"https://{server}:8443/")
        domain = canonical_name(C.DNS_DOMAIN)
        return reconcile(args, pnb, edns, tenants, domain)


def canonical_name(name: str) -> str:
    return name.strip().lower().rstrip(".") + "."


def canonical_cname_target(name: str, zone: str) -> str:
    name = name.strip()
    return canonical_name(f"{name}.{zone}" if name and "." not in name else name)


def get_primary_dns_name(ip: IpAddresses) -> str:
    name = ""
    if ip.family.value == 4 and ip.assigned_object:
        if ip.assigned_object_type == "virtualization.vminterface":
            vm = ip.assigned_object.virtual_machine
            if vm.primary_ip4 == ip:
                name = vm.name
        elif ip.assigned_object_type == "dcim.interface":
            device = ip.assigned_object.device
            if device.primary_ip4 == ip:
                name = device.name
    return name.strip().lower()


def construct_ipv6_address(ip: str) -> str:
    hextets = C.IPV6_PREFIX.split(":")
    hextet = 0
    octets = ip.split(".")
    if C.VLAN_OCTET > -1 and C.VLAN_OCTET == C.IDF_OCTET:
        raise ValueError("VLAN octet cannot be the same as IDF octet")
    for index in (C.VLAN_OCTET, C.IDF_OCTET):
        if index > -1:
            hextet |= int(octets[index - 1]) << (8 if index == 2 else 0)
    hextets[-2] = format(hextet, "x")
    hextets.append(format(int(octets[-1]), "x"))
    return ":".join(hextets)


def get_ipv6_address(ip: IpAddresses) -> str | None:
    if ip.family.value != 4:
        return None
    if ip.assigned_object:
        assigned = ip.assigned_object
        if ip.assigned_object_type == "virtualization.vminterface" and assigned.virtual_machine.primary_ip6:
            return assigned.virtual_machine.primary_ip6.address.split("/")[0]
        if ip.assigned_object_type == "dcim.interface" and assigned.device.primary_ip6:
            return assigned.device.primary_ip6.address.split("/")[0]
    if ip.custom_fields.get("v6_based_on_v4"):
        return construct_ipv6_address(ip.address.split("/")[0])
    return None


def desired_host(ip: IpAddresses, tenant_id: int, domain: str) -> Host | None:
    name = get_primary_dns_name(ip) or (ip.dns_name or "").strip().lower()
    if not name:
        return None
    name, domain = dns_name_owner(name, domain)
    addresses = {str(ipaddress.ip_interface(ip.address).ip)}
    ipv6 = get_ipv6_address(ip)
    if ipv6:
        addresses.add(str(ipaddress.IPv6Address(ipv6)))
    ttl = ip.custom_fields.get("dns_ttl")
    if ttl == -1:
        ttl = None
    if ttl is not None and (type(ttl) is not int or not 0 <= ttl <= 2**31 - 1):
        raise ValueError(f"Invalid DNS TTL {ttl!r} for NetBox IP {ip.id}")
    return Host(name, domain, frozenset(addresses), ip, tenant_id, ttl, forward_only=ip.family.value == 6 and bool(ip.assigned_object))


def split_owner(fqdn: str) -> tuple[str, str]:
    name, _, domain = canonical_name(fqdn).partition(".")
    if not domain or len(fqdn.rstrip(".")) > 253 or any(not LABEL.fullmatch(label) for label in (name, *domain[:-1].split("."))):
        raise ValueError(f"Invalid DNS owner {fqdn!r}")
    return name, domain


def dns_name_owner(name: str, domain: str) -> tuple[str, str]:
    return split_owner(name if "." in name else f"{name}.{domain}")


def additional_host(host: Host, domain: str) -> Host | None:
    dns_name = (host.ip.dns_name or "").strip().lower()
    if not dns_name:
        return None
    name, zone = dns_name_owner(dns_name, domain)
    if (name, zone) == (host.name, host.domain):
        return None
    address = str(ipaddress.ip_interface(host.ip.address).ip)
    return replace(host, name=name, domain=zone, addresses=frozenset({address}), forward_only=True, legacy_alias_target=host.target)


def desired_aliases(host: Host) -> list[Alias]:
    names = (host.ip.custom_fields.get("CNAMEs") or "").lower().split(",")
    aliases = []
    for fqdn in dedup_cnames(names, host.domain):
        name, domain = split_owner(fqdn)
        if fqdn != host.target:
            aliases.append(Alias(name, domain, host))
    return aliases


def desired_records(pnb, tenants, domain: str) -> tuple[dict[str, Host], dict[str, Alias]]:
    results: SimpleQueue[tuple[Host, Host | None, list[Alias]]] = SimpleQueue()

    def collect(ip, tenant_id):
        host = desired_host(ip, tenant_id, domain)
        if host:
            secondary = additional_host(host, domain)
            results.put((host, secondary, [alias for alias in desired_aliases(host) if not secondary or alias.owner != secondary.target]))

    for tenant in tenants:
        ips = pnb.ipam.ip_addresses.filter(tenant_id=tenant.id)
        if not launch_parallel_task(collect, "read desired DNS records", ips, "id", 20, True, tenant.id):
            raise RuntimeError(f"Could not build a complete DNS plan for tenant {tenant.name}")

    hosts: dict[str, Host] = {}
    aliases: dict[str, Alias] = {}
    addresses: dict[str, str] = {}
    collected = list(drain(results))
    for host, _, _ in collected:
        if host.forward_only:
            continue
        if host.target in hosts:
            raise ValueError(f"Multiple NetBox IPs claim DNS host {host.target}")
        hosts[host.target] = host
        for address in host.addresses:
            if address in addresses:
                raise ValueError(f"Address {address} is claimed by {addresses[address]} and {host.target}")
            addresses[address] = host.target
    for host, secondary, host_aliases in sorted(collected, key=lambda entry: (entry[0].ip.family.value, entry[0].ip.id)):
        for extra in (host if host.forward_only else None, secondary):
            if extra is None:
                continue
            existing = hosts.get(extra.target)
            if existing is None:
                hosts[extra.target] = extra
            elif existing.tenant_id != extra.tenant_id:
                raise ValueError(f"Multiple NetBox tenants claim DNS host {extra.target}")
            elif not extra.addresses <= existing.addresses:
                old_families = {ipaddress.ip_address(address).version for address in existing.addresses}
                new_families = {ipaddress.ip_address(address).version for address in extra.addresses}
                if not existing.forward_only or not old_families.isdisjoint(new_families):
                    raise ValueError(f"Multiple NetBox IPs claim DNS host {extra.target}")
                hosts[extra.target] = replace(existing, addresses=existing.addresses | extra.addresses)
        for alias in host_aliases:
            if alias.owner in aliases:
                raise ValueError(f"Multiple NetBox IPs claim DNS alias {alias.owner}")
            aliases[alias.owner] = alias
    if conflicts := hosts.keys() & aliases.keys():
        raise ValueError(f"DNS names are configured as both hosts and aliases: {', '.join(sorted(conflicts))}")
    return hosts, aliases


def drain(queue: SimpleQueue[RecordT]) -> Iterable[RecordT]:
    while True:
        try:
            yield queue.get_nowait()
        except Empty:
            return


def items(rrset: Record | None) -> list[dict]:
    return rrset.rrList["CCMRRItem"] if rrset is not None else []


def protected_name(name: str, domain: str) -> bool:
    return name.lower() in {"@", domain, domain.rstrip("."), C.PRIMARY_DNS.lower(), C.SECONDARY_DNS.lower()}


def txt_payload(value: str) -> str:
    return re.sub(r"^IN\s+TXT\s+", "", value.strip(), flags=re.IGNORECASE).strip('"')


def is_static_txt(rr: dict) -> bool:
    return rr["rrType"] == "TXT" and txt_payload(rr["rdata"]).split(maxsplit=1)[:1] == ["v=_static"]


def protected_host(rrset: Record | None) -> bool:
    for rr in items(rrset):
        if is_static_txt(rr) or (rr["rrType"] == "TXT" and DDNS_HARDWARE_ID.fullmatch(txt_payload(rr["rdata"]))):
            return True
    return False


def forward_owner(rrset: Record, domain: str) -> str:
    return domain if rrset.name == "@" else canonical_name(f"{rrset.name}.{domain}")


def zone_rrsets(edns, zone: str) -> Iterable[Record]:
    for rrset in edns.rrset.all(zoneOrigin=zone):
        if canonical_name(rrset.zoneOrigin) != zone:
            raise RuntimeError(f"CPNR returned records outside requested zone {zone}")
        yield rrset


def netbox_txt(rr: dict) -> bool:
    return rr["rrType"] == "TXT" and rr["rdata"].strip('"').split(maxsplit=1)[:1] == ["v=_netbox"]


def get_txt_record(host: Host) -> str:
    ip = host.ip
    result = "v=_netbox "
    if ip.assigned_object_type == "virtualization.vminterface":
        vm = ip.assigned_object.virtual_machine
        result += f"url={vm.serialize()['url']} type=vm id={vm.id} ip_id={ip.id}"
    elif ip.assigned_object_type == "dcim.interface":
        device = ip.assigned_object.device
        result += f"url={device.serialize()['url']} type=device id={device.id} ip_id={ip.id}"
    else:
        result += f"ip_id={ip.id} type=ip"
    return f'"{result} tenant_id={host.tenant_id}"'


def host_addresses(host: Record) -> frozenset[str]:
    return frozenset(
        str(ipaddress.ip_address(address))
        for field in ("addrs", "ip6AddressList")
        for address in (host.get(field) or {}).get("stringItem", [])
    )


def reverse_zones() -> set[str]:
    return {canonical_name(zone) for zone in C.REVERSE_ZONE_MAP.values()}


def ptr_location(address: str, zones: set[str]) -> tuple[str, str] | None:
    pointer = ipaddress.ip_address(address).reverse_pointer + "."
    for zone in sorted(zones, key=len, reverse=True):
        if pointer == zone:
            return "@", zone
        if pointer.endswith("." + zone):
            return pointer.removesuffix("." + zone), zone
    return None


def matching_ptrs(rrset: Record | None, target: str) -> list[dict]:
    target = canonical_name(target)
    return [rr for rr in items(rrset) if rr["rrType"] == "PTR" and canonical_name(rr["rdata"]) == target]


def make_rr(kind: str, value: str, ttl: int | None = None) -> dict:
    rr = {"rrType": kind, "rrClass": "IN", "rdata": value}
    if ttl is not None:
        rr["ttl"] = ttl
    return rr


def ttl_matches(value: object, desired: int | None) -> bool:
    if desired is None:
        return True
    if not isinstance(value, str):
        return type(value) is int and value == desired
    text = value.strip().lower()
    if re.fullmatch(r"[0-9]{1,10}", text):
        return int(text) == desired
    end = seconds = 0
    for component in TTL_COMPONENT.finditer(text):
        if component.start() != end:
            return False
        count, unit = component.groups()
        seconds += int(count) * TTL_UNIT_SECONDS[unit]
        end = component.end()
    return end > 0 and end == len(text) and seconds == desired


def add_rrset(edns, name, zone, *records):
    return edns.rrset.add(name=name, zoneOrigin=zone, rrList={"CCMRRItem": list(records)})


def save_rrset(rrset, records):
    rrset.rrList["CCMRRItem"] = records
    rrset.save()


def plan_ptr(edns, address: str, host: Host) -> Change | None:
    location = ptr_location(address, reverse_zones())
    if location is None:
        logger.warning("⛔️ No configured reverse zone for %s; skipping its PTR", address)
        return None
    name, zone = location
    rrset = edns.rrset.get(name, zoneOrigin=zone)
    value = make_rr("PTR", host.target, host.ttl)
    if rrset is None:
        return Change(f"CREATE PTR {name}.{zone} -> {host.target}", lambda: add_rrset(edns, name, zone, value))
    owned = matching_ptrs(rrset, host.target)
    if not owned:
        if any(rr["rrType"] == "CNAME" for rr in items(rrset)):
            logger.warning("⛔️ Keeping reverse CNAME for %s; cannot add PTR to %s", address, host.target)
            return None
        return Change(f"CREATE PTR {name}.{zone} -> {host.target}", lambda: save_rrset(rrset, [*items(rrset), value]))
    if any(not ttl_matches(rr.get("ttl"), host.ttl) for rr in owned):
        return Change(
            f"UPDATE PTR TTL {name}.{zone}",
            lambda: save_rrset(rrset, [dict(rr, ttl=host.ttl) if rr in owned else rr for rr in items(rrset)]),
        )
    return None


def plan_static_ptrs(edns, domain: str) -> list[list[Change]]:
    zones = reverse_zones()
    targets_by_owner: dict[tuple[str, str], set[str]] = {}
    for rrset in zone_rrsets(edns, domain):
        records = items(rrset)
        if not any(is_static_txt(rr) for rr in records):
            continue
        target = forward_owner(rrset, domain)
        for rr in records:
            if rr["rrType"] not in ("A", "AAAA"):
                continue
            location = ptr_location(rr["rdata"], zones)
            if location is not None:
                targets_by_owner.setdefault(location, set()).add(target)
            else:
                logger.debug("No configured reverse zone for static address %s", rr["rdata"])

    def plan_owner(name: str, zone: str, targets: set[str]) -> Change | None:
        def missing(rrset: Record | None) -> list[str]:
            return [target for target in sorted(targets) if not matching_ptrs(rrset, target)]

        rrset = edns.rrset.get(name, zoneOrigin=zone)
        absent = missing(rrset)
        if not absent:
            return None
        if any(rr["rrType"] == "CNAME" for rr in items(rrset)):
            logger.warning("⛔️ Keeping reverse CNAME at %s.%s; cannot add static PTRs", name, zone)
            return None

        def create():
            live = edns.rrset.get(name, zoneOrigin=zone)
            records = [make_rr("PTR", target) for target in missing(live)]
            if records:
                if any(rr["rrType"] == "CNAME" for rr in items(live)):
                    raise RuntimeError(f"Reverse CNAME appeared at {name}.{zone}; rerun sync")
                if live is None:
                    add_rrset(edns, name, zone, *records)
                else:
                    save_rrset(live, [*items(live), *records])

        return Change(f"CREATE PTR {name}.{zone} -> {', '.join(absent)}", create)

    return [
        [change] for (name, zone), targets in sorted(targets_by_owner.items()) if (change := plan_owner(name, zone, targets))
    ]


def host_fields(host: Host) -> dict:
    addresses = {"addrs": {"stringItem": []}, "ip6AddressList": {"stringItem": []}}
    for address in sorted(host.addresses):
        field = "addrs" if ipaddress.ip_address(address).version == 4 else "ip6AddressList"
        addresses[field]["stringItem"].append(address)
    return addresses


def plan_host(edns, host: Host) -> list[Change] | None:
    current = edns.host.get(host.name, zoneOrigin=host.domain)
    forward = edns.rrset.get(host.name, zoneOrigin=host.domain)
    if protected_name(host.name, host.domain) or protected_host(forward):
        logger.debug("Keeping protected host %s", host.target)
        return None
    if any(rr["rrType"] == "CNAME" for rr in items(forward)):
        if not host.legacy_alias_target or not all(
            rr["rrType"] == "CNAME" and canonical_cname_target(rr["rdata"], host.domain) == host.legacy_alias_target
            for rr in items(forward)
        ):
            logger.warning("⛔️ Keeping existing CNAME at %s; run cleanup before retrying sync", host.target)
            return None

    current_addresses = host_addresses(current) if current is not None else frozenset()
    address_rrs = {str(ipaddress.ip_address(rr["rdata"])) for rr in items(forward) if rr["rrType"] in ("A", "AAAA")}
    new_txt = get_txt_record(host)
    old_txts = [rr for rr in items(forward) if netbox_txt(rr)]
    old_txt = old_txts[0] if old_txts else None
    ttl_drift = any(
        not ttl_matches(rr.get("ttl"), host.ttl) for rr in items(forward) if rr["rrType"] in ("A", "AAAA") or netbox_txt(rr)
    )
    changes = []
    if (
        (current is not None and current_addresses != host.addresses)
        or address_rrs != host.addresses
        or [rr["rdata"] for rr in old_txts] != [new_txt]
        or ttl_drift
    ):

        def update_host():
            if current is None and forward is None:
                fields = {key: value for key, value in host_fields(host).items() if value["stringItem"]}
                edns.host.add(name=host.name, zoneOrigin=host.domain, createPtrRecords=False, **fields)
            elif current is not None and current_addresses != host.addresses:
                for field, value in host_fields(host).items():
                    setattr(current, field, value)
                current.createPtrRecords = False
                current.save()

            rrset = edns.rrset.get(host.name, zoneOrigin=host.domain)
            if rrset is None:
                raise RuntimeError(f"Cannot update TXT metadata: no RRSet for {host.target}")
            records = []
            existing = {}
            for rr in items(rrset):
                if netbox_txt(rr) or rr["rrType"] == "CNAME":
                    continue
                if rr["rrType"] in ("A", "AAAA"):
                    existing[str(ipaddress.ip_address(rr["rdata"]))] = rr
                else:
                    records.append(rr)
            for address in sorted(host.addresses):
                if address in existing:
                    rr = existing[address]
                    records.append(dict(rr, ttl=host.ttl) if host.ttl is not None else rr)
                else:
                    kind = "A" if ipaddress.ip_address(address).version == 4 else "AAAA"
                    records.append(make_rr(kind, address, host.ttl))
            txt_ttl = host.ttl if host.ttl is not None or old_txt is None else old_txt.get("ttl")
            records.append(make_rr("TXT", new_txt, txt_ttl))
            save_rrset(rrset, records)

        action = "CREATE" if current is None and forward is None else "UPDATE"
        changes.append(Change(f"{action} host {host.target}: {', '.join(sorted(host.addresses))}", update_host))

    if not host.forward_only:
        for address in sorted(host.addresses):
            if change := plan_ptr(edns, address, host):
                changes.append(change)
    return changes


def plan_alias(edns, alias: Alias) -> list[Change]:
    host = alias.host
    current = edns.rrset.get(alias.name, zoneOrigin=alias.domain)
    if protected_name(alias.name, alias.domain) or protected_host(current):
        logger.debug("Keeping protected CNAME owner %s", alias.owner)
        return []
    if any(rr["rrType"] != "CNAME" for rr in items(current)):
        logger.warning("⛔️ Keeping conflicting RRSet at CNAME owner %s", alias.owner)
        return []

    records = items(current)

    def target_matches(record: dict) -> bool:
        return record["rrType"] == "CNAME" and canonical_cname_target(record["rdata"], alias.domain) == host.target

    target_changed = len(records) != 1 or not target_matches(records[0])
    if current is not None and alias.domain != host.domain and target_changed:
        logger.warning("⛔️ Keeping conflicting CNAME outside the managed forward zone: %s", alias.owner)
        return []
    ttl_changed = bool(records) and not ttl_matches(records[0].get("ttl"), host.ttl)
    if not target_changed and not ttl_changed:
        return []

    def update_alias():
        ttl = records[0].get("ttl") if host.ttl is None and records else host.ttl
        record = make_rr("CNAME", host.target, ttl)
        if current is None:
            add_rrset(edns, alias.name, alias.domain, record)
        else:
            save_rrset(current, [record])
            saved = items(edns.rrset.get(alias.name, zoneOrigin=alias.domain))
            if len(saved) != 1 or not target_matches(saved[0]) or not ttl_matches(saved[0].get("ttl"), host.ttl):
                actual = [(rr["rrType"], rr["rdata"], rr.get("ttl")) for rr in saved]
                raise RuntimeError(
                    f"CPNR did not persist CNAME {alias.owner}: expected target {host.target}, TTL {host.ttl!r}; read back {actual!r}"
                )

    name = f"{'CREATE' if current is None else 'UPDATE'} CNAME {alias.owner} -> {host.target}"
    if current is not None:
        details = []
        if target_changed:
            details.append(f"previous targets: {', '.join(rr['rdata'] for rr in records) or '(none)'}")
        if ttl_changed:
            details.append(f"TTL: {records[0].get('ttl')!r} -> {host.ttl}")
        name += f" ({'; '.join(details)})"
    return [Change(name, update_alias)]


def plan_changes(
    records: Iterable[RecordT],
    planner: Callable[[ElementalDns, RecordT], list[Change] | None],
    edns: ElementalDns,
    *,
    skipped: SimpleQueue[RecordT] | None = None,
) -> list[list[Change]]:
    results: SimpleQueue[list[Change]] = SimpleQueue()

    def collect(record):
        changes = planner(edns, record)
        if changes:
            results.put(changes)
        elif changes is None and skipped is not None:
            skipped.put(record)

    if not launch_parallel_task(collect, "plan DNS changes", records, "name", CPNR_WORKERS, True):
        raise RuntimeError("Could not build a complete DNS change plan")
    return sorted(drain(results), key=lambda changes: changes[0].name)


def apply_changes(args, edns, *phases) -> int:
    if args.dry_run:
        for phase in phases:
            for changes in phase:
                for change in changes:
                    action, separator, detail = change.name.partition(" ")
                    color = Fore.RED if action == "DELETE" else Fore.GREEN
                    print(f"{color}{action}{Style.RESET_ALL}{separator}{detail}")
        return 0

    modified = False

    def apply(changes):
        for change in changes:
            if change.apply() is False:
                logger.debug("No longer needed: %s", change.name)
                continue
            emoji = "🧼" if change.name.startswith("DELETE ") else "🎨"
            logger.info("%s %s", emoji, change.name)

    for phase in phases:
        if not phase:
            continue
        if not launch_parallel_task(apply, "apply DNS changes", phase, None, CPNR_WORKERS, True):
            logger.error("⛔️ DNS changes may have been partially applied; remaining phases were not started")
            return 1
        modified = True
    if modified:
        restart_dns_servers(edns, [] if args.dummy else C.CDNS_SERVERS)
    return 0


def dump_hosts(hosts: dict[str, Host], aliases: dict[str, Alias], output_file: Path) -> None:
    names = {host.target: [host.target, host.name] for host in hosts.values()}
    for alias in sorted(aliases.values(), key=lambda alias: alias.owner):
        names[alias.host.target].append(alias.owner)
    with output_file.open("w", encoding="utf-8") as fd:
        for host in sorted(hosts.values(), key=lambda host: host.target):
            for ip in sorted(host.addresses):
                fd.write(f"{ip}\t{' '.join(names[host.target])}\n")


def reconcile(args, pnb, edns, tenants, domain) -> int:
    hosts, aliases = desired_records(pnb, tenants, domain)
    skipped: SimpleQueue[Host] = SimpleQueue()
    host_changes = plan_changes(hosts.values(), plan_host, edns, skipped=skipped)
    static_ptr_changes = plan_static_ptrs(edns, domain)
    blocked = {host.target for host in drain(skipped)}
    alias_changes = plan_changes((alias for alias in aliases.values() if alias.host.target not in blocked), plan_alias, edns)
    if args.dump_hosts:
        dump_hosts(hosts, aliases, args.hosts_output)
    return apply_changes(args, edns, host_changes, static_ptr_changes, alias_changes)


def main() -> int:
    return run("Sync NetBox elements to CPNR", reconcile, sync=True)


if __name__ == "__main__":
    raise SystemExit(main())
