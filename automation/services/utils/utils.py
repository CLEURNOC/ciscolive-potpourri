from elemental_utils import ElementalDns, ElementalCdns
from elemental_utils import cpnr
from typing import List
import concurrent.futures
from collections.abc import Callable, Iterable
from contextlib import contextmanager
import fcntl
import logging
import ipaddress
from pathlib import Path
import re


def normalize_cnames(cnames: List[str], domain: str) -> List[str]:
    """
    Given a list of CNAMEs, ensure each one is stripped, ends with a '.'
    and has the default domain name if another domain name is not present.

    Args:
        :cnames List[str]: List of CNAMEs to normalize
        :domain str: Default domain name to append to unqualified CNAMEs

    Returns:
        :List[str]: Normalized list of CNAMEs
    """

    cnames = [s.strip() for s in cnames if s.strip()]
    cnames = list(map(lambda s: s + "." if ("." in s and not s.endswith(".")) else s, cnames))
    cnames = list(map(lambda s: s + f".{domain}" if (not s.endswith(".")) else s, cnames))

    return cnames


def dedup_cnames(cnames: List[str], domain: str) -> List[str]:
    """
    Ensure a list of CNAMEs is unique

    Args:
        :cnames List[str]: List of CNAMEs to check
        :domain str: Domain name to append to those unqualified CNAMEs

    Returns:
        :List[str]: De-duped list of CNAMEs
    """
    cname_dict = {}
    cname_list = normalize_cnames(cnames, domain)
    for c in cname_list:
        cname_dict[c] = True

    return list(cname_dict.keys())


def get_cname_record(alias: str, domain: str, edns: ElementalDns) -> cpnr.models.model.Record:
    """Get a CNAME RRSet if it exists.

    Args:
        :alias str: Alias for which to search
        :domain str: Domain name in which to look for the CNAME alias
        :edns ElementalDns: ElementalDns object that is the auth DNS

    Returns:
        :Record: Resource Record set if CNAME is found else (or if auth DNS cannot be found) None
    """
    return edns.rrset.get(alias, zoneOrigin=domain)


def launch_parallel_task(
    task: Callable,
    task_name: str,
    iterator: Iterable,
    name_attribute: str | None,
    workers: int = 20,
    stop_on_error: bool = False,
    /,
    *args,
) -> bool:
    """Execute a parallel task using thread pools.

    Args:
        :task (function): Task/function to execute
        :task_name str: Description of the task
        :iterator Iterable: Items on which to run the task
        :name_attribute str: Name of the attribute to identify the item
        :workers int: Number of threads to use (default: 20)
        :stop_on_error bool: Whether to stop if an error is encountered (default: False)
        :*args: Arguments to the task

    Returns:
        :bool: True if the task succeeded, False otherwise
    """
    logger = logging.getLogger(__name__)
    result = True
    items = iter(iterator)
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        pending = {executor.submit(task, item, *args): item for _, item in zip(range(workers), items)}
        while pending:
            done, _ = concurrent.futures.wait(pending, return_when=concurrent.futures.FIRST_COMPLETED)
            for future in done:
                item = pending.pop(future)
                try:
                    future.result()
                except Exception:
                    identifier = getattr(item, name_attribute, item) if name_attribute else item
                    logger.exception("⛔️ Failed to %s for %s", task_name, identifier)
                    result = False

            if result or not stop_on_error:
                for _, item in zip(range(len(done)), items):
                    pending[executor.submit(task, item, *args)] = item

    return result


@contextmanager
def lock_cpnr_sync():
    """Keep the NetBox sync and cleanup jobs from overlapping under one account."""
    with (Path.home() / ".netbox-cpnr.lock").open("a") as lock_file:
        try:
            fcntl.flock(lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise RuntimeError("Another NetBox/CPNR sync or cleanup is running") from exc
        yield


def restart_dns_servers(edns: ElementalDns, cdnses: list) -> None:
    """Restart all affected DNS servers.

    Args:
        :edns ElementalDns: ElementalDns object to restart
        :ecdns ElementalCdns: ElementalCdns object to restart
    """
    return
    # logger = logging.getLogger(__name__)
    # # A sync is not required here
    # try:
    #     edns.sync_ha_pair(instance="DNSHA", add_params={"mode": "exact", "direction": "fromMain"})
    # except Exception:
    #     # This can fail when we don't yet have an HA pair.
    #     pass
    # edns.reload_server()
    # logger.info(f"🏁 Reloaded server {edns.base_url}")

    # Restart each applicable CDNS server.
    # for cdns in cdnses:
    #     ecdns = ElementalCdns(url=f"https://{cdns}:8443/")
    #     ecdns.reload_server()
    #     logger.info(f"🏁 Reloaded CDNS server {ecdns.base_url}")


def get_reverse_zone(ip: str, prefix_size: int = 48, rzone_dict: dict[str, str] | None = None) -> str:
    """Get the reverse zone for an IP.

    Args:
        :ip str: IP address to parse
        :prefix_size int: Length of IPv6 prefix (default: 48)
        :rzone_dict dict[str,str]: Dictionary mapping IPv4 private, IPv4 public, and IPv6 reverse zones (default: None)

    Returns:
        :str: Reverse zone name
    """
    ipaddr = ipaddress.ip_address(ip)
    if rzone_dict:
        if isinstance(ipaddr, ipaddress.IPv4Address):
            if ipaddr.is_private:
                rzone_name = rzone_dict["v4_private"]
            else:
                rzone_name = rzone_dict["v4_public"]
        else:
            rzone_name = rzone_dict["v6"]
    else:
        if isinstance(ipaddr, ipaddress.IPv4Address):
            classes = [ipaddress.IPv4Network("10.0.0.0/8"), ipaddress.IPv4Network("172.16.0.0/12"), ipaddress.IPv4Network("192.168.0.0/16")]
            for cl in classes:
                if ipaddr in cl:
                    rzone_name = re.sub(r"^(0\.)+", "", cl.network_address.reverse_pointer) + "."
        else:
            # IPv6 address.
            rzone_name = (
                re.sub(r"^(0\.)+", "", ipaddress.IPv6Network(f"{ip}/{prefix_size}", strict=False).network_address.reverse_pointer) + "."
            )

    return rzone_name


def parse_txt_record(txt_record: str, version: str = "_netbox") -> dict[str, str]:
    """Parse a NetBox TXT record and return a dict of it.

    Args:
        :txt_record str: String representation of the TXT record data
        :version str: Expected ownership metadata marker

    Returns:
        :dict: Dict of the results with each field a key
    """
    result = {}

    txt_record = txt_record.strip('"')
    header, *key_vals = txt_record.split()
    if header != f"v={version}":
        raise ValueError(f"Invalid NetBox TXT record data: {txt_record}")

    for key_val in key_vals:
        key, separator, value = key_val.partition("=")
        if not separator or not key or not value or key in result:
            raise ValueError(f"Invalid key/value in NetBox TXT metadata: {key_val!r}")
        result[key] = value

    return result
