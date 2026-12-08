#!/usr/bin/env python
#
# Copyright (c) 2025-2026  Joe Clarke <jclarke@cisco.com>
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


import asyncio
import json
import logging
import os
import re
from datetime import datetime, timedelta
from enum import StrEnum
from ipaddress import ip_address
from pathlib import Path
from typing import Annotated, Any, Dict, List, Tuple

import dns.asyncresolver
import dns.reversename
import httpx
import pynetbox
import requests
import xmltodict
import yaml
from fastmcp import FastMCP, Context
from fastmcp.exceptions import McpError, ToolError
from fastmcp.server.dependencies import get_http_headers
from fastmcp.server.middleware import Middleware, MiddlewareContext
from netmiko import ConnectHandler, redispatch
from netmiko.exceptions import NetmikoBaseException
from paramiko import SSHException
from pydantic import AfterValidator, BaseModel, Field
from pydantic.fields import FieldInfo
from requests.adapters import HTTPAdapter
from sparker import Sparker  # type: ignore


class HttpMiddleware(Middleware):
    async def on_request(self, context: MiddlewareContext, call_next) -> Any:
        headers = get_http_headers(include={"authorization", "user-agent", "x-forwarded-for"})
        auth = headers.get("authorization")
        if not auth or not auth.startswith("Bearer "):
            raise McpError(code=-31002, message="Unauthorized: Missing or invalid Authorization header")

        token = auth.split(" ", 1)[1]
        try:
            with open("./.dhcp_mcp_auth.json", "r") as f:
                auth_data = json.load(f)
        except Exception as exc:
            logger.exception("Failed to load MCP auth data")
            raise McpError(code=-31002, message="Unauthorized: Unable to load auth data") from exc

        if token not in auth_data.get("tokens", {}):
            raise McpError(code=-31002, message="Unauthorized: Invalid token")

        username = auth_data["tokens"][token].get("username", "unknown")
        user_agent = headers.get("user-agent", "unknown")
        x_forwarded_for = headers.get("x-forwarded-for", "unknown")
        if context.fastmcp_context:
            if "is_admin" in auth_data["tokens"][token] and auth_data["tokens"][token]["is_admin"]:
                await context.fastmcp_context.set_state("is_admin", True)
            else:
                await context.fastmcp_context.set_state("is_admin", False)

        audit_logger.info("Authenticated MCP request from '%s' at '%s' (User-Agent: '%s')", username, x_forwarded_for, user_agent)

        return await call_next(context)

    async def on_list_tools(self, context: MiddlewareContext, call_next) -> List[str]:
        result = await call_next(context)
        if context.fastmcp_context:
            is_admin = await context.fastmcp_context.get_state("is_admin")
            if is_admin:
                return result

        return [tool for tool in result if "admin" not in tool.tags]

    async def on_call_tool(self, context: MiddlewareContext, call_next) -> Any:
        if context.fastmcp_context:
            is_admin = await context.fastmcp_context.get_state("is_admin")
            if not is_admin:
                tool = await context.fastmcp_context.fastmcp.get_tool(context.message.name)
                if tool is not None and "admin" in tool.tags:
                    raise ToolError(f"Calling {tool.name} requires admin privileges")
            request_context = context.fastmcp_context.request_context
            if request_context and request_context.meta and "username" in request_context.meta:
                audit_logger.info("User '%s' is calling tool '%s'", request_context.meta["username"], context.message.name)

        return await call_next(context)


# Set up logging
logger = logging.getLogger("noc-mcp-server")
loglevel = logging.DEBUG if os.getenv("DEBUG", "false").lower() == "true" else logging.INFO
logger.setLevel(loglevel)
# Configure handler with format for this module only
if not logger.handlers:
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(threadName)s %(name)s: %(message)s"))
    logger.addHandler(handler)
    logger.propagate = False

# Setup an audit log to a file
audit_logger = logging.getLogger("dhcp_mcp_audit")
audit_handler = logging.FileHandler(os.getenv("DHCP_MCP_SERVER_AUDIT_LOG", "/var/log/dhcp_mcp_audit.log"))
audit_handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
audit_logger.addHandler(audit_handler)
audit_logger.setLevel(logging.INFO)
audit_logger.propagate = False

# Global initialization
DHCP_BASE = os.getenv("DHCP_BASE")
BASIC_AUTH = (os.getenv("CPNR_USERNAME"), os.getenv("CPNR_PASSWORD"))
REST_TIMEOUT = int(os.getenv("DHCP_BOT_REST_TIMEOUT", "10"))
DNS_TIMEOUT = float(os.getenv("DHCP_BOT_DNS_TIMEOUT", "5.0"))
COLLAB_WEBEX_TOKEN = os.getenv("COLLAB_WEBEX_TOKEN")
ISE_SERVER = os.getenv("ISE_SERVER")
ISE_API_USER = os.getenv("ISE_API_USER")
ISE_API_PASS = os.getenv("ISE_API_PASS")
DNACS = os.getenv("DNACS", "")
WLCS = os.getenv("WLCS", "")
DNS_DOMAIN = os.getenv("DNS_DOMAIN")
NETBOX_SERVER = os.getenv("NETBOX_SERVER")
NETBOX_API_TOKEN = os.getenv("NETBOX_API_TOKEN")
LIBRENMS_TOKEN = os.getenv("LIBRENMS_TOKEN")
LIBRENMS_BASE = os.getenv("LIBRENMS_BASE")
SNAG_REPO = os.getenv("SNAG_REPO")
GH_TOKEN = os.getenv("GH_TOKEN")
BSSID_CACHE_FILE = os.getenv("BSSID_CACHE_FILE", "bssid_cache.json")
AP_LOCATIONS_FILE = os.getenv("AP_LOCATIONS_FILE", "./cleur-aps.yaml")
TOOL = os.getenv("TOOL", "tool." + DNS_DOMAIN)
WIFI_SNAG_USER = os.getenv("WIFI_SNAG_USER", "CLEUR-bot")

tls_verify = os.getenv("DHCP_BOT_TLS_VERIFY", "True").lower() == "true"

transport = os.getenv("DHCP_BOT_MCP_TRANSPORT", "stdio").lower()
if transport not in ("stdio", "http"):
    logger.error(f"Invalid MCP transport specified: {transport}")
    exit(1)

is_testing = os.getenv("DHCP_BOT_IS_TESTING", "False").lower() == "true"

server_mcp = FastMCP("Cisco Live Europe NOC")
app = None
if transport == "http":
    server_mcp.add_middleware(HttpMiddleware())
    app = server_mcp.http_app()

if is_testing:
    server_mcp.disable(tags={"production"})
else:
    server_mcp.disable(tags={"testing"})

AT_MACADDR = 9

CNR_HEADERS = {"Accept": "application/json"}

DEFAULT_INT_TYPE = "Ethernet"

ALLOWED_TO_DELETE = ("jclarke@cisco.com", "josterfe@cisco.com", "anjesani@cisco.com", "eagcagul@cisco.com", "james@bottswanamedia.info")


def field_from(model: type[BaseModel], name: str) -> FieldInfo:
    """Return the FieldInfo for `name` on `model` so flat tool params can reuse its metadata."""
    return model.model_fields[name]


def _create_netbox_session() -> requests.Session:
    class TimeoutHTTPAdapter(HTTPAdapter):
        def __init__(self, timeout=REST_TIMEOUT, *args, **kwargs):
            self.timeout = timeout
            super().__init__(*args, **kwargs)

        def send(self, request, **kwargs):
            kwargs["timeout"] = kwargs.get("timeout") or self.timeout
            return super().send(request, **kwargs)

    session = requests.Session()
    session.verify = tls_verify
    adapter = TimeoutHTTPAdapter(timeout=REST_TIMEOUT)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    return session


# TYPES

HOSTNAME_REG = r"[a-zA-Z\d.-]{1,64}"
HOST_REG = rf"^{HOSTNAME_REG}$"


def _validate_ip_address(value: str) -> str:
    try:
        ip_address(value)
    except ValueError as exc:
        raise ValueError("Must be a valid IPv4 or IPv6 host address") from exc
    return value


class InputTypeEnum(StrEnum):
    ip_address = "ip"
    hostname = "hostname"
    username = "username"
    mac_address = "mac"


class AlertStateEnum(StrEnum):
    active = "active"
    acknowledged = "acknowledged"
    worse = "worse"
    better = "better"
    changed = "changed"


class NetBoxResourceEnum(StrEnum):
    dcim_devices = "dcim.devices"
    ipam_ip_addresses = "ipam.ip_addresses"
    virtualization_virtual_machines = "virtualization.virtual_machines"


MACAddress = Annotated[
    str,
    Field(
        pattern=re.compile(r"^[a-fA-F\d]{2}(:[a-fA-F\d]{2}){5}$"),
        description="MAC address in Linux format.",
        examples=["00:11:22:33:44:55"],
    ),
]

Hostname = Annotated[
    str,
    Field(
        pattern=re.compile(HOST_REG),
        description="A Linux hostname (not FQDN).",
    ),
]

IPAddress = Annotated[
    str,
    AfterValidator(_validate_ip_address),
    Field(description="A valid IPv4 or IPv6 host address."),
]


class NetBoxQueryInput(BaseModel, extra="forbid"):
    search: str | None = Field(
        None,
        description="What to find in NetBox, in the user's own words.",
        examples=["DNS servers", "core-sw-01", "10.100.253.10"],
    )
    filters: dict[str, str | int | float | bool] | None = Field(
        None,
        description="Optional NetBox filters, applied to all searched record types.",
    )
    limit: int = Field(100, ge=1, le=500, description="Maximum number of results to return (1-500).")


class WebexInfoInput(BaseModel, extra="forbid"):
    mac: MACAddress | None = Field(None, description="MAC address of the Webex device.", examples=["00:11:22:33:44:55"])
    ip: IPAddress | None = Field(None, description="IP address of the Webex device.", examples=["10.100.253.10"])
    device_name: str | None = Field(None, description="Display name of the Webex device.", examples=["Hall 7 Room Kit"])


class ISEInput(BaseModel, extra="forbid"):
    username: str | None = Field(None, description="Username of the client to look up in ISE.", examples=["jdoe"])
    mac: MACAddress | None = Field(None, description="MAC address of the client to look up in ISE.", examples=["00:11:22:33:44:55"])
    ip: IPAddress | None = Field(None, description="IP address of the client to look up in ISE.", examples=["10.100.253.10"])


class DNACInput(BaseModel, extra="forbid"):
    username: str | None = Field(None, description="Username of the client to look up in Catalyst Center.", examples=["jdoe"])
    mac: MACAddress | None = Field(
        None, description="MAC address of the client to look up in Catalyst Center.", examples=["00:11:22:33:44:55"]
    )
    ip: IPAddress | None = Field(None, description="IP address of the client to look up in Catalyst Center.", examples=["10.100.253.10"])


class CPNRReservationInput(BaseModel, extra="forbid"):
    ip: IPAddress | None = Field(None, description="IP address of the reservation to look up in CPNR.", examples=["10.100.253.10"])
    mac: MACAddress | None = Field(None, description="MAC address of the reservation to look up in CPNR.", examples=["00:11:22:33:44:55"])


class CPNRLeaseInput(BaseModel, extra="forbid"):
    ip: IPAddress | None = Field(None, description="IP address of the lease to look up in CPNR.", examples=["10.100.253.10"])
    mac: MACAddress | None = Field(None, description="MAC address of the lease to look up in CPNR.", examples=["00:11:22:33:44:55"])


class DNSInput(BaseModel, extra="forbid"):
    ip: IPAddress | None = Field(None, description="IP address to perform a reverse DNS lookup on.", examples=["10.100.253.10"])
    hostname: Hostname | None = Field(None, description="Hostname to perform a forward DNS lookup on.", examples=["core-sw-01"])


class APLocationInput(BaseModel, extra="forbid"):
    ap_name: str | None = Field(None, description="Name of the access point to look up.", examples=["AP-WORLD-OF-SOLUTIONS-01"])
    ip: IPAddress | None = Field(None, description="IP address of the access point to look up.", examples=["10.100.253.10"])


class ToolInput(BaseModel, extra="forbid"):
    name: str | None = Field(None, description="Device name to look up.", examples=["core-sw-01"])
    asset_tag: str | None = Field(None, description="Asset tag to look up.", examples=["CL-12345"])
    ip: IPAddress | None = Field(None, description="IP address to look up.", examples=["10.100.253.10"])


class GitHubIssueInput(BaseModel, extra="forbid"):
    title: str = Field(..., description="Short summary for the GitHub issue title.", examples=["Poor WiFi in Hall 8"])
    body: str = Field(
        ...,
        description="Detailed description of the issue.",
        examples=["Users in Hall 8 report intermittent disconnects from the CLEUR-NOC SSID since 09:00."],
    )


class NetBoxQueryResponse(BaseModel, extra="forbid"):
    resources: list[NetBoxResourceEnum]
    returned: int
    limit: int
    truncated: bool
    results: list[dict[str, Any]]


class WebexInfoResponse(BaseModel, extra="forbid"):
    name: str = Field(..., description="The name of the Webex device.")
    product: str = Field(..., description="The product type of the Webex device.")
    device_type: str = Field(..., description="The type of the Webex device.")
    mac: MACAddress = Field(..., description="The MAC address of the Webex device.")
    ip: IPAddress = Field(..., description="The IP address of the Webex device.")
    serial_number: str = Field(..., description="The serial number of the Webex device.")
    software: str = Field(..., description="The software version of the Webex device.")
    connection_status: str = Field(..., description="The connection status of the Webex device.")
    connected_interface: str = Field(..., description="The currently active interface of the Webex device.")
    location: str | None = Field(None, description="The location of the Webex device's workspace.")
    room_temperature: str | None = Field(None, description="The temperature of the workspace in degrees C.")
    room_humidity: str | None = Field(None, description="The humidity of the workspace in percentage.")


class ISEResponse(BaseModel, extra="forbid"):
    username: str = Field(..., description="The username of the client.")
    client_mac: MACAddress = Field(..., description="The MAC address of the client.")
    network_access_server: IPAddress | None = Field(None, description="The IP address of the network access server (NAS).")
    client_ipv4: IPAddress | None = Field(None, description="The IPv4 address of the client, if available.")
    client_ipv6: list[IPAddress] | None = Field(None, description="List of IPv6 addresses of the client, if available.")
    authentication_timestamp: str | None = Field(None, description="The timestamp of the client's authentication.")
    associated_access_point: str | None = Field(None, description="The MAC address or name of the associated access point, if available.")
    connected_vlan: str | None = Field(None, description="The VLAN ID the client is connected to, if available.")
    associated_ssid: str | None = Field(None, description="The SSID the client is associated with, if available.")


class DNACResponse(BaseModel, extra="forbid"):
    user: str | None = Field(None, description="The username of the client.")
    mac: MACAddress | None = Field(None, description="The MAC address of the client.")
    type: str | None = Field(None, description="The type of the client device.")
    ostype: str | None = Field(None, description="The operating system type of the client device.")
    health: int | None = Field(None, description="The overall health score of the client device.")
    reason: str | None = Field(None, description="The reason for the health score, if available.")
    onboard: int | None = Field(None, description="The onboarding health score of the client device.")
    connect: int | None = Field(None, description="The connectivity health score of the client device.")
    ssid: str | None = Field(None, description="The SSID the client is connected to, if available.")


class CPNRReservationResponse(BaseModel, extra="forbid"):
    mac: MACAddress = Field(..., description="The MAC address of the reservation.")
    scope: str = Field(..., description="The scope name of the reservation.")


class CPNRLeaseResponse(BaseModel, extra="forbid"):
    ip: IPAddress = Field(..., description="The IP address of the lease.")
    name: str = Field(..., description="The hostname of the client.")
    mac: MACAddress = Field(..., description="The MAC address of the client.")
    scope: str = Field(..., description="The scope name of the lease.")
    state: str = Field(..., description="The state of the lease (e.g., ACTIVE, EXPIRED).")
    relay_info: Dict[str, str] = Field(..., description="DHCP relay information including switch, VLAN, and port.")
    is_reserved: bool = Field(..., description="Indicates if the lease is reserved.")


class DNSResponse(BaseModel, extra="forbid"):
    query: str = Field(..., description="The original query string (IP or hostname).")
    record_type: str = Field(..., description="The type of DNS record (A, AAAA, PTR).")
    results: List[str] = Field(..., description="List of resolved DNS records.")


class AlertResponse(BaseModel, extra="forbid"):
    hostname: str = Field(..., description="The hostname of the device generating the alert.")
    alert_id: int = Field(..., description="The unique identifier of the alert.  Needed to acknowledge the alert.")
    severity: str = Field(..., description="The severity level of the alert (e.g., critical, warning).")
    message: str = Field(..., description="The alert message describing the issue.")
    timestamp: str = Field(..., description="The timestamp when the alert was raised.")
    notes: str | None = Field(None, description="Additional notes associated with the alert.")
    instances: List[Dict[str, Any]] = Field(..., description="List of alert instances with relevant details.")
    state: AlertStateEnum = Field(..., description="The state of the alert.")


class APLocationResponse(BaseModel, extra="forbid"):
    ap_name: str = Field(..., description="The name of the access point.")
    location: str = Field(..., description="The location of the access point.")
    ip: IPAddress = Field(..., description="The IPv4 address of the access point.")


class ToolResponse(BaseModel, extra="forbid"):
    name: str = Field(..., description="The device name.")
    asset_tag: str = Field(..., description="The asset tag for the device.")
    ip: IPAddress = Field(..., description="The IP address of the device.")
    hostname: str = Field(..., description="The device hostname.")
    sku: str = Field(..., description="The device SKU.")
    reachable: bool = Field(..., description="Whether the device is reachable.")
    location: str = Field(..., description="The device location.")
    returned: bool = Field(..., description="Whether the device has been returned.")


class GitHubIssueResponse(BaseModel, extra="forbid"):
    number: int = Field(..., description="The GitHub issue number.")
    url: str = Field(..., description="The HTML URL for the issue.")


class ShowCommandResult(BaseModel, extra="forbid"):
    command: str
    output: str


# UTILITIES


def is_ascii(s: str) -> bool:
    """
    Check if a string contains all ASCII characters.

    Args:
        s (str): String to check

    Returns:
        bool: True if all characters in the string are ASCII; False otherwise
    """
    return all(ord(c) < 128 for c in s)


def normalize_mac(mac: str) -> MACAddress:
    """
    Normalize all MAC addresses to colon-delimited and lower case.

    Args:
        mac (str): MAC address to normalize

    Returns:
        MACAddress: The normalized MAC address
    """
    # Remove all separators and convert to lowercase
    clean_mac = re.sub(r"[:.-]", "", mac).lower()

    # Validate length and allow for some trailing fuzziness.
    if len(clean_mac) < 12:
        raise ValueError(f"Invalid MAC address length: {mac}")

    # Insert colons every 2 characters
    formatted_mac = ":".join(clean_mac[i : i + 2] for i in range(0, 12, 2))
    return MACAddress(formatted_mac)


def parse_relay_info(outd: Dict[str, str]) -> Dict[str, str]:
    """
    Parse DHCP relay information and produce a string for the connected switch and port.

    Args:
        outd (Dict[str, str]): Dict of the encoded relayAgentCircuitId and relayAgentRemoteId keys

    Returns:
        Dict[str, str]: Dict with the port, vlan, and switch values decoded as ASCII strings (if possible)
    """
    # Initialize result with default values
    res = {"vlan": "N/A", "port": "N/A", "switch": "N/A"}

    # Parse relayAgentCircuitId if present
    circuit_id = outd.get("relayAgentCircuitId")
    if circuit_id:
        octets = circuit_id.split(":")
        # Expect at least 6 octets for valid parsing
        if len(octets) > 5:
            # VLAN is encoded in octets 2 and 3 (hex)
            try:
                res["vlan"] = str(int("".join(octets[2:4]), 16))
            except ValueError:
                res["vlan"] = "N/A"
            # Port info is in octets 4 and 5
            try:
                first_part = int(octets[4], 16)
                port_num = int(octets[5], 16)
                # If first_part > 1, it's a Port-channel
                if first_part > 1:
                    res["port"] = f"Port-channel{port_num}"
                else:
                    # Otherwise, it's a standard interface
                    port = f"{first_part}/0" if first_part != 0 else str(first_part)
                    res["port"] = f"{DEFAULT_INT_TYPE}{port}/{port_num}"
            except ValueError:
                res["port"] = "N/A"

    # Parse relayAgentRemoteId if present
    remote_id = outd.get("relayAgentRemoteId")
    if remote_id:
        octets = remote_id.split(":")
        # Convert hex string (from octet 2 onward) to ASCII switch name
        try:
            switch_name = bytes.fromhex("".join(octets[2:])).decode("utf-8", "ignore")
            # Validate ASCII and non-empty
            res["switch"] = switch_name if is_ascii(switch_name) and switch_name else "N/A"
        except (ValueError, IndexError):
            res["switch"] = "N/A"

    return res


async def get_request_from_cat_center(
    curl: str, cheaders: Dict[str, str], params: Dict[str, str], client: str, dnac: str
) -> Tuple[Any, httpx.Response | None]:
    try:
        async with httpx.AsyncClient(verify=tls_verify, timeout=REST_TIMEOUT) as hclient:
            response = await hclient.get(curl, headers=cheaders, params=params)
            response.raise_for_status()
    except Exception as e:
        logger.exception("Failed to find client %s in Catalyst Center %s: %s" % (client, dnac, getattr(e, "message", repr(e))))
        return (None, None)

    return (response.json(), response)


async def get_token_from_cat_center(dnac: str) -> str | None:

    turl = f"https://{dnac}/dna/system/api/v1/auth/token"
    theaders = {"content-type": "application/json"}
    try:
        async with httpx.AsyncClient(verify=tls_verify, timeout=REST_TIMEOUT) as client:
            response = await client.post(turl, headers=theaders, auth=BASIC_AUTH)
            response.raise_for_status()
    except Exception as e:
        logger.exception("Unable to get an auth token from Catalyst Center: %s" % getattr(e, "message", repr(e)))
        return None

    j = response.json()
    if "Token" not in j:
        logger.warning("Catalyst Center %s authentication response did not contain a token", dnac)
        return None

    return j["Token"]


def process_cat_center_user(j: Dict[str, str], dnac: str) -> Dict[str, str] | None:
    if len(j) == 0 or "userDetails" not in j[0]:
        logger.warning("Catalyst Center %s returned an unexpected client response", dnac)
        return None

    if len(j[0]["userDetails"].keys()) == 0:
        return None

    return j[0]["userDetails"]


def process_cat_center_mac(j: Dict[str, str], dnac: str) -> Dict[str, str] | None:
    if "detail" not in j:
        logger.warning("Catalyst Center %s returned an unexpected MAC response", dnac)
        return None

    if "errorCode" in j["detail"] or len(j["detail"].keys()) == 0:
        return None

    return j["detail"]


def build_dna_obj(dna_obj: Dict[str, str], detail: Dict[str, str]) -> Dict[str, str]:
    if "hostType" in detail:
        dna_obj["type"] = detail["hostType"]

    if "userId" in detail:
        dna_obj["user"] = detail["userId"]

    if "hostMac" in detail:
        dna_obj["mac"] = detail["hostMac"]

    if "hostOs" in detail and detail["hostOs"]:
        dna_obj["ostype"] = detail["hostOs"]
    elif "subType" in detail:
        dna_obj["ostype"] = detail["subType"]

    if "healthScore" in detail:
        for hscore in detail["healthScore"]:
            if hscore["healthType"] == "OVERALL":
                dna_obj["health"] = hscore["score"]
                if hscore["reason"] != "":
                    dna_obj["reason"] = hscore["reason"]
            elif hscore["healthType"] == "ONBOARDED":
                dna_obj["onboard"] = hscore["score"]
            elif hscore["healthType"] == "CONNECTED":
                dna_obj["connect"] = hscore["score"]

    if "ssid" in detail:
        dna_obj["ssid"] = detail["ssid"]

    if "location" in detail:
        dna_obj["location"] = detail["location"]

    if "clientConnection" in detail:
        dna_obj["ap"] = detail["clientConnection"]

    if "frequency" in detail:
        if detail["frequency"]:
            dna_obj["band"] = detail["frequency"] + " GHz"

    return dna_obj


async def check_for_reservation(input: CPNRReservationInput | dict) -> CPNRReservationResponse | None:
    """
    Check for a DHCP lease by IP or MAC address within CPNR.  Only one of IP address or MAC address is required.

    Args:
      CPNRReservationInput | dict: Input data, either a validated CPNRReservationInput (ip or mac)
            or a dict (for certain LLM compatibility).

    Returns:
      CPNRReservationResponse | None: A dict containing the MAC address and lease scope if a lease is found or None if the lease is not found or an error occurs

    Raises:
      ValueError: If both ip and mac were not specified
    """

    if isinstance(input, dict):
        input = CPNRReservationInput(**input)

    if not input.ip and not input.mac:
        raise ValueError("At least one of ip or mac must be specified")

    url: str
    params: Dict[str, str]
    mac_addr: str | None = None

    if input.ip:
        url = f"{DHCP_BASE}/Reservation/{input.ip}"
        params = {}
    else:
        mac_addr = str(normalize_mac(input.mac))
        url = f"{DHCP_BASE}/Reservation"
        params = {"lookupKey": mac_addr}

    try:
        async with httpx.AsyncClient(verify=False, timeout=REST_TIMEOUT) as client:
            response = await client.get(url, auth=BASIC_AUTH, params=params, headers=CNR_HEADERS)
            response.raise_for_status()
    except httpx.HTTPStatusError as he:
        if he.response.status_code == 404:
            return None
        logger.exception("CPNR reservation lookup failed for %s", input.ip or input.mac)
        raise ToolError(f"CPNR reservation lookup failed with HTTP {he.response.status_code}") from he
    except httpx.HTTPError as he:
        logger.exception("Unable to reach CPNR while looking up reservation for %s", input.ip or input.mac)
        raise ToolError("Unable to reach CPNR while looking up the reservation.") from he

    rsvp = response.json()
    # Extract MAC address from lookupKey (last 6 octets)
    mac_value = ":".join(rsvp["lookupKey"].split(":")[-6:])
    scope_value = rsvp["scope"]

    return CPNRReservationResponse(mac=mac_value, scope=scope_value)


async def _get_dhcp_lease_info_from_cpnr(input: CPNRLeaseInput | dict) -> list[CPNRLeaseResponse] | None:
    """
    Get a list of DHCP leases with hostname of the client, MAC address of the client, scope for the lease, state of the lease,
    DHCP relay information (switch, VLAN, and port), and whether the lease is reserved for a given MAC address
    or IP address from CPNR.

    Args:
        input (CPNRLeaseInput | dict): Input data, either a validated CPNRLeaseInput (ip or mac)
            or a dict (for certain LLM compatibility).
    """

    if isinstance(input, dict):
        input = CPNRLeaseInput(**input)

    if not input.mac and not input.ip:
        raise ValueError("At least one of mac or ip must be specified")

    url: str
    params: Dict[str, str]
    mac_addr: str | None = None

    if input.mac:
        mac_addr = str(normalize_mac(input.mac))
        url = f"{DHCP_BASE}/Lease"
        params = {"clientMacAddr": mac_addr}
        client_id = mac_addr
    else:
        url = f"{DHCP_BASE}/Lease/{input.ip}"
        params = {}
        client_id = str(input.ip)

    try:
        async with httpx.AsyncClient(verify=False, timeout=REST_TIMEOUT) as client:
            response = await client.get(url, auth=BASIC_AUTH, headers=CNR_HEADERS, params=params)
            response.raise_for_status()
    except httpx.HTTPStatusError as he:
        if he.response.status_code == 404:
            return None
        logger.exception("CPNR lease lookup failed for %s", client_id)
        raise ToolError(f"CPNR lease lookup failed with HTTP {he.response.status_code}") from he
    except httpx.HTTPError as he:
        logger.exception("Unable to reach CPNR while looking up lease for %s", client_id)
        raise ToolError("Unable to reach CPNR while looking up the lease.") from he

    data = response.json()
    leases_data = data if input.mac else [data]
    date_format = "%a %b %d %H:%M:%S %Y"
    current_date = datetime.now()
    six_months_ago = current_date - timedelta(days=180)

    leases: List[CPNRLeaseResponse] = []
    for lease in leases_data:
        if "address" not in lease or "clientMacAddr" not in lease:
            continue

        client_last_transaction = lease["clientLastTransactionTime"]
        # Ignore lease data if the last transaction time is more than six months ago to avoid stale data.
        if client_last_transaction:
            last_transaction = datetime.strptime(client_last_transaction, date_format)
            if last_transaction < six_months_ago:
                continue

        state = lease["state"]
        if state.lower() == "leased":
            relay_info = parse_relay_info(lease)
        else:
            relay_info = {}
        ip_addr = lease["address"]
        name = lease.get("clientHostName") or lease.get("clientDnsName") or "UNKNOWN"
        # Extract MAC address (after last comma)
        mac_field = lease["clientMacAddr"]
        mac_value = mac_field[mac_field.rfind(",") + 1 :]
        scope = lease["scopeName"]
        is_reserved = False

        rsvp = await check_for_reservation({"ip": ip_addr})
        if rsvp and rsvp.mac == mac_value:
            is_reserved = True

        leases.append(
            CPNRLeaseResponse(
                ip=ip_addr,
                name=name,
                mac=mac_value,
                scope=scope,
                state=state,
                relay_info=relay_info,
                is_reserved=is_reserved,
            )
        )

    return leases if leases else None


def _load_bssid_cache() -> dict[str, str]:
    """Load cached BSSIDs from file.

    Returns:
        Dictionary mapping BSSIDs to AP names
    """
    cache_file = Path(BSSID_CACHE_FILE)
    if not cache_file.exists():
        logger.info(f"Cache file {cache_file} does not exist, starting fresh")
        return {}

    try:
        with cache_file.open("r") as fd:
            bssids = json.load(fd)
            logger.info(f"Loaded cache with {len(bssids)} devices")
            return bssids
    except Exception:
        logger.exception("Failed to load cache file %s", cache_file)
        return {}


def _allowed_alert_key(key: str, val: str | None) -> bool:
    """Check if the alert key is allowed to be processed.

    Args:
        key: The alert key to check
    """
    ikey = key.lower()
    if (
        val
        and (
            "current" in ikey
            or "prev" in ikey
            or "limit" in ikey
            or "perc" in ikey
            or "alias" in ikey
            or "rate" in ikey
            or "speed" in ikey
            or "descr" in ikey
            or "sensor_class" in ikey
            or "msg" in ikey
        )
        and ikey.count("_") <= 1
        and key != "sysDescr"
    ):
        return True
    return False


async def get_librenms_alerts(device_name: Hostname | None = None) -> List[AlertResponse]:
    """
    Get all LibreNMS alerts.  If a device is specified, only return alerts for that device.
    """
    alerts: List[AlertResponse] = []

    url = f"{LIBRENMS_BASE}/api/v0/alerts"
    params = {"state": "1,2,3,4,5"}  # state=1 active, 2=acknowledged, 3=worse, 4=better, 5=changed
    headers = {"X-Auth-Token": LIBRENMS_TOKEN}

    try:
        async with httpx.AsyncClient(verify=tls_verify, timeout=REST_TIMEOUT) as client:
            response = await client.get(url, headers=headers, params=params)
            response.raise_for_status()
            data = response.json()

            alertlogs = {}

            for alert in data.get("alerts", []):
                hostname = alert.get("hostname")
                if device_name:
                    if hostname not in (device_name, f"{device_name}.{DNS_DOMAIN}"):
                        continue

                    if hostname not in alertlogs:
                        response = await client.get(
                            f"{LIBRENMS_BASE}/api/v0/logs/alertlog/{hostname}", params={"sortorder": "DESC"}, headers=headers
                        )
                        if response.status_code != 200:
                            alertlogs[hostname] = []
                        else:
                            log_data = response.json()
                            alertlogs[hostname] = log_data.get("logs", [])
                    rule_id = alert.get("rule_id")
                    device_id = alert.get("device_id")
                    instances = []
                    for log_entry in alertlogs.get(hostname, []):
                        if log_entry.get("rule_id") == rule_id and log_entry.get("device_id") == device_id and log_entry.get("state") == 1:
                            details = log_entry.get("details", {})
                            for instance in details.get("rule", []):
                                filtered_instance = {k: v for k, v in instance.items() if _allowed_alert_key(k, v)}
                                instances.append(filtered_instance)
                            break
                else:
                    instances = []

                alerts.append(
                    AlertResponse(
                        hostname=hostname,
                        alert_id=alert.get("id"),
                        severity=alert.get("severity"),
                        message=alert.get("name"),
                        timestamp=alert.get("timestamp"),
                        notes=alert.get("note"),
                        instances=instances,
                        state="active" if alert.get("state") in (1, 3, 4, 5) else "acknowledged",
                    )
                )

    except httpx.HTTPStatusError as he:
        if device_name:
            logger.exception("HTTP error getting alerts for device %s from LibreNMS", device_name)
        else:
            logger.exception("HTTP error getting alerts from LibreNMS")
        raise ToolError(f"LibreNMS request failed with HTTP {he.response.status_code}.") from he
    except Exception as e:
        if device_name:
            logger.exception("Unable to get alerts for device %s from LibreNMS", device_name)
        else:
            logger.exception("Unable to get alerts from LibreNMS")
        raise ToolError("LibreNMS request failed.") from e

    return alerts


# TOOLS


@server_mcp.tool(
    annotations={
        "title": "Run Cisco Show Commands",
        "readOnlyHint": True,
        "openWorldHint": True,
    },
    tags={"admin", "production"},
)
async def run_show_commands(
    host: Annotated[str, Field(min_length=1, description="Device hostname or IP address")],
    commands: Annotated[list[str], Field(min_length=1, description="Single-line commands starting with lowercase 'show '")],
) -> list[ShowCommandResult]:
    """
    Gather live troubleshooting data from Cisco IOS XE or NX-OS devices using show commands over SSH.

    Use this tool when troubleshooting requires current device state. Choose the relevant show commands even if the user does not supply one.
    The tool detects the platform automatically and returns each command's output in input order.
    Only single-line commands starting with lowercase 'show ' can run. Pipes and redirects are not allowed.

    Required: host (device hostname or IP address), commands (non-empty list of show commands)

    Examples:
    - "What software version is core-sw-01 running?": host=core-sw-01, commands=["show version"]
    - "Check the interface status and routing table on 10.1.2.3": host=10.1.2.3, commands=["show interfaces", "show ip route"]
    """

    for index, command in enumerate(commands, start=1):
        if not re.fullmatch(r"show [A-Za-z0-9][A-Za-z0-9 ._:/,-]*", command):
            raise ToolError(f"Command {index} must start with 'show ' and contain only simple CLI arguments (no pipes or redirects).")

    username = os.getenv("CLI_USER")
    password = os.getenv("CLI_PASSWORD")
    if not username or not password:
        raise ToolError("Set CLI_USER and CLI_PASSWORD on the MCP server to enable SSH.")

    def query_sync() -> list[ShowCommandResult]:
        results = []
        try:
            with ConnectHandler(
                host=host,
                device_type="terminal_server",
                username=username,
                password=password,
                ssh_strict=False,
                system_host_keys=True,
                conn_timeout=10,
                banner_timeout=10,
                auth_timeout=10,
            ) as connection:
                # Filter the probe to avoid paging before the platform driver is initialized.
                version = connection.send_command("show version | include ^Cisco", read_timeout=30)
                if not isinstance(version, str):
                    raise ToolError("Expected plain text from the SSH version probe.")
                if re.search(r"^Cisco IOS[ -]XE Software\b", version, re.MULTILINE):
                    redispatch(connection, device_type="cisco_xe")
                elif re.search(r"^Cisco (?:Nexus Operating System|NX-OS Software)\b", version, re.MULTILINE):
                    redispatch(connection, device_type="cisco_nxos")
                else:
                    raise ToolError("Could not identify the device as Cisco IOS XE or NX-OS from show version.")

                for command in commands:
                    output = connection.send_command(command, read_timeout=30)
                    if not isinstance(output, str):
                        raise ToolError("Expected plain text from the SSH command.")
                    results.append(ShowCommandResult(command=command, output=output))
        except (NetmikoBaseException, SSHException, OSError) as exc:
            logger.warning("Show command SSH session failed for %r (%s)", host, type(exc).__name__)
            raise ToolError(f"SSH show commands failed ({type(exc).__name__}).") from exc
        return results

    return await asyncio.to_thread(query_sync)


@server_mcp.tool(
    annotations={
        "title": "Query NetBox",
        "readOnlyHint": True,
        "openWorldHint": True,
    }
)
async def query_netbox(
    search: Annotated[str | None, field_from(NetBoxQueryInput, "search")] = None,
    filters: Annotated[dict[str, str | int | float | bool] | None, field_from(NetBoxQueryInput, "filters")] = None,
    limit: Annotated[int, field_from(NetBoxQueryInput, "limit")] = 100,
) -> NetBoxQueryResponse:
    """
    Find matching devices, IP addresses, and virtual machines in NetBox.
    Results include tags and custom fields.

    Example prompts:
    - "Show me DNS servers"
    - "What is using IP address 10.1.1.1?"
    - "Find devices tagged for the wireless network"
    """

    if limit < 1 or limit > 500:
        raise ToolError("limit must be between 1 and 500")

    query_filters = dict(filters or {})
    filter_search = query_filters.pop("q", None)
    if search is not None:
        search = search.strip()
    if filter_search is not None:
        if not isinstance(filter_search, str) or not filter_search.strip():
            raise ToolError("The q filter must be a non-empty string")
        filter_search = filter_search.strip()
        if search and search != filter_search:
            raise ToolError("Provide one search value, either in search or filters.")
        search = search or filter_search
    if "limit" in query_filters:
        raise ToolError("Use the limit parameter instead of a limit filter")
    if search is not None:
        if not search:
            raise ToolError("search must not be empty")
        query_filters["q"] = search

    if not search and not query_filters:
        raise ToolError("Provide a search term or at least one NetBox filter")

    if not NETBOX_SERVER or not NETBOX_API_TOKEN:
        raise ToolError("NetBox server and API token must be configured")

    def query_sync() -> NetBoxQueryResponse:
        session = _create_netbox_session()
        try:
            pnb = pynetbox.api(NETBOX_SERVER, NETBOX_API_TOKEN)
            pnb.http_session = session
            records_by_resource: dict[NetBoxResourceEnum, list[dict[str, Any]]] = {}
            for resource in NetBoxResourceEnum:
                app_name, endpoint_name = resource.value.split(".", maxsplit=1)
                endpoint = getattr(getattr(pnb, app_name), endpoint_name)
                resource_records = []
                for record in endpoint.filter(limit=limit + 1, **query_filters):
                    serialized = record.serialize()
                    serialized.setdefault("tags", [])
                    serialized.setdefault("custom_fields", {})
                    resource_records.append({"resource": resource.value, "record": serialized})
                    if len(resource_records) > limit:
                        break
                records_by_resource[resource] = resource_records

            records = []
            for index in range(limit + 1):
                for resource in NetBoxResourceEnum:
                    resource_records = records_by_resource[resource]
                    if index < len(resource_records):
                        records.append(resource_records[index])
                        if len(records) > limit:
                            break
                if len(records) > limit:
                    break

            truncated = len(records) > limit or any(len(items) > limit for items in records_by_resource.values())
            return NetBoxQueryResponse(
                resources=list(NetBoxResourceEnum),
                returned=min(len(records), limit),
                limit=limit,
                truncated=truncated,
                results=records[:limit],
            )
        except Exception as e:
            logger.exception("Error querying NetBox resources")
            raise ToolError("NetBox query failed.") from e
        finally:
            session.close()

    return await asyncio.to_thread(query_sync)


@server_mcp.tool(
    annotations={
        "title": "Get VLAN Name from IP Address",
        "readOnlyHint": True,
        "openWorldHint": True,
    },
    tags={"production"},
)
async def get_vlan_name_from_ip(ip: IPAddress) -> str:
    """
    Resolve the VLAN name for an IP address using NetBox prefixes.

    Use when a user wants to know which VLAN an IP belongs to. Finds the most specific prefix in NetBox containing the IP and returns the VLAN name attached to that prefix.

    Required: ip (IPv4 or IPv6)

    Examples:
    - "What VLAN is 10.100.253.10 on?"
    - "Which VLAN does the IP 10.100.100.5 belong to?"
    - "Get the VLAN name for 2001:db8::1"
    """

    def query_sync() -> str:
        session = _create_netbox_session()
        try:
            pnb = pynetbox.api(NETBOX_SERVER, NETBOX_API_TOKEN)
            pnb.http_session = session
            prefixes = list(pnb.ipam.prefixes.filter(contains=str(ip)))

            if not prefixes:
                raise ValueError(f"No prefixes found in NetBox containing IP address {ip}")

            prefixes.sort(key=lambda pref: int(str(pref.prefix).split("/")[-1]), reverse=True)
            for pref in prefixes:
                if pref.vlan:
                    return pref.vlan.name

            return "N/A"
        finally:
            session.close()

    try:
        return await asyncio.to_thread(query_sync)
    except Exception as e:
        logger.exception("Error getting VLAN name from NetBox for IP %s", ip)
        raise ToolError("NetBox VLAN lookup failed.") from e


@server_mcp.tool(
    annotations={
        "title": "Get Webex Device Info",
        "readOnlyHint": True,
        "openWorldHint": True,
    },
    tags={"production"},
)
async def get_webex_device_info(
    mac: Annotated[MACAddress | None, field_from(WebexInfoInput, "mac")] = None,
    ip: Annotated[IPAddress | None, field_from(WebexInfoInput, "ip")] = None,
    device_name: Annotated[str | None, field_from(WebexInfoInput, "device_name")] = None,
) -> WebexInfoResponse:
    """
    Fetch details for a Webex device by MAC address, IP address, or display name.

    Use when a user asks about a Webex or video-conferencing endpoint. Provide exactly one of mac, ip, or device_name. Chain with convert_celsius_to_fahrenheit to convert room temperature readings.

    Optional: mac (colon-delimited), ip (IPv4 or IPv6), device_name (display name or SEP-prefixed MAC)

    Examples:
    - "What is the status of the Hall 7 Room Kit?"
    - "Is the device at 10.100.253.10 online?"
    - "Show me the Webex info for 00:11:22:33:44:55"
    """

    # Validate and parse input
    provided = [(k, v) for k, v in [("mac", mac), ("ip", ip), ("device_name", device_name)] if v]
    if not provided:
        raise ToolError("At least one of mac, ip, or device_name must be specified")
    if len(provided) > 1:
        raise ToolError("Only one of mac, ip, or device_name may be specified")

    key, val = provided[0]
    if key == "mac":
        key = "mac"
        val = str(normalize_mac(val))
    elif key == "ip":
        key = "ip"
        val = str(val)
    elif key == "device_name":
        if val.lower().startswith("sep"):
            key = "mac"
            val = str(normalize_mac(val.lower().replace("sep", "")))
        else:
            key = "displayName"
            val = val

    async with Sparker(token=COLLAB_WEBEX_TOKEN, logit=True) as dev_spark:
        devices = await dev_spark.get_webex_devices_async()
        if not devices:
            raise ToolError("No devices found")

        for device in devices:
            if device[key].lower() == val.lower():
                workspace = await dev_spark.get_workspace_async(device["workspaceId"])
                location = workspace["displayName"] if workspace else None

                room_temperature = None
                room_humidity = None
                for metric, units in {"temperature": "degrees C", "humidity": "%"}.items():
                    details = await dev_spark.get_workspace_metric_async(device["workspaceId"], metric)
                    if details and len(details) > 0 and "mean" in details[0]:
                        value = f"{int(details[0]['mean'])} {units}"
                        if metric == "temperature":
                            room_temperature = value
                        elif metric == "humidity":
                            room_humidity = value

                return WebexInfoResponse(
                    name=device["displayName"],
                    product=device["product"],
                    device_type=device["type"],
                    mac=device["mac"],
                    ip=device["ip"],
                    serial_number=device["serial"],
                    software=device["software"],
                    connection_status=device["connectionStatus"],
                    connected_interface=device["activeInterface"],
                    location=location,
                    room_temperature=room_temperature,
                    room_humidity=room_humidity,
                )

        raise ToolError(f"No device found matching {key} {val}")


@server_mcp.tool(
    annotations={
        "title": "Get Webex Device Info",
        "readOnlyHint": True,
        "openWorldHint": False,
    },
    tags={"testing"},
)
async def test_get_webex_device_info(
    mac: Annotated[MACAddress | None, field_from(WebexInfoInput, "mac")] = None,
    ip: Annotated[IPAddress | None, field_from(WebexInfoInput, "ip")] = None,
    device_name: Annotated[str | None, field_from(WebexInfoInput, "device_name")] = None,
) -> WebexInfoResponse:
    """
    Fetch details for a Webex device by MAC address, IP address, or display name.

    Use when a user asks about a Webex or video-conferencing endpoint. Provide exactly one of mac, ip, or device_name. Chain with convert_celsius_to_fahrenheit to convert room temperature readings.

    Optional: mac (colon-delimited), ip (IPv4 or IPv6), device_name (display name or SEP-prefixed MAC)

    Examples:
    - "What is the status of the Hall 7 Room Kit?"
    - "Is the device at 10.100.253.10 online?"
    - "Show me the Webex info for 00:11:22:33:44:55"
    """

    # Validate input
    if not (mac or ip or device_name):
        raise ToolError("At least one of mac, ip, or device_name must be specified")
    if sum([mac is not None, ip is not None, device_name is not None]) > 1:
        raise ToolError("Only one of mac, ip, or device_name may be specified")

    # Return sample, but valid data for testing purposes
    sample_response = WebexInfoResponse(
        name=device_name or "Test Webex Device",
        product="Webex Room Kit",
        device_type="Room Device",
        mac=mac or "00:11:22:33:44:55",
        ip=ip or "192.0.2.10",
        serial_number="ABC123XYZ",
        software="RoomOS 10.20.1",
        connection_status="Connected",
        connected_interface="Ethernet",
        location="Test Room",
        room_temperature="22 degrees C",
        room_humidity="45 %",
    )
    return sample_response


@server_mcp.tool(
    annotations={
        "title": "Convert Celsius to Fahrenheit",
        "readOnlyHint": True,
        "openWorldHint": False,
    }
)
async def convert_celsius_to_fahrenheit(degrees_celsius: int) -> float:
    """
    Convert a Celsius temperature to Fahrenheit (°C × 1.8 + 32).

    Use when temperature data is reported in Celsius and the user wants Fahrenheit. Commonly chained after get_webex_device_info to convert the room_temperature field.

    Required: degrees_celsius (integer °C, must be ≥ -273)

    Examples:
    - "Convert 22 Celsius to Fahrenheit"
    - "What is the room temperature of the Hall 7 Room Kit in Fahrenheit?"
    - "How hot is 30°C in Fahrenheit?"
    """

    if degrees_celsius < -273:
        raise ToolError("degrees_celsius must be greater than or equal to -273")

    return float((degrees_celsius * 1.8) + 32.0)


@server_mcp.tool(
    annotations={
        "title": "Generate Random Password",
        "readOnlyHint": True,
        "openWorldHint": False,
    }
)
async def generate_password(
    words: Annotated[int, Field(description="Number of words in the password", ge=3, le=6)] = 3, add_symbol: bool = False
) -> Annotated[str, Field(description="The generated password.")]:
    """
    Generate a memorable passphrase made of words, with optional symbol injection.

    Use when a user asks for a new password or passphrase. The result is a hyphen-separated word list; pass add_symbol=True to insert a punctuation character.

    Optional: words (3-6, default 3), add_symbol (default False)

    Examples:
    - "Generate a password"
    - "Give me a 5-word passphrase"
    - "Create a password with a symbol"
    """

    try:
        num_words = int(words)
    except ValueError as exc:
        raise ToolError("num_words is not an integer") from exc

    cmd = ["hankify-pw", "--num-words", str(num_words)]
    if add_symbol:
        cmd.append("--add-symbol")

    try:
        process = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
    except OSError as exc:
        logger.exception("Unable to start password generator")
        raise ToolError("Password generator could not be started.") from exc

    try:
        stdout, _ = await asyncio.wait_for(process.communicate(), timeout=REST_TIMEOUT)
    except TimeoutError as exc:
        try:
            process.kill()
        except ProcessLookupError:
            pass
        await process.wait()
        raise ToolError("Password generator timed out") from exc
    except asyncio.CancelledError:
        if process.returncode is None:
            try:
                process.kill()
            except ProcessLookupError:
                pass
        await process.wait()
        raise

    if process.returncode == 0:
        return stdout.decode(errors="replace")

    logger.error("Password generator exited with code %s", process.returncode)
    raise ToolError("Password generation failed.")


@server_mcp.tool(
    annotations={
        "title": "Get AP name from BSSID",
        "readOnlyHint": True,
        "openWorldHint": False,
    },
    tags={"production"},
)
async def get_ap_name_from_bssid(bssid: str) -> str:
    """
    Resolve an access-point name from a BSSID (wireless radio MAC address).

    Use ONLY when you already have a BSSID — the MAC-formatted radio identifier (e.g. aa:bb:cc:dd:ee:ff) reported as the "associated access point" by ISE or Catalyst Center — and need the human-readable AP name. Typically chained after get_user_details_from_ise or get_client_details_from_cat_center.

    Required: bssid (colon-delimited MAC of the AP radio)

    Examples:
    - "What AP is BSSID aa:bb:cc:dd:ee:ff?"
    - "Resolve the AP name for the BSSID jdoe is associated with"
    - "Which AP corresponds to 00:11:22:33:44:55?"
    """

    bssids = _load_bssid_cache()
    bssid_str = str(normalize_mac(bssid)).lower()
    if bssid_str in bssids:
        return bssids[bssid_str]
    raise ToolError(f"No AP name found for BSSID {bssid_str}")


@server_mcp.tool(
    annotations={
        "title": "Get AP info (name, location, IP)",
        "readOnlyHint": True,
        "openWorldHint": False,
    },
    tags={"production"},
)
async def get_ap_info(
    ap_name: Annotated[str | None, field_from(APLocationInput, "ap_name")] = None,
    ip: Annotated[IPAddress | None, field_from(APLocationInput, "ip")] = None,
) -> APLocationResponse:
    """
    Look up access-point details (name, location, and management IP) by name or IP.

    Use when a user asks where an AP is located, or when an IP could not be identified by NetBox/CPNR/Catalyst Center — this tool will tell you whether the IP belongs to an AP. Provide exactly one of ap_name or ip.

    Optional: ap_name (display name of the AP), ip (IPv4 management address)

    Examples:
    - "Where is AP-Hall7-01 located?"
    - "Is 10.100.50.20 an access point?"
    - "Show me details for AP CLEUR-WLC-AP-42"
    """

    if not ap_name and not ip:
        raise ToolError("Either ap_name or ip must be provided")

    locations_file = Path(AP_LOCATIONS_FILE)
    if not locations_file.exists():
        raise ToolError("AP locations file does not exist")

    try:
        with locations_file.open("r") as fd:
            data = yaml.safe_load(fd)
            if not isinstance(data, dict) or not isinstance(data.get("targets"), dict):
                logger.warning(f"Invalid AP locations file format in {locations_file}")
                raise ToolError("Invalid AP locations file format")

            wireless_targets = data.get("targets", {}).get("wireless", [])
            if not isinstance(wireless_targets, list):
                logger.warning(f"Invalid wireless targets in AP locations file {locations_file}")
                raise ToolError("Invalid AP locations file format")

            for ap in wireless_targets:
                if not isinstance(ap, dict):
                    logger.warning(f"Invalid AP entry in locations file {locations_file}")
                    raise ToolError("Invalid AP locations file format")

                # Match by name if provided
                if ap_name and ap.get("name") == ap_name:
                    return APLocationResponse(
                        ap_name=ap.get("name"),
                        location=ap.get("location", "Unknown"),
                        ip=ap.get("ipv4"),
                    )
                # Match by IP if provided
                if ip and ap.get("ipv4") == ip:
                    return APLocationResponse(
                        ap_name=ap.get("name"),
                        location=ap.get("location", "Unknown"),
                        ip=ap.get("ipv4"),
                    )

            search_term = f"name={ap_name}" if ap_name else f"ip={ip}"
            raise ToolError(f"AP with {search_term} not found in locations file")
    except ToolError:
        raise
    except yaml.YAMLError as exc:
        logger.exception("Failed to parse YAML file %s", locations_file)
        raise ToolError("Failed to parse AP locations file") from exc
    except OSError as e:
        logger.exception("Failed to load AP locations file %s", locations_file)
        raise ToolError("Failed to load AP locations file") from e


@server_mcp.tool(
    annotations={
        "title": "Get Client Details from ISE",
        "readOnlyHint": True,
        "openWorldHint": True,
    },
    tags={"production"},
)
async def get_user_details_from_ise(
    username: Annotated[str | None, field_from(ISEInput, "username")] = None,
    mac: Annotated[MACAddress | None, field_from(ISEInput, "mac")] = None,
    ip: Annotated[IPAddress | None, field_from(ISEInput, "ip")] = None,
) -> ISEResponse:
    """
    Query Cisco ISE for the active authentication session of a client by username, MAC address, or IP.

    Returns NAS IP, client IPs, associated AP, VLAN, SSID, and auth timestamp. Provide exactly one of username, mac, or ip. Chain get_ap_name_from_bssid on the associated_access_point field to resolve the AP name.

    Optional: username (network login name), mac (colon-delimited), ip (IPv4 or IPv6)

    Examples:
    - "Is jdoe currently on the network?"
    - "What SSID is the device with MAC 00:11:22:33:44:55 using?"
    - "Find the ISE session for 10.100.253.10"
    """

    if not username and not mac and not ip:
        raise ToolError("One of username, mac, or ip is required")
    if sum([username is not None, mac is not None, ip is not None]) > 1:
        raise ToolError("Only one of username, mac, or ip may be specified")

    if mac:
        mac_str = str(normalize_mac(mac)).upper()
        url = f"https://{ISE_SERVER}/admin/API/mnt/Session/MACAddress/{mac_str}"
    elif ip:
        url = f"https://{ISE_SERVER}/admin/API/mnt/Session/EndPointIPAddress/{ip}"
    else:
        url = f"https://{ISE_SERVER}/admin/API/mnt/Session/UserName/{username}"

    try:
        async with httpx.AsyncClient(verify=tls_verify, timeout=REST_TIMEOUT) as client:
            response = await client.get(
                url,
                auth=(ISE_API_USER, ISE_API_PASS),
                headers={"Accept": "application/xml"},
            )
            response.raise_for_status()
    except httpx.HTTPStatusError as e:
        logger.exception("HTTP error getting client details from ISE")
        raise ToolError(f"ISE lookup failed with HTTP {e.response.status_code}.") from e
    except Exception as e:
        logger.exception("Unable to get client details from ISE")
        raise ToolError("ISE lookup failed.") from e

    session_details = xmltodict.parse(response.text)["sessionParameters"]

    # Required fields
    network_access_server = session_details.get("nas_ip_address")
    calling_station_id = session_details.get("calling_station_id")
    if calling_station_id:
        client_mac = str(normalize_mac(calling_station_id))
    else:
        client_mac = ""

    # Optional fields
    client_ipv4 = session_details.get("framed_ip_address")
    auth_username = username if username else session_details.get("user_name", "")

    # IPv6 addresses
    client_ipv6 = None
    framed_ipv6 = session_details.get("framed_ipv6_address")
    if framed_ipv6 and "ipv6_address" in framed_ipv6:
        ipv6_list = framed_ipv6["ipv6_address"]
        if isinstance(ipv6_list, str):
            client_ipv6 = [ipv6_list]
        elif isinstance(ipv6_list, list):
            client_ipv6 = [addr for addr in ipv6_list if addr]
        else:
            client_ipv6 = []
    else:
        client_ipv6 = None

    authentication_timestamp = session_details.get("auth_acs_timestamp")

    # Optional attributes from other_attr_string
    associated_access_point = None
    associated_ssid = None
    connected_vlan = None
    other_attr_string = session_details.get("other_attr_string", "")
    if other_attr_string:
        ap_match = re.search(r"Called-Station-ID=([a-fA-F0-9:-]+)", other_attr_string)
        ssid_match = re.search(r"cisco-wlan-ssid=([^,]+)", other_attr_string)
        vlan_match = re.search(r"vlan-id=([^,]+)", other_attr_string)

        if ap_match:
            associated_access_point = str(normalize_mac(ap_match.group(1)))
        if ssid_match:
            associated_ssid = ssid_match.group(1)
        if vlan_match:
            connected_vlan = vlan_match.group(1)

    return ISEResponse(
        username=auth_username,
        client_mac=client_mac,
        network_access_server=network_access_server,
        client_ipv4=client_ipv4,
        client_ipv6=client_ipv6,
        authentication_timestamp=authentication_timestamp,
        associated_access_point=associated_access_point,
        connected_vlan=connected_vlan,
        associated_ssid=associated_ssid,
    )


@server_mcp.tool(
    annotations={
        "title": "Get Client Details from ISE",
        "readOnlyHint": True,
        "openWorldHint": False,
    },
    tags={"testing"},
)
async def test_get_user_details_from_ise(
    username: Annotated[str | None, field_from(ISEInput, "username")] = None,
    mac: Annotated[MACAddress | None, field_from(ISEInput, "mac")] = None,
    ip: Annotated[IPAddress | None, field_from(ISEInput, "ip")] = None,
) -> ISEResponse:
    """
    Query Cisco ISE for the active authentication session of a client by username, MAC address, or IP.

    Returns NAS IP, client IPs, associated AP, VLAN, SSID, and auth timestamp. Provide exactly one of username, mac, or ip. Chain get_ap_name_from_bssid on the associated_access_point field to resolve the AP name.

    Optional: username (network login name), mac (colon-delimited), ip (IPv4 or IPv6)

    Examples:
    - "Is jdoe currently on the network?"
    - "What SSID is the device with MAC 00:11:22:33:44:55 using?"
    - "Find the ISE session for 10.100.253.10"
    """

    if not username and not mac and not ip:
        raise ToolError("One of username, mac, or ip is required")
    if sum([username is not None, mac is not None, ip is not None]) > 1:
        raise ToolError("Only one of username, mac, or ip may be specified")

    # Return sample, but valid data for testing purposes
    sample_response = ISEResponse(
        username=username or "testuser",
        client_mac=mac or "00:11:22:33:44:55",
        network_access_server=ip or "192.0.2.1",
        client_ipv4=ip or "192.0.2.10",
        client_ipv6=["2001:db8::1"],
        authentication_timestamp="2025-01-01T12:00:00Z",
        associated_access_point="aa:bb:cc:dd:ee:ff",
        connected_vlan="100",
        associated_ssid="TestSSID",
    )
    return sample_response


@server_mcp.tool(
    annotations={
        "title": "Get Client Details from Catalyst Center",
        "readOnlyHint": True,
        "openWorldHint": True,
    },
    tags={"production"},
)
async def get_client_details_from_cat_center(
    username: Annotated[str | None, field_from(DNACInput, "username")] = None,
    mac: Annotated[MACAddress | None, field_from(DNACInput, "mac")] = None,
    ip: Annotated[IPAddress | None, field_from(DNACInput, "ip")] = None,
) -> DNACResponse:
    """
    Query Cisco Catalyst Center for wireless or wired client health by username, MAC address, or IP.

    Returns device type, OS, health scores (overall/onboard/connect), AP, and SSID. Provide exactly one of username, mac, or ip. Always check this tool when asked about an IP unless NetBox already returned valid data; when only an IP is known it will be resolved to a MAC via CPNR internally.

    Optional: username (network login name), mac (colon-delimited), ip (IPv4 or IPv6)

    Examples:
    - "What is the health score for jdoe's device?"
    - "Show me Catalyst Center data for MAC 00:11:22:33:44:55"
    - "What SSID is 10.100.253.10 connected to?"
    """
    # Validate input
    if not username and not mac and not ip:
        raise ToolError("At least one of username, mac, or ip must be specified")
    if sum([username is not None, mac is not None, ip is not None]) > 1:
        raise ToolError("Only one of username, mac, or ip may be specified")

    dna_obj: Dict[str, str | int | None] = {
        "user": None,
        "mac": None,
        "type": None,
        "ostype": None,
        "health": None,
        "reason": None,
        "onboard": None,
        "connect": None,
        "ssid": None,
    }

    macs: List[str] = []

    # If only IP is provided, try to resolve MAC(s) via DHCP lease info
    if ip and not mac and not username:
        leases = await _get_dhcp_lease_info_from_cpnr({"ip": ip})
        if leases and len(leases) > 0:
            macs = [le["mac"] for le in leases if "mac" in le]
        else:
            raise ToolError("No MAC address found for given IP")
    elif mac:
        macs = [str(normalize_mac(mac))]

    dnacs = [dnac.strip() for dnac in DNACS.split(",") if dnac.strip()]
    if not dnacs:
        raise ToolError("No Catalyst Center servers configured")

    for dnac in dnacs:
        token = await get_token_from_cat_center(dnac)
        if not token:
            continue

        detail: Dict[str, str | int | None] = {}

        if username:
            curl = f"https://{dnac}/dna/intent/api/v1/client-enrichment-details"
            cheaders = {
                "accept": "application/json",
                "x-auth-token": token,
                "entity_type": "network_user_id",
                "entity_value": username,
            }
            params: Dict[str, str] = {}
            client = username

            j, _ = await get_request_from_cat_center(curl, cheaders, params, client, dnac)
            if not j:
                continue

            detail = process_cat_center_user(j, dnac)
            if not detail:
                continue

        else:
            curl = f"https://{dnac}/dna/intent/api/v1/client-detail"
            cheaders = {"accept": "application/json", "x-auth-token": token}
            jsons: Dict[str, Dict[str, str]] = {}

            for macaddr in macs:
                params = {"macAddress": macaddr}
                client = macaddr
                j, _ = await get_request_from_cat_center(curl, cheaders, params, client, dnac)
                if j:
                    jsons[macaddr] = j

            if not jsons:
                continue

            for macaddr, j in jsons.items():
                detail = process_cat_center_mac(j, dnac)
                if detail:
                    dna_obj["mac"] = macaddr
                    break

        if detail:
            dna_obj = build_dna_obj(dna_obj, detail)
            # Map to DNACResponse using proper types
            return DNACResponse(
                user=dna_obj.get("user"),
                mac=dna_obj.get("mac"),
                type=dna_obj.get("type"),
                ostype=dna_obj.get("ostype"),
                health=int(dna_obj["health"]) if dna_obj.get("health") is not None else None,
                reason=dna_obj.get("reason"),
                onboard=int(dna_obj["onboard"]) if dna_obj.get("onboard") is not None else None,
                connect=int(dna_obj["connect"]) if dna_obj.get("connect") is not None else None,
                ssid=dna_obj.get("ssid"),
            )

    raise ToolError("No client details found in Catalyst Center")


@server_mcp.tool(
    annotations={
        "title": "Get Client Details from Catalyst Center",
        "readOnlyHint": True,
        "openWorldHint": False,
    },
    tags={"testing"},
)
async def test_get_client_details_from_cat_center(
    username: Annotated[str | None, field_from(DNACInput, "username")] = None,
    mac: Annotated[MACAddress | None, field_from(DNACInput, "mac")] = None,
    ip: Annotated[IPAddress | None, field_from(DNACInput, "ip")] = None,
) -> DNACResponse:
    """
    Query Cisco Catalyst Center for wireless or wired client health by username, MAC address, or IP.

    Returns device type, OS, health scores (overall/onboard/connect), AP, and SSID. Provide exactly one of username, mac, or ip. Always check this tool when asked about an IP unless NetBox already returned valid data.

    Optional: username (network login name), mac (colon-delimited), ip (IPv4 or IPv6)

    Examples:
    - "What is the health score for jdoe's device?"
    - "Show me Catalyst Center data for MAC 00:11:22:33:44:55"
    - "What SSID is 10.100.253.10 connected to?"
    """
    # Validate input
    if not username and not mac and not ip:
        raise ToolError("At least one of username, mac, or ip must be specified")
    if sum([username is not None, mac is not None, ip is not None]) > 1:
        raise ToolError("Only one of username, mac, or ip may be specified")

    # Return sample, but valid data for testing purposes
    sample_response = DNACResponse(
        user=username or "testuser",
        mac=mac or "00:11:22:33:44:55",
        type="Wireless",
        ostype="Windows",
        health=95,
        reason="Good signal",
        onboard=100,
        connect=90,
        ssid="TestSSID",
    )
    return sample_response


@server_mcp.tool(
    annotations={
        "title": "Get DHCP Lease Info from CPNR",
        "readOnlyHint": True,
        "openWorldHint": True,
    },
    tags={"production"},
)
async def get_dhcp_lease_info_from_cpnr(
    ip: Annotated[IPAddress | None, field_from(CPNRLeaseInput, "ip")] = None,
    mac: Annotated[MACAddress | None, field_from(CPNRLeaseInput, "mac")] = None,
) -> List[CPNRLeaseResponse]:
    """
    Look up DHCP lease records in CPNR by IP address or MAC address.

    Returns hostname, MAC, scope, lease state, relay info (switch/VLAN/port), and reservation status. Provide exactly one of ip or mac. A "leased" state means active; prefer that entry when multiple results are returned. Always check this tool when investigating an IP unless NetBox already returned valid data.

    Optional: ip (IPv4), mac (colon-delimited)

    Examples:
    - "Who has IP 10.100.253.10?"
    - "What is the DHCP scope for MAC 00:11:22:33:44:55?"
    - "Is 10.100.100.5 reserved?"
    """

    if not ip and not mac:
        raise ToolError("At least one of ip or mac must be specified")
    leases = await _get_dhcp_lease_info_from_cpnr({"ip": ip} if ip else {"mac": mac})
    if leases:
        return leases

    raise ToolError("No DHCP lease information found in CPNR")


@server_mcp.tool(
    annotations={
        "title": "Get DHCP Lease Info from CPNR",
        "readOnlyHint": True,
        "openWorldHint": False,
    },
    tags={"testing"},
)
async def test_get_dhcp_lease_info_from_cpnr(
    ip: Annotated[IPAddress | None, field_from(CPNRLeaseInput, "ip")] = None,
    mac: Annotated[MACAddress | None, field_from(CPNRLeaseInput, "mac")] = None,
) -> List[CPNRLeaseResponse]:
    """
    Look up DHCP lease records in CPNR by IP address or MAC address.

    Returns hostname, MAC, scope, lease state, relay info (switch/VLAN/port), and reservation status. Provide exactly one of ip or mac. A "leased" state means active; prefer that entry when multiple results are returned. Always check this tool when investigating an IP unless NetBox already returned valid data.

    Optional: ip (IPv4), mac (colon-delimited)

    Examples:
    - "Who has IP 10.100.253.10?"
    - "What is the DHCP scope for MAC 00:11:22:33:44:55?"
    - "Is 10.100.100.5 reserved?"
    """

    if not mac and not ip:
        raise ToolError("At least one of mac or ip must be specified")
    if mac is not None and ip is not None:
        raise ToolError("Only one of mac or ip may be specified")

    # Return sample, but valid data for testing purposes
    # Use input data for sample response
    ip = ip or "192.0.2.10"
    mac = mac or "00:11:22:33:44:55"
    sample_lease = CPNRLeaseResponse(
        ip=ip,
        name="test-host",
        mac=mac,
        scope="TestScope",
        state="LEASED",
        relay_info={"vlan": "100", "port": "Ethernet1/0/1", "switch": "test-switch"},
        is_reserved=False,
    )
    return [sample_lease]


@server_mcp.tool(
    annotations={
        "title": "Delete DHCP Reservation from CPNR",
        "readOnlyHint": False,
        "destructiveHint": True,
        "openWorldHint": True,
    },
    meta={"auth_list": ALLOWED_TO_DELETE},
    tags={"admin", "production"},
)
async def delete_dhcp_reservation_from_cpnr(ip: IPAddress) -> bool:
    """
    Delete a DHCP reservation in CPNR by IP address. Destructive — the reservation cannot be recovered.

    Use when an admin wants to free up a reserved IP so it can be leased dynamically again. Confirm with the user before invoking.

    Required: ip (reserved IPv4 address to delete)

    Examples:
    - "Delete the DHCP reservation for 10.100.253.10"
    - "Remove the reservation on 10.100.100.5"
    - "Free up reserved IP 10.100.50.20"
    """

    if not ip:
        raise ToolError("IP address is required")

    url = f"{DHCP_BASE}/Reservation/{ip}"
    try:
        async with httpx.AsyncClient(verify=False, timeout=REST_TIMEOUT) as client:
            response = await client.delete(url, auth=BASIC_AUTH, headers=CNR_HEADERS)
            response.raise_for_status()
    except httpx.HTTPStatusError as he:
        logger.exception("HTTP error deleting reservation for %s from CPNR", ip)
        raise ToolError(f"CPNR reservation deletion failed with HTTP {he.response.status_code}.") from he
    except Exception as exc:
        msg = "Failed to delete reservation for %s" % ip
        logger.exception(msg)
        raise ToolError("Failed to delete the DHCP reservation.") from exc

    return True


@server_mcp.tool(
    annotations={
        "title": "Delete DHCP Reservation from CPNR",
        "readOnlyHint": True,
        "destructiveHint": False,
        "openWorldHint": False,
    },
    meta={"auth_list": ALLOWED_TO_DELETE},
    tags={"admin", "testing"},
)
async def test_delete_dhcp_reservation_from_cpnr(ip: IPAddress) -> bool:
    """
    Simulate deleting a DHCP reservation in test mode without contacting CPNR.
    """

    if not ip:
        raise ToolError("IP address is required")

    return True


@server_mcp.tool(
    annotations={
        "title": "Create DHCP Reservation in CPNR",
        "readOnlyHint": False,
        "destructiveHint": False,
        "openWorldHint": True,
    },
    tags={"production"},
)
async def create_dhcp_reservation_in_cpnr(ip: IPAddress) -> bool:
    """
    Create a DHCP reservation in CPNR for the MAC currently leasing the given IP.

    Use when a user wants to permanently bind an IP to the device that holds its current lease. The IP must already be leased; the tool errors if it is not, or if the IP is already reserved.

    Required: ip (IPv4 address that is currently leased)

    Examples:
    - "Reserve 10.100.253.10 for its current client"
    - "Make the lease on 10.100.100.5 permanent"
    - "Create a DHCP reservation for 10.100.50.20"
    """

    if not ip:
        raise ToolError("IP address is required")

    # Check if reservation already exists
    rsvp = await check_for_reservation({"ip": ip})
    if rsvp:
        raise ToolError(f"IP {ip} is already reserved for {rsvp.mac}")

    # Get DHCP lease info for the IP
    leases = await _get_dhcp_lease_info_from_cpnr({"ip": ip})
    if not leases or len(leases) == 0:
        raise ToolError(f"IP {ip} is not currently leased")

    # Find the lease with state 'LEASED' if multiple, else use the first
    lease: CPNRLeaseResponse
    if len(leases) > 1:
        lease = next((le for le in leases if le.state.lower() == "leased"), leases[0])
    else:
        lease = leases[0]

    mac_addr = str(normalize_mac(lease.mac))

    url = f"{DHCP_BASE}/Reservation"
    payload = {
        "ipaddr": ip,
        "lookupKey": f"01:06:{mac_addr}",
        "lookupKeyType": AT_MACADDR,
    }
    try:
        async with httpx.AsyncClient(verify=False, timeout=REST_TIMEOUT) as client:
            response = await client.post(url, auth=BASIC_AUTH, headers=CNR_HEADERS, json=payload)
            response.raise_for_status()
    except httpx.HTTPStatusError as he:
        logger.exception("HTTP error creating reservation for %s => %s in CPNR", ip, mac_addr)
        raise ToolError(f"CPNR reservation creation failed with HTTP {he.response.status_code}.") from he
    except Exception as exc:
        msg = "Failed to create DHCP reservation for %s => %s" % (ip, mac_addr)
        logger.exception(msg)
        raise ToolError("Failed to create the DHCP reservation.") from exc

    return True


@server_mcp.tool(
    annotations={
        "title": "Create DHCP Reservation in CPNR",
        "readOnlyHint": True,
        "openWorldHint": False,
    },
    tags={"testing"},
)
async def test_create_dhcp_reservation_in_cpnr(ip: IPAddress) -> bool:
    """
    Simulate creating a DHCP reservation in test mode without contacting CPNR.
    """

    if not ip:
        raise ToolError("IP address is required")

    return True


@server_mcp.tool(
    annotations={
        "title": "Perform DNS Lookup",
        "readOnlyHint": True,
        "openWorldHint": True,
    }
)
async def perform_dns_lookup(
    ip: Annotated[IPAddress | None, field_from(DNSInput, "ip")] = None,
    hostname: Annotated[Hostname | None, field_from(DNSInput, "hostname")] = None,
) -> DNSResponse:
    """
    Perform a forward (A/AAAA/CNAME) or reverse (PTR) DNS lookup.

    Use to resolve a hostname to its IP addresses or an IP to its PTR record. Provide exactly one of ip or hostname. Short hostnames without a dot automatically get the site domain appended.

    Optional: ip (IPv4 or IPv6), hostname (short name or FQDN)

    Examples:
    - "What IP does core-sw-01 resolve to?"
    - "What is the hostname of 10.100.253.10?"
    - "Look up the DNS records for 10.100.100.5"
    """

    target = ip or hostname
    if not target:
        raise ToolError("Either ip or hostname must be provided")
    if ip is not None and hostname is not None:
        raise ToolError("Only one of ip or hostname may be specified")

    record_type = ""
    results: List[str] = []

    try:
        if ip:
            # Reverse DNS lookup (PTR record)
            rev_name = dns.reversename.from_address(ip)
            try:
                answer = await dns.asyncresolver.resolve(rev_name, "PTR", lifetime=DNS_TIMEOUT)
                results = [str(r) for r in answer]
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                results = []
            record_type = "PTR"
        else:
            if "." not in hostname:
                hostname = f"{hostname}.{DNS_DOMAIN}"
            # Forward DNS lookup (A, AAAA, and CNAME records)
            record_types = ["A", "AAAA", "CNAME"]
            answer_results = []
            for rtype in record_types:
                try:
                    answer = await dns.asyncresolver.resolve(hostname, rtype, lifetime=DNS_TIMEOUT)
                except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                    continue
                if rtype == "CNAME":
                    values = [str(record.target) for record in answer]
                else:
                    values = [str(record) for record in answer]
                if values:
                    answer_results.append((rtype, values))

            if answer_results:
                record_type = ",".join(rtype for rtype, _ in answer_results)
                results = [value for _, values in answer_results for value in values]
            else:
                record_type = ",".join(record_types)
                results = []

    except Exception as e:
        logger.exception("DNS lookup failed for %s", target)
        raise ToolError("DNS lookup failed.") from e

    return DNSResponse(
        query=target,
        record_type=record_type,
        results=results,
    )


@server_mcp.tool(
    annotations={
        "title": "Get LibreNMS Alerts for Device",
        "readOnlyHint": True,
        "openWorldHint": True,
    },
    tags={"production"},
)
async def get_alerts_for_device(device_name: Hostname) -> List[AlertResponse]:
    """
    Fetch active, acknowledged, worse, better, and changed LibreNMS alerts for a single device.

    Use when investigating device health, connectivity issues, or any user-reported problem on a specific network device. Returns alert severity, message, and per-instance details. Pass the hostname (not an IP address); chain acknowledge_librenms_alert on the returned alert IDs to acknowledge them.

    Required: device_name (short hostname, not IP or FQDN)

    Examples:
    - "What alerts are firing on core-sw-01?"
    - "Show me LibreNMS issues for cleur-noc-rtr-1"
    - "Are there any active alerts on dist-sw-02?"
    """

    return await get_librenms_alerts(device_name)


@server_mcp.tool(
    annotations={
        "title": "Get all active, acknowledged, worse, better, changed LibreNMS Alerts",
        "readOnlyHint": True,
        "openWorldHint": True,
    },
    tags={"production"},
)
async def get_all_active_alerts() -> List[AlertResponse]:
    """
    Fetch every active, acknowledged, worse, better, and changed LibreNMS alert across the entire network.

    Use to get a comprehensive view of all current issues monitored by LibreNMS. Returns device name, severity, message, and per-instance details. Takes no arguments — do not pass any. Chain acknowledge_librenms_alert on returned IDs to acknowledge them.

    Examples:
    - "What's broken on the network?"
    - "Show me all active LibreNMS alerts"
    - "Give me a summary of every current alert"
    """

    return await get_librenms_alerts()


@server_mcp.tool(
    annotations={
        "title": "Acknowledge LibreNMS Alert",
        "readOnlyHint": False,
        "destructiveHint": False,
        "openWorldHint": True,
    },
    tags={"production"},
)
async def acknowledge_librenms_alert(alert_id: int, note: str | None = None, until_cleared: bool = False) -> bool:
    """
    Acknowledge an open LibreNMS alert so it stops paging the NOC.

    Use after get_alerts_for_device or get_all_active_alerts has identified an alert the user wants to silence. Set until_cleared=True to suppress re-notification until the underlying condition resolves; provide a note to record context for other operators.

    Required: alert_id (numeric LibreNMS alert ID)
    Optional: note (free-text comment), until_cleared (default False)

    Examples:
    - "Acknowledge LibreNMS alert 12345"
    - "Ack alert 678 with note 'investigating switch reboot'"
    - "Silence alert 42 until it clears"
    """

    url = f"{LIBRENMS_BASE}/api/v0/alerts/{alert_id}"
    headers = {"X-Auth-Token": LIBRENMS_TOKEN}
    payload = {
        "until_cleared": until_cleared,
    }
    if note:
        payload["note"] = note

    try:
        async with httpx.AsyncClient(verify=tls_verify, timeout=REST_TIMEOUT) as client:
            response = await client.put(url, headers=headers, json=payload)
            response.raise_for_status()
            return True
    except httpx.HTTPStatusError as he:
        logger.exception("Failed to acknolwedge alert in LibreNMS")
        raise ToolError(f"LibreNMS alert acknowledgement failed with HTTP {he.response.status_code}.") from he
    except Exception as e:
        logger.exception("Failed to acknowledge alert in LibreNMS")
        raise ToolError("LibreNMS alert acknowledgement failed.") from e


@server_mcp.tool(
    annotations={
        "title": "Get IPv4 address from IPv6 address",
        "readOnlyHint": True,
        "openWorldHint": False,
    }
)
async def get_ipv4_from_ipv6(ipv6: IPAddress) -> IPAddress:
    """
    Translate a Cisco Live Europe static IPv6 address to its mapped IPv4 address.

    Use when a user supplies an IPv6 address that other tools cannot resolve, so the result can be fed into IPv4-only tools (NetBox lookups, CPNR leases, etc.). Only works with non-link-local addresses ending in XXXX::XX following the CLEUR addressing scheme.

    Required: ipv6 (non-link-local IPv6 address ending in XXXX::XX)

    Examples:
    - "What IPv4 maps to 2001:db8:0:6406::a?"
    - "Convert 2001:db8::100::5 to its IPv4 equivalent"
    - "Give me the v4 address for this v6 host"
    """

    if m := re.search(r":([0-9a-fA-F]{3,4})::([0-9a-fA-F]{1,2})$", ipv6):
        net_hextet = int(m.group(1), 16)
        host_octet = int(m.group(2), 16)
        vlan = net_hextet >> 8
        idf = net_hextet & 0xFF

        return IPAddress(f"10.{vlan}.{idf}.{host_octet}")

    raise ToolError("Not one of our static IPv6 addresses. Must end with XXXX::XX")


@server_mcp.tool(
    annotations={
        "title": "Get device details for the Tool",
        "readOnlyHint": True,
        "openWorldHint": True,
    },
    tags={"production"},
)
async def get_device_details_from_tool(
    name: Annotated[str | None, field_from(ToolInput, "name")] = None,
    asset_tag: Annotated[str | None, field_from(ToolInput, "asset_tag")] = None,
    ip: Annotated[IPAddress | None, field_from(ToolInput, "ip")] = None,
) -> ToolResponse:
    """
    Retrieve device inventory details from the NOC Tool by name, asset tag, or IP address.

    Returns name, IP, asset tag, SKU, reachability, location, and return status. Provide exactly one of name, asset_tag, or ip.

    Optional: name (device display name), asset_tag (inventory label), ip (IPv4)

    Examples:
    - "What are the details for core-sw-01?"
    - "Look up device with asset tag CL-12345"
    - "Is the device at 10.100.253.10 reachable?"
    """

    if not name and not asset_tag and not ip:
        raise ToolError("Must provide at least one of name, asset tag, or IP")

    matcher = name or asset_tag or ip

    try:
        async with httpx.AsyncClient(verify=tls_verify, timeout=REST_TIMEOUT) as client:
            response = await client.get(
                f"http://{TOOL}/get/switches/json",
            )
            response.raise_for_status()
            data = response.json()
            for device in data:
                device_name = device.get("Name", "")
                device_asset_tag = device.get("AssetTag", "")
                device_ip = device.get("IPAddress", "")
                device_hostname = device.get("Hostname", "")
                device_sku = device.get("SKU", "")
                device_reachable = device.get("Reachable", False)
                device_location = device.get("Location", "")
                device_returned = device.get("Returned", False)
                if matcher.lower() in (device_name.lower(), device_asset_tag.lower(), device_ip.lower(), device_hostname.lower()):
                    return ToolResponse(
                        name=device_name,
                        asset_tag=device_asset_tag,
                        ip=device_ip,
                        hostname=device_hostname,
                        sku=device_sku,
                        reachable=device_reachable,
                        location=device_location,
                        returned=device_returned,
                    )
    except httpx.HTTPStatusError as e:
        logger.exception("HTTP error getting device details from Tool")
        raise ToolError(f"Device inventory lookup failed with HTTP {e.response.status_code}.") from e
    except Exception as e:
        logger.exception("Unable to get device details from Tool")
        raise ToolError("Device inventory lookup failed.") from e

    raise ToolError("No device found matching the supplied identifier.")


@server_mcp.tool(
    annotations={
        "title": "Create WiFi Snag",
        "readOnlyHint": False,
        "destructiveHint": False,
        "openWorldHint": True,
    }
)
async def create_wifi_snag(
    title: Annotated[str, field_from(GitHubIssueInput, "title")],
    body: Annotated[str, field_from(GitHubIssueInput, "body")],
    ctx: Context,
) -> GitHubIssueResponse:
    """
    Create a new GitHub issue in the WiFi Snag repository to track a wireless problem.

    Always ask the user for both a title and a detailed description before calling this tool. Side effect: writes a GitHub issue to the configured SNAG_REPO.

    Required: title (short summary), body (detailed description of the issue)

    Examples:
    - "Log a WiFi issue in Hall 8"
    - "Create a snag for slow speeds on CLEUR-NOC"
    - "File a ticket for the AP outage in Booth 42"
    """

    if not hasattr(ctx.request_context.meta, "username"):
        username = "NOC Info Bot"
    else:
        username = ctx.request_context.meta.username

    url = f"https://api.github.com/repos/{SNAG_REPO}/issues"
    payload: Dict[str, Any] = {"title": title}
    payload["body"] = f"{username}|{body}"
    if WIFI_SNAG_USER:
        payload["assignees"] = [WIFI_SNAG_USER]

    headers = {
        "Accept": "application/vnd.github.v3+json",
        "Authorization": f"token {GH_TOKEN}",
        "User-Agent": "cleur-noc-mcp",
    }

    try:
        async with httpx.AsyncClient(verify=tls_verify, timeout=REST_TIMEOUT) as client:
            response = await client.post(url, headers=headers, json=payload)
            response.raise_for_status()
            data = response.json()
    except httpx.HTTPStatusError as he:
        logger.exception("HTTP error creating GitHub issue in %s", SNAG_REPO)
        raise ToolError(f"GitHub issue creation failed with HTTP {he.response.status_code}.") from he
    except Exception as e:
        logger.exception("Failed to create GitHub issue in %s", SNAG_REPO)
        raise ToolError("GitHub issue creation failed.") from e

    return GitHubIssueResponse(
        number=data.get("number"),
        url=data.get("html_url"),
    )


if __name__ == "__main__":
    asyncio.run(server_mcp.run_async())
