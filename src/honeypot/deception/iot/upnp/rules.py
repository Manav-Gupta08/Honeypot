"""What the UPnP honeypot recognises, beyond the rules for every HTTP request."""

import re
from ipaddress import IPv4Address, IPv4Network
from urllib.parse import urlsplit

from honeypot.deception.iot.common import Enumeration, Finding

LONG_SEARCH_TARGET = 180
"""libupnp copies parts of a search target into buffers of this size."""
_SHELL = re.compile(r"[;`|]|&&|\$\(")
_SUBSTITUTION = re.compile(r"`|\$\(")
_CALLBACK = re.compile(r"<([^<>]{1,1024})>")
_FREE_TEXT = frozenset({"NewPortMappingDescription"})
_LOCAL_NETWORKS = tuple(
    IPv4Network(network)
    for network in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
    )
)
_ENUMERATING_ACTIONS = {
    "GetExternalIPAddress": Enumeration(
        "upnp-external-address", "network_information", "Asked the router for its public address"
    ),
    "GetGenericPortMappingEntry": Enumeration(
        "upnp-mapping-list", "network_information", "Listed the ports the router forwards"
    ),
    "GetSpecificPortMappingEntry": Enumeration(
        "upnp-mapping-list", "network_information", "Asked whether the router forwards a port"
    ),
}


def search_findings(target: str) -> list[Finding]:
    """What the search target of an ``M-SEARCH`` tries to do."""
    found = []
    if len(target) > LONG_SEARCH_TARGET:
        found.append(
            Finding(
                "ssdp-long-search-target",
                "buffer_overflow",
                "Search target too long for the buffers of old libupnp versions "
                "(CVE-2012-5958 to CVE-2012-5965)",
                "high",
                target,
            )
        )
    if _SHELL.search(target):
        found.append(
            Finding(
                "ssdp-command-injection",
                "command_injection",
                "Search target with shell syntax, which some routers pass to a shell",
                "high",
                target,
            )
        )
    return found


def is_public(address: str) -> bool:
    """Whether a mapping to this address leads out of the local network."""
    try:
        parsed = IPv4Address(address)
    except ValueError:
        return False
    return not any(parsed in network for network in _LOCAL_NETWORKS)


def call_findings(action: str, arguments: dict[str, str]) -> list[Finding]:
    """What a SOAP call tries to do."""
    found = []
    if action == "AddPortMapping":
        client = arguments.get("NewInternalClient", "")
        evidence = (
            f"{arguments.get('NewProtocol', '')} {arguments.get('NewExternalPort', '')} -> "
            f"{client}:{arguments.get('NewInternalPort', '')}"
        )
        if is_public(client):
            found.append(
                Finding(
                    "upnp-proxy-mapping",
                    "proxy_abuse",
                    "Asked the router to forward a port to a host on the internet, which "
                    "turns it into a proxy (UPnProxy)",
                    "high",
                    evidence,
                )
            )
        else:
            found.append(
                Finding(
                    "upnp-port-mapping",
                    "device_control",
                    "Asked the router to open a port to a host behind it",
                    "medium",
                    evidence,
                )
            )
    for name, value in arguments.items():
        pattern = _SUBSTITUTION if name in _FREE_TEXT else _SHELL
        if pattern.search(value):
            found.append(
                Finding(
                    "upnp-command-injection",
                    "command_injection",
                    "SOAP argument with shell syntax, which some routers pass to a shell "
                    "(such as CVE-2014-8361)",
                    "high",
                    f"{action} {name}={value}",
                )
            )
            break
    return found


def call_enumeration(action: str) -> Enumeration | None:
    return _ENUMERATING_ACTIONS.get(action)


def foreign_callbacks(header: str, source: str) -> list[str]:
    """The callback URLs of a subscription that do not lead back to its sender."""
    foreign = []
    for url in _CALLBACK.findall(header):
        try:
            host = urlsplit(url).hostname
        except ValueError:
            host = None
        if host != source:
            foreign.append(url)
    return foreign


def callback_finding(urls: list[str]) -> Finding:
    return Finding(
        "upnp-callback-ssrf",
        "server_side_request_forgery",
        "Subscribed to events with a callback to another host (CallStranger, CVE-2020-12695)",
        "medium",
        " ".join(urls),
    )
