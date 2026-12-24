"""Decides what may leave this machine.

A value is only sent to a service if its kind is listed under ``share`` for that service,
and never if it could describe the operator instead of the attacker.
"""

import contextlib
import ipaddress
from collections.abc import Iterable
from urllib.parse import unquote, urlsplit

from honeypot.threat_intelligence.model import Indicator

_INTERNAL_SUFFIXES = (
    ".arpa",
    ".corp",
    ".example",
    ".home",
    ".internal",
    ".intranet",
    ".invalid",
    ".lan",
    ".local",
    ".localdomain",
    ".localhost",
    ".test",
)


class SharingPolicy:
    def __init__(
        self,
        withhold: Iterable[str] = (),
        own_addresses: Iterable[str] = (),
        secrets: Iterable[str] = (),
    ) -> None:
        self._own = {address for address in own_addresses if address}
        self._networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        self._texts: list[str] = []
        for item in withhold:
            with contextlib.suppress(ValueError):
                self._networks.append(ipaddress.ip_network(item, strict=False))
            self._texts.append(item.casefold())
        self._secrets = [secret.casefold() for secret in secrets if secret]

    def objection(self, indicator: Indicator) -> str | None:
        """Why an indicator must stay here. None if it may be shared."""
        if indicator.type == "sha256":
            return "the configuration withholds it" if indicator.value in self._texts else None
        text = unquote(indicator.value).casefold()
        if any(secret in text for secret in self._secrets):
            return "it contains a canary token"
        if any(own.casefold() in text for own in self._own):
            return "it contains an address of this sensor"
        if any(item in text for item in self._texts):
            return "the configuration withholds it"
        host = indicator.value
        if indicator.type == "url":
            parts = urlsplit(indicator.value)
            if parts.username is not None or parts.password is not None:
                return "it contains credentials"
            host = parts.hostname or ""
        return self._host_objection(host)

    def _host_objection(self, host: str) -> str | None:
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            if "." not in host or host.endswith(_INTERNAL_SUFFIXES):
                return "it names a host of a private network"
            return None
        if not address.is_global or address.is_multicast:
            return "it is not a public address"
        if any(address in network for network in self._networks):
            return "the configuration withholds it"
        return None
