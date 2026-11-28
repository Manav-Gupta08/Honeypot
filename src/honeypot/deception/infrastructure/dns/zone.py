"""Zones built from settings, and how a query is answered from them.

The server is authoritative only: names outside every configured zone are refused,
and nothing is ever looked up elsewhere. Zones support wildcard owners and CNAME
chains between configured zones, and have no delegations.
"""

import ipaddress
import re
import struct
from collections.abc import Iterable
from dataclasses import dataclass, field

from honeypot.deception.infrastructure.dns.message import (
    MAX_NAME_LENGTH,
    Name,
    Rcode,
    Record,
    RecordClass,
    RecordType,
    is_within,
    lower,
    wire_length,
)

MAX_CNAME_CHAIN = 8
TXT_CHUNK = 255
_LABEL = re.compile(r"^[A-Za-z0-9_-]{1,63}$")
_WILDCARD = b"*"


class ZoneError(ValueError):
    """A zone definition is invalid."""


@dataclass(frozen=True)
class SoaTimers:
    refresh: int = 7200
    retry: int = 3600
    expire: int = 1_209_600
    minimum: int = 3600
    """Also how long resolvers may cache a negative answer."""


def parse_name(text: str, origin: Name, *, owner: bool = False) -> Name:
    """Parse a name as a zone file does: ``@`` is the origin, others are relative
    unless they end with a dot."""
    if text == "@":
        return origin
    absolute = text.endswith(".")
    body = text[:-1] if absolute else text
    if not body:
        raise ZoneError(f"invalid name {text!r}")
    labels = body.split(".")
    for index, label in enumerate(labels):
        if owner and index == 0 and label == "*":
            continue
        if not _LABEL.match(label) or label.startswith("-") or label.endswith("-"):
            raise ZoneError(f"invalid name {text!r}: bad label {label!r}")
    name = tuple(label.encode("ascii") for label in labels)
    if not absolute:
        name += origin
    if wire_length(name) > MAX_NAME_LENGTH:
        raise ZoneError(f"invalid name {text!r}: longer than 255 bytes")
    return name


def txt_data(value: str) -> tuple[bytes, ...]:
    data = value.encode("utf-8")
    chunks = [data[start : start + TXT_CHUNK] for start in range(0, len(data), TXT_CHUNK)]
    return tuple(bytes([len(chunk)]) + chunk for chunk in chunks or [b""])


def _numbers(value: str, count: int, kind: str) -> tuple[list[int], str]:
    parts = value.split()
    if len(parts) != count + 1:
        raise ZoneError(f"invalid {kind} value {value!r}")
    try:
        numbers = [int(part) for part in parts[:count]]
    except ValueError:
        raise ZoneError(f"invalid {kind} value {value!r}") from None
    if not all(0 <= number <= 65535 for number in numbers):
        raise ZoneError(f"invalid {kind} value {value!r}: numbers must be 0 to 65535")
    return numbers, parts[count]


def record_data(rtype: RecordType, value: str, origin: Name) -> tuple[bytes | Name, ...]:
    """Convert a value written as in a zone file into record data."""
    try:
        if rtype is RecordType.A:
            return (ipaddress.IPv4Address(value).packed,)
        if rtype is RecordType.AAAA:
            return (ipaddress.IPv6Address(value).packed,)
    except ValueError as exc:
        raise ZoneError(f"invalid {rtype.name} value {value!r}: {exc}") from None
    if rtype in (RecordType.CNAME, RecordType.NS, RecordType.PTR):
        return (parse_name(value.strip(), origin),)
    if rtype is RecordType.MX:
        (preference,), target = _numbers(value, 1, "MX")
        return (struct.pack("!H", preference), parse_name(target, origin))
    if rtype is RecordType.SRV:
        numbers, target = _numbers(value, 3, "SRV")
        return (struct.pack("!HHH", *numbers), parse_name(target, origin))
    if rtype is RecordType.TXT:
        return txt_data(value)
    raise ZoneError(f"unsupported record type {rtype.name}")


@dataclass
class Zone:
    origin: Name
    """Lower case, like every key below."""
    soa: Record
    negative_ttl: int
    nodes: dict[Name, dict[int, list[Record]]] = field(default_factory=dict)
    names: set[Name] = field(default_factory=set)
    """Every owner name and every name between it and the origin."""

    @property
    def negative_soa(self) -> Record:
        """The SOA record sent with NXDOMAIN and empty answers (RFC 2308)."""
        return Record(
            self.soa.name,
            self.soa.type,
            self.soa.cls,
            min(self.soa.ttl, self.negative_ttl),
            self.soa.data,
        )

    def add(self, record: Record) -> None:
        key = lower(record.name)
        records = self.nodes.setdefault(key, {}).setdefault(record.type, [])
        if any(existing.data == record.data for existing in records):
            return
        records.append(record)
        for depth in range(len(key) - len(self.origin) + 1):
            self.names.add(key[depth:])

    def node(self, name: Name) -> dict[int, list[Record]] | None:
        """The records at ``name`` (lower case); ``None`` if the name does not exist."""
        rrsets = self.nodes.get(name)
        if rrsets is not None:
            return rrsets
        if name in self.names:
            return {}
        # The wildcard child of the closest existing ancestor answers (RFC 4592).
        for depth in range(1, len(name) - len(self.origin) + 1):
            ancestor = name[depth:]
            if ancestor in self.names:
                return self.nodes.get((_WILDCARD, *ancestor))
        return None


def build_zone(
    origin_text: str,
    records: Iterable[tuple[str, str, str, int | None]],
    *,
    ttl: int,
    serial: int,
    timers: SoaTimers | None = None,
) -> Zone:
    """Build a zone from ``(owner, type, value, ttl)`` tuples written as in a zone file."""
    timers = timers or SoaTimers()
    # The root zone cannot be served: an empty name is refused here.
    origin = parse_name(origin_text.rstrip(".") + ".", ())
    key = lower(origin)
    entries: list[Record] = []
    for owner_text, type_text, value, record_ttl in records:
        rtype = RecordType[type_text]
        owner = parse_name(owner_text, origin, owner=True)
        if not is_within(lower(owner), key):
            raise ZoneError(f"{owner_text!r} is outside the zone {origin_text!r}")
        if rtype is RecordType.NS and lower(owner) != key:
            raise ZoneError(f"NS records are only supported at the zone apex ({owner_text!r})")
        data = record_data(rtype, value, origin)
        entries.append(
            Record(owner, rtype, RecordClass.IN, ttl if record_ttl is None else record_ttl, data)
        )
    servers = [record for record in entries if record.type == RecordType.NS]
    if not servers:
        servers = [Record(origin, RecordType.NS, RecordClass.IN, ttl, ((b"ns1", *origin),))]
        entries.extend(servers)
    primary = servers[0].data[0]
    soa = Record(
        origin,
        RecordType.SOA,
        RecordClass.IN,
        ttl,
        (
            primary,
            (b"hostmaster", *origin),
            struct.pack(
                "!IIIII", serial, timers.refresh, timers.retry, timers.expire, timers.minimum
            ),
        ),
    )
    zone = Zone(origin=key, soa=soa, negative_ttl=timers.minimum)
    zone.add(soa)
    for record in entries:
        zone.add(record)
    for name, rrsets in zone.nodes.items():
        if RecordType.CNAME in rrsets and (len(rrsets) > 1 or len(rrsets[RecordType.CNAME]) > 1):
            raise ZoneError(
                f"{b'.'.join(name).decode()}: a CNAME cannot be combined with other records"
            )
    return zone


@dataclass(frozen=True)
class Answer:
    rcode: Rcode
    answers: list[Record]
    authority: list[Record]


class Catalog:
    """The zones one server answers for."""

    def __init__(self, zones: Iterable[Zone]) -> None:
        self.zones = sorted(zones, key=lambda zone: len(zone.origin), reverse=True)
        origins = [zone.origin for zone in self.zones]
        if len(origins) != len(set(origins)):
            raise ZoneError("each zone may be configured only once")

    def zone_for(self, name: Name) -> Zone | None:
        """The most specific zone holding ``name`` (lower case)."""
        for zone in self.zones:
            if is_within(name, zone.origin):
                return zone
        return None

    def answer(self, qname: Name, qtype: int, *, minimal_any: bool) -> Answer | None:
        """Answer a class IN query, or return ``None`` if no zone holds the name."""
        zone = self.zone_for(lower(qname))
        if zone is None:
            return None
        answers: list[Record] = []
        owner = qname
        for _ in range(MAX_CNAME_CHAIN):
            rrsets = zone.node(lower(owner))
            if rrsets is None:
                return Answer(Rcode.NXDOMAIN, answers, [zone.negative_soa])
            aliases = rrsets.get(RecordType.CNAME)
            if aliases and qtype not in (RecordType.CNAME, RecordType.ANY):
                answers.extend(record.with_name(owner) for record in aliases)
                target = aliases[0].data[0]
                next_zone = None if isinstance(target, bytes) else self.zone_for(lower(target))
                if next_zone is None or isinstance(target, bytes):
                    break
                zone, owner = next_zone, target
                continue
            if qtype == RecordType.ANY:
                rrset_list = list(rrsets.values())
                if minimal_any:
                    # Like BIND's minimal-any: one record set instead of everything.
                    rrset_list = rrset_list[:1]
                found = [record for rrset in rrset_list for record in rrset]
            else:
                found = rrsets.get(qtype, [])
            if not found:
                return Answer(Rcode.NOERROR, answers, [zone.negative_soa])
            answers.extend(record.with_name(owner) for record in found)
            break
        return Answer(Rcode.NOERROR, answers, [])
