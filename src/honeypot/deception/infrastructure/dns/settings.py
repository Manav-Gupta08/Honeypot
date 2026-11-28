"""Settings accepted by the DNS honeypot."""

from typing import Literal, Self

from pydantic import Field, model_validator

from honeypot.config.models import StrictModel
from honeypot.deception.infrastructure.dns.zone import Catalog, ZoneError, build_zone

RecordTypeName = Literal["A", "AAAA", "CNAME", "MX", "NS", "PTR", "SRV", "TXT"]
MAX_TTL = 604_800


class RecordSettings(StrictModel):
    """One record, written as in a zone file."""

    name: str = Field(default="@", min_length=1, max_length=255)
    """Owner name: ``@`` for the zone itself, a name relative to the zone, or an
    absolute name ending with a dot. A first label of ``*`` makes a wildcard."""
    type: RecordTypeName
    value: str = Field(max_length=4096)
    """``192.0.2.1`` (A), ``2001:db8::1`` (AAAA), ``www`` (CNAME, NS, PTR),
    ``10 mail`` (MX), ``0 5 5060 sip`` (SRV) or any text (TXT)."""
    ttl: int | None = Field(default=None, ge=0, le=MAX_TTL)


class ZoneSettings(StrictModel):
    origin: str = Field(min_length=1, max_length=255)
    """The zone's name, such as ``example.com``."""
    ttl: int = Field(default=300, ge=0, le=MAX_TTL)
    serial: int | None = Field(default=None, ge=1, le=2**32 - 1)
    """SOA serial number. Defaults to the time the honeypot started, in seconds."""
    records: tuple[RecordSettings, ...] = Field(default=(), max_length=1000)


DEFAULT_ZONE = ZoneSettings(
    origin="example.com",
    records=(
        RecordSettings(type="NS", value="ns1"),
        RecordSettings(type="NS", value="ns2"),
        RecordSettings(type="A", value="192.0.2.10"),
        RecordSettings(type="AAAA", value="2001:db8::10"),
        RecordSettings(type="MX", value="10 mail"),
        RecordSettings(type="TXT", value="v=spf1 mx -all"),
        RecordSettings(name="www", type="CNAME", value="@"),
        RecordSettings(name="mail", type="A", value="192.0.2.25"),
        RecordSettings(name="ns1", type="A", value="192.0.2.53"),
        RecordSettings(name="ns2", type="A", value="192.0.2.54"),
        RecordSettings(name="vpn", type="A", value="192.0.2.30"),
    ),
)


class DNSSettings(StrictModel):
    zones: tuple[ZoneSettings, ...] = Field(default=(DEFAULT_ZONE,), max_length=64)
    """Zones answered with authority. Queries for any other name are refused."""
    version: str | None = Field(default="9.16.1-Ubuntu", max_length=255)
    """Answer to ``version.bind`` queries (class CH). ``null`` refuses them."""
    hostname: str | None = Field(default=None, max_length=255)
    """Answer to ``hostname.bind`` and ``id.server`` queries. ``null`` refuses them."""
    minimal_any: bool = True
    """Answer ``ANY`` queries with a single record set, as current servers do."""

    @model_validator(mode="after")
    def _check_zones(self) -> Self:
        try:
            self.build_catalog(serial=1)
        except ZoneError as exc:
            raise ValueError(str(exc)) from None
        return self

    def build_catalog(self, *, serial: int) -> Catalog:
        """Build the zones; ``serial`` is used for zones without one."""
        return Catalog(
            build_zone(
                zone.origin,
                ((record.name, record.type, record.value, record.ttl) for record in zone.records),
                ttl=zone.ttl,
                serial=zone.serial or serial,
            )
            for zone in self.zones
        )
