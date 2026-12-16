"""Settings accepted by the UPnP honeypot."""

from ipaddress import IPv4Address
from typing import Literal, Self
from uuid import UUID

from pydantic import Field, model_validator

from honeypot.config.models import StrictModel

_TEXT = r"^[\x20-\x7e]{1,100}$"


class PortMapping(StrictModel):
    """A port the decoy router claims to forward."""

    external_port: int = Field(ge=1, le=65_535)
    protocol: Literal["TCP", "UDP"] = "TCP"
    internal_client: IPv4Address
    internal_port: int = Field(ge=1, le=65_535)
    description: str = Field(default="", max_length=100, pattern=r"^[\x20-\x7e]*$")


DEFAULT_PORT_MAPPINGS: tuple[PortMapping, ...] = (
    PortMapping(
        external_port=8080,
        internal_client=IPv4Address("192.168.1.64"),
        internal_port=80,
        description="IP camera",
    ),
    PortMapping(
        external_port=5001,
        internal_client=IPv4Address("192.168.1.20"),
        internal_port=5001,
        description="NAS",
    ),
)


class UPnPSettings(StrictModel):
    server: str = Field(default="Linux/3.4.11 UPnP/1.0 MiniUPnPd/1.7", pattern=_TEXT)
    """The ``Server`` header of SSDP and HTTP responses."""
    friendly_name: str = Field(default="Home Router", pattern=_TEXT)
    manufacturer: str = Field(default="Generic", pattern=_TEXT)
    model_name: str = Field(default="Wireless Router", pattern=_TEXT)
    model_number: str = Field(default="1.0", pattern=_TEXT)
    serial_number: str = Field(default="00000000", pattern=_TEXT)
    uuid: UUID | None = None
    """Identity of the device. Null picks a random one at every start."""
    advertised_address: IPv4Address = IPv4Address("192.168.1.1")
    """Address in the ``Location`` of SSDP responses, where the description is."""
    advertised_port: int | None = Field(default=None, ge=1, le=65_535)
    """Port in the ``Location``. Null uses the port of the HTTP listener."""
    external_address: IPv4Address = IPv4Address("203.0.113.24")
    """The router's answer to ``GetExternalIPAddress``."""
    port_mappings: tuple[PortMapping, ...] = Field(default=DEFAULT_PORT_MAPPINGS, max_length=100)
    """Mappings the router starts with."""
    max_port_mappings: int = Field(default=64, ge=0, le=1000)
    """Mappings one source address may add."""
    max_tracked_sources: int = Field(default=128, ge=1, le=10_000)
    """Source addresses whose mappings are remembered."""
    max_header_bytes: int = Field(default=16_384, ge=1024, le=262_144)
    max_body_bytes: int = Field(default=65_536, ge=1024, le=1024 * 1024)
    """Largest request body read. A larger request is answered with an error."""
    body_preview_bytes: int = Field(default=2048, ge=0, le=16_384)
    max_requests_per_connection: int = Field(default=100, ge=1, le=10_000)
    keep_alive: bool = True

    @model_validator(mode="after")
    def _check_mappings(self) -> Self:
        keys = [(mapping.external_port, mapping.protocol) for mapping in self.port_mappings]
        if len(keys) != len(set(keys)):
            raise ValueError("two port mappings have the same external port and protocol")
        return self
