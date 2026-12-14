"""Settings accepted by the CoAP honeypot."""

from pydantic import Field, field_validator

from honeypot.config.models import StrictModel

TEXT = 0
JSON = 50
DISCOVERY_PATH = ".well-known/core"

_ATTRIBUTE = r"^[A-Za-z0-9][A-Za-z0-9._:-]*$"


class Resource(StrictModel):
    """Something the device lets clients read, and perhaps change."""

    path: str = Field(pattern=r"^[A-Za-z0-9._~-]+(?:/[A-Za-z0-9._~-]+)*$", max_length=200)
    payload: str = Field(max_length=65_536)
    content_format: int = Field(default=TEXT, ge=0, le=65_535)
    """Number of the content format: 0 is plain text and 50 is JSON."""
    resource_type: str | None = Field(default=None, pattern=_ATTRIBUTE, max_length=100)
    """The ``rt`` attribute in the resource list."""
    interface: str | None = Field(default=None, pattern=_ATTRIBUTE, max_length=100)
    """The ``if`` attribute in the resource list."""
    writable: bool = False
    """Accept PUT and POST."""

    @field_validator("path")
    @classmethod
    def _check_path(cls, value: str) -> str:
        if value == DISCOVERY_PATH:
            raise ValueError(f"{DISCOVERY_PATH} is generated from the other resources")
        if any(segment in (".", "..") for segment in value.split("/")):
            raise ValueError("a path cannot contain . or .. segments")
        return value


DEFAULT_RESOURCES: tuple[Resource, ...] = (
    Resource(
        path="device/info",
        payload='{"model":"SG-200","hw":"1.2","fw":"1.4.7","uptime":1664220}',
        content_format=JSON,
        resource_type="device.info",
    ),
    Resource(
        path="device/config",
        payload='{"name":"gateway","ssid":"HomeNet","dhcp":true,"ntp":"pool.ntp.org"}',
        content_format=JSON,
        resource_type="device.config",
        writable=True,
    ),
    Resource(
        path="sensors/temperature",
        payload="21.4",
        resource_type="temperature",
        interface="sensor",
    ),
    Resource(
        path="sensors/humidity",
        payload="44",
        resource_type="humidity",
        interface="sensor",
    ),
    Resource(
        path="actuators/light",
        payload="on",
        resource_type="light",
        interface="actuator",
        writable=True,
    ),
    Resource(
        path="actuators/lock",
        payload="locked",
        resource_type="lock",
        interface="actuator",
        writable=True,
    ),
    Resource(
        path="firmware",
        payload="1.4.7",
        resource_type="firmware",
        writable=True,
    ),
)


class CoAPSettings(StrictModel):
    resources: tuple[Resource, ...] = Field(default=DEFAULT_RESOURCES, max_length=100)
    """What the device offers."""
    max_upload_bytes: int = Field(default=262_144, ge=1024, le=16 * 1024 * 1024)
    """Largest body a client may send in blocks."""
    max_tracked_sources: int = Field(default=128, ge=1, le=10_000)
    """Source addresses whose changes and unfinished uploads are remembered."""

    @field_validator("resources")
    @classmethod
    def _check_resources(cls, value: tuple[Resource, ...]) -> tuple[Resource, ...]:
        paths = [resource.path for resource in value]
        if len(paths) != len(set(paths)):
            raise ValueError("two resources have the same path")
        return value
