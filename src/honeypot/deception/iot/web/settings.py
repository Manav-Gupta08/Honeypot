"""Settings accepted by the device web interface honeypot."""

from enum import StrEnum
from ipaddress import IPv4Address

from pydantic import Field

from honeypot.deception.auth import CredentialRule
from honeypot.deception.remote.common import SYSTEM_PROFILE_PATTERN, SystemSettings
from honeypot.deception.system import SystemProfile, load_builtin_system_profile
from honeypot.plugins.base import InteractionLevel

_TEXT = r"^[\x20-\x7e]{1,100}$"


class DeviceKind(StrEnum):
    ROUTER = "router"
    CAMERA = "camera"
    NAS = "nas"


_HOSTS = {
    # The host name and address of each device, for a built-in system profile.
    DeviceKind.ROUTER: ("gateway", "192.168.1.1"),
    DeviceKind.CAMERA: ("ipcam", "192.168.1.64"),
    DeviceKind.NAS: ("nas", "192.168.1.20"),
}

DEFAULT_DEVICE_CREDENTIALS: tuple[CredentialRule, ...] = tuple(
    CredentialRule(username="admin", password=password)
    for password in ("admin", "password", "1234", "12345", "123456")
)


class DeviceWebSettings(SystemSettings):
    device: DeviceKind = DeviceKind.ROUTER
    """Which device to imitate."""
    product_name: str | None = Field(default=None, pattern=_TEXT)
    """Name shown on every page. Defaults to a generic name for the device."""
    server: str | None = Field(default=None, pattern=_TEXT)
    """The ``Server`` header. Defaults to one that suits the device."""
    external_address: IPv4Address = IPv4Address("203.0.113.24")
    """The internet address the router shows."""
    credentials: tuple[CredentialRule, ...] = Field(
        default=DEFAULT_DEVICE_CREDENTIALS, max_length=256
    )
    failure_delay_seconds: float = Field(default=1.0, ge=0, le=10)
    """Pause after a failed login."""
    vulnerable: bool = True
    """Whether injected commands run in the simulated shell."""
    session_timeout_seconds: float = Field(default=600.0, ge=1, le=86_400)
    """How long a login lasts without requests."""
    system_profile: str = Field(default="embedded-linux", pattern=SYSTEM_PROFILE_PATTERN)
    filesystem_quota_bytes: int = Field(default=1024 * 1024, ge=0, le=256 * 1024 * 1024)
    """Most bytes one source address may write to its copy of the filesystem."""
    max_new_files: int = Field(default=500, ge=0, le=100_000)
    """Most files and directories one source address may create."""
    max_tracked_sources: int = Field(default=128, ge=1, le=10_000)
    """Source addresses whose changes and logins are remembered."""
    max_header_bytes: int = Field(default=16_384, ge=1024, le=262_144)
    max_body_bytes: int = Field(default=1024 * 1024, ge=1024, le=16 * 1024 * 1024)
    """Largest request body read. A larger upload is recorded up to this size."""
    body_preview_bytes: int = Field(default=2048, ge=0, le=16_384)
    max_requests_per_connection: int = Field(default=100, ge=1, le=10_000)
    keep_alive: bool = True

    @property
    def interaction_level(self) -> InteractionLevel:
        return InteractionLevel.SYSTEM if self.vulnerable else InteractionLevel.APPLICATION

    def load_system_profile(self) -> SystemProfile:
        """The simulated system, named and addressed like the device if built in."""
        if self.system_profile_path is not None:
            return super().load_system_profile()
        hostname, address = _HOSTS[self.device]
        return load_builtin_system_profile(self.system_profile, hostname=hostname, address=address)
