"""Settings accepted by the BACnet honeypot."""

from typing import ClassVar

from pydantic import Field

from honeypot.deception.ics.common import PROFILE_PATTERN, DeviceSettings


class BACnetSettings(DeviceSettings):
    protocol_section: ClassVar[str] = "bacnet"

    device_profile: str = Field(default="air-handling", pattern=PROFILE_PATTERN)
    device_id: int | None = Field(default=None, ge=0, le=4_194_302)
    """Instance number of the device, instead of the one in the profile."""
    password: str | None = Field(default=None, pattern=r"^[\x20-\x7e]{1,20}$")
    """Password for restarting the device and for silencing it. Without one, anyone can."""
