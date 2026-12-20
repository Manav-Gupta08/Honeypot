"""Settings accepted by the S7comm honeypot."""

from typing import ClassVar

from pydantic import Field

from honeypot.deception.ics.common import PROFILE_PATTERN, DeviceSettings


class S7commSettings(DeviceSettings):
    protocol_section: ClassVar[str] = "s7"

    device_profile: str = Field(default="water-treatment", pattern=PROFILE_PATTERN)
    serial_number: str | None = Field(default=None, pattern=r"^[\x20-\x7e]{1,24}$")
    """Serial number of the controller. Chosen at random at each start if not set."""
    password: str | None = Field(default=None, pattern=r"^[\x21-\x7e]{1,8}$")
    """Password of the controller. With one, stopping the controller and changing or
    reading its program require it. Without one, anyone can."""
    max_block_bytes: int = Field(default=262_144, ge=1_024, le=1_048_576)
    """Most bytes accepted of one downloaded block."""
