"""Settings accepted by the Modbus honeypot."""

from typing import ClassVar

from pydantic import Field

from honeypot.deception.ics.common import PROFILE_PATTERN, DeviceSettings


class ModbusSettings(DeviceSettings):
    protocol_section: ClassVar[str] = "modbus"

    device_profile: str = Field(default="pump-station", pattern=PROFILE_PATTERN)
