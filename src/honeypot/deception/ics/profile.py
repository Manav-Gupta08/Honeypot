"""Device profiles: one industrial device, its process values and where each protocol has them.

A profile names the points of a process once, such as a pump and the flow it causes,
and gives each point an address in every protocol the device speaks. The Modbus,
S7comm and BACnet honeypots therefore show the same plant when they use the same profile.
"""

import re
from importlib import resources
from importlib.resources.abc import Traversable
from pathlib import Path
from typing import Literal, Self

import yaml
from pydantic import Field, ValidationError, field_validator, model_validator

from honeypot.common.errors import ConfigurationError
from honeypot.config.loader import format_validation_error
from honeypot.config.models import StrictModel

_PACKAGE = "honeypot.deception.ics"
_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
_TEXT = r"^[\x20-\x7e]{0,64}$"
MAX_PROFILE_BYTES = 256 * 1024
MAX_POINTS = 500

Encoding = Literal["bool", "int16", "uint16", "int32", "uint32", "float32"]
ENCODED_BYTES: dict[str, int] = {
    "bool": 1,
    "int16": 2,
    "uint16": 2,
    "int32": 4,
    "uint32": 4,
    "float32": 4,
}


class ProfileError(ConfigurationError):
    """A device profile cannot be loaded."""


class ModbusAddress(StrictModel):
    table: Literal["coil", "discrete", "input", "holding"]
    address: int = Field(ge=0, le=9_998)
    """Number of the first coil or register as sent on the wire, counted from zero."""
    encoding: Encoding = "uint16"
    scale: float = Field(default=1.0, gt=0)
    """The register holds the value times this."""


class S7Address(StrictModel):
    area: str = Field(pattern=r"^(?:DB[1-9][0-9]{0,4}|I|Q|M)$")
    offset: int = Field(ge=0, le=65_531)
    bit: int | None = Field(default=None, ge=0, le=7)
    encoding: Encoding = "float32"


class BACnetAddress(StrictModel):
    object: Literal[
        "analog-input", "analog-output", "analog-value", "binary-input", "binary-output",
        "binary-value",
    ]  # fmt: skip
    instance: int = Field(ge=0, le=4_194_302)


class Point(StrictModel):
    """One value of the process."""

    name: str = Field(pattern=r"^[A-Za-z][A-Za-z0-9_]{0,63}$")
    description: str = Field(default="", pattern=_TEXT)
    unit: str = Field(default="", max_length=16)
    kind: Literal["measurement", "status", "setting", "switch"]
    """A measurement or status can only be read; a setting or switch can be changed."""
    value: float = 0.0
    swing: float = Field(default=0.0, ge=0)
    """How far a measurement moves up and down around its value."""
    period_seconds: float = Field(default=600.0, ge=1)
    follows: str | None = None
    """A switch. While it is off, the measurement or status is zero."""
    tracks: str | None = None
    """A setting a measurement stays close to, instead of ``value``."""
    modbus: ModbusAddress | None = None
    s7: S7Address | None = None
    bacnet: BACnetAddress | None = None

    @property
    def is_binary(self) -> bool:
        return self.kind in ("status", "switch")

    @property
    def is_writable(self) -> bool:
        return self.kind in ("setting", "switch")

    @model_validator(mode="after")
    def _check(self) -> Self:
        if self.is_writable and (self.follows or self.tracks or self.swing):
            raise ValueError(f"{self.name}: a {self.kind} has no follows, tracks or swing")
        if self.kind == "status" and (self.tracks or self.swing):
            raise ValueError(f"{self.name}: a status has no tracks or swing")
        if self.is_binary and self.value not in (0, 1):
            raise ValueError(f"{self.name}: the value of a {self.kind} is 0 or 1")
        if self.modbus is not None:
            single = self.modbus.table in ("coil", "discrete")
            if single != (self.modbus.encoding == "bool") or (single and not self.is_binary):
                raise ValueError(
                    f"{self.name}: coils and discrete inputs hold binary points as bool"
                )
        if self.s7 is not None and (self.s7.bit is not None) != (self.s7.encoding == "bool"):
            raise ValueError(f"{self.name}: an S7 address has a bit exactly if it is a bool")
        if self.bacnet is not None and self.bacnet.object.startswith("binary") != self.is_binary:
            raise ValueError(f"{self.name}: binary points belong in binary BACnet objects")
        return self


class ModbusDevice(StrictModel):
    unit_ids: tuple[int, ...] = Field(default=(1,), min_length=1, max_length=247)
    vendor_name: str = Field(default="", pattern=_TEXT)
    """Empty for a device that does not support reading its identification."""
    product_code: str = Field(default="", pattern=_TEXT)
    revision: str = Field(default="", pattern=_TEXT)
    vendor_url: str = Field(default="", pattern=_TEXT)
    product_name: str = Field(default="", pattern=_TEXT)
    model_name: str = Field(default="", pattern=_TEXT)
    application_name: str = Field(default="", pattern=_TEXT)
    coils: int = Field(default=256, ge=1, le=9_999)
    discrete_inputs: int = Field(default=256, ge=1, le=9_999)
    input_registers: int = Field(default=256, ge=1, le=9_999)
    holding_registers: int = Field(default=512, ge=1, le=9_999)

    @field_validator("unit_ids")
    @classmethod
    def _check_units(cls, value: tuple[int, ...]) -> tuple[int, ...]:
        if len(set(value)) != len(value) or not all(1 <= unit <= 247 for unit in value):
            raise ValueError("unit ids must be different numbers from 1 to 247")
        return value

    def size(self, table: str) -> int:
        return {
            "coil": self.coils,
            "discrete": self.discrete_inputs,
            "input": self.input_registers,
            "holding": self.holding_registers,
        }[table]


class S7Device(StrictModel):
    order_number: str = Field(pattern=r"^[\x20-\x7e]{1,20}$")
    hardware_version: int = Field(default=1, ge=0, le=255)
    firmware: tuple[int, int, int] = (3, 2, 6)
    system_name: str = Field(pattern=r"^[\x20-\x7e]{1,24}$")
    module_name: str = Field(pattern=r"^[\x20-\x7e]{1,24}$")
    module_type: str = Field(pattern=r"^[\x20-\x7e]{1,32}$")
    plant: str = Field(default="", pattern=r"^[\x20-\x7e]{0,32}$")
    pdu_size: int = Field(default=240, ge=112, le=960)
    data_blocks: dict[int, int] = Field(default_factory=dict, max_length=64)
    """Number and size in bytes of each data block."""
    code_blocks: dict[Literal["OB", "FB", "FC", "SFB", "SFC"], tuple[int, ...]] = Field(
        default_factory=dict
    )

    @field_validator("data_blocks")
    @classmethod
    def _check_blocks(cls, value: dict[int, int]) -> dict[int, int]:
        for number, size in value.items():
            if not (1 <= number <= 65_535 and 1 <= size <= 8_192):
                raise ValueError("data blocks are numbered from 1 to 65535, with 1 to 8192 bytes")
        return value

    @field_validator("code_blocks")
    @classmethod
    def _check_code(cls, value: dict[str, tuple[int, ...]]) -> dict[str, tuple[int, ...]]:
        if any(len(set(numbers)) != len(numbers) for numbers in value.values()):
            raise ValueError("block numbers must be different")
        if any(not 0 <= number <= 65_535 for numbers in value.values() for number in numbers):
            raise ValueError("block numbers go from 0 to 65535")
        return value


class BACnetDevice(StrictModel):
    device_id: int = Field(ge=0, le=4_194_302)
    vendor_id: int = Field(ge=0, le=65_535)
    vendor_name: str = Field(pattern=_TEXT)
    model_name: str = Field(pattern=_TEXT)
    firmware: str = Field(pattern=_TEXT)
    software: str = Field(pattern=_TEXT)
    object_name: str = Field(pattern=_TEXT)
    location: str = Field(default="", pattern=_TEXT)
    description: str = Field(default="", pattern=_TEXT)


class DeviceProfile(StrictModel):
    name: str = Field(pattern=_NAME.pattern)
    description: str = ""
    points: tuple[Point, ...] = Field(min_length=1, max_length=MAX_POINTS)
    modbus: ModbusDevice | None = None
    s7: S7Device | None = None
    bacnet: BACnetDevice | None = None

    @model_validator(mode="after")
    def _check(self) -> Self:
        kinds = {point.name: point.kind for point in self.points}
        if len(kinds) != len(self.points):
            raise ValueError("two points have the same name")
        for point in self.points:
            if point.follows is not None and kinds.get(point.follows) != "switch":
                raise ValueError(f"{point.name}: {point.follows!r} is not a switch")
            if point.tracks is not None and kinds.get(point.tracks) != "setting":
                raise ValueError(f"{point.name}: {point.tracks!r} is not a setting")
        self._check_modbus()
        self._check_s7()
        objects = [
            (point.bacnet.object, point.bacnet.instance) for point in self.points if point.bacnet
        ]
        if len(objects) != len(set(objects)):
            raise ValueError("two points are the same BACnet object")
        if objects and self.bacnet is None:
            raise ValueError("points have BACnet objects but the device has no bacnet section")
        return self

    def _check_modbus(self) -> None:
        used: set[tuple[str, int]] = set()
        for point in self.points:
            address = point.modbus
            if address is None:
                continue
            if self.modbus is None:
                raise ValueError("points have Modbus addresses but there is no modbus section")
            count = max(1, ENCODED_BYTES[address.encoding] // 2)
            if address.address + count > self.modbus.size(address.table):
                raise ValueError(f"{point.name}: outside the {address.table} table")
            cells = {(address.table, address.address + index) for index in range(count)}
            if used & cells:
                raise ValueError(f"{point.name}: Modbus address already used")
            used |= cells

    def _check_s7(self) -> None:
        used: set[tuple[str, int, int]] = set()
        for point in self.points:
            address = point.s7
            if address is None:
                continue
            if self.s7 is None:
                raise ValueError("points have S7 addresses but there is no s7 section")
            size = S7_AREA_BYTES
            if address.area.startswith("DB"):
                size = self.s7.data_blocks.get(int(address.area[2:]), 0)
            count = ENCODED_BYTES[address.encoding]
            if address.offset + count > size:
                raise ValueError(f"{point.name}: outside {address.area}")
            bits = range(8) if address.bit is None else (address.bit,)
            cells = {
                (address.area, address.offset + index, bit)
                for index in range(count)
                for bit in bits
            }
            if used & cells:
                raise ValueError(f"{point.name}: S7 address already used")
            used |= cells


S7_AREA_BYTES = 256
"""Size of the inputs, the outputs and the flags of an S7 device."""


def builtin_device_profiles() -> list[str]:
    root = resources.files(_PACKAGE).joinpath("profiles")
    return sorted(
        entry.name.removesuffix(".yaml")
        for entry in root.iterdir()
        if entry.is_file() and entry.name.endswith(".yaml")
    )


def load_builtin_device_profile(name: str) -> DeviceProfile:
    if name not in builtin_device_profiles():
        available = ", ".join(builtin_device_profiles())
        raise ProfileError(f"unknown device profile {name!r} (available: {available})")
    entry = resources.files(_PACKAGE).joinpath("profiles", f"{name}.yaml")
    return _load(entry, f"built-in device profile {name!r}")


def load_device_profile_file(path: Path) -> DeviceProfile:
    if not path.is_file():
        raise ProfileError(f"device profile {str(path)!r} is not a file")
    return _load(path, f"device profile {str(path)!r}")


def _load(entry: Traversable, label: str) -> DeviceProfile:
    try:
        with entry.open("rb") as handle:
            raw = handle.read(MAX_PROFILE_BYTES + 1)
    except OSError as exc:
        raise ProfileError(f"{label}: {exc.strerror or exc}") from exc
    if len(raw) > MAX_PROFILE_BYTES:
        raise ProfileError(f"{label} is larger than {MAX_PROFILE_BYTES} bytes")
    try:
        return DeviceProfile.model_validate(yaml.safe_load(raw))
    except yaml.YAMLError as exc:
        raise ProfileError(f"{label}: invalid YAML: {exc}") from exc
    except ValidationError as exc:
        raise ProfileError(format_validation_error(exc, f"{label} is invalid")) from exc
