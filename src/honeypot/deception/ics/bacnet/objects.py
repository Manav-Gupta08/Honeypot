"""The objects of the device and their properties."""

import math
import struct
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import IntEnum

from honeypot.deception.ics.bacnet.codec import (
    OBJECT_TYPES,
    Element,
    ObjectID,
    Tag,
    bits,
    boolean,
    enumerated,
    object_id,
    real,
    tag,
    text,
    unsigned,
)
from honeypot.deception.ics.process import Process
from honeypot.deception.ics.profile import BACnetDevice, DeviceProfile, Point

DEVICE = OBJECT_TYPES["device"]
ANY_DEVICE = 0x3FFFFF
"""The instance that stands for whichever device receives the request."""
MAX_APDU_BYTES = 1476
PRIORITIES = 16
_PROTOCOL_REVISION = 9
_NO_SEGMENTATION = 3
_SERVICES = (12, 14, 15, 16, 17, 20, 32, 33, 34, 36)
"""Bits of the supported services: reading, writing, control, time, who-has and who-is."""
_SERVICE_BITS = 40
_OBJECT_TYPE_BITS = 51
_UNITS = {
    "A": 3, "V": 5, "%": 98, "Hz": 27, "m": 31, "W": 47, "kW": 48, "Pa": 53, "kPa": 54, "bar": 55,
    "C": 62, "F": 64, "l/s": 87, "ppm": 96, "rpm": 104, "m3/h": 135,
}  # fmt: skip
_NO_UNITS = 95


class Property(IntEnum):
    ALL = 8
    APDU_TIMEOUT = 11
    APPLICATION_SOFTWARE_VERSION = 12
    DATABASE_REVISION = 155
    DESCRIPTION = 28
    DEVICE_ADDRESS_BINDING = 30
    EVENT_STATE = 36
    FIRMWARE_REVISION = 44
    LOCAL_DATE = 56
    LOCAL_TIME = 57
    LOCATION = 58
    MAX_APDU_LENGTH_ACCEPTED = 62
    MODEL_NAME = 70
    NUMBER_OF_APDU_RETRIES = 73
    OBJECT_IDENTIFIER = 75
    OBJECT_LIST = 76
    OBJECT_NAME = 77
    OBJECT_TYPE = 79
    OPTIONAL = 80
    OUT_OF_SERVICE = 81
    POLARITY = 84
    PRESENT_VALUE = 85
    PRIORITY_ARRAY = 87
    PROTOCOL_OBJECT_TYPES_SUPPORTED = 96
    PROTOCOL_SERVICES_SUPPORTED = 97
    PROTOCOL_VERSION = 98
    RELINQUISH_DEFAULT = 104
    REQUIRED = 105
    SEGMENTATION_SUPPORTED = 107
    STATUS_FLAGS = 111
    SYSTEM_STATUS = 112
    UNITS = 117
    UTC_OFFSET = 119
    VENDOR_IDENTIFIER = 120
    VENDOR_NAME = 121
    PROTOCOL_REVISION = 139


_OPTIONAL = {
    Property.DESCRIPTION,
    Property.LOCATION,
    Property.LOCAL_DATE,
    Property.LOCAL_TIME,
    Property.UTC_OFFSET,
}


def property_name(number: int) -> str:
    try:
        return Property(number).name.lower().replace("_", "-")
    except ValueError:
        return f"property-{number}"


class Failure(IntEnum):
    """Error codes."""

    INVALID_DATA_TYPE = 9
    PASSWORD_FAILURE = 26
    SERVICE_REQUEST_DENIED = 29
    UNKNOWN_OBJECT = 31
    UNKNOWN_PROPERTY = 32
    VALUE_OUT_OF_RANGE = 37
    WRITE_ACCESS_DENIED = 40
    INVALID_ARRAY_INDEX = 42
    NOT_AN_ARRAY = 50


_ERROR_CLASSES = {
    Failure.UNKNOWN_OBJECT: 1,
    Failure.PASSWORD_FAILURE: 4,
    Failure.SERVICE_REQUEST_DENIED: 5,
}


class ObjectError(Exception):
    """A property cannot be read or written, or a service is refused."""

    def __init__(self, failure: Failure) -> None:
        super().__init__(failure.name)
        self.failure = failure

    def encode(self) -> bytes:
        error_class = _ERROR_CLASSES.get(self.failure, 2)
        return enumerated(error_class) + enumerated(self.failure)


@dataclass
class DeviceState:
    """What one source address did to the device."""

    commands: dict[str, dict[int, float]] = field(default_factory=dict)
    """Written values by point and priority. The lowest priority number wins."""
    silent: bool = False
    silent_until: float | None = None
    """Moment, on the monotonic clock, at which the device answers again by itself."""
    clock_offset: timedelta = timedelta()

    def changed(self) -> dict[str, float]:
        return {name: slots[min(slots)] for name, slots in self.commands.items() if slots}


class Objects:
    """Reads and writes properties. Everything that changes is kept in the caller's state."""

    def __init__(self, profile: DeviceProfile, device_id: int | None = None) -> None:
        if profile.bacnet is None:  # pragma: no cover - the settings check this
            raise ValueError("the profile has no bacnet section")
        self.device: BACnetDevice = profile.bacnet
        self.device_id = ObjectID(DEVICE, self.device.device_id if device_id is None else device_id)
        self._process = Process(profile.points)
        self.points: dict[ObjectID, Point] = {
            ObjectID(OBJECT_TYPES[point.bacnet.object], point.bacnet.instance): point
            for point in profile.points
            if point.bacnet is not None
        }

    @property
    def ids(self) -> list[ObjectID]:
        return [self.device_id, *sorted(self.points)]

    def resolve(self, wanted: ObjectID) -> ObjectID:
        """The object a request means. Raises :class:`ObjectError` if there is none."""
        if wanted == ObjectID(DEVICE, ANY_DEVICE):
            return self.device_id
        if wanted != self.device_id and wanted not in self.points:
            raise ObjectError(Failure.UNKNOWN_OBJECT)
        return wanted

    def name(self, target: ObjectID) -> str:
        return self.device.object_name if target == self.device_id else self.points[target].name

    def find(self, name: str) -> ObjectID | None:
        return next((target for target in self.ids if self.name(target) == name), None)

    # Reading

    def properties(self, target: ObjectID, state: DeviceState) -> dict[int, bytes | list[bytes]]:
        """Every property of an object, with an array as a list of its elements."""
        common: dict[int, bytes | list[bytes]] = {
            Property.OBJECT_IDENTIFIER: object_id(target),
            Property.OBJECT_NAME: text(self.name(target)),
            Property.OBJECT_TYPE: enumerated(target.type),
        }
        if target == self.device_id:
            return common | self._device_properties(state)
        return common | self._point_properties(target, state)

    def _device_properties(self, state: DeviceState) -> dict[int, bytes | list[bytes]]:
        device = self.device
        now = datetime.now(UTC) + state.clock_offset
        date = bytes([now.year - 1900, now.month, now.day, now.isoweekday()])
        time = bytes([now.hour, now.minute, now.second, now.microsecond // 10_000])
        values: dict[int, bytes | list[bytes]] = {
            Property.SYSTEM_STATUS: enumerated(0),
            Property.VENDOR_NAME: text(device.vendor_name),
            Property.VENDOR_IDENTIFIER: unsigned(device.vendor_id),
            Property.MODEL_NAME: text(device.model_name),
            Property.FIRMWARE_REVISION: text(device.firmware),
            Property.APPLICATION_SOFTWARE_VERSION: text(device.software),
            Property.PROTOCOL_VERSION: unsigned(1),
            Property.PROTOCOL_REVISION: unsigned(_PROTOCOL_REVISION),
            Property.PROTOCOL_SERVICES_SUPPORTED: bits(
                bit in _SERVICES for bit in range(_SERVICE_BITS)
            ),
            Property.PROTOCOL_OBJECT_TYPES_SUPPORTED: bits(
                bit in OBJECT_TYPES.values() for bit in range(_OBJECT_TYPE_BITS)
            ),
            Property.OBJECT_LIST: [object_id(target) for target in self.ids],
            Property.MAX_APDU_LENGTH_ACCEPTED: unsigned(MAX_APDU_BYTES),
            Property.SEGMENTATION_SUPPORTED: enumerated(_NO_SEGMENTATION),
            Property.APDU_TIMEOUT: unsigned(3000),
            Property.NUMBER_OF_APDU_RETRIES: unsigned(3),
            Property.DEVICE_ADDRESS_BINDING: b"",
            Property.DATABASE_REVISION: unsigned(1),
            Property.LOCAL_DATE: tag(Tag.DATE, date),
            Property.LOCAL_TIME: tag(Tag.TIME, time),
            Property.UTC_OFFSET: tag(Tag.INTEGER, b"\0"),
        }
        if device.location:
            values[Property.LOCATION] = text(device.location)
        if device.description:
            values[Property.DESCRIPTION] = text(device.description)
        return values

    def _point_properties(
        self, target: ObjectID, state: DeviceState
    ) -> dict[int, bytes | list[bytes]]:
        point = self.points[target]
        value = self._process.values(state.changed())[point.name]
        values: dict[int, bytes | list[bytes]] = {
            Property.PRESENT_VALUE: self._encode(point, value),
            Property.STATUS_FLAGS: bits([False] * 4),
            Property.EVENT_STATE: enumerated(0),
            Property.OUT_OF_SERVICE: boolean(False),
        }
        if point.description:
            values[Property.DESCRIPTION] = text(point.description)
        if not point.is_binary:
            values[Property.UNITS] = enumerated(_UNITS.get(point.unit, _NO_UNITS))
        elif target.type != OBJECT_TYPES["binary-value"]:
            values[Property.POLARITY] = enumerated(0)
        if point.is_writable:
            slots = state.commands.get(point.name, {})
            values[Property.PRIORITY_ARRAY] = [
                self._encode(point, slots[priority]) if priority in slots else tag(Tag.NULL, b"")
                for priority in range(1, PRIORITIES + 1)
            ]
            values[Property.RELINQUISH_DEFAULT] = self._encode(point, point.value)
        return values

    @staticmethod
    def _encode(point: Point, value: float) -> bytes:
        return enumerated(int(value)) if point.is_binary else real(value)

    def read(self, target: ObjectID, number: int, index: int | None, state: DeviceState) -> bytes:
        value = self.properties(target, state).get(number)
        if value is None:
            raise ObjectError(Failure.UNKNOWN_PROPERTY)
        if isinstance(value, bytes):
            if index is not None:
                raise ObjectError(Failure.NOT_AN_ARRAY)
            return value
        if index is None:
            return b"".join(value)
        if index == 0:
            return unsigned(len(value))
        if index > len(value):
            raise ObjectError(Failure.INVALID_ARRAY_INDEX)
        return value[index - 1]

    def select(self, target: ObjectID, number: int, state: DeviceState) -> list[int]:
        """The properties meant by a number, which may stand for all or some of them."""
        if number not in (Property.ALL, Property.REQUIRED, Property.OPTIONAL):
            return [number]
        existing = self.properties(target, state)
        if number == Property.ALL:
            return list(existing)
        wanted = number == Property.OPTIONAL
        return [known for known in existing if (known in _OPTIONAL) == wanted]

    # Writing

    def write(
        self,
        target: ObjectID,
        number: int,
        index: int | None,
        value: tuple[Element, ...],
        priority: int,
        state: DeviceState,
    ) -> Point:
        """Command a point and return it. Raises :class:`ObjectError` if that is refused."""
        point = self.points.get(target)
        if number not in self.properties(target, state):
            raise ObjectError(Failure.UNKNOWN_PROPERTY)
        if point is None or number != Property.PRESENT_VALUE or not point.is_writable:
            raise ObjectError(Failure.WRITE_ACCESS_DENIED)
        if index is not None:
            raise ObjectError(Failure.NOT_AN_ARRAY)
        if len(value) != 1 or value[0].is_context:
            raise ObjectError(Failure.INVALID_DATA_TYPE)
        slots = state.commands.setdefault(point.name, {})
        element = value[0]
        if element.number == Tag.NULL:
            slots.pop(priority, None)
        else:
            slots[priority] = self._decode(point, element)
        return point

    @staticmethod
    def _decode(point: Point, element: Element) -> float:
        if point.is_binary:
            if element.number != Tag.ENUMERATED or not element.data:
                raise ObjectError(Failure.INVALID_DATA_TYPE)
            number = int.from_bytes(element.data, "big")
            if number > 1:
                raise ObjectError(Failure.VALUE_OUT_OF_RANGE)
            return number
        if element.number != Tag.REAL or len(element.data) != 4:
            raise ObjectError(Failure.INVALID_DATA_TYPE)
        (value,) = struct.unpack(">f", element.data)
        if not math.isfinite(value):
            raise ObjectError(Failure.VALUE_OUT_OF_RANGE)
        return float(value)
