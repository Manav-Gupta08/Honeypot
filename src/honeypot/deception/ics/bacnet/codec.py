"""BACnet/IP messages, as defined by ANSI/ASHRAE 135.

Each datagram has three layers: BVLC (annex J) for IP networks, NPDU for routing and
APDU for the request itself. Values are tagged: application tags carry a type, context
tags a position, and opening and closing tags enclose a group.
"""

import struct
from collections.abc import Iterable
from dataclasses import dataclass
from enum import IntEnum

MAX_NESTING = 8


class BACnetError(Exception):
    """The bytes are not a valid BACnet/IP message."""


class BVLC(IntEnum):
    RESULT = 0x00
    WRITE_BROADCAST_TABLE = 0x01
    READ_BROADCAST_TABLE = 0x02
    FORWARDED = 0x04
    REGISTER_FOREIGN_DEVICE = 0x05
    READ_FOREIGN_DEVICES = 0x06
    DELETE_FOREIGN_DEVICE = 0x08
    DISTRIBUTE_BROADCAST = 0x09
    UNICAST = 0x0A
    BROADCAST = 0x0B


class Tag(IntEnum):
    """Application tags."""

    NULL = 0
    BOOLEAN = 1
    UNSIGNED = 2
    INTEGER = 3
    REAL = 4
    DOUBLE = 5
    OCTETS = 6
    TEXT = 7
    BITS = 8
    ENUMERATED = 9
    DATE = 10
    TIME = 11
    OBJECT = 12


class Kind(IntEnum):
    """Types of APDUs."""

    CONFIRMED = 0
    UNCONFIRMED = 1
    SIMPLE_ACK = 2
    COMPLEX_ACK = 3
    ERROR = 5
    REJECT = 6
    ABORT = 7


class Reject(IntEnum):
    INVALID_PARAMETER_TYPE = 3
    INVALID_TAG = 4
    MISSING_PARAMETER = 5
    OUT_OF_RANGE = 6
    UNRECOGNIZED_SERVICE = 9


class RequestRejected(Exception):
    """The parameters of a request are wrong."""

    def __init__(self, reason: Reject) -> None:
        super().__init__(reason.name)
        self.reason = reason


OBJECT_TYPES = {
    "analog-input": 0,
    "analog-output": 1,
    "analog-value": 2,
    "binary-input": 3,
    "binary-output": 4,
    "binary-value": 5,
    "device": 8,
}
_OBJECT_NAMES = {number: name for name, number in OBJECT_TYPES.items()}


@dataclass(frozen=True, order=True)
class ObjectID:
    type: int
    instance: int

    def __str__(self) -> str:
        return f"{_OBJECT_NAMES.get(self.type, self.type)},{self.instance}"

    def encode(self) -> bytes:
        return struct.pack(">I", self.type << 22 | self.instance)

    @classmethod
    def decode(cls, data: bytes) -> "ObjectID":
        if len(data) != 4:
            raise RequestRejected(Reject.INVALID_PARAMETER_TYPE)
        number = int.from_bytes(data, "big")
        return cls(number >> 22, number & 0x3FFFFF)


# Layers


def bvlc(function: int, payload: bytes) -> bytes:
    return struct.pack(">BBH", 0x81, function, len(payload) + 4) + payload


def parse_bvlc(data: bytes) -> tuple[int, bytes]:
    if len(data) < 4 or data[0] != 0x81:
        raise BACnetError("not a BACnet/IP datagram")
    if int.from_bytes(data[2:4], "big") != len(data):
        raise BACnetError("length does not match the datagram")
    return data[1], data[4:]


@dataclass(frozen=True)
class NPDU:
    payload: bytes
    is_network_message: bool = False
    destination: int | None = None
    """Number of the network the message is for, if it is not the local one."""
    source: bytes = b""
    """Network, length and address of a sender behind a router."""


def parse_npdu(data: bytes) -> NPDU:
    if len(data) < 2 or data[0] != 1:
        raise BACnetError("unknown BACnet version")
    control = data[1]
    offset = 2
    destination: int | None = None
    source = b""
    for flag in (0x20, 0x08):
        if not control & flag:
            continue
        end = offset + 3 + (data[offset + 2] if len(data) > offset + 2 else 0)
        if end > len(data):
            raise BACnetError("network address cut off")
        if flag == 0x20:
            destination = int.from_bytes(data[offset : offset + 2], "big")
        else:
            source = data[offset:end]
        offset = end
    if control & 0x20:
        offset += 1  # hop count
    if offset >= len(data):
        raise BACnetError("network message cut off")
    return NPDU(data[offset:], bool(control & 0x80), destination, source)


def encode_npdu(payload: bytes, request: NPDU) -> bytes:
    """The answer to a request, addressed to its sender."""
    if request.source:
        return b"\x01\x20" + request.source + b"\xff" + payload
    return b"\x01\x00" + payload


# Tags


def tag(number: int, data: bytes, *, context: bool = False) -> bytes:
    size = len(data)
    first = number << 4 if number < 15 else 0xF0
    head = bytes([first | (8 if context else 0) | min(size, 5)])
    if number >= 15:
        head += bytes([number])
    if size >= 254:
        head += b"\xfe" + struct.pack(">H", size)
    elif size >= 5:
        head += bytes([size])
    return head + data


def context(number: int, data: bytes) -> bytes:
    return tag(number, data, context=True)


def group(number: int, data: bytes) -> bytes:
    """Data between an opening and a closing tag."""
    return bytes([number << 4 | 0x0E]) + data + bytes([number << 4 | 0x0F])


def number(value: int) -> bytes:
    """An unsigned number in as few bytes as possible."""
    return value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")


def unsigned(value: int) -> bytes:
    return tag(Tag.UNSIGNED, number(value))


def enumerated(value: int) -> bytes:
    return tag(Tag.ENUMERATED, number(value))


def boolean(value: bool) -> bytes:
    return bytes([Tag.BOOLEAN << 4 | value])


def real(value: float) -> bytes:
    return tag(Tag.REAL, struct.pack(">f", value))


def text(value: str) -> bytes:
    return tag(Tag.TEXT, b"\0" + value.encode())


def bits(values: Iterable[bool]) -> bytes:
    listed = list(values)
    packed = bytearray((len(listed) + 7) // 8)
    for index, value in enumerate(listed):
        if value:
            packed[index // 8] |= 0x80 >> index % 8
    return tag(Tag.BITS, bytes([-len(listed) % 8]) + packed)


def object_id(value: ObjectID) -> bytes:
    return tag(Tag.OBJECT, value.encode())


@dataclass(frozen=True)
class Element:
    """A decoded tag, with the tags it encloses if it is a group."""

    number: int
    is_context: bool
    data: bytes = b""
    children: "tuple[Element, ...] | None" = None

    def unsigned(self) -> int:
        if not 1 <= len(self.data) <= 4:
            raise RequestRejected(Reject.INVALID_PARAMETER_TYPE)
        return int.from_bytes(self.data, "big")

    def text(self) -> str:
        """A character string. The first byte names the character set."""
        if not self.data:
            raise RequestRejected(Reject.INVALID_PARAMETER_TYPE)
        charset = {0: "utf-8", 4: "utf-16-be", 5: "latin-1"}.get(self.data[0], "latin-1")
        return self.data[1:].decode(charset, errors="replace")

    def describe(self) -> str:
        """The value as text, for the recorded request."""
        if self.children is not None:
            return "{" + " ".join(child.describe() for child in self.children) + "}"
        if self.is_context:
            return self.data.hex()
        size = len(self.data)
        match self.number:
            case Tag.NULL:
                return "null"
            case Tag.BOOLEAN:
                return "true" if self.data != b"\0" else "false"
            case Tag.UNSIGNED | Tag.ENUMERATED if 0 < size <= 8:
                return str(int.from_bytes(self.data, "big"))
            case Tag.INTEGER if 0 < size <= 8:
                return str(int.from_bytes(self.data, "big", signed=True))
            case Tag.REAL if size == 4:
                return f"{struct.unpack('>f', self.data)[0]:.7g}"
            case Tag.TEXT if size:
                return repr(self.text())
            case Tag.OBJECT if size == 4:
                return str(ObjectID.decode(self.data))
        return self.data.hex()


def parse_tags(data: bytes) -> list[Element]:
    """All tags in the parameters of a request."""
    elements, offset = _parse_group(data, 0, None, 0)
    if offset != len(data):  # pragma: no cover - a group ends at its closing tag or the end
        raise RequestRejected(Reject.INVALID_TAG)
    return elements


def _parse_group(
    data: bytes, offset: int, opened: int | None, depth: int
) -> tuple[list[Element], int]:
    if depth > MAX_NESTING:
        raise RequestRejected(Reject.INVALID_TAG)
    elements: list[Element] = []
    try:
        while offset < len(data):
            first = data[offset]
            offset += 1
            tag_number, is_context, size = first >> 4, bool(first & 8), first & 7
            if tag_number == 15:
                tag_number = data[offset]
                offset += 1
            if is_context and size == 6:
                children, offset = _parse_group(data, offset, tag_number, depth + 1)
                elements.append(Element(tag_number, True, children=tuple(children)))
                continue
            if is_context and size == 7:
                if tag_number != opened:
                    raise RequestRejected(Reject.INVALID_TAG)
                return elements, offset
            if not is_context and tag_number == Tag.BOOLEAN:
                elements.append(Element(tag_number, False, bytes([size])))
                continue
            if size == 5:
                size = data[offset]
                offset += 1
                width = {254: 2, 255: 4}.get(size, 0)
                if width:
                    size = int.from_bytes(data[offset : offset + width], "big")
                    offset += width
            elif size > 5:
                raise RequestRejected(Reject.INVALID_TAG)
            if offset + size > len(data):
                raise RequestRejected(Reject.MISSING_PARAMETER)
            elements.append(Element(tag_number, is_context, data[offset : offset + size]))
            offset += size
    except IndexError:
        raise RequestRejected(Reject.MISSING_PARAMETER) from None
    if opened is not None:
        raise RequestRejected(Reject.MISSING_PARAMETER)
    return elements, offset


class Parameters:
    """Takes the context tags of a request one after the other."""

    def __init__(self, elements: Iterable[Element]) -> None:
        self._elements = list(elements)
        self._next = 0

    def __bool__(self) -> bool:
        return self._next < len(self._elements)

    def optional(self, number: int) -> Element | None:
        if self and self._elements[self._next].is_context:
            element = self._elements[self._next]
            if element.number == number:
                self._next += 1
                return element
        return None

    def required(self, number: int) -> Element:
        element = self.optional(number)
        if element is None:
            raise RequestRejected(Reject.INVALID_TAG if self else Reject.MISSING_PARAMETER)
        return element

    def group(self, number: int) -> tuple[Element, ...]:
        element = self.required(number)
        if element.children is None:
            raise RequestRejected(Reject.INVALID_TAG)
        return element.children

    def object(self, number: int) -> ObjectID:
        return ObjectID.decode(self.required(number).data)

    def number(self, number: int) -> int | None:
        element = self.optional(number)
        return None if element is None else element.unsigned()
