"""CoAP messages (RFC 7252) and block-wise transfer options (RFC 7959)."""

import struct
from dataclasses import dataclass, field
from enum import IntEnum

VERSION = 1
PAYLOAD_MARKER = 0xFF
MAX_TOKEN_LENGTH = 8


class Type(IntEnum):
    CON = 0
    NON = 1
    ACK = 2
    RST = 3


# Codes: three bits of class and five bits of detail.
EMPTY = 0x00
GET = 0x01
POST = 0x02
PUT = 0x03
DELETE = 0x04
FETCH = 0x05
PATCH = 0x06
IPATCH = 0x07

CHANGED = 0x44
CONTENT = 0x45
CONTINUE = 0x5F
BAD_REQUEST = 0x80
BAD_OPTION = 0x82
NOT_FOUND = 0x84
METHOD_NOT_ALLOWED = 0x85
NOT_ACCEPTABLE = 0x86
REQUEST_ENTITY_INCOMPLETE = 0x88
PRECONDITION_FAILED = 0x8C
REQUEST_ENTITY_TOO_LARGE = 0x8D
PROXYING_NOT_SUPPORTED = 0xA5

METHOD_NAMES = {
    GET: "GET",
    POST: "POST",
    PUT: "PUT",
    DELETE: "DELETE",
    FETCH: "FETCH",
    PATCH: "PATCH",
    IPATCH: "iPATCH",
}

IF_MATCH = 1
URI_HOST = 3
ETAG = 4
IF_NONE_MATCH = 5
OBSERVE = 6
URI_PORT = 7
URI_PATH = 11
CONTENT_FORMAT = 12
URI_QUERY = 15
ACCEPT = 17
BLOCK2 = 23
BLOCK1 = 27
SIZE2 = 28
PROXY_URI = 35
PROXY_SCHEME = 39
SIZE1 = 60

OPTION_NAMES = {
    IF_MATCH: "If-Match",
    URI_HOST: "Uri-Host",
    ETAG: "ETag",
    IF_NONE_MATCH: "If-None-Match",
    OBSERVE: "Observe",
    URI_PORT: "Uri-Port",
    8: "Location-Path",
    9: "OSCORE",
    URI_PATH: "Uri-Path",
    CONTENT_FORMAT: "Content-Format",
    14: "Max-Age",
    URI_QUERY: "Uri-Query",
    16: "Hop-Limit",
    ACCEPT: "Accept",
    20: "Location-Query",
    BLOCK2: "Block2",
    BLOCK1: "Block1",
    SIZE2: "Size2",
    PROXY_URI: "Proxy-Uri",
    PROXY_SCHEME: "Proxy-Scheme",
    SIZE1: "Size1",
    252: "Echo",
    258: "No-Response",
    292: "Request-Tag",
}
TEXT_OPTIONS = frozenset({URI_HOST, 8, URI_PATH, URI_QUERY, 20, PROXY_URI, PROXY_SCHEME})
UINT_OPTIONS = frozenset({OBSERVE, URI_PORT, CONTENT_FORMAT, 14, 16, ACCEPT, SIZE2, SIZE1, 258})

LINK_FORMAT = 40


class CoAPError(Exception):
    """A datagram that is not a well-formed CoAP message."""


class BlockError(Exception):
    """A block option with a reserved or oversized value."""


def code_name(code: int) -> str:
    """A code in the usual notation, such as ``2.05``."""
    return f"{code >> 5}.{code & 0x1F:02d}"


def is_request(code: int) -> bool:
    return code >> 5 == 0 and code != EMPTY


@dataclass
class Message:
    type: Type
    code: int
    message_id: int
    token: bytes = b""
    options: list[tuple[int, bytes]] = field(default_factory=list)
    payload: bytes = b""

    def values(self, number: int) -> list[bytes]:
        return [value for option, value in self.options if option == number]

    def first(self, number: int) -> bytes | None:
        return next(iter(self.values(number)), None)

    def uint(self, number: int) -> int | None:
        value = self.first(number)
        return None if value is None else int.from_bytes(value, "big")

    def encode(self) -> bytes:
        first = VERSION << 6 | self.type << 4 | len(self.token)
        out = bytearray(struct.pack("!BBH", first, self.code, self.message_id) + self.token)
        previous = 0
        for number, value in sorted(self.options, key=lambda option: option[0]):
            delta, delta_extra = _extended(number - previous)
            length, length_extra = _extended(len(value))
            out.append(delta << 4 | length)
            out += delta_extra + length_extra + value
            previous = number
        if self.payload:
            out.append(PAYLOAD_MARKER)
            out += self.payload
        return bytes(out)


def _extended(value: int) -> tuple[int, bytes]:
    if value < 13:
        return value, b""
    if value < 269:
        return 13, bytes([value - 13])
    return 14, struct.pack("!H", value - 269)


def decode_header(data: bytes) -> tuple[Type, int, int]:
    """The type, code and message id of a datagram, however broken the rest is."""
    if len(data) < 4:
        raise CoAPError("shorter than a CoAP header")
    if data[0] >> 6 != VERSION:
        raise CoAPError(f"unknown version {data[0] >> 6}")
    return Type(data[0] >> 4 & 3), data[1], int.from_bytes(data[2:4], "big")


def decode(data: bytes) -> Message:
    kind, code, message_id = decode_header(data)
    token_length = data[0] & 0x0F
    if token_length > MAX_TOKEN_LENGTH:
        raise CoAPError(f"reserved token length {token_length}")
    if code == EMPTY and len(data) > 4:
        raise CoAPError("empty message with content")
    position = 4 + token_length
    if position > len(data):
        raise CoAPError("token runs past the end")
    message = Message(kind, code, message_id, data[4:position])
    number = 0
    while position < len(data):
        byte = data[position]
        position += 1
        if byte == PAYLOAD_MARKER:
            if position == len(data):
                raise CoAPError("payload marker without a payload")
            message.payload = data[position:]
            break
        delta, position = _read_extended(data, position, byte >> 4)
        length, position = _read_extended(data, position, byte & 0x0F)
        number += delta
        if number > 0xFFFF:
            raise CoAPError("option number out of range")
        if position + length > len(data):
            raise CoAPError("option runs past the end")
        message.options.append((number, data[position : position + length]))
        position += length
    return message


def _read_extended(data: bytes, position: int, nibble: int) -> tuple[int, int]:
    if nibble < 13:
        return nibble, position
    if nibble == 15:
        raise CoAPError("reserved option delta or length")
    size = nibble - 12
    if position + size > len(data):
        raise CoAPError("option header runs past the end")
    value = int.from_bytes(data[position : position + size], "big")
    return value + (13 if nibble == 13 else 269), position + size


def uint(value: int) -> bytes:
    """An unsigned integer option value, without leading zero bytes."""
    return value.to_bytes((value.bit_length() + 7) // 8, "big")


@dataclass(frozen=True)
class Block:
    """The value of a Block1 or Block2 option."""

    number: int
    more: bool
    exponent: int
    """The size exponent: a block holds ``2 ** (exponent + 4)`` bytes."""

    @property
    def size(self) -> int:
        return 1 << (self.exponent + 4)

    @property
    def offset(self) -> int:
        return self.number * self.size

    def encode(self) -> bytes:
        return uint(self.number << 4 | self.more << 3 | self.exponent)

    @classmethod
    def decode(cls, value: bytes) -> "Block":
        if len(value) > 3:
            raise BlockError("block option longer than 3 bytes")
        number = int.from_bytes(value, "big")
        if number & 7 == 7:
            raise BlockError("reserved block size")
        return cls(number >> 4, bool(number & 8), number & 7)


def option_text(number: int, value: bytes) -> str:
    """An option value for the record."""
    if number in TEXT_OPTIONS:
        return value.decode("utf-8", "replace")
    if number in (BLOCK1, BLOCK2):
        try:
            block = Block.decode(value)
        except BlockError:
            return value.hex()
        return f"{block.number}/{int(block.more)}/{block.size}"
    if number in UINT_OPTIONS and len(value) <= 4:
        return str(int.from_bytes(value, "big"))
    return value.hex()
