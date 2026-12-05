"""BSON, the binary document format of MongoDB.

Decoding checks every length and terminator and limits nesting, so a malformed or
hostile document raises :class:`BSONError` instead of being misread. Values that
Python has no type for keep their BSON type in small wrapper classes, so documents
read from a client are written back unchanged.
"""

import os
import struct
import time
from dataclasses import dataclass
from typing import Any

MAX_DEPTH = 100

_INT32 = struct.Struct("<i")
_INT64 = struct.Struct("<q")
_DOUBLE = struct.Struct("<d")


class BSONError(ValueError):
    """A document is not valid BSON."""


class Int64(int):
    """A 64-bit integer, kept apart from 32-bit ones."""

    def __repr__(self) -> str:
        return f"Int64({int(self)})"


@dataclass(frozen=True)
class ObjectId:
    binary: bytes

    def __str__(self) -> str:
        return self.binary.hex()

    @property
    def generation_time(self) -> int:
        return int.from_bytes(self.binary[:4], "big")


_OID_PROCESS = os.urandom(5)
_oid_counter = int.from_bytes(os.urandom(3), "big")


def new_object_id(timestamp: float | None = None) -> ObjectId:
    """An ObjectId made the way a server makes one: time, process value and counter."""
    global _oid_counter
    _oid_counter = (_oid_counter + 1) & 0xFFFFFF
    seconds = int(time.time() if timestamp is None else timestamp) & 0xFFFFFFFF
    return ObjectId(seconds.to_bytes(4, "big") + _OID_PROCESS + _oid_counter.to_bytes(3, "big"))


@dataclass(frozen=True)
class DateTime:
    """Milliseconds since the Unix epoch."""

    milliseconds: int


@dataclass(frozen=True)
class Binary:
    subtype: int
    data: bytes


@dataclass(frozen=True)
class Regex:
    pattern: str
    options: str


@dataclass(frozen=True)
class Timestamp:
    time: int
    increment: int


@dataclass(frozen=True)
class Code:
    code: str
    scope: dict[str, Any] | None = None


@dataclass(frozen=True)
class Decimal128:
    binary: bytes


@dataclass(frozen=True)
class DBPointer:
    namespace: str
    oid: ObjectId


class _Singleton:
    def __init__(self, name: str, code: int) -> None:
        self.name = name
        self.code = code

    def __repr__(self) -> str:
        return self.name


UNDEFINED = _Singleton("Undefined", 0x06)
MIN_KEY = _Singleton("MinKey", 0xFF)
MAX_KEY = _Singleton("MaxKey", 0x7F)


class Symbol(str):
    """A deprecated BSON symbol, read and written as such."""


def _cstring(data: bytes, offset: int, end: int) -> tuple[str, int]:
    terminator = data.find(b"\x00", offset, end)
    if terminator < 0:
        raise BSONError("unterminated string")
    return data[offset:terminator].decode("utf-8", "surrogateescape"), terminator + 1


def _string(data: bytes, offset: int, end: int) -> tuple[str, int]:
    if offset + 4 > end:
        raise BSONError("truncated string length")
    (length,) = _INT32.unpack_from(data, offset)
    start = offset + 4
    if length < 1 or start + length > end or data[start + length - 1] != 0:
        raise BSONError("invalid string length")
    return data[start : start + length - 1].decode("utf-8", "surrogateescape"), start + length


def decode_document(
    data: bytes, offset: int = 0, limit: int | None = None
) -> tuple[dict[str, Any], int]:
    """Decode the document at ``offset``, which must end by ``limit``.

    Return it and the offset after it.
    """
    return _document(data, offset, len(data) if limit is None else limit, 0)


def decode(data: bytes) -> dict[str, Any]:
    """Decode exactly one document."""
    document, end = decode_document(data)
    if end != len(data):
        raise BSONError("trailing bytes after document")
    return document


def _document(data: bytes, offset: int, limit: int, depth: int) -> tuple[dict[str, Any], int]:
    if depth > MAX_DEPTH:
        raise BSONError("document nested too deeply")
    if offset + 5 > limit:
        raise BSONError("truncated document")
    (length,) = _INT32.unpack_from(data, offset)
    end = offset + length
    if length < 5 or end > limit or data[end - 1] != 0:
        raise BSONError("invalid document length")
    position = offset + 4
    document: dict[str, Any] = {}
    while position < end - 1:
        kind = data[position]
        name, position = _cstring(data, position + 1, end - 1)
        value, position = _value(kind, data, position, end - 1, depth)
        document[name] = value
    if position != end - 1:
        raise BSONError("element overruns its document")
    return document, end


def _need(position: int, size: int, end: int) -> None:
    if position + size > end:
        raise BSONError("truncated value")


def _value(kind: int, data: bytes, position: int, end: int, depth: int) -> tuple[Any, int]:
    if kind == 0x01:
        _need(position, 8, end)
        return _DOUBLE.unpack_from(data, position)[0], position + 8
    if kind in (0x02, 0x0D, 0x0E):
        text, position = _string(data, position, end)
        if kind == 0x0D:
            return Code(text), position
        return (Symbol(text) if kind == 0x0E else text), position
    if kind in (0x03, 0x04):
        document, position = _document(data, position, end, depth + 1)
        return (list(document.values()) if kind == 0x04 else document), position
    if kind == 0x05:
        _need(position, 5, end)
        (length,) = _INT32.unpack_from(data, position)
        subtype = data[position + 4]
        start = position + 5
        if length < 0 or start + length > end:
            raise BSONError("invalid binary length")
        return Binary(subtype, data[start : start + length]), start + length
    if kind == 0x06:
        return UNDEFINED, position
    if kind == 0x07:
        _need(position, 12, end)
        return ObjectId(data[position : position + 12]), position + 12
    if kind == 0x08:
        _need(position, 1, end)
        if data[position] not in (0, 1):
            raise BSONError("invalid boolean")
        return data[position] == 1, position + 1
    if kind == 0x09:
        _need(position, 8, end)
        return DateTime(_INT64.unpack_from(data, position)[0]), position + 8
    if kind == 0x0A:
        return None, position
    if kind == 0x0B:
        pattern, position = _cstring(data, position, end)
        options, position = _cstring(data, position, end)
        return Regex(pattern, options), position
    if kind == 0x0C:
        namespace, position = _string(data, position, end)
        _need(position, 12, end)
        return DBPointer(namespace, ObjectId(data[position : position + 12])), position + 12
    if kind == 0x0F:
        _need(position, 4, end)
        (length,) = _INT32.unpack_from(data, position)
        limit = position + length
        if length < 14 or limit > end:
            raise BSONError("invalid code with scope length")
        code, inner = _string(data, position + 4, limit)
        scope, inner = _document(data, inner, limit, depth + 1)
        if inner != limit:
            raise BSONError("invalid code with scope length")
        return Code(code, scope), limit
    if kind == 0x10:
        _need(position, 4, end)
        return _INT32.unpack_from(data, position)[0], position + 4
    if kind == 0x11:
        _need(position, 8, end)
        increment, seconds = struct.unpack_from("<II", data, position)
        return Timestamp(seconds, increment), position + 8
    if kind == 0x12:
        _need(position, 8, end)
        return Int64(_INT64.unpack_from(data, position)[0]), position + 8
    if kind == 0x13:
        _need(position, 16, end)
        return Decimal128(data[position : position + 16]), position + 16
    if kind == 0xFF:
        return MIN_KEY, position
    if kind == 0x7F:
        return MAX_KEY, position
    raise BSONError(f"unknown element type 0x{kind:02x}")


def encode(document: dict[str, Any]) -> bytes:
    """Encode a document."""
    return _encode_document(document, 0)


def _encode_cstring(text: str) -> bytes:
    raw = text.encode("utf-8", "surrogateescape")
    if b"\x00" in raw:
        raise BSONError("key or pattern contains a NUL byte")
    return raw + b"\x00"


def _encode_string(text: str) -> bytes:
    raw = text.encode("utf-8", "surrogateescape") + b"\x00"
    return _INT32.pack(len(raw)) + raw


def _encode_document(document: dict[str, Any], depth: int) -> bytes:
    if depth > MAX_DEPTH:
        raise BSONError("document nested too deeply")
    body = b"".join(_encode_element(name, value, depth) for name, value in document.items())
    return _INT32.pack(len(body) + 5) + body + b"\x00"


def _encode_element(name: str, value: Any, depth: int) -> bytes:
    kind, payload = _encode_value(value, depth)
    return bytes([kind]) + _encode_cstring(name) + payload


def _encode_value(value: Any, depth: int) -> tuple[int, bytes]:
    if isinstance(value, bool):
        return 0x08, b"\x01" if value else b"\x00"
    if isinstance(value, Int64):
        return 0x12, _INT64.pack(int(value))
    if isinstance(value, int):
        if -(2**31) <= value < 2**31:
            return 0x10, _INT32.pack(value)
        if -(2**63) <= value < 2**63:
            return 0x12, _INT64.pack(value)
        return 0x01, _DOUBLE.pack(float(value))
    if isinstance(value, float):
        return 0x01, _DOUBLE.pack(value)
    if isinstance(value, Symbol):
        return 0x0E, _encode_string(value)
    if isinstance(value, str):
        return 0x02, _encode_string(value)
    if isinstance(value, dict):
        return 0x03, _encode_document(value, depth + 1)
    if isinstance(value, list | tuple):
        return 0x04, _encode_document({str(i): item for i, item in enumerate(value)}, depth + 1)
    if value is None:
        return 0x0A, b""
    if isinstance(value, ObjectId):
        return 0x07, value.binary
    if isinstance(value, DateTime):
        return 0x09, _INT64.pack(value.milliseconds)
    if isinstance(value, Binary):
        return 0x05, _INT32.pack(len(value.data)) + bytes([value.subtype]) + value.data
    if isinstance(value, Regex):
        return 0x0B, _encode_cstring(value.pattern) + _encode_cstring(value.options)
    if isinstance(value, Timestamp):
        return 0x11, struct.pack("<II", value.increment, value.time)
    if isinstance(value, Decimal128):
        return 0x13, value.binary
    if isinstance(value, DBPointer):
        return 0x0C, _encode_string(value.namespace) + value.oid.binary
    if isinstance(value, Code):
        if value.scope is None:
            return 0x0D, _encode_string(value.code)
        inner = _encode_string(value.code) + _encode_document(value.scope, depth + 1)
        return 0x0F, _INT32.pack(len(inner) + 4) + inner
    if isinstance(value, _Singleton):
        return value.code, b""
    raise BSONError(f"cannot encode {type(value).__name__}")


def now() -> DateTime:
    return DateTime(int(time.time() * 1000))


def is_number(value: Any) -> bool:
    return isinstance(value, int | float) and not isinstance(value, bool)
