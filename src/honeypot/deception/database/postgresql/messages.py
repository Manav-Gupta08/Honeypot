"""PostgreSQL frontend/backend protocol 3.0: framing and backend messages.

After the startup packet, every message is a type byte, a four-byte length that
counts itself, and the body. Startup packets have no type byte.
"""

import re
import struct
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any

from honeypot.deception.database.sql.engine import ResultColumn, SQLError, to_text
from honeypot.network.stream import StreamBuffer

SSL_REQUEST = 80877103
GSSENC_REQUEST = 80877104
CANCEL_REQUEST = 80877102
PROTOCOL_3 = 3 << 16
MAX_STARTUP = 10_000

AUTH_OK = 0
AUTH_CLEARTEXT = 3
AUTH_MD5 = 5
AUTH_SASL = 10
AUTH_SASL_CONTINUE = 11
AUTH_SASL_FINAL = 12

# Type OIDs.
OID_BOOL = 16
OID_BYTEA = 17
OID_NAME = 19
OID_INT8 = 20
OID_INT2 = 21
OID_INT4 = 23
OID_TEXT = 25
OID_OID = 26
OID_JSON = 114
OID_FLOAT4 = 700
OID_FLOAT8 = 701
OID_UNKNOWN = 705
OID_BPCHAR = 1042
OID_VARCHAR = 1043
OID_DATE = 1082
OID_TIMESTAMP = 1114
OID_TIMESTAMPTZ = 1184
OID_NUMERIC = 1700
OID_UUID = 2950
OID_JSONB = 3802
_SIZES = {
    OID_BOOL: 1,
    OID_INT2: 2,
    OID_INT4: 4,
    OID_INT8: 8,
    OID_OID: 4,
    OID_FLOAT4: 4,
    OID_FLOAT8: 8,
    OID_NAME: 64,
    OID_DATE: 4,
    OID_TIMESTAMP: 8,
    OID_TIMESTAMPTZ: 8,
    OID_UUID: 16,
}
_TYPE_OIDS = {
    "bool": OID_BOOL,
    "boolean": OID_BOOL,
    "bytea": OID_BYTEA,
    "name": OID_NAME,
    "bigint": OID_INT8,
    "int8": OID_INT8,
    "bigserial": OID_INT8,
    "serial8": OID_INT8,
    "smallint": OID_INT2,
    "int2": OID_INT2,
    "smallserial": OID_INT2,
    "integer": OID_INT4,
    "int": OID_INT4,
    "int4": OID_INT4,
    "serial": OID_INT4,
    "serial4": OID_INT4,
    "oid": OID_OID,
    "text": OID_TEXT,
    "json": OID_JSON,
    "jsonb": OID_JSONB,
    "real": OID_FLOAT4,
    "float4": OID_FLOAT4,
    "double precision": OID_FLOAT8,
    "float8": OID_FLOAT8,
    "float": OID_FLOAT8,
    "character": OID_BPCHAR,
    "char": OID_BPCHAR,
    "bpchar": OID_BPCHAR,
    "character varying": OID_VARCHAR,
    "varchar": OID_VARCHAR,
    "date": OID_DATE,
    "timestamp": OID_TIMESTAMP,
    "timestamptz": OID_TIMESTAMPTZ,
    "numeric": OID_NUMERIC,
    "decimal": OID_NUMERIC,
    "uuid": OID_UUID,
}
TYPE_NAMES = {
    OID_BOOL: "boolean",
    OID_BYTEA: "bytea",
    OID_NAME: "name",
    OID_INT8: "bigint",
    OID_INT2: "smallint",
    OID_INT4: "integer",
    OID_TEXT: "text",
    OID_OID: "oid",
    OID_JSON: "json",
    OID_FLOAT4: "real",
    OID_FLOAT8: "double precision",
    OID_UNKNOWN: "unknown",
    OID_BPCHAR: "character",
    OID_VARCHAR: "character varying",
    OID_DATE: "date",
    OID_TIMESTAMP: "timestamp without time zone",
    OID_TIMESTAMPTZ: "timestamp with time zone",
    OID_NUMERIC: "numeric",
    OID_UUID: "uuid",
    OID_JSONB: "jsonb",
}
_SCALE = re.compile(r"\(\s*\d+\s*,\s*(\d+)\s*\)")

# Where the server reports raising each error, as real servers do in every response.
_LOCATIONS = {
    "42601": ("scan.l", "1145", "scanner_yyerror"),
    "42P01": ("parse_relation.c", "1381", "parserOpenTable"),
    "42703": ("parse_relation.c", "3504", "errorMissingColumn"),
    "42883": ("parse_func.c", "629", "ParseFuncOrColumn"),
    "42P07": ("heap.c", "1155", "heap_create_with_catalog"),
    "42P04": ("dbcommands.c", "522", "createdb"),
    "42704": ("guc.c", "8932", "GetConfigOptionByName"),
    "42710": ("user.c", "323", "CreateRole"),
    "28P01": ("auth.c", "335", "auth_failed"),
    "28000": ("postmaster.c", "2223", "ProcessStartupPacket"),
    "3D000": ("postinit.c", "879", "InitPostgres"),
    "58P01": ("fd.c", "2510", "OpenTransientFile"),
    "38000": ("copy.c", "1617", "ClosePipeToProgram"),
    "22012": ("int.c", "841", "int4div"),
    "23505": ("nbtinsert.c", "656", "_bt_check_unique"),
    "23502": ("execMain.c", "1965", "ExecConstraints"),
    "55006": ("dbcommands.c", "867", "dropdb"),
    "25P02": ("postgres.c", "1100", "exec_simple_query"),
}
_DEFAULT_LOCATION = ("postgres.c", "1135", "exec_simple_query")


class ProtocolError(Exception):
    """A malformed message."""


@dataclass
class Message:
    kind: bytes
    body: bytes


async def read_startup(buffer: StreamBuffer) -> tuple[int, bytes] | None:
    """Read a startup packet: its code and the bytes after it."""
    header = await buffer.read_exactly(4)
    if header is None:
        return None
    length = struct.unpack("!I", header)[0]
    if length < 8 or length > MAX_STARTUP:
        raise ProtocolError("invalid length of startup packet")
    body = await buffer.read_exactly(length - 4)
    if body is None:
        raise ProtocolError("connection closed inside the startup packet")
    return struct.unpack("!I", body[:4])[0], body[4:]


def parse_parameters(data: bytes) -> dict[str, str]:
    parts = data.split(b"\x00")
    parameters: dict[str, str] = {}
    for position in range(0, len(parts) - 1, 2):
        name = parts[position].decode("utf-8", "replace")
        if not name:
            break
        parameters[name[:64]] = parts[position + 1].decode("utf-8", "replace")[:1024]
        if len(parameters) >= 64:
            break
    return parameters


async def read_message(buffer: StreamBuffer, max_size: int) -> Message | None:
    header = await buffer.read_exactly(5)
    if header is None:
        return None
    length = struct.unpack("!I", header[1:])[0]
    if length < 4 or length - 4 > max_size:
        raise ProtocolError(f"invalid message length {length}")
    body = await buffer.read_exactly(length - 4) if length > 4 else b""
    if body is None:
        raise ProtocolError("connection closed inside a message")
    return Message(header[:1], body)


class Reader:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.offset = 0

    def take(self, size: int) -> bytes:
        if size < 0 or self.offset + size > len(self.data):
            raise ProtocolError("message is shorter than its fields")
        chunk = self.data[self.offset : self.offset + size]
        self.offset += size
        return chunk

    def int16(self) -> int:
        return int(struct.unpack("!h", self.take(2))[0])

    def int32(self) -> int:
        return int(struct.unpack("!i", self.take(4))[0])

    def string(self) -> str:
        end = self.data.find(b"\x00", self.offset)
        if end < 0:
            raise ProtocolError("string is not terminated")
        value = self.data[self.offset : end]
        self.offset = end + 1
        return value.decode("utf-8", "replace")


# --- Backend messages -------------------------------------------------------------------


def message(kind: bytes, body: bytes = b"") -> bytes:
    return kind + struct.pack("!I", len(body) + 4) + body


def cstring(value: str) -> bytes:
    return value.replace("\x00", "").encode("utf-8", "surrogateescape") + b"\x00"


def authentication(code: int, data: bytes = b"") -> bytes:
    return message(b"R", struct.pack("!I", code) + data)


def parameter_status(name: str, value: str) -> bytes:
    return message(b"S", cstring(name) + cstring(value))


def backend_key_data(pid: int, key: int) -> bytes:
    return message(b"K", struct.pack("!II", pid, key))


def ready_for_query(status: str) -> bytes:
    return message(b"Z", status.encode())


def command_complete(tag: str) -> bytes:
    return message(b"C", cstring(tag))


def negotiate_protocol_version(minor: int, options: Sequence[str]) -> bytes:
    body = struct.pack("!II", minor, len(options)) + b"".join(cstring(item) for item in options)
    return message(b"v", body)


def _fields(error: SQLError) -> bytes:
    file, line, routine = _LOCATIONS.get(error.sqlstate, _DEFAULT_LOCATION)
    fields = [
        (b"S", error.severity),
        (b"V", error.severity),
        (b"C", error.sqlstate),
        (b"M", error.message),
    ]
    if error.detail:
        fields.append((b"D", error.detail))
    if error.hint:
        fields.append((b"H", error.hint))
    if error.position is not None:
        fields.append((b"P", str(error.position)))
    fields += [(b"F", file), (b"L", line), (b"R", routine)]
    return b"".join(code + cstring(value) for code, value in fields) + b"\x00"


def error_response(error: SQLError) -> bytes:
    return message(b"E", _fields(error))


def notice_response(error: SQLError) -> bytes:
    return message(b"N", _fields(error))


EMPTY_QUERY = message(b"I")
PARSE_COMPLETE = message(b"1")
BIND_COMPLETE = message(b"2")
CLOSE_COMPLETE = message(b"3")
NO_DATA = message(b"n")
PORTAL_SUSPENDED = message(b"s")
COPY_DONE = message(b"c")


def parameter_description(oids: Sequence[int]) -> bytes:
    return message(
        b"t", struct.pack("!h", len(oids)) + b"".join(struct.pack("!I", o) for o in oids)
    )


# --- Types and values -------------------------------------------------------------------


def type_oid(column: ResultColumn) -> int:
    """The type OID of a result column, from its declared type or its kind."""
    declared = column.type_name.lower().split("(", 1)[0].strip()
    if declared.endswith("[]"):
        return OID_TEXT
    if declared in _TYPE_OIDS:
        return _TYPE_OIDS[declared]
    if declared:
        return OID_TEXT
    if column.kind == "int":
        return OID_INT8 if column.name in ("count", "sum") else OID_INT4
    if column.kind == "float":
        return OID_NUMERIC if column.name in ("avg", "sum") else OID_FLOAT8
    if column.kind == "bool":
        return OID_BOOL
    return OID_TEXT


def row_description(columns: Sequence[ResultColumn], formats: Sequence[int] = ()) -> bytes:
    parts = [struct.pack("!h", len(columns))]
    for position, column in enumerate(columns):
        oid = type_oid(column)
        modifier = -1
        if oid in (OID_VARCHAR, OID_BPCHAR):
            sized = re.search(r"\((\d+)\)", column.type_name)
            if sized:
                modifier = int(sized.group(1)) + 4
        parts.append(
            cstring(column.name)
            + struct.pack(
                "!IhIhih",
                0,
                0,
                oid,
                _SIZES.get(oid, -1),
                modifier,
                _format(formats, position),
            )
        )
    return message(b"T", b"".join(parts))


def _format(formats: Sequence[int], position: int) -> int:
    if not formats:
        return 0
    if len(formats) == 1:
        return formats[0]
    return formats[position] if position < len(formats) else 0


def text_value(value: Any, column: ResultColumn) -> bytes:
    if isinstance(value, bool):
        return b"t" if value else b"f"
    if isinstance(value, int | float) and type_oid(column) == OID_NUMERIC:
        scale = _SCALE.search(column.type_name)
        if scale:
            return f"{float(value):.{int(scale.group(1))}f}".encode()
    return to_text(value).encode("utf-8", "surrogateescape")


def binary_value(value: Any, column: ResultColumn) -> bytes:
    oid = type_oid(column)
    try:
        if oid == OID_BOOL:
            return b"\x01" if value else b"\x00"
        if oid == OID_INT2:
            return struct.pack("!h", int(value))
        if oid in (OID_INT4, OID_OID):
            return struct.pack("!i", int(value))
        if oid == OID_INT8:
            return struct.pack("!q", int(value))
        if oid == OID_FLOAT4:
            return struct.pack("!f", float(value))
        if oid == OID_FLOAT8:
            return struct.pack("!d", float(value))
    except (struct.error, TypeError, ValueError):
        pass
    return text_value(value, column)


def data_row(
    values: Sequence[Any], columns: Sequence[ResultColumn], formats: Sequence[int] = ()
) -> bytes:
    parts = [struct.pack("!h", len(columns))]
    for position, column in enumerate(columns):
        value = values[position] if position < len(values) else None
        if value is None:
            parts.append(struct.pack("!i", -1))
            continue
        if _format(formats, position) == 1:
            encoded = binary_value(value, column)
        else:
            encoded = text_value(value, column)
        parts.append(struct.pack("!i", len(encoded)) + encoded)
    return message(b"D", b"".join(parts))


def copy_response(kind: bytes, columns: int) -> bytes:
    """``CopyOutResponse`` (``H``) or ``CopyInResponse`` (``G``) in text format."""
    return message(kind, struct.pack("!bh", 0, columns) + struct.pack("!h", 0) * columns)


def copy_text(values: Iterable[Any], columns: Sequence[ResultColumn]) -> bytes:
    """One row of ``COPY ... TO STDOUT`` text format."""
    fields = []
    for value, column in zip(values, columns, strict=False):
        if value is None:
            fields.append(b"\\N")
            continue
        encoded = text_value(value, column)
        encoded = (
            encoded.replace(b"\\", b"\\\\")
            .replace(b"\t", b"\\t")
            .replace(b"\n", b"\\n")
            .replace(b"\r", b"\\r")
        )
        fields.append(encoded)
    return message(b"d", b"\t".join(fields) + b"\n")


def decode_parameter(data: bytes, oid: int, binary: bool) -> Any:
    """A bound parameter value, decoded from its text or binary form."""
    if not binary:
        text = data.decode("utf-8", "surrogateescape")
        if oid in (OID_INT2, OID_INT4, OID_INT8, OID_OID):
            try:
                return int(text)
            except ValueError:
                return text
        if oid in (OID_FLOAT4, OID_FLOAT8, OID_NUMERIC):
            try:
                return float(text)
            except ValueError:
                return text
        if oid == OID_BOOL:
            return text.lower() in ("t", "true", "1", "on", "yes")
        return text
    try:
        if oid == OID_BOOL and len(data) == 1:
            return data != b"\x00"
        if oid == OID_INT2 and len(data) == 2:
            return struct.unpack("!h", data)[0]
        if oid in (OID_INT4, OID_OID) and len(data) == 4:
            return struct.unpack("!i", data)[0]
        if oid == OID_INT8 and len(data) == 8:
            return struct.unpack("!q", data)[0]
        if oid == OID_FLOAT4 and len(data) == 4:
            return struct.unpack("!f", data)[0]
        if oid == OID_FLOAT8 and len(data) == 8:
            return struct.unpack("!d", data)[0]
    except struct.error:
        pass
    if oid == OID_BYTEA:
        return "\\x" + data.hex()
    return data.decode("utf-8", "surrogateescape")
