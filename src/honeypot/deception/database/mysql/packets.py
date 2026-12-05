"""MySQL client/server protocol: packets, the handshake and result sets.

Every message is a packet: a three-byte length, a one-byte sequence number and the
payload. The sequence number starts at zero with each command and goes up with
every packet in either direction.
"""

import hashlib
import re
import struct
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from honeypot.deception.database.sql.engine import ResultColumn, to_text
from honeypot.network.stream import StreamBuffer

MAX_PAYLOAD = 0xFFFFFF

# Capability flags.
CLIENT_LONG_PASSWORD = 1
CLIENT_FOUND_ROWS = 1 << 1
CLIENT_LONG_FLAG = 1 << 2
CLIENT_CONNECT_WITH_DB = 1 << 3
CLIENT_NO_SCHEMA = 1 << 4
CLIENT_COMPRESS = 1 << 5
CLIENT_ODBC = 1 << 6
CLIENT_LOCAL_FILES = 1 << 7
CLIENT_IGNORE_SPACE = 1 << 8
CLIENT_PROTOCOL_41 = 1 << 9
CLIENT_INTERACTIVE = 1 << 10
CLIENT_SSL = 1 << 11
CLIENT_IGNORE_SIGPIPE = 1 << 12
CLIENT_TRANSACTIONS = 1 << 13
CLIENT_RESERVED = 1 << 14
CLIENT_SECURE_CONNECTION = 1 << 15
CLIENT_MULTI_STATEMENTS = 1 << 16
CLIENT_MULTI_RESULTS = 1 << 17
CLIENT_PS_MULTI_RESULTS = 1 << 18
CLIENT_PLUGIN_AUTH = 1 << 19
CLIENT_CONNECT_ATTRS = 1 << 20
CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA = 1 << 21
CLIENT_CAN_HANDLE_EXPIRED_PASSWORDS = 1 << 22
CLIENT_DEPRECATE_EOF = 1 << 24

# What a MySQL 5.7 server offers, less compression, which the honeypot does not do.
SERVER_CAPABILITIES = (
    CLIENT_LONG_PASSWORD
    | CLIENT_FOUND_ROWS
    | CLIENT_LONG_FLAG
    | CLIENT_CONNECT_WITH_DB
    | CLIENT_NO_SCHEMA
    | CLIENT_ODBC
    | CLIENT_LOCAL_FILES
    | CLIENT_IGNORE_SPACE
    | CLIENT_PROTOCOL_41
    | CLIENT_INTERACTIVE
    | CLIENT_IGNORE_SIGPIPE
    | CLIENT_TRANSACTIONS
    | CLIENT_RESERVED
    | CLIENT_SECURE_CONNECTION
    | CLIENT_MULTI_STATEMENTS
    | CLIENT_MULTI_RESULTS
    | CLIENT_PS_MULTI_RESULTS
    | CLIENT_PLUGIN_AUTH
    | CLIENT_CONNECT_ATTRS
    | CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA
    | CLIENT_CAN_HANDLE_EXPIRED_PASSWORDS
    | CLIENT_DEPRECATE_EOF
)

# Status flags.
SERVER_STATUS_IN_TRANS = 0x0001
SERVER_STATUS_AUTOCOMMIT = 0x0002
SERVER_MORE_RESULTS_EXISTS = 0x0008

# Commands.
COM_SLEEP = 0x00
COM_QUIT = 0x01
COM_INIT_DB = 0x02
COM_QUERY = 0x03
COM_FIELD_LIST = 0x04
COM_CREATE_DB = 0x05
COM_DROP_DB = 0x06
COM_REFRESH = 0x07
COM_SHUTDOWN = 0x08
COM_STATISTICS = 0x09
COM_PROCESS_INFO = 0x0A
COM_CONNECT = 0x0B
COM_PROCESS_KILL = 0x0C
COM_DEBUG = 0x0D
COM_PING = 0x0E
COM_CHANGE_USER = 0x11
COM_BINLOG_DUMP = 0x12
COM_REGISTER_SLAVE = 0x15
COM_STMT_PREPARE = 0x16
COM_STMT_EXECUTE = 0x17
COM_STMT_CLOSE = 0x19
COM_STMT_RESET = 0x1A
COM_SET_OPTION = 0x1B
COM_RESET_CONNECTION = 0x1F
COMMAND_NAMES = {
    COM_SLEEP: "SLEEP",
    COM_QUIT: "QUIT",
    COM_INIT_DB: "INIT_DB",
    COM_QUERY: "QUERY",
    COM_FIELD_LIST: "FIELD_LIST",
    COM_CREATE_DB: "CREATE_DB",
    COM_DROP_DB: "DROP_DB",
    COM_REFRESH: "REFRESH",
    COM_SHUTDOWN: "SHUTDOWN",
    COM_STATISTICS: "STATISTICS",
    COM_PROCESS_INFO: "PROCESS_INFO",
    COM_CONNECT: "CONNECT",
    COM_PROCESS_KILL: "PROCESS_KILL",
    COM_DEBUG: "DEBUG",
    COM_PING: "PING",
    COM_CHANGE_USER: "CHANGE_USER",
    COM_BINLOG_DUMP: "BINLOG_DUMP",
    COM_REGISTER_SLAVE: "REGISTER_SLAVE",
    COM_STMT_PREPARE: "STMT_PREPARE",
    COM_STMT_EXECUTE: "STMT_EXECUTE",
    COM_STMT_CLOSE: "STMT_CLOSE",
    COM_STMT_RESET: "STMT_RESET",
    COM_SET_OPTION: "SET_OPTION",
    COM_RESET_CONNECTION: "RESET_CONNECTION",
}

# Column types and flags.
TYPE_DECIMAL = 0x00
TYPE_TINY = 0x01
TYPE_SHORT = 0x02
TYPE_LONG = 0x03
TYPE_FLOAT = 0x04
TYPE_DOUBLE = 0x05
TYPE_NULL = 0x06
TYPE_TIMESTAMP = 0x07
TYPE_LONGLONG = 0x08
TYPE_INT24 = 0x09
TYPE_DATE = 0x0A
TYPE_TIME = 0x0B
TYPE_DATETIME = 0x0C
TYPE_NEWDECIMAL = 0xF6
TYPE_BLOB = 0xFC
TYPE_VAR_STRING = 0xFD
TYPE_STRING = 0xFE
FLAG_NOT_NULL = 1
FLAG_PRI_KEY = 2
FLAG_BLOB = 16
FLAG_UNSIGNED = 32
FLAG_BINARY = 128
FLAG_AUTO_INCREMENT = 512
FLAG_NUM = 32768
CHARSET_BINARY = 63
CHARSET_UTF8 = 33
CHARSET_LATIN1 = 8

NATIVE_PLUGIN = "mysql_native_password"
CLEAR_PLUGIN = "mysql_clear_password"
SCRAMBLE_LENGTH = 20


class PacketError(Exception):
    """A malformed packet."""


# --- Encoding helpers ---------------------------------------------------------------


def lenenc_int(value: int) -> bytes:
    if value < 251:
        return bytes([value])
    if value < 1 << 16:
        return b"\xfc" + struct.pack("<H", value)
    if value < 1 << 24:
        return b"\xfd" + struct.pack("<I", value)[:3]
    return b"\xfe" + struct.pack("<Q", value)


def lenenc_str(value: bytes) -> bytes:
    return lenenc_int(len(value)) + value


class Reader:
    """Reads the fields of one packet's payload."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.offset = 0

    @property
    def remaining(self) -> int:
        return len(self.data) - self.offset

    def take(self, size: int) -> bytes:
        if self.offset + size > len(self.data):
            raise PacketError("packet is shorter than its fields")
        chunk = self.data[self.offset : self.offset + size]
        self.offset += size
        return chunk

    def int1(self) -> int:
        return self.take(1)[0]

    def int2(self) -> int:
        return int(struct.unpack("<H", self.take(2))[0])

    def int4(self) -> int:
        return int(struct.unpack("<I", self.take(4))[0])

    def lenenc_int(self) -> int:
        first = self.int1()
        if first < 251:
            return first
        if first == 0xFC:
            return self.int2()
        if first == 0xFD:
            return int.from_bytes(self.take(3), "little")
        if first == 0xFE:
            return int(struct.unpack("<Q", self.take(8))[0])
        raise PacketError("invalid length-encoded integer")

    def lenenc_str(self) -> bytes:
        return self.take(self.lenenc_int())

    def null_str(self) -> bytes:
        end = self.data.find(b"\x00", self.offset)
        if end < 0:
            raise PacketError("string is not terminated")
        value = self.data[self.offset : end]
        self.offset = end + 1
        return value

    def rest(self) -> bytes:
        value = self.data[self.offset :]
        self.offset = len(self.data)
        return value


def text(value: bytes) -> str:
    return value.decode("utf-8", "replace")


# --- Framing --------------------------------------------------------------------------


@dataclass
class Packet:
    sequence: int
    payload: bytes


async def read_packet(buffer: StreamBuffer, max_size: int) -> Packet | None:
    """Read one packet; ``None`` when the client has closed the connection.

    Payloads split over several packets, as clients send ones of 16 MiB and more, are
    refused: no command the honeypot answers needs one.
    """
    header = await buffer.read_exactly(4)
    if header is None:
        return None
    length = int.from_bytes(header[:3], "little")
    if length > max_size or length == MAX_PAYLOAD:
        raise PacketError(f"packet of {length} bytes is larger than the server accepts")
    payload = await buffer.read_exactly(length) if length else b""
    if payload is None:
        raise PacketError("connection closed inside a packet")
    return Packet(header[3], payload)


def frame(sequence: int, payload: bytes) -> bytes:
    return len(payload).to_bytes(3, "little") + bytes([sequence & 0xFF]) + payload


class Writer:
    """Frames the packets of one reply, numbering them from the command's sequence."""

    def __init__(self, sequence: int) -> None:
        self.sequence = sequence
        self.parts: list[bytes] = []

    def add(self, payload: bytes) -> None:
        self.sequence = (self.sequence + 1) & 0xFF
        self.parts.append(frame(self.sequence, payload))

    def data(self) -> bytes:
        return b"".join(self.parts)


# --- Handshake --------------------------------------------------------------------------


def handshake(
    *,
    version: str,
    connection_id: int,
    scramble: bytes,
    capabilities: int,
    charset: int,
) -> bytes:
    """The server's first packet: protocol version 10."""
    return b"".join(
        (
            b"\x0a",
            version.encode() + b"\x00",
            struct.pack("<I", connection_id & 0xFFFFFFFF),
            scramble[:8],
            b"\x00",
            struct.pack("<H", capabilities & 0xFFFF),
            bytes([charset]),
            struct.pack("<H", SERVER_STATUS_AUTOCOMMIT),
            struct.pack("<H", capabilities >> 16),
            bytes([SCRAMBLE_LENGTH + 1]),
            b"\x00" * 10,
            scramble[8:] + b"\x00",
            NATIVE_PLUGIN.encode() + b"\x00",
        )
    )


@dataclass
class HandshakeResponse:
    capabilities: int
    max_packet: int
    charset: int
    username: str = ""
    auth_response: bytes = b""
    database: str | None = None
    plugin: str | None = None
    attributes: dict[str, str] = field(default_factory=dict)
    ssl_request: bool = False


MAX_ATTRIBUTES = 64


def parse_handshake_response(payload: bytes) -> HandshakeResponse:
    reader = Reader(payload)
    if len(payload) < 4:
        raise PacketError("handshake response is too short")
    capabilities = reader.int2() | (reader.int2() << 16)
    if not capabilities & CLIENT_PROTOCOL_41:
        raise PacketError("client does not speak protocol 4.1")
    max_packet = reader.int4()
    charset = reader.int1()
    reader.take(23)
    response = HandshakeResponse(capabilities, max_packet, charset)
    if reader.remaining == 0:
        response.ssl_request = True
        return response
    response.username = text(reader.null_str())
    if capabilities & CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA:
        response.auth_response = reader.lenenc_str()
    elif capabilities & CLIENT_SECURE_CONNECTION:
        response.auth_response = reader.take(reader.int1())
    else:
        response.auth_response = reader.null_str()
    if capabilities & CLIENT_CONNECT_WITH_DB and reader.remaining:
        response.database = text(reader.null_str()) or None
    if capabilities & CLIENT_PLUGIN_AUTH and reader.remaining:
        response.plugin = text(reader.null_str())
    if capabilities & CLIENT_CONNECT_ATTRS and reader.remaining:
        attributes = Reader(reader.lenenc_str())
        while attributes.remaining and len(response.attributes) < MAX_ATTRIBUTES:
            key = text(attributes.lenenc_str())[:64]
            response.attributes[key] = text(attributes.lenenc_str())[:256]
    return response


@dataclass
class ChangeUser:
    username: str
    auth_response: bytes
    database: str | None
    plugin: str | None


def parse_change_user(payload: bytes, capabilities: int) -> ChangeUser:
    reader = Reader(payload)
    username = text(reader.null_str())
    if capabilities & CLIENT_SECURE_CONNECTION:
        auth_response = reader.take(reader.int1())
    else:
        auth_response = reader.null_str()
    database = text(reader.null_str()) if reader.remaining else ""
    plugin = None
    if reader.remaining >= 2:
        reader.int2()
        if capabilities & CLIENT_PLUGIN_AUTH and reader.remaining:
            plugin = text(reader.null_str())
    return ChangeUser(username, auth_response, database or None, plugin)


def auth_switch(plugin: str, data: bytes) -> bytes:
    return b"\xfe" + plugin.encode() + b"\x00" + data


def _sha1(data: bytes) -> bytes:
    return hashlib.sha1(data, usedforsecurity=False).digest()


def native_token(password: str, scramble: bytes) -> bytes:
    """What ``mysql_native_password`` sends for a password and the server's scramble.

    That is SHA1(password) XOR SHA1(scramble + SHA1(SHA1(password))).
    """
    if not password:
        return b""
    stage1 = _sha1(password.encode())
    stage2 = _sha1(stage1)
    mix = _sha1(scramble[:SCRAMBLE_LENGTH] + stage2)
    return bytes(a ^ b for a, b in zip(stage1, mix, strict=True))


def native_hash(password: str) -> str:
    """The ``authentication_string`` MySQL stores for a native password."""
    if not password:
        return ""
    digest = _sha1(_sha1(password.encode())).hex()
    return "*" + digest.upper()


# --- Replies ----------------------------------------------------------------------------


def ok_packet(
    *, affected: int = 0, insert_id: int = 0, status: int, warnings: int = 0, info: str = ""
) -> bytes:
    return (
        b"\x00"
        + lenenc_int(affected)
        + lenenc_int(insert_id)
        + struct.pack("<HH", status, min(warnings, 0xFFFF))
        + info.encode()
    )


def eof_packet(*, status: int, warnings: int = 0) -> bytes:
    return b"\xfe" + struct.pack("<HH", min(warnings, 0xFFFF), status)


def end_of_rows(*, status: int, warnings: int, deprecate_eof: bool) -> bytes:
    """The packet after the last row: EOF, or an OK packet with an EOF header."""
    if deprecate_eof:
        return b"\xfe" + lenenc_int(0) + lenenc_int(0) + struct.pack("<HH", status, warnings)
    return eof_packet(status=status, warnings=warnings)


def err_packet(code: int, sqlstate: str, message: str) -> bytes:
    return (
        b"\xff"
        + struct.pack("<H", code)
        + b"#"
        + sqlstate.encode()[:5].ljust(5, b"0")
        + message.encode()
    )


_SIZED = re.compile(r"\((\d+)(?:,(\d+))?\)")


@dataclass(frozen=True)
class ColumnType:
    code: int
    length: int
    flags: int
    decimals: int
    charset: int


def column_type(column: ResultColumn) -> ColumnType:
    """The MySQL type of a result column, from its declared type or its kind."""
    declared = column.type_name.lower()
    sized = _SIZED.search(declared)
    size = int(sized.group(1)) if sized else 0
    scale = int(sized.group(2)) if sized and sized.group(2) else 0
    unsigned = FLAG_UNSIGNED if "unsigned" in declared else 0
    numeric = FLAG_NUM | FLAG_BINARY | unsigned
    if declared:
        base = declared.split("(", 1)[0].split()[0]
        integers = {
            "tinyint": (TYPE_TINY, 4),
            "smallint": (TYPE_SHORT, 6),
            "mediumint": (TYPE_INT24, 9),
            "int": (TYPE_LONG, 11),
            "integer": (TYPE_LONG, 11),
            "bigint": (TYPE_LONGLONG, 20),
        }
        if base in integers:
            code, default = integers[base]
            return ColumnType(code, size or default, numeric, 0, CHARSET_BINARY)
        if base in ("decimal", "numeric"):
            return ColumnType(TYPE_NEWDECIMAL, (size or 10) + 2, numeric, scale, CHARSET_BINARY)
        if base in ("float", "double", "real"):
            code = TYPE_FLOAT if base == "float" else TYPE_DOUBLE
            return ColumnType(code, 12 if base == "float" else 22, numeric, 31, CHARSET_BINARY)
        if base in ("datetime", "timestamp"):
            code = TYPE_DATETIME if base == "datetime" else TYPE_TIMESTAMP
            return ColumnType(code, 19, FLAG_BINARY, 0, CHARSET_BINARY)
        if base == "date":
            return ColumnType(TYPE_DATE, 10, FLAG_BINARY, 0, CHARSET_BINARY)
        if base in ("text", "mediumtext", "longtext", "tinytext", "blob", "json"):
            return ColumnType(TYPE_BLOB, 196_605, FLAG_BLOB, 0, CHARSET_UTF8)
        if base == "char":
            return ColumnType(TYPE_STRING, (size or 1) * 3, 0, 0, CHARSET_UTF8)
        return ColumnType(TYPE_VAR_STRING, (size or 255) * 3, 0, 0, CHARSET_UTF8)
    if column.kind in ("int", "bool"):
        return ColumnType(TYPE_LONGLONG, 21, numeric, 0, CHARSET_BINARY)
    if column.kind == "float":
        return ColumnType(TYPE_DOUBLE, 23, numeric, 31, CHARSET_BINARY)
    if column.kind == "null":
        return ColumnType(TYPE_NULL, 0, FLAG_BINARY, 0, CHARSET_BINARY)
    return ColumnType(TYPE_VAR_STRING, 765, 0, 31, CHARSET_UTF8)


def column_definition(column: ResultColumn, *, primary: bool = False) -> bytes:
    kind = column_type(column)
    flags = kind.flags | (FLAG_PRI_KEY | FLAG_NOT_NULL if primary else 0)
    name = column.name.encode()
    return b"".join(
        (
            lenenc_str(b"def"),
            lenenc_str(column.database.encode()),
            lenenc_str(column.table.encode()),
            lenenc_str(column.table.encode()),
            lenenc_str(name),
            lenenc_str(name if column.table else b""),
            b"\x0c",
            struct.pack("<HIBHB", kind.charset, kind.length, kind.code, flags, kind.decimals),
            b"\x00\x00",
        )
    )


def value_text(value: Any, column: ResultColumn) -> bytes | None:
    """A value as the text protocol sends it; ``None`` for SQL NULL."""
    if value is None:
        return None
    kind = column_type(column)
    if kind.code == TYPE_NEWDECIMAL and isinstance(value, int | float) and kind.decimals:
        return f"{float(value):.{kind.decimals}f}".encode()
    if isinstance(value, bool):
        return b"1" if value else b"0"
    return to_text(value).encode("utf-8", "surrogateescape")


def result_set(
    writer: Writer,
    columns: Sequence[ResultColumn],
    rows: Sequence[Sequence[Any]],
    *,
    status: int,
    warnings: int = 0,
    deprecate_eof: bool,
) -> None:
    """Add a text result set: the column count, definitions, rows and the end packet."""
    writer.add(lenenc_int(len(columns)))
    for column in columns:
        writer.add(column_definition(column))
    if not deprecate_eof:
        writer.add(eof_packet(status=status, warnings=warnings))
    for row in rows:
        fields = []
        for value, column in zip(row, columns, strict=False):
            encoded = value_text(value, column)
            fields.append(b"\xfb" if encoded is None else lenenc_str(encoded))
        writer.add(b"".join(fields))
    writer.add(end_of_rows(status=status, warnings=warnings, deprecate_eof=deprecate_eof))
