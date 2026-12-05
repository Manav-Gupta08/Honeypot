"""Server-side prepared statements: parameters and rows in the binary protocol.

Drivers such as the Go and Java ones prepare a statement once and execute it with
typed parameters. Results of prepared statements come back as binary rows.
"""

import struct
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from honeypot.deception.database.mysql.packets import (
    TYPE_DATE,
    TYPE_DATETIME,
    TYPE_DOUBLE,
    TYPE_FLOAT,
    TYPE_INT24,
    TYPE_LONG,
    TYPE_LONGLONG,
    TYPE_NULL,
    TYPE_SHORT,
    TYPE_TIME,
    TYPE_TIMESTAMP,
    TYPE_TINY,
    ColumnType,
    Reader,
    Writer,
    column_definition,
    column_type,
    end_of_rows,
    eof_packet,
    lenenc_int,
    lenenc_str,
    value_text,
)
from honeypot.deception.database.sql.engine import ResultColumn, to_number, to_text

TYPE_YEAR = 0x0D
_INTEGERS = {
    TYPE_TINY: (1, "b", "B"),
    TYPE_SHORT: (2, "h", "H"),
    TYPE_YEAR: (2, "h", "H"),
    TYPE_LONG: (4, "i", "I"),
    TYPE_INT24: (4, "i", "I"),
    TYPE_LONGLONG: (8, "q", "Q"),
}


@dataclass
class PreparedStatement:
    sql: str
    parameters: int
    columns: list[ResultColumn]
    types: list[int] = field(default_factory=list)
    """Parameter types the client sent with the last execution that bound them."""


def parse_execute(body: bytes, statement: PreparedStatement) -> list[Any]:
    """The parameter values of a ``COM_STMT_EXECUTE`` body, which starts with the id."""
    reader = Reader(body)
    reader.int4()
    reader.int1()
    reader.int4()
    count = statement.parameters
    if count == 0:
        return []
    nulls = reader.take((count + 7) // 8)
    if reader.int1():
        statement.types = [reader.int2() for _ in range(count)]
    values: list[Any] = []
    for position in range(count):
        if nulls[position // 8] & (1 << (position % 8)):
            values.append(None)
            continue
        kind = statement.types[position] if position < len(statement.types) else 0xFD
        values.append(_value(reader, kind & 0xFF, unsigned=bool(kind & 0x8000)))
    return values


def _value(reader: Reader, code: int, *, unsigned: bool) -> Any:
    if code in _INTEGERS:
        size, signed_format, unsigned_format = _INTEGERS[code]
        return struct.unpack(
            "<" + (unsigned_format if unsigned else signed_format), reader.take(size)
        )[0]
    if code == TYPE_FLOAT:
        return struct.unpack("<f", reader.take(4))[0]
    if code == TYPE_DOUBLE:
        return struct.unpack("<d", reader.take(8))[0]
    if code == TYPE_NULL:
        return None
    if code in (TYPE_DATE, TYPE_DATETIME, TYPE_TIMESTAMP):
        data = reader.take(reader.int1())
        if len(data) < 4:
            return "0000-00-00 00:00:00"
        year, month, day = struct.unpack("<HBB", data[:4])
        stamp = f"{year:04d}-{month:02d}-{day:02d}"
        if len(data) >= 7:
            hour, minute, second = data[4], data[5], data[6]
            stamp += f" {hour:02d}:{minute:02d}:{second:02d}"
        return stamp
    if code == TYPE_TIME:
        data = reader.take(reader.int1())
        if len(data) < 8:
            return "00:00:00"
        negative = "-" if data[0] else ""
        days = struct.unpack("<I", data[1:5])[0]
        hours = days * 24 + data[5]
        return f"{negative}{hours:02d}:{data[6]:02d}:{data[7]:02d}"
    raw = reader.lenenc_str()
    return raw.decode("utf-8", "surrogateescape")


def _encode(value: Any, column: ResultColumn, kind: ColumnType) -> bytes:
    if kind.code in _INTEGERS:
        size, _, unsigned_format = _INTEGERS[kind.code]
        number = int(to_number(value)) & ((1 << (8 * size)) - 1)
        return struct.pack("<" + unsigned_format, number)
    if kind.code == TYPE_FLOAT:
        return struct.pack("<f", float(to_number(value)))
    if kind.code == TYPE_DOUBLE:
        return struct.pack("<d", float(to_number(value)))
    if kind.code in (TYPE_DATE, TYPE_DATETIME, TYPE_TIMESTAMP):
        return _encode_datetime(to_text(value))
    encoded = value_text(value, column)
    return lenenc_str(encoded or b"")


def _encode_datetime(text: str) -> bytes:
    try:
        date, _, clock = text.partition(" ")
        year, month, day = (int(part) for part in date.split("-"))
        if not clock:
            return bytes([4]) + struct.pack("<HBB", year, month, day)
        hour, minute, second = (int(float(part)) for part in clock.split(":"))
        return bytes([7]) + struct.pack("<HBBBBB", year, month, day, hour, minute, second)
    except (ValueError, struct.error):
        return b"\x00"


def binary_result_set(
    writer: Writer,
    columns: Sequence[ResultColumn],
    rows: Sequence[Sequence[Any]],
    *,
    status: int,
    deprecate_eof: bool,
) -> None:
    """Add a result set with binary rows, as the answer to an executed statement."""
    writer.add(lenenc_int(len(columns)))
    for column in columns:
        writer.add(column_definition(column))
    if not deprecate_eof:
        writer.add(eof_packet(status=status))
    kinds = [column_type(column) for column in columns]
    for row in rows:
        nulls = bytearray((len(columns) + 9) // 8)
        parts: list[bytes] = []
        for position, (value, column) in enumerate(zip(row, columns, strict=False)):
            if value is None:
                nulls[(position + 2) // 8] |= 1 << ((position + 2) % 8)
                continue
            parts.append(_encode(value, column, kinds[position]))
        writer.add(b"\x00" + bytes(nulls) + b"".join(parts))
    writer.add(end_of_rows(status=status, warnings=0, deprecate_eof=deprecate_eof))
