"""Modbus/TCP messages, as defined by the Modbus Application Protocol 1.1b3."""

import struct
from dataclasses import dataclass
from enum import IntEnum

HEADER_BYTES = 7
MAX_PDU_BYTES = 253


class Function(IntEnum):
    READ_COILS = 1
    READ_DISCRETE_INPUTS = 2
    READ_HOLDING_REGISTERS = 3
    READ_INPUT_REGISTERS = 4
    WRITE_SINGLE_COIL = 5
    WRITE_SINGLE_REGISTER = 6
    DIAGNOSTICS = 8
    WRITE_MULTIPLE_COILS = 15
    WRITE_MULTIPLE_REGISTERS = 16
    REPORT_SERVER_ID = 17
    MASK_WRITE_REGISTER = 22
    READ_WRITE_MULTIPLE_REGISTERS = 23
    ENCAPSULATED_INTERFACE = 43
    UMAS = 90
    """Not part of Modbus: the protocol with which Schneider Electric programs controllers."""


class Exception_(IntEnum):
    ILLEGAL_FUNCTION = 1
    ILLEGAL_DATA_ADDRESS = 2
    ILLEGAL_DATA_VALUE = 3
    GATEWAY_TARGET_FAILED = 11


class ModbusError(Exception):
    """A request the device answers with an exception."""

    def __init__(self, code: Exception_) -> None:
        super().__init__(code.name)
        self.code = code


class ModbusFrameError(Exception):
    """The bytes are not a Modbus/TCP message."""


@dataclass(frozen=True)
class Header:
    transaction: int
    unit: int
    pdu_length: int


def parse_header(data: bytes) -> Header:
    transaction, protocol, length, unit = struct.unpack(">HHHB", data)
    if protocol != 0:
        raise ModbusFrameError(f"protocol identifier {protocol} instead of 0")
    if not 2 <= length <= MAX_PDU_BYTES + 1:
        raise ModbusFrameError(f"message length {length}")
    return Header(transaction, unit, length - 1)


def frame(header: Header, pdu: bytes) -> bytes:
    return struct.pack(">HHHB", header.transaction, 0, len(pdu) + 1, header.unit) + pdu


def function_name(code: int) -> str:
    try:
        return Function(code).name.replace("_", " ")
    except ValueError:
        return f"FUNCTION {code}"


def fields(data: bytes, layout: str) -> tuple[int, ...]:
    """Unpack the data of a request that must have exactly this layout."""
    if len(data) != struct.calcsize(layout):
        raise ModbusError(Exception_.ILLEGAL_DATA_VALUE)
    return struct.unpack(layout, data)


def pack_bits(values: bytes | bytearray) -> bytes:
    """Pack one byte per bit into eight bits per byte, lowest bit first."""
    packed = bytearray((len(values) + 7) // 8)
    for index, value in enumerate(values):
        if value:
            packed[index // 8] |= 1 << index % 8
    return bytes(packed)


def unpack_bits(data: bytes, count: int) -> bytes:
    return bytes(data[index // 8] >> index % 8 & 1 for index in range(count))
