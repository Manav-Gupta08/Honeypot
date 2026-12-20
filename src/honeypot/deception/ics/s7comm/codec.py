"""The layers below and the structure of S7comm messages.

S7comm runs over ISO transport on TCP: a TPKT header (RFC 1006) gives the length of
each packet, a COTP header (X.224) its type, and the S7 message follows in COTP data
packets. S7comm itself has no public specification.
"""

import re
import struct
from dataclasses import dataclass, field
from enum import IntEnum

TPKT_HEADER_BYTES = 4
MAX_PACKET_BYTES = 8_192
MAX_MESSAGE_BYTES = 16_384


class S7FrameError(Exception):
    """The bytes are not a valid message."""


class COTP(IntEnum):
    CONNECTION_REQUEST = 0xE0
    CONNECTION_CONFIRM = 0xD0
    DISCONNECT_REQUEST = 0x80
    DATA = 0xF0


class Kind(IntEnum):
    JOB = 1
    ACK = 2
    ACK_DATA = 3
    USERDATA = 7


class Function(IntEnum):
    CPU_SERVICES = 0x00
    READ_VAR = 0x04
    WRITE_VAR = 0x05
    REQUEST_DOWNLOAD = 0x1A
    DOWNLOAD_BLOCK = 0x1B
    DOWNLOAD_ENDED = 0x1C
    START_UPLOAD = 0x1D
    UPLOAD = 0x1E
    END_UPLOAD = 0x1F
    PI_SERVICE = 0x28
    PLC_STOP = 0x29
    SETUP_COMMUNICATION = 0xF0


class Group(IntEnum):
    """Function groups of userdata messages."""

    PROGRAMMER = 1
    CYCLIC = 2
    BLOCKS = 3
    CPU = 4
    SECURITY = 5
    TIME = 7


class Error(IntEnum):
    """Error codes in the header of an answer or the parameters of a userdata answer."""

    NOT_AVAILABLE = 0x8104
    WRONG_PDU_SIZE = 0x8500
    BLOCK_NOT_FOUND = 0xD209
    NO_MORE_BLOCKS = 0xD20E
    PROTECTED = 0xD241
    INFORMATION_NOT_AVAILABLE = 0xD401
    INDEX_NOT_AVAILABLE = 0xD402
    WRONG_PASSWORD = 0xD602
    NO_PASSWORD_TO_CLEAR = 0xD604
    NO_PASSWORD_NEEDED = 0xD605


class ItemCode(IntEnum):
    """Result of one item of a read or write request."""

    OK = 0xFF
    ADDRESS = 0x05
    TYPE = 0x06
    MISSING = 0x0A


@dataclass(frozen=True)
class ConnectionRequest:
    source_reference: int
    parameters: dict[int, bytes]

    @property
    def destination(self) -> bytes:
        """The TSAP the client wants to reach: a connection type, then rack and slot."""
        return self.parameters.get(0xC2, b"")


def tpkt(payload: bytes) -> bytes:
    return struct.pack(">BBH", 3, 0, len(payload) + TPKT_HEADER_BYTES) + payload


def tpkt_length(header: bytes) -> int:
    """Bytes that follow a TPKT header."""
    version, _, length = struct.unpack(">BBH", header)
    if version != 3:
        raise S7FrameError(f"TPKT version {version} instead of 3")
    if not TPKT_HEADER_BYTES + 3 <= length <= MAX_PACKET_BYTES:
        raise S7FrameError(f"packet length {length}")
    return int(length) - TPKT_HEADER_BYTES


def cotp_type(packet: bytes) -> int:
    if len(packet) < 2 or packet[0] + 1 > len(packet):
        raise S7FrameError("COTP header longer than the packet")
    return packet[1] & 0xF0


def parse_connection_request(packet: bytes) -> ConnectionRequest:
    end = packet[0] + 1
    if end < 7:
        raise S7FrameError("COTP connection request too short")
    parameters = {}
    offset = 7
    while offset < end:
        if offset + 2 > end or offset + 2 + packet[offset + 1] > end:
            raise S7FrameError("COTP parameter longer than the header")
        size = packet[offset + 1]
        parameters[packet[offset]] = packet[offset + 2 : offset + 2 + size]
        offset += 2 + size
    return ConnectionRequest(int.from_bytes(packet[4:6], "big"), parameters)


def connection_confirm(request: ConnectionRequest, reference: int) -> bytes:
    size = min(max(request.parameters.get(0xC0, b"\x0a")[:1], b"\x07"), b"\x0a")
    parameters = {0xC0: size}
    parameters.update(
        {key: request.parameters[key] for key in (0xC1, 0xC2) if key in request.parameters}
    )
    body = struct.pack(">BHHB", COTP.CONNECTION_CONFIRM, request.source_reference, reference, 0)
    for key, value in parameters.items():
        body += bytes([key, len(value)]) + value
    return tpkt(bytes([len(body)]) + body)


def disconnect_request(request: ConnectionRequest) -> bytes:
    """Refuses a connection because no module has the address."""
    return tpkt(struct.pack(">BBHHB", 6, COTP.DISCONNECT_REQUEST, request.source_reference, 0, 3))


def data_packet(message: bytes) -> bytes:
    return tpkt(b"\x02\xf0\x80" + message)


@dataclass(frozen=True)
class Message:
    kind: int
    reference: int
    parameters: bytes
    data: bytes = b""
    error: int = 0

    def encode(self) -> bytes:
        header = struct.pack(
            ">BBHHHH", 0x32, self.kind, 0, self.reference, len(self.parameters), len(self.data)
        )
        if self.kind in (Kind.ACK, Kind.ACK_DATA):
            header += struct.pack(">H", self.error)
        return header + self.parameters + self.data


def parse_message(raw: bytes) -> Message:
    if raw[:1] == b"\x72":
        raise S7FrameError("S7comm-plus message, which this controller does not speak")
    if len(raw) < 10 or raw[0] != 0x32:
        raise S7FrameError("not an S7comm message")
    _, kind, _, reference, parameter_size, data_size = struct.unpack(">BBHHHH", raw[:10])
    offset, error = 10, 0
    if kind in (Kind.ACK, Kind.ACK_DATA):
        if len(raw) < 12:
            raise S7FrameError("S7comm header cut off")
        offset, error = 12, int.from_bytes(raw[10:12], "big")
    if offset + parameter_size + data_size != len(raw):
        raise S7FrameError("lengths in the S7comm header do not match the message")
    middle = offset + parameter_size
    return Message(kind, reference, raw[offset:middle], raw[middle:], error)


# Variables

AREAS = {0x81: "I", 0x82: "Q", 0x83: "M", 0x84: "DB", 0x1C: "C", 0x1D: "T"}


@dataclass(frozen=True)
class DataType:
    name: str
    size: int
    transport: int
    """How the data of an answer is marked."""
    in_bits: bool = False
    """Whether the length of the data is given in bits."""


DATA_TYPES = {
    0x01: DataType("BOOL", 1, 3),
    0x02: DataType("BYTE", 1, 4, in_bits=True),
    0x03: DataType("CHAR", 1, 9),
    0x04: DataType("WORD", 2, 4, in_bits=True),
    0x05: DataType("INT", 2, 5, in_bits=True),
    0x06: DataType("DWORD", 4, 4, in_bits=True),
    0x07: DataType("DINT", 4, 5, in_bits=True),
    0x08: DataType("REAL", 4, 7),
    0x1C: DataType("COUNTER", 2, 9),
    0x1D: DataType("TIMER", 2, 9),
}


@dataclass(frozen=True)
class Item:
    """The address of a variable in a read or write request."""

    raw: bytes
    area: str = ""
    """Empty if the address is not supported."""
    type: DataType = DATA_TYPES[0x02]
    count: int = 0
    offset: int = 0
    bit: int = 0

    @property
    def size(self) -> int:
        return self.type.size * self.count

    @property
    def is_bit(self) -> bool:
        return self.type.name == "BOOL"

    def __str__(self) -> str:
        """The address in the notation of the controller's own programming software."""
        if not self.area:
            return f"address {self.raw.hex()}"
        if self.area in ("T", "C"):
            return f"P#{self.area} {self.offset // 2} {self.type.name} {self.count}"
        area = f"{self.area}.DBX" if self.area.startswith("DB") else f"{self.area} "
        return f"P#{area}{self.offset}.{self.bit} {self.type.name} {self.count}"


def parse_items(parameters: bytes) -> list[Item]:
    """The addresses in the parameters of a read or write request."""
    if len(parameters) < 2:
        raise S7FrameError("request without a number of items")
    items = []
    offset = 2
    for _ in range(parameters[1]):
        if offset + 2 > len(parameters) or offset + 2 + parameters[offset + 1] > len(parameters):
            raise S7FrameError("item address longer than the parameters")
        end = offset + 2 + parameters[offset + 1]
        items.append(_parse_item(parameters[offset:end]))
        offset = end
    return items


def _parse_item(raw: bytes) -> Item:
    if len(raw) != 12 or raw[0] != 0x12 or raw[2] != 0x10:
        return Item(raw)
    code, count, block, area = struct.unpack(">BHHB", raw[3:9])
    address = int.from_bytes(raw[9:12], "big")
    if area not in AREAS or code not in DATA_TYPES:
        return Item(raw)
    name = AREAS[area]
    if name in ("C", "T"):
        return Item(raw, name, DATA_TYPES[area], count, address * 2)
    if name == "DB":
        name = f"DB{block}"
    return Item(raw, name, DATA_TYPES[code], count, address >> 3, address & 7)


def encode_items(results: list[tuple[int, DataType | None, bytes]]) -> bytes:
    """The data of an answer to a read request."""
    data = b""
    for code, kind, value in results:
        if len(data) % 2:
            data += b"\0"
        if kind is None:
            data += bytes([code, 0, 0, 0])
        else:
            length = len(value) * 8 if kind.in_bits else len(value)
            data += struct.pack(">BBH", code, kind.transport, length) + value
    return data


def parse_values(data: bytes, count: int) -> list[bytes]:
    """The values in the data of a write request."""
    values = []
    offset = 0
    for _ in range(count):
        offset += offset % 2
        if offset + 4 > len(data):
            raise S7FrameError("write request without data for every item")
        _, transport, length = struct.unpack(">BBH", data[offset : offset + 4])
        size = (length + 7) // 8 if transport in (4, 5) else length
        if offset + 4 + size > len(data):
            raise S7FrameError("written value longer than the message")
        values.append(data[offset + 4 : offset + 4 + size])
        offset += 4 + size
    return values


# Blocks

BLOCK_TYPES = {
    "8": "OB",
    "A": "DB",
    "B": "SDB",
    "C": "FC",
    "D": "SFC",
    "E": "FB",
    "F": "SFB",
}
BLOCK_CODES = {name: code for code, name in BLOCK_TYPES.items()}
_BLOCK_NAME = re.compile(rb"0([8A-F])([0-9]{5})[ABP]")


@dataclass(frozen=True, order=True)
class Block:
    type: str
    number: int

    def __str__(self) -> str:
        return f"{self.type}{self.number}"

    def encode(self) -> bytes:
        """The name of the block as sent when downloading it."""
        return f"_0{BLOCK_CODES[self.type]}{self.number:05d}P".encode()


def find_blocks(data: bytes) -> list[Block]:
    """The blocks named in a request."""
    return [
        Block(BLOCK_TYPES[code.decode()], int(number)) for code, number in _BLOCK_NAME.findall(data)
    ]


# Services


@dataclass(frozen=True)
class Service:
    """A program invocation service, such as starting the controller."""

    name: str
    argument: bytes = b""


def parse_service(parameters: bytes) -> Service:
    """The service in a request to run one or to stop the controller."""
    if parameters[0] == Function.PLC_STOP:
        argument, rest = b"", parameters[6:]
    else:
        size = int.from_bytes(parameters[8:10], "big")
        argument, rest = parameters[10 : 10 + size], parameters[10 + size :]
    if not rest or len(rest) != rest[0] + 1:
        raise S7FrameError("service name does not fit the parameters")
    return Service(rest[1:].decode("ascii", errors="replace"), argument)


@dataclass(frozen=True)
class UserdataHeader:
    group: int
    subfunction: int
    sequence: int
    is_continuation: bool = field(default=False)


def parse_userdata(parameters: bytes) -> UserdataHeader:
    if len(parameters) < 8 or parameters[:3] != b"\x00\x01\x12":
        raise S7FrameError("userdata parameters cut off")
    method, group, subfunction, sequence = parameters[4:8]
    if method not in (0x11, 0x12) or group >> 4 != 4:
        raise S7FrameError("not a userdata request")
    return UserdataHeader(group & 15, subfunction, sequence, method == 0x12)


def encode_userdata(
    header: UserdataHeader, sequence: int, unit: int, *, more: bool, error: int
) -> bytes:
    return struct.pack(
        ">4sBBBBBBH",
        b"\x00\x01\x12\x08",
        0x12,
        0x80 | header.group,
        header.subfunction,
        sequence,
        unit,
        more,
        error,
    )


def decode_password(data: bytes) -> str:
    """Undo the obfuscation of a password. It uses no secret."""
    plain = bytes(
        byte ^ 0x55 ^ (data[index - 2] if index >= 2 else 0) for index, byte in enumerate(data)
    )
    return plain.rstrip(b" \0").decode("latin-1")
