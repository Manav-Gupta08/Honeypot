"""DNS message decoding and encoding (RFC 1035, with EDNS from RFC 6891).

Only what an authoritative server needs is implemented: queries are decoded into a
header, one question and the EDNS options record; responses are encoded with name
compression and truncated when they do not fit the client's limit. Decoding is
bounded: names are limited to 255 bytes, compression pointers must point backwards
and a message may hold at most :data:`MAX_RECORDS` records.
"""

import struct
from dataclasses import dataclass, field
from enum import IntEnum

HEADER = struct.Struct("!HHHHHH")
HEADER_SIZE = HEADER.size
MAX_NAME_LENGTH = 255
MAX_LABEL_LENGTH = 63
MAX_POINTERS = 32
MAX_RECORDS = 64
UDP_DEFAULT_SIZE = 512
EDNS_SIZE = 1232
"""The UDP payload size this server advertises and never exceeds."""

QR = 0x8000
AA = 0x0400
TC = 0x0200
RD = 0x0100
CD = 0x0010
DNSSEC_OK = 0x8000

Name = tuple[bytes, ...]
"""A domain name as its labels, without the empty root label."""

ROOT: Name = ()


class RecordType(IntEnum):
    A = 1
    NS = 2
    CNAME = 5
    SOA = 6
    PTR = 12
    HINFO = 13
    MX = 15
    TXT = 16
    AAAA = 28
    SRV = 33
    OPT = 41
    IXFR = 251
    AXFR = 252
    ANY = 255


class RecordClass(IntEnum):
    IN = 1
    CH = 3
    HS = 4
    NONE = 254
    ANY = 255


class Opcode(IntEnum):
    QUERY = 0
    IQUERY = 1
    STATUS = 2
    NOTIFY = 4
    UPDATE = 5


class Rcode(IntEnum):
    NOERROR = 0
    FORMERR = 1
    SERVFAIL = 2
    NXDOMAIN = 3
    NOTIMP = 4
    REFUSED = 5
    BADVERS = 16


# Types whose data may contain compressed names (RFC 3597, section 4).
_COMPRESSIBLE = frozenset(
    {RecordType.NS, RecordType.CNAME, RecordType.SOA, RecordType.PTR, RecordType.MX}
)


class MessageError(ValueError):
    """The message is not a well-formed DNS message."""


def _enum_name(kind: type[IntEnum], value: int, prefix: str) -> str:
    try:
        return kind(value).name
    except ValueError:
        return f"{prefix}{value}"


def type_name(value: int) -> str:
    return _enum_name(RecordType, value, "TYPE")


def class_name(value: int) -> str:
    return _enum_name(RecordClass, value, "CLASS")


def opcode_name(value: int) -> str:
    return _enum_name(Opcode, value, "OPCODE")


def rcode_name(value: int) -> str:
    return _enum_name(Rcode, value, "RCODE")


def lower(name: Name) -> Name:
    return tuple(label.lower() for label in name)


def name_to_text(name: Name) -> str:
    """Presentation format, as dig prints it: ``www.example.com.``."""
    if not name:
        return "."
    labels = []
    for label in name:
        text = []
        for byte in label:
            if byte in b".\\":
                text.append("\\" + chr(byte))
            elif 0x21 <= byte <= 0x7E:
                text.append(chr(byte))
            else:
                text.append(f"\\{byte:03d}")
        labels.append("".join(text))
    return ".".join(labels) + "."


def name_from_text(text: str) -> Name:
    """Parse a plain name such as ``www.example.com`` (no escapes)."""
    stripped = text.rstrip(".")
    if not stripped:
        return ROOT
    name = tuple(label.encode("ascii") for label in stripped.split("."))
    if any(not 1 <= len(label) <= MAX_LABEL_LENGTH for label in name):
        raise ValueError(f"invalid name {text!r}: labels must be 1 to 63 characters")
    if wire_length(name) > MAX_NAME_LENGTH:
        raise ValueError(f"invalid name {text!r}: longer than 255 bytes")
    return name


def wire_length(name: Name) -> int:
    return sum(len(label) + 1 for label in name) + 1


def is_within(name: Name, origin: Name) -> bool:
    """Whether ``name`` (lower case) is ``origin`` or below it."""
    return len(name) >= len(origin) and name[len(name) - len(origin) :] == origin


@dataclass(frozen=True)
class Header:
    id: int
    flags: int
    question_count: int
    answer_count: int
    authority_count: int
    additional_count: int

    @property
    def is_response(self) -> bool:
        return bool(self.flags & QR)

    @property
    def opcode(self) -> int:
        return (self.flags >> 11) & 0xF

    @property
    def recursion_desired(self) -> bool:
        return bool(self.flags & RD)


@dataclass(frozen=True)
class Question:
    name: Name
    type: int
    cls: int


@dataclass(frozen=True)
class Edns:
    udp_size: int
    version: int = 0
    dnssec_ok: bool = False


@dataclass(frozen=True)
class Query:
    header: Header
    question: Question
    edns: Edns | None


def decode_header(data: bytes) -> Header:
    if len(data) < HEADER_SIZE:
        raise MessageError("message is shorter than a DNS header")
    return Header(*HEADER.unpack_from(data))


def _read_name(data: bytes, offset: int) -> tuple[Name, int]:
    labels: list[bytes] = []
    length = 1
    end: int | None = None
    pointers = 0
    position = offset
    while True:
        if position >= len(data):
            raise MessageError("name runs past the end of the message")
        size = data[position]
        if size & 0xC0 == 0xC0:
            if position + 1 >= len(data):
                raise MessageError("name runs past the end of the message")
            target = ((size & 0x3F) << 8) | data[position + 1]
            if end is None:
                end = position + 2
            pointers += 1
            # Pointers must go backwards, which also rules out loops.
            if pointers > MAX_POINTERS or target >= position:
                raise MessageError("invalid compression pointer")
            position = target
            continue
        if size & 0xC0:
            raise MessageError("unsupported label type")
        if size == 0:
            return tuple(labels), position + 1 if end is None else end
        label = data[position + 1 : position + 1 + size]
        if len(label) != size:
            raise MessageError("name runs past the end of the message")
        length += size + 1
        if length > MAX_NAME_LENGTH:
            raise MessageError("name is longer than 255 bytes")
        labels.append(bytes(label))
        position += size + 1


def decode_query(data: bytes) -> Query:
    """Decode a query holding exactly one question. Raises :class:`MessageError`."""
    header = decode_header(data)
    if header.question_count != 1:
        raise MessageError(f"expected one question, got {header.question_count}")
    name, offset = _read_name(data, HEADER_SIZE)
    if offset + 4 > len(data):
        raise MessageError("question runs past the end of the message")
    qtype, qclass = struct.unpack_from("!HH", data, offset)
    offset += 4
    records = header.answer_count + header.authority_count + header.additional_count
    if records > MAX_RECORDS:
        raise MessageError(f"too many records ({records})")
    edns: Edns | None = None
    for index in range(records):
        owner, offset = _read_name(data, offset)
        if offset + 10 > len(data):
            raise MessageError("record runs past the end of the message")
        rtype, rclass, ttl, rdlength = struct.unpack_from("!HHIH", data, offset)
        offset += 10 + rdlength
        if offset > len(data):
            raise MessageError("record data runs past the end of the message")
        if rtype != RecordType.OPT:
            continue
        if index < header.answer_count + header.authority_count:
            raise MessageError("OPT record outside the additional section")
        if edns is not None:
            raise MessageError("more than one OPT record")
        if owner != ROOT:
            raise MessageError("OPT record with a non-root owner")
        edns = Edns(
            udp_size=max(rclass, UDP_DEFAULT_SIZE),
            version=(ttl >> 16) & 0xFF,
            dnssec_ok=bool(ttl & DNSSEC_OK),
        )
    return Query(header=header, question=Question(name, qtype, qclass), edns=edns)


@dataclass(frozen=True)
class Record:
    name: Name
    type: int
    cls: int
    ttl: int
    data: tuple[bytes | Name, ...]
    """Record data as raw byte strings and names; names may be compressed."""

    def with_name(self, name: Name) -> "Record":
        return Record(name, self.type, self.cls, self.ttl, self.data)


@dataclass
class Response:
    id: int
    opcode: int
    rcode: int
    question: Question | None = None
    authoritative: bool = False
    recursion_desired: bool = False
    checking_disabled: bool = False
    answers: list[Record] = field(default_factory=list)
    authority: list[Record] = field(default_factory=list)
    edns: Edns | None = None
    """EDNS options to send back; set when the query carried an OPT record."""

    def encode(self, limit: int = 65_535) -> bytes:
        """Encode the response; if it exceeds ``limit``, drop the records and set TC."""
        data = self._encode(with_records=True)
        if len(data) <= limit:
            return data
        return self.truncated()

    def truncated(self) -> bytes:
        return self._encode(with_records=False)

    def _encode(self, *, with_records: bool) -> bytes:
        flags = QR | (self.opcode & 0xF) << 11 | (self.rcode & 0xF)
        if self.authoritative:
            flags |= AA
        if self.recursion_desired:
            flags |= RD
        if self.checking_disabled:
            flags |= CD
        if not with_records:
            flags |= TC
        answers = self.answers if with_records else []
        authority = self.authority if with_records else []
        writer = _Writer()
        writer.buffer += HEADER.pack(
            self.id,
            flags,
            int(self.question is not None),
            len(answers),
            len(authority),
            int(self.edns is not None),
        )
        if self.question is not None:
            writer.name(self.question.name)
            writer.buffer += struct.pack("!HH", self.question.type, self.question.cls)
        for record in (*answers, *authority):
            writer.record(record)
        if self.edns is not None:
            writer.buffer += b"\x00" + struct.pack(
                "!HHIH",
                RecordType.OPT,
                self.edns.udp_size,
                (self.rcode >> 4) << 24 | (DNSSEC_OK if self.edns.dnssec_ok else 0),
                0,
            )
        return bytes(writer.buffer)


class _Writer:
    def __init__(self) -> None:
        self.buffer = bytearray()
        self._names: dict[Name, int] = {}

    def name(self, name: Name, *, compress: bool = True) -> None:
        for index in range(len(name)):
            suffix = lower(name[index:])
            pointer = self._names.get(suffix)
            if compress and pointer is not None:
                self.buffer += struct.pack("!H", 0xC000 | pointer)
                return
            if pointer is None and len(self.buffer) < 0x4000:
                self._names[suffix] = len(self.buffer)
            self.buffer.append(len(name[index]))
            self.buffer += name[index]
        self.buffer.append(0)

    def record(self, record: Record) -> None:
        self.name(record.name)
        self.buffer += struct.pack("!HHI", record.type, record.cls, record.ttl)
        length_at = len(self.buffer)
        self.buffer += b"\x00\x00"
        compress = record.type in _COMPRESSIBLE
        for part in record.data:
            if isinstance(part, bytes):
                self.buffer += part
            else:
                self.name(part, compress=compress)
        struct.pack_into("!H", self.buffer, length_at, len(self.buffer) - length_at - 2)
