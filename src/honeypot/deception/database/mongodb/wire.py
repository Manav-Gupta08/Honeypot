"""The MongoDB wire protocol: message framing, ``OP_MSG`` and the legacy ``OP_QUERY``."""

import struct
from dataclasses import dataclass
from typing import Any

from honeypot.deception.database.mongodb.bson import BSONError, decode_document, encode
from honeypot.network.stream import IncompleteMessageError, StreamBuffer

HEADER = struct.Struct("<iiii")
OP_REPLY = 1
OP_UPDATE = 2001
OP_INSERT = 2002
OP_QUERY = 2004
OP_GET_MORE = 2005
OP_DELETE = 2006
OP_KILL_CURSORS = 2007
OP_COMPRESSED = 2012
OP_MSG = 2013

FLAG_CHECKSUM = 1 << 0
FLAG_MORE_TO_COME = 1 << 1
FLAG_EXHAUST_ALLOWED = 1 << 16
_REQUIRED_FLAGS = 0xFFFF
_KNOWN_FLAGS = FLAG_CHECKSUM | FLAG_MORE_TO_COME | FLAG_EXHAUST_ALLOWED

OPCODE_NAMES = {
    OP_REPLY: "OP_REPLY",
    OP_UPDATE: "OP_UPDATE",
    OP_INSERT: "OP_INSERT",
    OP_QUERY: "OP_QUERY",
    OP_GET_MORE: "OP_GET_MORE",
    OP_DELETE: "OP_DELETE",
    OP_KILL_CURSORS: "OP_KILL_CURSORS",
    OP_COMPRESSED: "OP_COMPRESSED",
    OP_MSG: "OP_MSG",
}


class WireError(Exception):
    """A message that does not follow the protocol."""


@dataclass(frozen=True)
class Message:
    request_id: int
    response_to: int
    opcode: int
    body: bytes


@dataclass(frozen=True)
class Request:
    """A command, from an ``OP_MSG`` or from an ``OP_QUERY`` on ``<db>.$cmd``."""

    database: str
    document: dict[str, Any]
    legacy: bool
    more_to_come: bool = False
    collection: str = "$cmd"


async def read_message(buffer: StreamBuffer, max_size: int) -> Message | None:
    """Read one message; ``None`` if the client closed the connection between messages."""
    header = await buffer.read_exactly(HEADER.size)
    if header is None:
        return None
    length, request_id, response_to, opcode = HEADER.unpack(header)
    if length < HEADER.size or length > max_size:
        raise WireError(f"message length {length} is out of range")
    body = await buffer.read_exactly(length - HEADER.size)
    if body is None:
        raise IncompleteMessageError("connection closed after a message header")
    return Message(request_id, response_to, opcode, body)


def parse_msg(body: bytes) -> Request:
    """Parse an ``OP_MSG``, merging document sequences into the command document."""
    if len(body) < 5:
        raise WireError("OP_MSG is too short")
    (flags,) = struct.unpack_from("<I", body)
    if flags & _REQUIRED_FLAGS & ~_KNOWN_FLAGS:
        raise WireError(f"unsupported OP_MSG flags 0x{flags:08x}")
    end = len(body)
    if flags & FLAG_CHECKSUM:
        if end < 9:
            raise WireError("OP_MSG is too short for its checksum")
        end -= 4
    data = body[:end]
    position = 4
    document: dict[str, Any] | None = None
    sequences: dict[str, list[dict[str, Any]]] = {}
    try:
        while position < end:
            kind = data[position]
            position += 1
            if kind == 0:
                if document is not None:
                    raise WireError("OP_MSG has more than one body section")
                document, position = decode_document(data, position)
            elif kind == 1:
                if position + 4 > end:
                    raise WireError("truncated document sequence")
                (size,) = struct.unpack_from("<i", data, position)
                limit = position + size
                if size < 5 or limit > end:
                    raise WireError("invalid document sequence size")
                terminator = data.find(b"\x00", position + 4, limit)
                if terminator < 0:
                    raise WireError("unterminated document sequence identifier")
                identifier = data[position + 4 : terminator].decode("utf-8", "replace")
                position = terminator + 1
                items: list[dict[str, Any]] = []
                while position < limit:
                    item, position = decode_document(data, position, limit)
                    items.append(item)
                if identifier in sequences:
                    raise WireError(f"duplicate document sequence {identifier!r}")
                sequences[identifier] = items
            else:
                raise WireError(f"unknown OP_MSG section kind {kind}")
    except BSONError as exc:
        raise WireError(f"invalid BSON: {exc}") from exc
    if document is None:
        raise WireError("OP_MSG has no body section")
    for identifier, items in sequences.items():
        if identifier in document:
            raise WireError(f"duplicate field {identifier!r} in OP_MSG")
        document[identifier] = items
    database = document.get("$db")
    if not isinstance(database, str) or not database:
        raise WireError("OP_MSG command has no $db")
    return Request(database, document, legacy=False, more_to_come=bool(flags & FLAG_MORE_TO_COME))


def parse_query(body: bytes) -> Request:
    """Parse an ``OP_QUERY``. Commands come wrapped in ``$query`` or ``query`` at times."""
    if len(body) < 4:
        raise WireError("OP_QUERY is too short")
    terminator = body.find(b"\x00", 4)
    if terminator < 0:
        raise WireError("unterminated collection name")
    namespace = body[4:terminator].decode("utf-8", "replace")
    position = terminator + 1 + 8
    try:
        document, _ = decode_document(body, position)
    except BSONError as exc:
        raise WireError(f"invalid BSON: {exc}") from exc
    for wrapper in ("$query", "query"):
        inner = document.get(wrapper)
        if isinstance(inner, dict) and wrapper == next(iter(document), None):
            document = inner
            break
    database, _, collection = namespace.partition(".")
    return Request(database, document, legacy=True, collection=collection)


def build_msg(request_id: int, response_to: int, document: dict[str, Any]) -> bytes:
    payload = struct.pack("<I", 0) + b"\x00" + encode(document)
    return HEADER.pack(HEADER.size + len(payload), request_id, response_to, OP_MSG) + payload


def build_reply(request_id: int, response_to: int, document: dict[str, Any]) -> bytes:
    payload = struct.pack("<iqii", 0, 0, 0, 1) + encode(document)
    return HEADER.pack(HEADER.size + len(payload), request_id, response_to, OP_REPLY) + payload
