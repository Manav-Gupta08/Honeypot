"""The Redis serialization protocol (RESP2), as Redis 5 reads and writes it.

Requests are either arrays of bulk strings or inline commands: one line split into
words, with quoting rules of ``redis-cli``. Errors in a request end the connection
after the error reply, as on Redis.
"""

from dataclasses import dataclass

from honeypot.network.stream import MessageTooLargeError, StreamBuffer

INLINE_MAX_BYTES = 65_536
HEADER_MAX_BYTES = 65_536


class ProtocolError(Exception):
    """A malformed request. The message is the error Redis would reply with."""


@dataclass(frozen=True)
class Simple:
    """A status reply, such as ``+OK``."""

    text: str


@dataclass(frozen=True)
class Error:
    """An error reply. ``text`` starts with the error code, such as ``ERR``."""

    text: str


class _NullArray:
    def __repr__(self) -> str:
        return "NULL_ARRAY"


NULL_ARRAY = _NullArray()

Reply = Simple | Error | int | bytes | None | list["Reply"] | _NullArray

OK = Simple("OK")
QUEUED = Simple("QUEUED")


def encode(reply: Reply) -> bytes:
    """Serialize a reply. ``None`` is the null bulk string."""
    parts: list[bytes] = []
    _encode(reply, parts)
    return b"".join(parts)


def _line(text: str) -> bytes:
    # Redis replaces line breaks so a reply can never span lines.
    return text.replace("\r", " ").replace("\n", " ").encode("utf-8", "surrogateescape")


def _encode(reply: Reply, parts: list[bytes]) -> None:
    if isinstance(reply, Simple):
        parts.append(b"+" + _line(reply.text) + b"\r\n")
    elif isinstance(reply, Error):
        parts.append(b"-" + _line(reply.text) + b"\r\n")
    elif isinstance(reply, bool):
        parts.append(b":%d\r\n" % int(reply))
    elif isinstance(reply, int):
        parts.append(b":%d\r\n" % reply)
    elif isinstance(reply, bytes):
        parts.append(b"$%d\r\n%s\r\n" % (len(reply), reply))
    elif reply is None:
        parts.append(b"$-1\r\n")
    elif isinstance(reply, _NullArray):
        parts.append(b"*-1\r\n")
    else:
        parts.append(b"*%d\r\n" % len(reply))
        for item in reply:
            _encode(item, parts)


def _strip_cr(line: bytes) -> bytes:
    return line[:-1] if line.endswith(b"\r") else line


def _integer(text: bytes) -> int | None:
    if not text or len(text) > 20:
        return None
    body = text[1:] if text[:1] == b"-" else text
    if not body.isdigit() or (len(body) > 1 and body[:1] == b"0"):
        return None
    return int(text)


class RequestReader:
    """Reads requests from a connection with the bounds of the honeypot's settings."""

    def __init__(self, buffer: StreamBuffer, *, max_arguments: int, max_bulk_bytes: int) -> None:
        self._buffer = buffer
        self._max_arguments = max_arguments
        self._max_bulk_bytes = max_bulk_bytes

    async def read(self) -> list[bytes] | None:
        """Return the next request's arguments, or ``None`` when the client has gone.

        Empty requests are skipped, as Redis ignores them.
        """
        while True:
            first = await self._buffer.peek(1)
            if not first:
                return None
            if first == b"*":
                arguments = await self._multibulk()
            else:
                arguments = await self._inline()
            if arguments is None:
                return None
            if arguments:
                return arguments

    async def _header(self, kind: str) -> bytes | None:
        try:
            line = await self._buffer.read_line(HEADER_MAX_BYTES)
        except MessageTooLargeError:
            raise ProtocolError(f"Protocol error: too big {kind} count string") from None
        if line is None:
            return None
        return _strip_cr(line)

    async def _multibulk(self) -> list[bytes] | None:
        header = await self._header("mbulk")
        if header is None:
            return None
        count = _integer(header[1:])
        if count is None or count > self._max_arguments:
            raise ProtocolError("Protocol error: invalid multibulk length")
        arguments: list[bytes] = []
        for _ in range(max(0, count)):
            line = await self._header("bulk")
            if line is None:
                return None
            if line[:1] != b"$":
                got = line[:1].decode("latin-1") or "\\r"
                raise ProtocolError(f"Protocol error: expected '$', got '{got}'")
            length = _integer(line[1:])
            if length is None or length < 0 or length > self._max_bulk_bytes:
                raise ProtocolError("Protocol error: invalid bulk length")
            data = await self._buffer.read_exactly(length + 2)
            if data is None:
                return None
            arguments.append(data[:length])
        return arguments

    async def _inline(self) -> list[bytes] | None:
        try:
            line = await self._buffer.read_line(INLINE_MAX_BYTES)
        except MessageTooLargeError:
            raise ProtocolError("Protocol error: too big inline request") from None
        if line is None:
            return None
        return split_arguments(_strip_cr(line))


_ESCAPES = {
    ord("n"): b"\n",
    ord("r"): b"\r",
    ord("t"): b"\t",
    ord("b"): b"\b",
    ord("a"): b"\a",
}
_HEX = b"0123456789abcdefABCDEF"
_SPACE = b" \n\r\t\v\f\0"


def split_arguments(line: bytes) -> list[bytes]:
    """Split an inline command like Redis' ``sdssplitargs``."""
    arguments: list[bytes] = []
    position = 0
    size = len(line)
    while True:
        while position < size and line[position] in _SPACE:
            position += 1
        if position >= size:
            return arguments
        current = bytearray()
        quote = 0
        while True:
            if position >= size:
                if quote:
                    raise ProtocolError("Protocol error: unbalanced quotes in request")
                break
            char = line[position]
            if quote == ord('"'):
                if (
                    char == ord("\\")
                    and position + 3 < size
                    and line[position + 1] == ord("x")
                    and line[position + 2] in _HEX
                    and line[position + 3] in _HEX
                ):
                    current.append(int(line[position + 2 : position + 4], 16))
                    position += 3
                elif char == ord("\\") and position + 1 < size:
                    position += 1
                    escaped = line[position]
                    current += _ESCAPES.get(escaped, bytes([escaped]))
                elif char == ord('"'):
                    if position + 1 < size and line[position + 1] not in _SPACE:
                        raise ProtocolError("Protocol error: unbalanced quotes in request")
                    position += 1
                    break
                else:
                    current.append(char)
            elif quote == ord("'"):
                if char == ord("\\") and position + 1 < size and line[position + 1] == ord("'"):
                    position += 1
                    current.append(ord("'"))
                elif char == ord("'"):
                    if position + 1 < size and line[position + 1] not in _SPACE:
                        raise ProtocolError("Protocol error: unbalanced quotes in request")
                    position += 1
                    break
                else:
                    current.append(char)
            elif char in _SPACE:
                break
            elif char in (ord('"'), ord("'")):
                quote = char
            else:
                current.append(char)
            position += 1
        arguments.append(bytes(current))


def render_command(arguments: list[bytes]) -> str:
    """Render a command the way ``redis-cli`` would accept it back."""
    words: list[str] = []
    for argument in arguments:
        if argument and all(32 < byte < 127 and byte not in b"\"'\\" for byte in argument):
            words.append(argument.decode("ascii"))
            continue
        escaped = []
        for byte in argument:
            if byte == ord('"') or byte == ord("\\"):
                escaped.append("\\" + chr(byte))
            elif byte == 10:
                escaped.append("\\n")
            elif byte == 13:
                escaped.append("\\r")
            elif byte == 9:
                escaped.append("\\t")
            elif 32 <= byte < 127:
                escaped.append(chr(byte))
            else:
                escaped.append(f"\\x{byte:02x}")
        words.append('"' + "".join(escaped) + '"')
    return " ".join(words)
