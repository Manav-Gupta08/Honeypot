"""Byte streams for protocol plugins: buffered framing and TLS started mid-connection.

Several database protocols open in plain text and switch to TLS when the client asks
(PostgreSQL's ``SSLRequest``, MySQL's ``SSL`` capability). :class:`TLSStream` runs
TLS over an established :class:`~honeypot.network.tcp.TCPConnection` with memory
buffers, so bytes that arrived before the switch are not lost and byte limits and
idle timeouts keep applying to the raw connection.
"""

import ssl
from typing import Protocol

from honeypot.network.tcp import DEFAULT_READ_SIZE


class ByteStream(Protocol):
    async def read(self, max_bytes: int = DEFAULT_READ_SIZE) -> bytes:
        """Read up to ``max_bytes``; ``b""`` once the peer has closed its side."""
        ...

    async def write(self, data: bytes) -> None: ...


class IncompleteMessageError(Exception):
    """The peer closed the connection in the middle of a message."""


class MessageTooLargeError(Exception):
    """A message is larger than the protocol handler accepts."""


class StreamBuffer:
    """Reads framed messages from a stream, keeping bytes that arrive early."""

    def __init__(self, stream: ByteStream) -> None:
        self._stream = stream
        self._buffer = bytearray()
        self._eof = False

    @property
    def stream(self) -> ByteStream:
        return self._stream

    @property
    def pending(self) -> int:
        """Bytes received but not yet consumed."""
        return len(self._buffer)

    def switch(self, stream: ByteStream) -> bytes:
        """Read from ``stream`` from now on; return the bytes not yet consumed."""
        pending = bytes(self._buffer)
        self._buffer.clear()
        self._stream = stream
        self._eof = False
        return pending

    async def _fill(self) -> bool:
        if self._eof:
            return False
        data = await self._stream.read()
        if not data:
            self._eof = True
            return False
        self._buffer += data
        return True

    async def read_exactly(self, size: int) -> bytes | None:
        """Return the next ``size`` bytes, or ``None`` if the stream ended before any.

        Raises :class:`IncompleteMessageError` if it ends after part of them.
        """
        while len(self._buffer) < size:
            if not await self._fill():
                if self._buffer:
                    raise IncompleteMessageError(
                        f"connection closed {len(self._buffer)} bytes into a message"
                    )
                return None
        data = bytes(self._buffer[:size])
        del self._buffer[:size]
        return data

    async def read_line(self, limit: int) -> bytes | None:
        """Return the next line, without its ``\\n``, or ``None`` at the end of the stream.

        Raises :class:`MessageTooLargeError` for a line longer than ``limit`` bytes.
        """
        searched = 0
        while True:
            end = self._buffer.find(b"\n", searched)
            if end >= 0:
                if end > limit:
                    raise MessageTooLargeError(f"line longer than {limit} bytes")
                line = bytes(self._buffer[:end])
                del self._buffer[: end + 1]
                return line
            if len(self._buffer) > limit:
                raise MessageTooLargeError(f"line longer than {limit} bytes")
            searched = len(self._buffer)
            if not await self._fill():
                if self._buffer:
                    raise IncompleteMessageError("connection closed in the middle of a line")
                return None

    async def peek(self, size: int) -> bytes:
        """Return up to ``size`` bytes without consuming them; fewer at the end of the stream."""
        while len(self._buffer) < size and await self._fill():
            pass
        return bytes(self._buffer[:size])


class TLSStream:
    """A server-side TLS session over another byte stream."""

    def __init__(self, raw: ByteStream, context: ssl.SSLContext, initial: bytes = b"") -> None:
        self._raw = raw
        self._incoming = ssl.MemoryBIO()
        self._outgoing = ssl.MemoryBIO()
        self._tls = context.wrap_bio(self._incoming, self._outgoing, server_side=True)
        self._eof = False
        if initial:
            self._incoming.write(initial)

    @property
    def version(self) -> str | None:
        return self._tls.version()

    @property
    def at_eof(self) -> bool:
        """Whether the peer has closed its side."""
        return self._eof

    async def _flush(self) -> None:
        data = self._outgoing.read()
        if data:
            await self._raw.write(data)

    async def _receive(self) -> bool:
        if self._eof:
            return False
        data = await self._raw.read()
        if not data:
            self._eof = True
            self._incoming.write_eof()
            return False
        self._incoming.write(data)
        return True

    async def handshake(self) -> None:
        """Complete the TLS handshake. Raises :class:`ssl.SSLError` if it fails."""
        while True:
            try:
                self._tls.do_handshake()
            except ssl.SSLWantReadError:
                await self._flush()
                if not await self._receive():
                    raise ssl.SSLEOFError("connection closed during the TLS handshake") from None
                continue
            await self._flush()
            return

    async def read(self, max_bytes: int = DEFAULT_READ_SIZE) -> bytes:
        while True:
            try:
                return self._tls.read(max_bytes)
            except ssl.SSLWantReadError:
                await self._flush()
                if not await self._receive() and self._incoming.pending == 0:
                    return b""
            except (ssl.SSLZeroReturnError, ssl.SSLEOFError):
                self._eof = True
                return b""

    async def write(self, data: bytes) -> None:
        if data:
            self._tls.write(data)
        await self._flush()
