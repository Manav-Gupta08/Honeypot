"""Telnet option negotiation and line editing.

The server offers to echo and to suppress go-ahead, which puts clients in character
mode, so it edits lines itself: it echoes typed characters, handles backspace and
Ctrl-C, and hides passwords. Option negotiation is refused for everything else.
Subnegotiations are skipped with a size bound.
"""

from collections import deque
from enum import Enum, auto

from honeypot.network.tcp import TCPConnection

IAC = 255
DONT = 254
DO = 253
WONT = 252
WILL = 251
SB = 250
SE = 240
IP = 244
ECHO = 1
SGA = 3

MAX_LINE_BYTES = 4096
MAX_SUBNEGOTIATION_BYTES = 512

_ERASE = b"\x08 \x08"
_ACCEPTED = frozenset({ECHO, SGA})
_INTERRUPT = -1


class LineEnd(Enum):
    LINE = auto()
    INTERRUPT = auto()
    EOF = auto()


class TelnetTerminal:
    def __init__(self, connection: TCPConnection) -> None:
        self.connection = connection
        self._pending: deque[int] = deque()
        self._replies = bytearray()
        self._state = "data"
        self._command = 0
        self._subnegotiation = 0
        self._after_cr = False
        self._escape = 0

    async def negotiate(self) -> None:
        await self.connection.write(bytes([IAC, WILL, ECHO, IAC, WILL, SGA]))

    async def write(self, data: bytes) -> None:
        await self.connection.write(data.replace(bytes([IAC]), bytes([IAC, IAC])))

    async def read_line(self, *, echo: bool = True) -> tuple[LineEnd, bytes]:
        """Read one edited line. Returns how the line ended and its bytes."""
        line = bytearray()
        while True:
            byte = await self._next_byte()
            if byte is None:
                return LineEnd.EOF, bytes(line)
            if byte == _INTERRUPT or byte == 3:
                await self.write(b"^C\r\n")
                return LineEnd.INTERRUPT, b""
            if self._after_cr:
                self._after_cr = False
                if byte in (0, 10):
                    continue
            if self._escape:
                self._skip_escape(byte)
                continue
            if byte in (13, 10):
                self._after_cr = byte == 13
                await self.write(b"\r\n")
                return LineEnd.LINE, bytes(line)
            if byte == 4:
                if not line:
                    return LineEnd.EOF, b""
            elif byte in (8, 127):
                if line:
                    _erase_character(line)
                    if echo:
                        await self.write(_ERASE)
            elif byte == 21:
                if echo and line:
                    await self.write(_ERASE * len(line.decode("utf-8", "replace")))
                line.clear()
            elif byte == 27:
                self._escape = 1
            elif (byte >= 32 or byte == 9) and len(line) < MAX_LINE_BYTES:
                line.append(byte)
                if echo:
                    await self.write(bytes([byte]))

    def _skip_escape(self, byte: int) -> None:
        """Drop terminal escape sequences such as the ones arrow keys send."""
        if self._escape == 1:
            self._escape = 2 if byte in (0x5B, 0x4F) else 0
        elif 0x40 <= byte <= 0x7E:
            self._escape = 0

    async def _next_byte(self) -> int | None:
        """Return the next data byte, ``_INTERRUPT``, or ``None`` at the end of input."""
        while True:
            while self._pending:
                value = self._process(self._pending.popleft())
                if self._replies:
                    replies = bytes(self._replies)
                    self._replies.clear()
                    await self.connection.write(replies)
                if value is not None:
                    return value
            data = await self.connection.read(4096)
            if not data:
                return None
            self._pending.extend(data)

    def _process(self, byte: int) -> int | None:
        state = self._state
        if state == "data":
            if byte == IAC:
                self._state = "iac"
                return None
            return byte
        if state == "iac":
            self._state = "data"
            if byte == IAC:
                return IAC
            if byte in (WILL, WONT, DO, DONT):
                self._state = "option"
                self._command = byte
            elif byte == SB:
                self._state = "sb"
                self._subnegotiation = 0
            elif byte == IP:
                return _INTERRUPT
            return None
        if state == "option":
            self._state = "data"
            if self._command == DO and byte not in _ACCEPTED:
                self._replies += bytes([IAC, WONT, byte])
            elif self._command == WILL:
                self._replies += bytes([IAC, DONT, byte])
            return None
        self._subnegotiation += 1
        if self._subnegotiation > MAX_SUBNEGOTIATION_BYTES:
            # Give up on the subnegotiation; the byte is ordinary data again.
            self._state = "data"
            return self._process(byte)
        if state == "sb":
            self._state = "sb-iac" if byte == IAC else "sb"
        else:
            self._state = "data" if byte == SE else "sb"
        return None


def _erase_character(line: bytearray) -> None:
    """Remove the last character, including every byte of a UTF-8 sequence."""
    removed = line.pop()
    while line and 0x80 <= removed < 0xC0:
        removed = line.pop()
