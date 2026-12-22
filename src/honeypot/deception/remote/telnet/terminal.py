"""Telnet option negotiation.

The server offers to echo and to suppress go-ahead, which puts clients in character
mode, so it edits lines itself. Option negotiation is refused for everything else.
Subnegotiations are skipped with a size bound.
"""

from honeypot.deception.remote.terminal import INTERRUPT, LineTerminal
from honeypot.network.stream import ByteStream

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

MAX_SUBNEGOTIATION_BYTES = 512

_ACCEPTED = frozenset({ECHO, SGA})


class TelnetTerminal(LineTerminal):
    def __init__(self, stream: ByteStream) -> None:
        super().__init__(stream)
        self._replies = bytearray()
        self._state = "data"
        self._command = 0
        self._subnegotiation = 0

    async def negotiate(self) -> None:
        await self.stream.write(bytes([IAC, WILL, ECHO, IAC, WILL, SGA]))

    async def write(self, data: bytes) -> None:
        await self.stream.write(data.replace(bytes([IAC]), bytes([IAC, IAC])))

    async def _next_byte(self) -> int | None:
        """Return the next data byte, :data:`INTERRUPT`, or ``None`` at the end of input."""
        while True:
            while self._pending:
                value = self._process(self._pending.popleft())
                if self._replies:
                    replies = bytes(self._replies)
                    self._replies.clear()
                    await self.stream.write(replies)
                if value is not None:
                    return value
            data = await self.stream.read(4096)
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
                return INTERRUPT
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
