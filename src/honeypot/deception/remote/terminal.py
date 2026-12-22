"""Line editing for shells whose client sends every key as it is typed.

The server side of a terminal echoes typed characters, handles backspace and Ctrl-C,
and hides passwords.
"""

from collections import deque
from enum import Enum, auto

from honeypot.deception.remote.common import to_terminal
from honeypot.deception.shell import Shell
from honeypot.network.stream import ByteStream

MAX_LINE_BYTES = 4096
INTERRUPT = -1
"""Stands for an interrupt that does not arrive as a character."""

_ERASE = b"\x08 \x08"


class LineEnd(Enum):
    LINE = auto()
    INTERRUPT = auto()
    EOF = auto()


class LineTerminal:
    """Reads edited lines from a stream of typed characters."""

    def __init__(self, stream: ByteStream, early: bytes = b"") -> None:
        self.stream = stream
        self._pending: deque[int] = deque(early)
        self._after_cr = False
        self._escape = 0

    async def write(self, data: bytes) -> None:
        await self.stream.write(data)

    async def read_line(self, *, echo: bool = True) -> tuple[LineEnd, bytes]:
        """Read one edited line. Returns how the line ended and its bytes."""
        line = bytearray()
        while True:
            byte = await self._next_byte()
            if byte is None:
                return LineEnd.EOF, bytes(line)
            if byte == INTERRUPT or byte == 3:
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
        """Return the next data byte, :data:`INTERRUPT`, or ``None`` at the end of input."""
        while not self._pending:
            data = await self.stream.read(4096)
            if not data:
                return None
            self._pending.extend(data)
        return self._pending.popleft()


async def run_shell(terminal: LineTerminal, shell: Shell) -> None:
    """Let a client type commands into a shell until it leaves or disconnects."""
    echo = True
    while True:
        await terminal.write(shell.prompt().encode("utf-8", "surrogateescape"))
        end, line = await terminal.read_line(echo=echo)
        if end is LineEnd.EOF and not line:
            return
        if end is LineEnd.INTERRUPT:
            echo = True
            shell.cancel_prompt()
            continue
        output = shell.feed(line.decode("utf-8", "surrogateescape"))
        await terminal.write(to_terminal(output.data))
        echo = output.echo
        if output.exited or end is LineEnd.EOF:
            return


def _erase_character(line: bytearray) -> None:
    """Remove the last character, including every byte of a UTF-8 sequence."""
    removed = line.pop()
    while line and 0x80 <= removed < 0xC0:
        removed = line.pop()
