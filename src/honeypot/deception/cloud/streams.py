"""Conversations between a client and a shell in a container."""

from collections.abc import Callable

from honeypot.deception.cloud.containers import command_line
from honeypot.deception.remote.common import to_terminal
from honeypot.deception.remote.terminal import LineTerminal, run_shell
from honeypot.deception.shell import Shell
from honeypot.network.stream import (
    ByteStream,
    IncompleteMessageError,
    MessageTooLargeError,
    StreamBuffer,
)

MAX_WAIT_SECONDS = 300.0
"""How long a request waits for something to change."""
MAX_INPUT_LINE = 4096
MAX_INPUT_LINES = 1000


class EarlyStream:
    """A connection that first gives the bytes that arrived with the request."""

    def __init__(self, connection: ByteStream, early: bytes) -> None:
        self._connection = connection
        self._early = early

    async def read(self, max_bytes: int = 65_536) -> bytes:
        if self._early:
            data, self._early = self._early[:max_bytes], self._early[max_bytes:]
            return data
        return await self._connection.read(max_bytes)

    async def write(self, data: bytes) -> None:
        await self._connection.write(data)


async def converse(
    shell: Shell,
    stream: ByteStream,
    *,
    terminal: bool,
    first: str = "",
    encode: Callable[[bytes], bytes] = lambda data: data,
) -> int:
    """Run the commands a client types or sends. Returns the exit status of the shell.

    ``first`` is a command that leads to the shell, such as ``chroot /mnt sh``. Without a
    terminal, ``encode`` turns output into what is sent.
    """
    try:
        return await _converse(shell, stream, terminal=terminal, first=first, encode=encode)
    finally:
        shell.report_files()


async def _converse(
    shell: Shell,
    stream: ByteStream,
    *,
    terminal: bool,
    first: str,
    encode: Callable[[bytes], bytes],
) -> int:
    if first:
        output, _ = shell.execute(first)
        await stream.write(to_terminal(output) if terminal else encode(output))
    if terminal:
        await run_shell(LineTerminal(stream), shell)
        return shell.status
    buffer = StreamBuffer(stream)
    for _ in range(MAX_INPUT_LINES):
        try:
            line = await buffer.read_line(MAX_INPUT_LINE)
        except IncompleteMessageError:
            line = await buffer.read_exactly(buffer.pending)
        except MessageTooLargeError:
            return 2
        if line is None:
            break
        result = shell.feed(line.decode("utf-8", "surrogateescape"))
        await stream.write(encode(result.data))
        if result.exited:
            break
    return shell.status


def opening_command(command: tuple[str, ...]) -> str:
    """What to run before the shell that reads from the client."""
    if len(command) == 1 or command[1:] in (("-i",), ("-l",)):
        return ""
    return command_line(command)
