"""Connections that carry the input and output of a container."""

import asyncio
import struct

from honeypot.deception.cloud.containers import (
    COMMAND_NOT_FOUND,
    command_line,
    is_interactive,
    missing_command,
)
from honeypot.deception.cloud.docker.engine import Container, Engine, Execution
from honeypot.deception.cloud.streams import (
    MAX_WAIT_SECONDS,
    EarlyStream,
    converse,
    opening_command,
)
from honeypot.deception.remote.common import to_terminal
from honeypot.deception.web.http.server import HTTPStream
from honeypot.sessions.manager import Session

STDOUT = 1
START_SECONDS = 0.05
"""How long a container takes to say something. Some clients lose output that arrives
together with the answer to their request."""


def frame(data: bytes, *, terminal: bool, stream: int = STDOUT) -> bytes:
    """Output as it is sent: marked with its stream, unless it comes from a terminal."""
    if terminal:
        return to_terminal(data)
    return struct.pack(">BxxxI", stream, len(data)) + data if data else b""


async def wait_for_exit(container: Container, exits: int) -> bool:
    """Wait until a container has exited more than ``exits`` times."""
    try:
        async with asyncio.timeout(MAX_WAIT_SECONDS):
            while container.exits <= exits:
                await container.changed.wait()
    except TimeoutError:
        return False
    return True


async def attach(
    engine: Engine,
    container: Container,
    session: Session,
    connection: HTTPStream,
    early: bytes,
    *,
    logs: bool,
) -> None:
    """Connect a client to a container, once it runs."""
    exits = container.exits
    position = 0 if logs or container.status == "created" else len(container.log)
    if container.status != "running":
        try:
            async with asyncio.timeout(MAX_WAIT_SECONDS):
                await container.changed.wait()
        except TimeoutError:
            return
    else:
        await asyncio.sleep(START_SECONDS)
    if container.interactive and container.status == "running":
        shell = container.system.open_shell(
            session, interactive=container.terminal, directory=engine.directory(container)
        )
        status = await converse(
            shell,
            EarlyStream(connection, early),
            terminal=container.terminal,
            first=opening_command(container.command),
            encode=lambda data: frame(data, terminal=False),
        )
        engine.finish(container, status)
        return
    await connection.write(frame(container.log[position:], terminal=container.terminal))
    if container.status == "running":
        await wait_for_exit(container, exits)


async def run_execution(
    execution: Execution,
    session: Session,
    connection: HTTPStream | None = None,
    early: bytes = b"",
) -> None:
    """Run a command in a container for a client, or in the background."""
    execution.running = True
    interactive = is_interactive(execution.command) and execution.attach_stdin
    shell = execution.container.system.open_shell(
        session,
        interactive=interactive and execution.terminal,
        directory=execution.directory,
    )
    try:
        if interactive and connection is not None:
            execution.exit_code = await converse(
                shell,
                EarlyStream(connection, early),
                terminal=execution.terminal,
                first=opening_command(execution.command),
                encode=lambda data: frame(data, terminal=False),
            )
            return
        output, status = shell.execute(command_line(execution.command))
        execution.exit_code = status
        if status == COMMAND_NOT_FOUND and shell.which(execution.command[0]) is None:
            message = missing_command(execution.command[0])
            output = f"OCI runtime exec failed: exec failed: {message}\n".encode()
        if connection is not None:
            await asyncio.sleep(START_SECONDS)
            await connection.write(frame(output, terminal=execution.terminal))
    finally:
        execution.running = False
