"""Passive-mode data connections.

The honeypot never opens connections itself, so active mode (``PORT``/``EPRT``) is
refused. For passive mode it listens on one port from a configured range, accepts a
single connection from the client's address and stops listening.
"""

import asyncio
import contextlib
import random
from dataclasses import dataclass

DATA_READ_SIZE = 65_536


@dataclass
class DataChannel:
    reader: asyncio.StreamReader
    writer: asyncio.StreamWriter

    async def close(self) -> None:
        self.writer.close()
        with contextlib.suppress(OSError, TimeoutError):
            async with asyncio.timeout(1.0):
                await self.writer.wait_closed()


class PassiveListener:
    def __init__(self, client_ip: str, accept_timeout: float) -> None:
        self.client_ip = client_ip
        self.accept_timeout = accept_timeout
        self.port = 0
        self._server: asyncio.Server | None = None
        self._accepted: asyncio.Future[DataChannel] = asyncio.get_running_loop().create_future()

    @classmethod
    async def open(
        cls, host: str, ports: tuple[int, int], client_ip: str, accept_timeout: float
    ) -> "PassiveListener | None":
        """Listen on a free port of the range, or return ``None`` when none is free."""
        listener = cls(client_ip, accept_timeout)
        low, high = ports
        candidates = list(range(low, high + 1))
        start = random.randrange(len(candidates))  # noqa: S311 - not a security decision
        for port in candidates[start:] + candidates[:start]:
            try:
                listener._server = await asyncio.start_server(
                    listener._on_connection, host=host, port=port
                )
            except OSError:
                continue
            listener.port = port
            return listener
        return None

    async def _on_connection(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        peer = writer.get_extra_info("peername")
        address = str(peer[0]) if peer else ""
        if address.startswith("::ffff:"):
            address = address[7:]
        if self._accepted.done() or address != self.client_ip:
            writer.transport.abort()
            return
        self._accepted.set_result(DataChannel(reader, writer))

    async def accept(self) -> DataChannel | None:
        """Wait for the client to connect. The listener stops listening either way."""
        try:
            async with asyncio.timeout(self.accept_timeout):
                return await asyncio.shield(self._accepted)
        except TimeoutError:
            return None
        finally:
            await self._stop_listening()

    async def close(self) -> None:
        await self._stop_listening()
        if self._accepted.done() and not self._accepted.cancelled():
            await self._accepted.result().close()
        else:
            self._accepted.cancel()

    async def _stop_listening(self) -> None:
        # Closing the server stops listening; the accepted connection stays open.
        server, self._server = self._server, None
        if server is not None:
            server.close()
