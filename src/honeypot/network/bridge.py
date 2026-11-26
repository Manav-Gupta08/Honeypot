"""Run an :class:`asyncio.Protocol` over a :class:`TCPConnection`.

Some protocol libraries, such as asyncssh, are written as asyncio protocols that
expect to own a transport. The bridge gives them a transport backed by a connection
from a :class:`~honeypot.network.tcp.TCPListener`, so admission control, idle
timeouts, byte limits and session events stay in one place.
"""

import asyncio
import contextlib
from collections.abc import Callable
from typing import Any

from honeypot.network.tcp import DEFAULT_READ_SIZE, TCPConnection


class BridgeTransport(asyncio.Transport):
    """A transport whose writes go to a :class:`TCPConnection`."""

    def __init__(self, connection: TCPConnection) -> None:
        super().__init__()
        self._connection = connection
        self._closed: asyncio.Future[None] = asyncio.get_running_loop().create_future()

    @property
    def closed(self) -> "asyncio.Future[None]":
        return self._closed

    def get_extra_info(self, name: str, default: Any = None) -> Any:
        if name == "peername":
            return (self._connection.client.ip, self._connection.client.port)
        if name == "sockname":
            return (self._connection.server.ip, self._connection.server.port)
        return default

    def write(self, data: bytes | bytearray | memoryview) -> None:
        if not self._closed.done():
            self._connection.write_nowait(bytes(data))

    def writelines(self, list_of_data: Any) -> None:
        for data in list_of_data:
            self.write(data)

    def can_write_eof(self) -> bool:
        return False

    def is_closing(self) -> bool:
        return self._closed.done()

    def close(self) -> None:
        if not self._closed.done():
            self._closed.set_result(None)

    def abort(self) -> None:
        self.close()

    def is_reading(self) -> bool:
        return not self._closed.done()

    def pause_reading(self) -> None:
        """Reading is paused by not reading; the bridge reads only between writes."""

    def resume_reading(self) -> None:
        """See :meth:`pause_reading`."""

    def get_write_buffer_size(self) -> int:
        return 0


async def run_protocol(
    protocol: asyncio.Protocol,
    connection: TCPConnection,
    *,
    on_data: Callable[[], None] | None = None,
) -> None:
    """Feed the connection to ``protocol`` until either side closes.

    Errors from the connection (idle timeout, byte limit, resets) are reported to
    the protocol through ``connection_lost`` and then raised, so the listener records
    why the session ended.
    """
    transport = BridgeTransport(connection)
    protocol.connection_made(transport)
    try:
        while not transport.is_closing():
            reading = asyncio.ensure_future(connection.read(DEFAULT_READ_SIZE))
            waiters: set[asyncio.Future[Any]] = {reading, transport.closed}
            await asyncio.wait(waiters, return_when=asyncio.FIRST_COMPLETED)
            if not reading.done():
                reading.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await reading
                break
            data = reading.result()
            if not data:
                protocol.eof_received()
                break
            protocol.data_received(data)
            if on_data is not None:
                on_data()
            await connection.drain()
    except BaseException as error:
        if not transport.is_closing():
            exc = error if isinstance(error, Exception) else ConnectionAbortedError("cancelled")
            protocol.connection_lost(exc)
        raise
    finally:
        transport.close()
        # Let callbacks the protocol scheduled while closing run before the session ends.
        await asyncio.sleep(0)
        await asyncio.sleep(0)
