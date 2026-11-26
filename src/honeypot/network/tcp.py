"""TCP listener with admission control, timeouts and per-connection sessions."""

import asyncio
import logging
import ssl
import time
from collections import Counter
from collections.abc import Awaitable, Callable
from contextlib import suppress
from dataclasses import dataclass, field

from honeypot.config.models import LimitsConfig, ListenConfig
from honeypot.network.errors import ByteLimitError, CloseReason, IdleTimeoutError, ListenerError
from honeypot.network.limits import Admission, ConnectionLimiter
from honeypot.network.tls import create_server_context
from honeypot.sessions.manager import ServiceIdentity, Session, SessionManager
from honeypot.telemetry.events import Endpoint, EventType

logger = logging.getLogger(__name__)

DEFAULT_READ_SIZE = 65_536
_CLOSE_WAIT_SECONDS = 1.0
_REJECTION_LOG_INTERVAL = 10.0


class TCPConnection:
    """A peer connection with byte accounting and idle-timeout enforcement."""

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        *,
        client: Endpoint,
        server: Endpoint,
        tls: bool,
        idle_timeout: float,
        max_bytes: int,
    ) -> None:
        self.client = client
        self.server = server
        self.tls = tls
        self.bytes_received = 0
        self.bytes_sent = 0
        self._reader = reader
        self._writer = writer
        self._idle_timeout = idle_timeout
        self._max_bytes = max_bytes
        self._eof = False

    @property
    def at_eof(self) -> bool:
        return self._eof

    async def read(self, max_bytes: int = DEFAULT_READ_SIZE) -> bytes:
        """Read up to ``max_bytes``. Returns ``b""`` once the peer has closed its side."""
        if self._eof:
            return b""
        try:
            async with asyncio.timeout(self._idle_timeout):
                data = await self._reader.read(max_bytes)
        except TimeoutError:
            raise IdleTimeoutError("no data received within the idle timeout") from None
        if not data:
            self._eof = True
            return b""
        self.bytes_received += len(data)
        if self.bytes_received > self._max_bytes:
            raise ByteLimitError(f"session exceeded {self._max_bytes} received bytes")
        return data

    async def write(self, data: bytes) -> None:
        self.write_nowait(data)
        await self.drain()

    def write_nowait(self, data: bytes) -> None:
        """Queue ``data`` without waiting. Call :meth:`drain` to apply backpressure."""
        if not data or self._writer.is_closing():
            return
        self._writer.write(data)
        self.bytes_sent += len(data)

    async def drain(self) -> None:
        """Wait until queued data is sent, failing if the peer stops reading."""
        try:
            async with asyncio.timeout(self._idle_timeout):
                await self._writer.drain()
        except TimeoutError:
            raise IdleTimeoutError("peer stopped reading within the idle timeout") from None

    async def close(self, *, abort: bool = False) -> None:
        if abort:
            self._writer.transport.abort()
        else:
            self._writer.close()
        with suppress(OSError, TimeoutError):
            async with asyncio.timeout(_CLOSE_WAIT_SECONDS):
                await self._writer.wait_closed()


ConnectionHandler = Callable[[TCPConnection, Session], Awaitable[None]]


@dataclass
class ListenerStats:
    accepted: int = 0
    rejected: Counter[str] = field(default_factory=Counter)
    handler_errors: int = 0
    bytes_received: int = 0
    bytes_sent: int = 0


class TCPListener:
    def __init__(
        self,
        *,
        listen: ListenConfig,
        limits: LimitsConfig,
        service: ServiceIdentity,
        sessions: SessionManager,
        handler: ConnectionHandler,
        shutdown_timeout: float = 5.0,
    ) -> None:
        self.listen = listen
        self.stats = ListenerStats()
        self._limits = limits
        self._service = service
        self._sessions = sessions
        self._handler = handler
        self._shutdown_timeout = shutdown_timeout
        self._limiter = ConnectionLimiter.from_config(limits)
        self._server: asyncio.Server | None = None
        self._tasks: set[asyncio.Task[object]] = set()
        self._last_rejection_log = float("-inf")
        self._rejections_since_log = 0

    @property
    def active_connections(self) -> int:
        return self._limiter.total_active

    @property
    def addresses(self) -> list[tuple[str, int]]:
        if self._server is None:
            return []
        return [
            (str(sock.getsockname()[0]), int(sock.getsockname()[1]))
            for sock in self._server.sockets
        ]

    @property
    def serving(self) -> bool:
        return self._server is not None and self._server.is_serving()

    async def start(self) -> None:
        if self._server is not None:
            raise RuntimeError("listener already started")
        context: ssl.SSLContext | None = None
        if self.listen.tls is not None:
            context = create_server_context(self.listen.tls)
        try:
            self._server = await asyncio.start_server(
                self._on_connection,
                host=self.listen.host,
                port=self.listen.port,
                ssl=context,
                ssl_handshake_timeout=(
                    min(self._limits.idle_timeout_seconds, 60.0) if context else None
                ),
            )
        except OSError as exc:
            raise ListenerError(
                f"cannot listen on {self.listen.host}:{self.listen.port}/tcp: {exc.strerror or exc}"
            ) from exc
        for host, port in self.addresses:
            logger.info(
                "%s listening on %s port %d/tcp (%s%s)",
                self._service.instance,
                host,
                port,
                self._service.protocol,
                " over TLS" if context else "",
            )

    async def stop(self) -> None:
        server = self._server
        if server is None:
            return
        server.close()
        tasks = set(self._tasks)
        for task in tasks:
            task.cancel()
        if tasks:
            _, pending = await asyncio.wait(tasks, timeout=self._shutdown_timeout)
            if pending:
                logger.warning(
                    "%s: %d connection handler(s) did not stop within %.1fs",
                    self._service.instance,
                    len(pending),
                    self._shutdown_timeout,
                )
        try:
            async with asyncio.timeout(self._shutdown_timeout):
                await server.wait_closed()
        except TimeoutError:
            logger.warning("%s: listener did not close cleanly", self._service.instance)
        self._server = None

    async def _on_connection(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        task = asyncio.current_task()
        if task is not None:
            self._tasks.add(task)
        try:
            await self._serve(reader, writer)
        finally:
            if task is not None:
                self._tasks.discard(task)

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        local = writer.get_extra_info("sockname")
        if not peer or not local:
            writer.transport.abort()
            return
        source = Endpoint(ip=peer[0], port=peer[1])
        destination = Endpoint(ip=local[0], port=local[1])
        admission = self._limiter.try_acquire(source.ip)
        if admission is not Admission.ADMITTED:
            self._record_rejection(admission, source)
            writer.transport.abort()
            return
        self.stats.accepted += 1
        connection = TCPConnection(
            reader,
            writer,
            client=source,
            server=destination,
            tls=writer.get_extra_info("ssl_object") is not None,
            idle_timeout=self._limits.idle_timeout_seconds,
            max_bytes=self._limits.max_bytes_per_session,
        )
        started = time.monotonic()
        reason = CloseReason.COMPLETED
        session: Session | None = None
        deadline = asyncio.timeout(self._limits.session_timeout_seconds)
        try:
            session = self._sessions.open(self._service, source, destination)
            session.emit(EventType.CONNECTION_OPENED, {"tls": connection.tls})
            async with deadline:
                await self._handler(connection, session)
        except TimeoutError:
            if deadline.expired():
                reason = CloseReason.SESSION_TIMEOUT
            else:
                reason = CloseReason.HANDLER_ERROR
                self.stats.handler_errors += 1
                logger.exception("%s: connection handler failed", self._service.instance)
        except IdleTimeoutError:
            reason = CloseReason.IDLE_TIMEOUT
        except ByteLimitError:
            reason = CloseReason.BYTE_LIMIT
        except (ConnectionError, ssl.SSLError, asyncio.IncompleteReadError):
            reason = CloseReason.CONNECTION_ERROR
        except asyncio.CancelledError:
            reason = CloseReason.SHUTDOWN
            raise
        except Exception:
            reason = CloseReason.HANDLER_ERROR
            self.stats.handler_errors += 1
            logger.exception("%s: connection handler failed", self._service.instance)
        finally:
            try:
                if session is not None and not session.closed:
                    session.emit(
                        EventType.CONNECTION_CLOSED,
                        {
                            "reason": reason.value,
                            "duration_seconds": round(time.monotonic() - started, 6),
                            "bytes_received": connection.bytes_received,
                            "bytes_sent": connection.bytes_sent,
                        },
                    )
                    session.close(reason.value)
            except Exception:
                logger.exception("%s: failed to record connection end", self._service.instance)
            finally:
                self.stats.bytes_received += connection.bytes_received
                self.stats.bytes_sent += connection.bytes_sent
                self._limiter.release(source.ip)
                await connection.close(abort=reason is not CloseReason.COMPLETED)

    def _record_rejection(self, admission: Admission, source: Endpoint) -> None:
        self.stats.rejected[admission.value] += 1
        self._rejections_since_log += 1
        now = time.monotonic()
        if now - self._last_rejection_log >= _REJECTION_LOG_INTERVAL:
            logger.warning(
                "%s: refused %d connection(s) because of connection limits (latest from %s: %s)",
                self._service.instance,
                self._rejections_since_log,
                source.ip,
                admission.value,
            )
            self._last_rejection_log = now
            self._rejections_since_log = 0
