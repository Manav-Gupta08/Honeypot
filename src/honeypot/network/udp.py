"""UDP listener that groups datagrams into sessions per source address and port.

UDP sources are trivially spoofed, so replies are limited to a multiple of the
bytes received from the same source (``max_response_ratio``). This keeps a
honeypot from being used to amplify reflection attacks.
"""

import asyncio
import logging
import time
from collections import Counter
from collections.abc import Awaitable, Callable
from contextlib import suppress
from dataclasses import dataclass, field
from typing import Any

from honeypot.config.models import LimitsConfig, ListenConfig
from honeypot.network.errors import CloseReason, ListenerError
from honeypot.network.limits import Admission, ConnectionLimiter
from honeypot.sessions.manager import ServiceIdentity, Session, SessionManager
from honeypot.telemetry.events import Endpoint

logger = logging.getLogger(__name__)

DatagramReply = Callable[[bytes], bool]
DatagramHandler = Callable[[bytes, Session, DatagramReply], Awaitable[None]]

MAX_IN_FLIGHT_PER_SESSION = 8
_REJECTION_LOG_INTERVAL = 10.0


@dataclass
class _Flow:
    address: Any
    source: Endpoint
    session: Session
    bytes_received: int = 0
    bytes_sent: int = 0
    in_flight: int = 0


@dataclass
class DatagramStats:
    received: int = 0
    rejected: Counter[str] = field(default_factory=Counter)
    replies_sent: int = 0
    replies_suppressed: int = 0
    handler_errors: int = 0
    bytes_received: int = 0
    bytes_sent: int = 0


class _DatagramProtocol(asyncio.DatagramProtocol):
    def __init__(self, listener: "UDPListener") -> None:
        self._listener = listener

    def datagram_received(self, data: bytes, addr: Any) -> None:
        try:
            self._listener._on_datagram(data, addr)
        except Exception:
            logger.exception("failed to process datagram")

    def error_received(self, exc: Exception) -> None:
        logger.debug("UDP socket error: %s", exc)


class UDPListener:
    def __init__(
        self,
        *,
        listen: ListenConfig,
        limits: LimitsConfig,
        service: ServiceIdentity,
        sessions: SessionManager,
        handler: DatagramHandler,
        sweep_interval: float = 1.0,
        shutdown_timeout: float = 5.0,
    ) -> None:
        if listen.tls is not None:
            raise ListenerError("TLS is not supported on UDP listeners")
        self.listen = listen
        self.stats = DatagramStats()
        self._limits = limits
        self._service = service
        self._sessions = sessions
        self._handler = handler
        self._sweep_interval = sweep_interval
        self._shutdown_timeout = shutdown_timeout
        self._limiter = ConnectionLimiter.from_config(limits)
        self._transport: asyncio.DatagramTransport | None = None
        self._flows: dict[tuple[str, int], _Flow] = {}
        self._tasks: set[asyncio.Task[None]] = set()
        self._sweeper: asyncio.Task[None] | None = None
        self._closing = False
        self._last_rejection_log = float("-inf")
        self._rejections_since_log = 0

    @property
    def active_sessions(self) -> int:
        return len(self._flows)

    @property
    def addresses(self) -> list[tuple[str, int]]:
        if self._transport is None:
            return []
        sockname = self._transport.get_extra_info("sockname")
        return [(str(sockname[0]), int(sockname[1]))]

    @property
    def serving(self) -> bool:
        return self._transport is not None and not self._closing

    async def start(self) -> None:
        if self._transport is not None:
            raise RuntimeError("listener already started")
        loop = asyncio.get_running_loop()
        try:
            transport, _ = await loop.create_datagram_endpoint(
                lambda: _DatagramProtocol(self),
                local_addr=(self.listen.host, self.listen.port),
            )
        except OSError as exc:
            raise ListenerError(
                f"cannot listen on {self.listen.host}:{self.listen.port}/udp: {exc.strerror or exc}"
            ) from exc
        self._transport = transport
        self._sweeper = asyncio.create_task(self._sweep(), name=f"{self._service.instance}-sweep")
        for host, port in self.addresses:
            logger.info(
                "%s listening on %s port %d/udp (%s)",
                self._service.instance,
                host,
                port,
                self._service.protocol,
            )

    async def stop(self) -> None:
        transport = self._transport
        if transport is None:
            return
        self._closing = True
        if self._sweeper is not None:
            self._sweeper.cancel()
            with suppress(asyncio.CancelledError):
                await self._sweeper
            self._sweeper = None
        transport.close()
        tasks = set(self._tasks)
        for task in tasks:
            task.cancel()
        if tasks:
            _, pending = await asyncio.wait(tasks, timeout=self._shutdown_timeout)
            if pending:
                logger.warning(
                    "%s: %d datagram handler(s) did not stop within %.1fs",
                    self._service.instance,
                    len(pending),
                    self._shutdown_timeout,
                )
        for key, flow in list(self._flows.items()):
            self._end_flow(key, flow, CloseReason.SHUTDOWN)
        self._transport = None

    def _on_datagram(self, data: bytes, address: Any) -> None:
        if self._transport is None or self._closing:
            return
        self.stats.received += 1
        key = (str(address[0]), int(address[1]))
        flow = self._flows.get(key)
        if flow is None:
            admission = self._limiter.try_acquire(key[0])
            if admission is not Admission.ADMITTED:
                self._record_rejection(admission.value, key[0])
                return
            source = Endpoint(ip=key[0], port=key[1])
            local = self._transport.get_extra_info("sockname")
            destination = Endpoint(ip=local[0], port=local[1])
            try:
                session = self._sessions.open(self._service, source, destination)
            except BaseException:
                self._limiter.release(key[0])
                raise
            flow = _Flow(address=address, source=source, session=session)
            self._flows[key] = flow
        elif not self._limiter.consume_rate(key[0]):
            self._record_rejection(Admission.RATE_LIMIT.value, key[0])
            return
        if flow.bytes_received + len(data) > self._limits.max_bytes_per_session:
            self._record_rejection("byte_limit", key[0])
            return
        if flow.in_flight >= MAX_IN_FLIGHT_PER_SESSION or len(self._tasks) >= (
            self._limits.max_connections
        ):
            self._record_rejection("busy", key[0])
            return
        flow.bytes_received += len(data)
        self.stats.bytes_received += len(data)
        flow.session.touch()
        flow.in_flight += 1
        task = asyncio.create_task(self._dispatch(flow, data))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _dispatch(self, flow: _Flow, data: bytes) -> None:
        try:
            async with asyncio.timeout(self._limits.idle_timeout_seconds):
                await self._handler(data, flow.session, lambda payload: self._reply(flow, payload))
        except TimeoutError:
            self.stats.handler_errors += 1
            logger.warning("%s: datagram handler timed out", self._service.instance)
        except asyncio.CancelledError:
            raise
        except Exception:
            self.stats.handler_errors += 1
            logger.exception("%s: datagram handler failed", self._service.instance)
        finally:
            flow.in_flight -= 1

    def _reply(self, flow: _Flow, payload: bytes) -> bool:
        if self._transport is None or self._closing or flow.session.closed:
            return False
        budget = flow.bytes_received * self._limits.max_response_ratio - flow.bytes_sent
        if len(payload) > budget:
            self.stats.replies_suppressed += 1
            return False
        self._transport.sendto(payload, flow.address)
        flow.bytes_sent += len(payload)
        self.stats.bytes_sent += len(payload)
        self.stats.replies_sent += 1
        return True

    async def _sweep(self) -> None:
        while True:
            await asyncio.sleep(self._sweep_interval)
            self.expire_flows()

    def expire_flows(self) -> int:
        """End sessions that are idle or have exceeded the session timeout."""
        expired = 0
        for key, flow in list(self._flows.items()):
            if flow.in_flight:
                continue
            if flow.session.idle_seconds >= self._limits.idle_timeout_seconds:
                reason = CloseReason.IDLE_TIMEOUT
            elif flow.session.duration >= self._limits.session_timeout_seconds:
                reason = CloseReason.SESSION_TIMEOUT
            else:
                continue
            self._end_flow(key, flow, reason)
            expired += 1
        return expired

    def _end_flow(self, key: tuple[str, int], flow: _Flow, reason: CloseReason) -> None:
        self._flows.pop(key, None)
        try:
            flow.session.close(reason.value)
        except Exception:
            logger.exception("%s: failed to record session end", self._service.instance)
        finally:
            self._limiter.release(key[0])

    def _record_rejection(self, reason: str, source: str) -> None:
        self.stats.rejected[reason] += 1
        self._rejections_since_log += 1
        now = time.monotonic()
        if now - self._last_rejection_log >= _REJECTION_LOG_INTERVAL:
            logger.warning(
                "%s: dropped %d datagram(s) because of limits (latest from %s: %s)",
                self._service.instance,
                self._rejections_since_log,
                source,
                reason,
            )
            self._last_rejection_log = now
            self._rejections_since_log = 0
