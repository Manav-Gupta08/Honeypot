import asyncio
import contextlib
import ssl
from collections.abc import AsyncIterator, Awaitable, Callable
from pathlib import Path

import pytest
import trustme

from honeypot.config.models import LimitsConfig, ListenConfig, TLSConfig
from honeypot.network.errors import ListenerError
from honeypot.network.tcp import TCPConnection, TCPListener
from honeypot.sessions.manager import ServiceIdentity, Session, SessionManager
from honeypot.telemetry.events import EventType
from tests.helpers import EventRecorder, exchange, wait_for

Handler = Callable[[TCPConnection, Session], Awaitable[None]]


async def echo_once(connection: TCPConnection, session: Session) -> None:
    data = await connection.read()
    await connection.write(data.upper())


async def read_forever(connection: TCPConnection, session: Session) -> None:
    while await connection.read():
        pass


@pytest.fixture
async def start_listener(
    sessions: SessionManager, tcp_service: ServiceIdentity
) -> AsyncIterator[Callable[..., Awaitable[TCPListener]]]:
    listeners: list[TCPListener] = []

    async def factory(handler: Handler, **options: object) -> TCPListener:
        tls = options.pop("tls", None)
        listener = TCPListener(
            listen=ListenConfig(host="127.0.0.1", port=0, tls=tls),  # type: ignore[arg-type]
            limits=LimitsConfig(**options),  # type: ignore[arg-type]
            service=tcp_service,
            sessions=sessions,
            handler=handler,
            shutdown_timeout=2.0,
        )
        await listener.start()
        listeners.append(listener)
        return listener

    yield factory
    for listener in listeners:
        await listener.stop()


async def test_connection_lifecycle_events(
    start_listener: Callable[..., Awaitable[TCPListener]], recorder: EventRecorder
) -> None:
    listener = await start_listener(echo_once)
    port = listener.addresses[0][1]
    assert await exchange(port, b"hello") == b"HELLO"
    await wait_for(lambda: EventType.SESSION_ENDED in recorder.types())
    assert recorder.types() == [
        EventType.SESSION_STARTED,
        EventType.CONNECTION_OPENED,
        EventType.CONNECTION_CLOSED,
        EventType.SESSION_ENDED,
    ]
    closed = recorder.of_type(EventType.CONNECTION_CLOSED)[0]
    assert closed.data["reason"] == "completed"
    assert closed.data["bytes_received"] == 5
    assert closed.data["bytes_sent"] == 5
    assert closed.destination is not None
    assert closed.destination.port == port
    assert len({event.session_id for event in recorder.events}) == 1
    assert listener.stats.accepted == 1


async def test_idle_timeout(
    start_listener: Callable[..., Awaitable[TCPListener]], recorder: EventRecorder
) -> None:
    listener = await start_listener(read_forever, idle_timeout_seconds=0.2)
    reader, writer = await asyncio.open_connection("127.0.0.1", listener.addresses[0][1])
    async with asyncio.timeout(5):
        assert await reader.read() == b""
    writer.close()
    await wait_for(lambda: recorder.of_type(EventType.SESSION_ENDED))
    assert recorder.of_type(EventType.SESSION_ENDED)[0].data["reason"] == "idle_timeout"


async def test_session_timeout(
    start_listener: Callable[..., Awaitable[TCPListener]], recorder: EventRecorder
) -> None:
    listener = await start_listener(
        read_forever, idle_timeout_seconds=0.2, session_timeout_seconds=0.5
    )
    reader, writer = await asyncio.open_connection("127.0.0.1", listener.addresses[0][1])
    async with asyncio.timeout(5):
        while True:
            try:
                writer.write(b"x")
                await writer.drain()
            except ConnectionError:
                break
            if reader.at_eof():
                break
            await asyncio.sleep(0.05)
    writer.close()
    await wait_for(lambda: recorder.of_type(EventType.SESSION_ENDED))
    assert recorder.of_type(EventType.SESSION_ENDED)[0].data["reason"] == "session_timeout"


async def test_byte_limit(
    start_listener: Callable[..., Awaitable[TCPListener]], recorder: EventRecorder
) -> None:
    listener = await start_listener(read_forever, max_bytes_per_session=1024)
    await exchange(listener.addresses[0][1], b"x" * 4096)
    await wait_for(lambda: recorder.of_type(EventType.SESSION_ENDED))
    assert recorder.of_type(EventType.SESSION_ENDED)[0].data["reason"] == "byte_limit"


async def test_handler_errors_are_contained(
    start_listener: Callable[..., Awaitable[TCPListener]],
    recorder: EventRecorder,
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def broken(connection: TCPConnection, session: Session) -> None:
        raise RuntimeError("plugin bug")

    listener = await start_listener(broken)
    await exchange(listener.addresses[0][1], b"x")
    await wait_for(lambda: recorder.of_type(EventType.SESSION_ENDED))
    assert recorder.of_type(EventType.SESSION_ENDED)[0].data["reason"] == "handler_error"
    assert listener.stats.handler_errors == 1
    assert "plugin bug" in caplog.text
    assert await exchange(listener.addresses[0][1], b"") == b""


async def test_per_source_limit_rejects_excess_connections(
    start_listener: Callable[..., Awaitable[TCPListener]], recorder: EventRecorder
) -> None:
    listener = await start_listener(read_forever, max_connections_per_source=2)
    port = listener.addresses[0][1]
    held = [await asyncio.open_connection("127.0.0.1", port) for _ in range(2)]
    await wait_for(lambda: listener.active_connections == 2)
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    async with asyncio.timeout(5):
        with contextlib.suppress(ConnectionResetError):
            assert await reader.read() == b""
    writer.close()
    assert listener.stats.rejected["source_limit"] == 1
    assert len(recorder.of_type(EventType.SESSION_STARTED)) == 2
    for _, held_writer in held:
        held_writer.close()


async def test_stop_closes_active_sessions(
    sessions: SessionManager, tcp_service: ServiceIdentity, recorder: EventRecorder
) -> None:
    listener = TCPListener(
        listen=ListenConfig(host="127.0.0.1", port=0),
        limits=LimitsConfig(),
        service=tcp_service,
        sessions=sessions,
        handler=read_forever,
    )
    await listener.start()
    _, writer = await asyncio.open_connection("127.0.0.1", listener.addresses[0][1])
    await wait_for(lambda: listener.active_connections == 1)
    await listener.stop()
    assert recorder.of_type(EventType.SESSION_ENDED)[0].data["reason"] == "shutdown"
    assert sessions.active_count == 0
    assert not listener.serving
    writer.close()


async def test_port_in_use(sessions: SessionManager, tcp_service: ServiceIdentity) -> None:
    first = TCPListener(
        listen=ListenConfig(host="127.0.0.1", port=0),
        limits=LimitsConfig(),
        service=tcp_service,
        sessions=sessions,
        handler=echo_once,
    )
    await first.start()
    second = TCPListener(
        listen=ListenConfig(host="127.0.0.1", port=first.addresses[0][1]),
        limits=LimitsConfig(),
        service=tcp_service,
        sessions=sessions,
        handler=echo_once,
    )
    with pytest.raises(ListenerError, match="cannot listen"):
        await second.start()
    await first.stop()


async def test_tls_listener(
    start_listener: Callable[..., Awaitable[TCPListener]],
    recorder: EventRecorder,
    tmp_path: Path,
) -> None:
    authority = trustme.CA()
    certificate = authority.issue_cert("localhost")
    cert_path, key_path = tmp_path / "cert.pem", tmp_path / "key.pem"
    certificate.cert_chain_pems[0].write_to_path(cert_path)
    certificate.private_key_pem.write_to_path(key_path)
    listener = await start_listener(
        echo_once, tls=TLSConfig(certificate=cert_path, private_key=key_path)
    )
    client_context = ssl.create_default_context()
    authority.configure_trust(client_context)
    reader, writer = await asyncio.open_connection(
        "127.0.0.1", listener.addresses[0][1], ssl=client_context, server_hostname="localhost"
    )
    writer.write(b"secure")
    await writer.drain()
    async with asyncio.timeout(5):
        assert await reader.read(6) == b"SECURE"
    writer.close()
    await wait_for(lambda: recorder.of_type(EventType.CONNECTION_OPENED))
    assert recorder.of_type(EventType.CONNECTION_OPENED)[0].data["tls"] is True
