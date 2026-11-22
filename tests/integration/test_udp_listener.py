import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from pathlib import Path

import pytest

from honeypot.config.models import LimitsConfig, ListenConfig, TLSConfig
from honeypot.network.errors import ListenerError
from honeypot.network.udp import DatagramReply, UDPListener
from honeypot.sessions.manager import ServiceIdentity, Session, SessionManager
from honeypot.telemetry.events import EventType
from tests.helpers import EventRecorder, wait_for


class Client(asyncio.DatagramProtocol):
    def __init__(self) -> None:
        self.received: asyncio.Queue[bytes] = asyncio.Queue()

    def datagram_received(self, data: bytes, addr: object) -> None:
        self.received.put_nowait(data)


async def client(port: int) -> tuple[asyncio.DatagramTransport, Client]:
    loop = asyncio.get_running_loop()
    transport, protocol = await loop.create_datagram_endpoint(
        Client, remote_addr=("127.0.0.1", port)
    )
    return transport, protocol


async def echo(data: bytes, session: Session, reply: DatagramReply) -> None:
    session.emit(EventType.COMMAND_EXECUTED, {"command": data.decode()})
    reply(data.upper())


@pytest.fixture
async def start_listener(
    sessions: SessionManager, udp_service: ServiceIdentity
) -> AsyncIterator[Callable[..., Awaitable[UDPListener]]]:
    listeners: list[UDPListener] = []

    async def factory(handler: object = echo, **options: object) -> UDPListener:
        listener = UDPListener(
            listen=ListenConfig(host="127.0.0.1", port=0),
            limits=LimitsConfig(**options),  # type: ignore[arg-type]
            service=udp_service,
            sessions=sessions,
            handler=handler,  # type: ignore[arg-type]
            sweep_interval=0.05,
        )
        await listener.start()
        listeners.append(listener)
        return listener

    yield factory
    for listener in listeners:
        await listener.stop()


async def test_datagrams_from_one_source_share_a_session(
    start_listener: Callable[..., Awaitable[UDPListener]], recorder: EventRecorder
) -> None:
    listener = await start_listener()
    transport, protocol = await client(listener.addresses[0][1])
    for word in (b"one", b"two"):
        transport.sendto(word)
        async with asyncio.timeout(5):
            assert await protocol.received.get() == word.upper()
    transport.close()
    commands = recorder.of_type(EventType.COMMAND_EXECUTED)
    assert [event.data["command"] for event in commands] == ["one", "two"]
    assert len({event.session_id for event in recorder.events}) == 1
    assert listener.active_sessions == 1
    assert listener.stats.replies_sent == 2


async def test_idle_sessions_expire(
    start_listener: Callable[..., Awaitable[UDPListener]], recorder: EventRecorder
) -> None:
    listener = await start_listener(idle_timeout_seconds=0.1)
    transport, protocol = await client(listener.addresses[0][1])
    transport.sendto(b"hi")
    async with asyncio.timeout(5):
        await protocol.received.get()
    await wait_for(lambda: recorder.of_type(EventType.SESSION_ENDED))
    assert recorder.of_type(EventType.SESSION_ENDED)[0].data["reason"] == "idle_timeout"
    assert listener.active_sessions == 0
    transport.close()


async def test_replies_cannot_amplify(
    start_listener: Callable[..., Awaitable[UDPListener]],
) -> None:
    results: list[bool] = []

    async def amplifier(data: bytes, session: Session, reply: DatagramReply) -> None:
        results.append(reply(b"x" * (len(data) * 10)))
        results.append(reply(b"y" * len(data)))

    listener = await start_listener(amplifier, max_response_ratio=2.0)
    transport, protocol = await client(listener.addresses[0][1])
    transport.sendto(b"abcd")
    await wait_for(lambda: len(results) == 2)
    assert results == [False, True]
    assert listener.stats.replies_suppressed == 1
    async with asyncio.timeout(5):
        assert await protocol.received.get() == b"yyyy"
    transport.close()


async def test_rate_limit_drops_datagrams(
    start_listener: Callable[..., Awaitable[UDPListener]], recorder: EventRecorder
) -> None:
    listener = await start_listener(connection_rate_per_source=0.001, connection_burst_per_source=3)
    transport, _ = await client(listener.addresses[0][1])
    for _ in range(10):
        transport.sendto(b"x")
    await wait_for(lambda: listener.stats.received == 10)
    assert listener.stats.rejected["rate_limit"] == 7
    assert len(recorder.of_type(EventType.COMMAND_EXECUTED)) == 3
    transport.close()


async def test_handler_errors_are_contained(
    start_listener: Callable[..., Awaitable[UDPListener]], caplog: pytest.LogCaptureFixture
) -> None:
    async def broken(data: bytes, session: Session, reply: DatagramReply) -> None:
        raise RuntimeError("datagram bug")

    listener = await start_listener(broken)
    transport, _ = await client(listener.addresses[0][1])
    transport.sendto(b"x")
    await wait_for(lambda: listener.stats.handler_errors == 1)
    assert "datagram bug" in caplog.text
    transport.close()


async def test_stop_ends_sessions(
    start_listener: Callable[..., Awaitable[UDPListener]], recorder: EventRecorder
) -> None:
    listener = await start_listener()
    transport, protocol = await client(listener.addresses[0][1])
    transport.sendto(b"x")
    async with asyncio.timeout(5):
        await protocol.received.get()
    await listener.stop()
    assert recorder.of_type(EventType.SESSION_ENDED)[0].data["reason"] == "shutdown"
    assert not listener.serving
    transport.close()


def test_tls_is_rejected(sessions: SessionManager, udp_service: ServiceIdentity) -> None:
    # Validation already refuses TLS on UDP; the listener checks again on its own.
    tls = TLSConfig.model_construct(certificate=Path("cert.pem"), private_key=Path("key.pem"))
    listen = ListenConfig.model_construct(host="127.0.0.1", port=0, protocol=None, tls=tls)
    with pytest.raises(ListenerError, match="TLS"):
        UDPListener(
            listen=listen,
            limits=LimitsConfig(),
            service=udp_service,
            sessions=sessions,
            handler=echo,
        )
