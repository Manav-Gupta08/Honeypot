"""Helpers shared by the test suite."""

import asyncio
import contextlib
import secrets
import socket
from collections.abc import Callable, Sequence

from honeypot.telemetry.events import Endpoint, Event, EventType, Transport
from honeypot.telemetry.sinks.base import EventSink


class RecordingSink(EventSink):
    """Collects delivered events in memory."""

    def __init__(self, name: str = "recording") -> None:
        self.name = name
        self.events: list[Event] = []
        self.opened = False
        self.closed = False

    async def open(self) -> None:
        self.opened = True

    async def write(self, events: Sequence[Event]) -> None:
        self.events.extend(events)

    async def close(self) -> None:
        self.closed = True

    def of_type(self, event_type: EventType) -> list[Event]:
        return [event for event in self.events if event.type is event_type]


class EventRecorder:
    """A publisher for SessionManager that records events synchronously."""

    def __init__(self) -> None:
        self.events: list[Event] = []

    def __call__(self, event: Event) -> bool:
        self.events.append(event)
        return True

    def of_type(self, event_type: EventType) -> list[Event]:
        return [event for event in self.events if event.type is event_type]

    def types(self) -> list[EventType]:
        return [event.type for event in self.events]


def make_event(event_type: EventType = EventType.REQUEST_RECEIVED, **overrides: object) -> Event:
    defaults: dict[EventType, dict[str, object]] = {
        EventType.REQUEST_RECEIVED: {"method": "GET", "target": "/", "path": "/"},
        EventType.SESSION_STARTED: {"interaction_level": 1},
        EventType.CONNECTION_OPENED: {},
    }
    data = defaults.get(event_type, {})
    fields: dict[str, object] = {
        "type": event_type,
        "sensor_id": "sensor-test",
        "honeypot": "test",
        "instance": "test-01",
        "transport": Transport.TCP,
        "protocol": "http",
        "source": Endpoint(ip="203.0.113.10", port=40000),
        "destination": Endpoint(ip="192.0.2.1", port=8080),
        "data": data,
    }
    fields.update(overrides)
    return Event.model_validate(fields)


def free_port() -> int:
    """A port that is free over both TCP and UDP.

    It lies below the ports the system hands out by itself, so another program is
    unlikely to be given it before the test uses it.
    """
    for _ in range(100):
        port = 20_000 + secrets.randbelow(10_000)
        try:
            for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                with socket.socket(socket.AF_INET, kind) as sock:
                    sock.bind(("127.0.0.1", port))
        except OSError:
            continue
        return port
    raise RuntimeError("no free port found")


async def exchange(
    port: int, payload: bytes, *, host: str = "127.0.0.1", wait_seconds: float = 5.0
) -> bytes:
    """Send raw bytes, then read until the server closes or resets the connection.

    The client shuts down its sending side after the payload, as a client that has
    nothing more to say would, so the server sees the end of input.
    """
    reader, writer = await asyncio.open_connection(host, port)
    received = bytearray()
    try:
        writer.write(payload)
        await writer.drain()
        writer.write_eof()
        async with asyncio.timeout(wait_seconds):
            while chunk := await reader.read(65536):
                received += chunk
    except ConnectionResetError:
        pass
    finally:
        writer.close()
        with contextlib.suppress(ConnectionError):
            await writer.wait_closed()
    return bytes(received)


async def wait_for(predicate: Callable[[], object], wait_seconds: float = 5.0) -> None:
    """Poll a zero-argument callable until it returns a truthy value."""
    async with asyncio.timeout(wait_seconds):
        # Polling is deliberate: the conditions are plain attributes with no event to await.
        while not predicate():  # noqa: ASYNC110
            await asyncio.sleep(0.01)
