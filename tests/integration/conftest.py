import hashlib
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from honeypot.config.loader import parse_config
from honeypot.core.engine import Engine
from honeypot.network.tcp import TCPListener
from honeypot.network.udp import UDPListener
from honeypot.plugins import NetworkHoneypot
from honeypot.plugins.registry import create_registry
from honeypot.telemetry.events import Event, EventType
from tests.helpers import RecordingSink


@dataclass
class RunningPlugin:
    engine: Engine
    plugin: NetworkHoneypot
    sink: RecordingSink
    contents: list[tuple[Event, bytes, str | None]]
    """What the honeypot handed over to the malware collection."""

    def port(self, kind: type[TCPListener | UDPListener] = TCPListener) -> int:
        for listener in self.plugin.listeners:
            if isinstance(listener, kind):
                return listener.addresses[0][1]
        raise LookupError(kind)

    def port_of(self, protocol: str) -> int:
        """The port of a honeypot that serves several protocols over TCP."""
        for listener in self.plugin.listeners:
            if listener._service.protocol == protocol:
                return listener.addresses[0][1]
        raise LookupError(protocol)

    async def flush(self) -> None:
        """Stop the engine so that every event has been delivered to the sink."""
        await self.engine.stop()
        self.check_contents()

    def check_contents(self) -> None:
        """Every file that arrived whole must have been handed over just as it was recorded."""
        content = {event.event_id: data for event, data, _ in self.contents}
        for event in self.events(EventType.FILE_UPLOADED):
            if event.data["size"] and not event.data["truncated"]:
                data = content[event.event_id]
                assert len(data) == event.data["size"]
                assert hashlib.sha256(data).hexdigest() == event.data["sha256"]

    def uploaded(self, tag: str) -> list[tuple[str | None, bytes]]:
        """Names and content of the files whose event has ``tag``."""
        return [(name, data) for event, data, name in self.contents if tag in event.tags]

    def events(self, event_type: EventType) -> list[Event]:
        return self.sink.of_type(event_type)


PluginStarter = Callable[..., Awaitable[RunningPlugin]]


@pytest.fixture
async def start_plugin(tmp_path: Path) -> AsyncIterator[PluginStarter]:
    """Start one honeypot instance on loopback ports chosen by the system."""
    engines: list[Engine] = []

    async def start(
        plugin: str,
        settings: dict[str, Any] | None = None,
        *,
        listen: list[dict[str, Any]] | None = None,
        limits: dict[str, Any] | None = None,
    ) -> RunningPlugin:
        instance: dict[str, Any] = {
            "plugin": plugin,
            "name": f"{plugin}-01",
            "listen": listen or [{"host": "127.0.0.1", "port": 0}],
            "settings": settings or {},
        }
        if limits:
            instance["limits"] = limits
        config = parse_config({"honeypots": [instance]}, base_dir=tmp_path)
        sink = RecordingSink()
        engine = Engine(config, create_registry(include_entry_points=False), sinks=[sink])
        await engine.start()
        engines.append(engine)
        started = engine.plugins[0].plugin
        assert isinstance(started, NetworkHoneypot)
        contents: list[tuple[Event, bytes, str | None]] = []
        sessions = engine._sessions
        assert sessions is not None
        sessions.collect = lambda event, data, name: contents.append((event, data, name))
        return RunningPlugin(engine, started, sink, contents)

    yield start
    for engine in engines:
        await engine.stop()
