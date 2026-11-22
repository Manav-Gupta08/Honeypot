import json
from pathlib import Path

import pytest

from honeypot.common.errors import ConfigurationError
from honeypot.config.loader import parse_config
from honeypot.config.models import AppConfig
from honeypot.core.engine import Engine, EngineError, PluginState
from honeypot.network.tcp import TCPConnection
from honeypot.plugins import (
    InteractionLevel,
    NetworkHoneypot,
    PluginCategory,
    PluginMetadata,
    PluginRegistry,
    ProtocolSpec,
)
from honeypot.sessions.manager import Session
from honeypot.telemetry.events import EventType, Transport
from tests.helpers import RecordingSink, exchange


def echo_metadata(plugin_id: str, *dependencies: str) -> PluginMetadata:
    return PluginMetadata(
        id=plugin_id,
        name=f"{plugin_id} plugin",
        version="1.0.0",
        description="test",
        category=PluginCategory.NETWORK,
        protocols=(ProtocolSpec("echo", Transport.TCP, 7),),
        interaction_levels=frozenset({InteractionLevel.BASIC}),
        dependencies=dependencies,
    )


class EchoHoneypot(NetworkHoneypot):
    metadata = echo_metadata("echo")

    @property
    def interaction_level(self) -> InteractionLevel:
        return InteractionLevel.BASIC

    async def handle_connection(self, connection: TCPConnection, session: Session) -> None:
        data = await connection.read()
        session.emit(EventType.COMMAND_EXECUTED, {"command": data.decode()})
        await connection.write(data)


class BrokenHoneypot(EchoHoneypot):
    metadata = echo_metadata("broken")

    async def prepare(self) -> None:
        raise RuntimeError("cannot prepare")


class DependentHoneypot(EchoHoneypot):
    metadata = echo_metadata("dependent", "broken")


def registry() -> PluginRegistry:
    result = PluginRegistry()
    for plugin in (EchoHoneypot, BrokenHoneypot, DependentHoneypot):
        result.register(plugin)
    return result


def config(tmp_path: Path, *plugins: str, **extra: object) -> AppConfig:
    data: dict[str, object] = {
        "honeypots": [
            {"plugin": plugin, "listen": [{"host": "127.0.0.1", "port": 0}]} for plugin in plugins
        ]
    }
    data.update(extra)
    return parse_config(data, base_dir=tmp_path)


def port_of(engine: Engine, index: int = 0) -> int:
    plugin = engine.plugins[index].plugin
    assert isinstance(plugin, NetworkHoneypot)
    return plugin.listeners[0].addresses[0][1]


async def test_engine_runs_plugins_and_flushes_events(tmp_path: Path) -> None:
    sink = RecordingSink()
    engine = Engine(config(tmp_path, "echo"), registry(), sinks=[sink])
    await engine.start()
    assert engine.state == "running"
    assert await exchange(port_of(engine), b"ping") == b"ping"
    status = await engine.status()
    assert status.healthy
    assert status.plugins[0].health == "healthy"
    await engine.stop()
    assert engine.state == "stopped"
    assert engine.plugins[0].state is PluginState.STOPPED
    assert [e.data["command"] for e in sink.of_type(EventType.COMMAND_EXECUTED)] == ["ping"]
    assert sink.closed
    assert all(event.sensor_id == "sensor-01" for event in sink.events)


async def test_failed_plugin_is_isolated(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    sink = RecordingSink()
    engine = Engine(config(tmp_path, "echo", "broken"), registry(), sinks=[sink])
    await engine.start()
    states = {runtime.planned.name: runtime.state for runtime in engine.plugins}
    assert states == {"echo": PluginState.RUNNING, "broken": PluginState.FAILED}
    assert "cannot prepare" in caplog.text
    status = await engine.status()
    assert not status.healthy
    await engine.stop()


async def test_dependents_of_failed_plugins_are_skipped(tmp_path: Path) -> None:
    engine = Engine(
        config(tmp_path, "echo", "broken", "dependent"),
        registry(),
        sinks=[RecordingSink()],
    )
    await engine.start()
    dependent = next(r for r in engine.plugins if r.planned.name == "dependent")
    assert dependent.state is PluginState.SKIPPED
    assert "broken" in dependent.error
    await engine.stop()


async def test_engine_fails_when_nothing_starts(tmp_path: Path) -> None:
    sink = RecordingSink()
    engine = Engine(config(tmp_path, "broken"), registry(), sinks=[sink])
    with pytest.raises(EngineError, match="no honeypot could be started"):
        await engine.start()
    assert engine.state == "stopped"
    assert sink.closed


async def test_engine_requires_enabled_honeypots(tmp_path: Path) -> None:
    engine = Engine(config(tmp_path), registry(), sinks=[RecordingSink()])
    with pytest.raises(EngineError, match="no enabled honeypots"):
        await engine.start()


async def test_unknown_plugins_fail_before_startup(tmp_path: Path) -> None:
    engine = Engine(config(tmp_path, "missing"), registry(), sinks=[RecordingSink()])
    with pytest.raises(ConfigurationError, match="unknown plugin 'missing'"):
        await engine.start()
    assert engine.state == "stopped"


async def test_status_file_is_written(tmp_path: Path) -> None:
    status_file = tmp_path / "status.json"
    cfg = config(tmp_path, "echo", health={"status_file": "status.json", "interval_seconds": 1})
    engine = Engine(cfg, registry(), sinks=[RecordingSink()])
    await engine.start()
    running = json.loads(status_file.read_text())
    assert running["state"] == "running"
    assert running["healthy"] is True
    assert running["plugins"][0]["metrics"]["listeners_serving"] == 1
    await engine.stop()
    assert json.loads(status_file.read_text())["state"] == "stopping"


async def test_engine_cannot_start_twice(tmp_path: Path) -> None:
    engine = Engine(config(tmp_path, "echo"), registry(), sinks=[RecordingSink()])
    await engine.start()
    with pytest.raises(RuntimeError, match="cannot start"):
        await engine.start()
    await engine.stop()
    await engine.stop()
