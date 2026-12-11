from dataclasses import replace
from pathlib import Path

import pytest
from pydantic import BaseModel

from honeypot.common.errors import ConfigurationError, PluginNotFoundError, PluginValidationError
from honeypot.config.models import HoneypotInstanceConfig, ListenConfig, ResolvedPath
from honeypot.deception.web.http.plugin import HTTPHoneypot
from honeypot.network.tcp import TCPConnection
from honeypot.network.udp import DatagramReply
from honeypot.plugins import (
    HealthReport,
    HealthState,
    HoneypotPlugin,
    InteractionLevel,
    NetworkHoneypot,
    PluginCategory,
    PluginMetadata,
    PluginRegistry,
    ProtocolSpec,
    SecurityRequirements,
    create_registry,
    validate_plugin_class,
)
from honeypot.sessions.manager import Session
from honeypot.telemetry.events import Transport


class PathSettings(BaseModel):
    model_config = {"extra": "forbid"}
    data_file: ResolvedPath | None = None
    greeting: str = "hello"


def metadata(**overrides: object) -> PluginMetadata:
    base = PluginMetadata(
        id="dummy",
        name="Dummy",
        version="1.0.0",
        description="test plugin",
        category=PluginCategory.NETWORK,
        protocols=(ProtocolSpec("dummy", Transport.TCP, 7000),),
        interaction_levels=frozenset({InteractionLevel.BASIC}),
        settings_model=PathSettings,
    )
    return replace(base, **overrides)  # type: ignore[arg-type]


def plugin_class(meta: PluginMetadata, base: type[HoneypotPlugin] = HoneypotPlugin) -> type:
    class Dummy(base):  # type: ignore[valid-type, misc]
        metadata = meta

        async def start(self) -> None:
            return None

        async def stop(self) -> None:
            return None

        async def health(self) -> HealthReport:
            return HealthReport(HealthState.HEALTHY)

    return Dummy


def test_builtin_http_plugin_is_discovered() -> None:
    registry = create_registry()
    assert registry.get("http") is HTTPHoneypot


def test_valid_plugin_registers() -> None:
    registry = PluginRegistry()
    cls = plugin_class(metadata())
    assert registry.register(cls) is cls
    assert registry.register(cls) is cls
    assert registry.plugins() == [cls]


def test_conflicting_ids_are_rejected() -> None:
    registry = PluginRegistry()
    registry.register(plugin_class(metadata()))
    with pytest.raises(PluginValidationError, match="already registered"):
        registry.register(plugin_class(metadata()))


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"id": "Bad Id"}, "id 'Bad Id'"),
        ({"version": "1.0"}, "semantic version"),
        ({"api_version": 99}, "plugin API 99"),
        ({"protocols": ()}, "at least one protocol"),
        ({"interaction_levels": frozenset()}, "at least one interaction level"),
        ({"settings_model": dict}, "settings_model"),
        ({"dependencies": ("dummy",)}, "depend on itself"),
        ({"security": SecurityRequirements(executes_untrusted_code=True)}, "interaction level 4"),
        (
            {
                "protocols": (
                    ProtocolSpec("a", Transport.TCP, 1),
                    ProtocolSpec("a", Transport.TCP, 2),
                )
            },
            "once per transport",
        ),
        ({"protocols": (ProtocolSpec("a", Transport.TCP, 0),)}, "invalid default port"),
    ],
)
def test_invalid_metadata_is_rejected(overrides: dict[str, object], message: str) -> None:
    with pytest.raises(PluginValidationError, match=message):
        validate_plugin_class(plugin_class(metadata(**overrides)))


def test_non_plugins_are_rejected() -> None:
    with pytest.raises(PluginValidationError, match="not a HoneypotPlugin"):
        validate_plugin_class(object)

    class NoMetadata(HoneypotPlugin):
        async def start(self) -> None:
            return None

        async def stop(self) -> None:
            return None

        async def health(self) -> HealthReport:
            return HealthReport(HealthState.HEALTHY)

    with pytest.raises(PluginValidationError, match="no PluginMetadata"):
        validate_plugin_class(NoMetadata)

    class Abstract(HoneypotPlugin):
        metadata = metadata()

    with pytest.raises(PluginValidationError, match="does not implement"):
        validate_plugin_class(Abstract)


def test_network_plugin_must_implement_declared_transports() -> None:
    class TcpOnly(NetworkHoneypot):
        metadata = metadata(
            protocols=(ProtocolSpec("a", Transport.TCP, 1), ProtocolSpec("b", Transport.UDP, 2))
        )

        @property
        def interaction_level(self) -> InteractionLevel:
            return InteractionLevel.BASIC

        async def handle_connection(self, connection: TCPConnection, session: Session) -> None:
            return None

    with pytest.raises(PluginValidationError, match="handle_datagram"):
        validate_plugin_class(TcpOnly)

    class Both(TcpOnly):
        async def handle_datagram(
            self, data: bytes, session: Session, reply: DatagramReply
        ) -> None:
            return None

    assert validate_plugin_class(Both) is Both


def test_get_unknown_plugin_lists_available() -> None:
    registry = PluginRegistry()
    registry.register(plugin_class(metadata()))
    with pytest.raises(PluginNotFoundError, match=r"available: dummy"):
        registry.get("nope")


def test_get_reports_load_errors() -> None:
    registry = PluginRegistry()
    registry.load_errors["broken"] = "ImportError: missing"
    with pytest.raises(PluginNotFoundError, match="failed to load"):
        registry.get("broken")


def test_settings_are_validated_with_base_dir(tmp_path: Path) -> None:
    registry = PluginRegistry()
    registry.register(plugin_class(metadata()))
    instance = HoneypotInstanceConfig(plugin="dummy", settings={"data_file": "x.txt"})
    settings = registry.validate_settings(instance, base_dir=tmp_path)
    assert isinstance(settings, PathSettings)
    assert settings.data_file == tmp_path / "x.txt"
    bad = HoneypotInstanceConfig(plugin="dummy", name="d1", settings={"other": 1})
    with pytest.raises(ConfigurationError, match="invalid settings for honeypot 'd1'"):
        registry.validate_settings(bad, base_dir=tmp_path)


def test_plan_orders_dependencies_first(tmp_path: Path) -> None:
    registry = PluginRegistry()
    registry.register(plugin_class(metadata(id="base")))
    registry.register(plugin_class(metadata(id="top", dependencies=("base",))))
    plan = registry.plan(
        [HoneypotInstanceConfig(plugin="top"), HoneypotInstanceConfig(plugin="base")],
        base_dir=tmp_path,
    )
    assert [item.name for item in plan] == ["base", "top"]


def test_plan_requires_dependencies(tmp_path: Path) -> None:
    registry = PluginRegistry()
    registry.register(plugin_class(metadata(id="top", dependencies=("base",))))
    with pytest.raises(ConfigurationError, match="requires an enabled instance of plugin 'base'"):
        registry.plan([HoneypotInstanceConfig(plugin="top")], base_dir=tmp_path)


def test_plan_detects_cycles(tmp_path: Path) -> None:
    registry = PluginRegistry()
    registry.register(plugin_class(metadata(id="one", dependencies=("two",))))
    registry.register(plugin_class(metadata(id="two", dependencies=("one",))))
    with pytest.raises(ConfigurationError, match="circular"):
        registry.plan(
            [HoneypotInstanceConfig(plugin="one"), HoneypotInstanceConfig(plugin="two")],
            base_dir=tmp_path,
        )


def test_plan_rejects_unknown_listen_protocol(tmp_path: Path) -> None:
    registry = PluginRegistry()
    registry.register(plugin_class(metadata()))
    instance = HoneypotInstanceConfig(
        plugin="dummy", listen=(ListenConfig(port=1, protocol="other"),)
    )
    with pytest.raises(ConfigurationError, match="has no protocol 'other'"):
        registry.plan([instance], base_dir=tmp_path)


def test_plan_rejects_two_listeners_on_one_port(tmp_path: Path) -> None:
    registry = create_registry(include_entry_points=False)
    both = HoneypotInstanceConfig(
        plugin="smb", listen=(ListenConfig(port=2445), ListenConfig(port=2139))
    )
    with pytest.raises(ConfigurationError, match=r"both listen on 127\.0\.0\.1 port 2445/tcp"):
        registry.plan([both], base_dir=tmp_path)
    twice = [HoneypotInstanceConfig(plugin="http", name=name) for name in ("one", "two")]
    with pytest.raises(ConfigurationError, match=r"'two' \(http\) and honeypot 'one' \(http\)"):
        registry.plan(twice, base_dir=tmp_path)


def test_plan_accepts_distinct_listeners(tmp_path: Path) -> None:
    registry = create_registry(include_entry_points=False)
    instances = [
        HoneypotInstanceConfig(
            plugin="smb",
            listen=(
                ListenConfig(port=2445, protocol="smb"),
                ListenConfig(port=2139, protocol="netbios-ssn"),
            ),
        ),
        HoneypotInstanceConfig(plugin="dns", listen=(ListenConfig(port=5053),)),
        HoneypotInstanceConfig(plugin="http", name="a", listen=(ListenConfig(port=0),)),
        HoneypotInstanceConfig(plugin="http", name="b", listen=(ListenConfig(port=0),)),
        HoneypotInstanceConfig(
            plugin="http", name="c", listen=(ListenConfig(host="0.0.0.0", port=2445),)
        ),
    ]
    assert len(registry.plan(instances, base_dir=tmp_path)) == 5
