"""Plugin registration, discovery, validation and dependency resolution.

Built-in plugins are registered from :data:`BUILTIN_PLUGINS`. Third-party plugins
are discovered through the ``honeypot.plugins`` entry point group; a plugin that
fails to load is recorded in :attr:`PluginRegistry.load_errors` instead of
preventing other plugins from loading.
"""

import importlib
import inspect
import logging
import re
from collections.abc import Iterable
from dataclasses import dataclass
from graphlib import CycleError, TopologicalSorter
from importlib.metadata import entry_points
from pathlib import Path

from pydantic import BaseModel, ValidationError

from honeypot.common.errors import (
    ConfigurationError,
    PluginError,
    PluginNotFoundError,
    PluginValidationError,
)
from honeypot.config.loader import format_validation_error
from honeypot.config.models import PLUGIN_ID_PATTERN, HoneypotInstanceConfig
from honeypot.plugins.base import (
    PLUGIN_API_VERSION,
    HoneypotPlugin,
    InteractionLevel,
    PluginMetadata,
)
from honeypot.plugins.network import NetworkHoneypot
from honeypot.telemetry.events import Transport

logger = logging.getLogger(__name__)

ENTRY_POINT_GROUP = "honeypot.plugins"
BUILTIN_PLUGINS: tuple[str, ...] = (
    "honeypot.deception.web.http.plugin:HTTPHoneypot",
    "honeypot.deception.remote.ftp.plugin:FTPHoneypot",
    "honeypot.deception.files.smb.plugin:SMBHoneypot",
    "honeypot.deception.mail.imap.plugin:IMAPHoneypot",
    "honeypot.deception.mail.pop3.plugin:POP3Honeypot",
    "honeypot.deception.mail.smtp.plugin:SMTPHoneypot",
    "honeypot.deception.remote.ssh.plugin:SSHHoneypot",
    "honeypot.deception.remote.rdp.plugin:RDPHoneypot",
    "honeypot.deception.remote.telnet.plugin:TelnetHoneypot",
    "honeypot.deception.remote.vnc.plugin:VNCHoneypot",
    "honeypot.deception.infrastructure.dns.plugin:DNSHoneypot",
    "honeypot.deception.iot.mqtt.plugin:MQTTHoneypot",
    "honeypot.deception.iot.coap.plugin:CoAPHoneypot",
    "honeypot.deception.iot.upnp.plugin:UPnPHoneypot",
    "honeypot.deception.iot.web.plugin:DeviceWebHoneypot",
    "honeypot.deception.ics.modbus.plugin:ModbusHoneypot",
    "honeypot.deception.ics.s7comm.plugin:S7commHoneypot",
    "honeypot.deception.ics.bacnet.plugin:BACnetHoneypot",
    "honeypot.deception.cloud.metadata.plugin:MetadataHoneypot",
    "honeypot.deception.cloud.s3.plugin:S3Honeypot",
    "honeypot.deception.cloud.docker.plugin:DockerHoneypot",
    "honeypot.deception.cloud.kubernetes.plugin:KubernetesHoneypot",
    "honeypot.deception.database.elasticsearch.plugin:ElasticsearchHoneypot",
    "honeypot.deception.database.mongodb.plugin:MongoDBHoneypot",
    "honeypot.deception.database.mysql.plugin:MySQLHoneypot",
    "honeypot.deception.database.postgresql.plugin:PostgreSQLHoneypot",
    "honeypot.deception.database.redis.plugin:RedisHoneypot",
)

_PLUGIN_ID = re.compile(PLUGIN_ID_PATTERN)
_PROTOCOL_NAME = re.compile(PLUGIN_ID_PATTERN)
_SEMVER = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)


@dataclass(frozen=True)
class PlannedInstance:
    """An enabled honeypot instance with its plugin class and validated settings."""

    config: HoneypotInstanceConfig
    plugin: type[HoneypotPlugin]
    settings: BaseModel

    @property
    def name(self) -> str:
        return self.config.instance_name


def validate_plugin_class(candidate: object) -> type[HoneypotPlugin]:
    """Check that ``candidate`` satisfies the plugin contract and return it."""
    if not inspect.isclass(candidate) or not issubclass(candidate, HoneypotPlugin):
        raise PluginValidationError(f"{candidate!r} is not a HoneypotPlugin subclass")
    if inspect.isabstract(candidate):
        raise PluginValidationError(f"{candidate.__qualname__} does not implement every method")
    metadata = getattr(candidate, "metadata", None)
    if not isinstance(metadata, PluginMetadata):
        raise PluginValidationError(f"{candidate.__qualname__} has no PluginMetadata")
    name = metadata.id or candidate.__qualname__
    problems: list[str] = []
    if not _PLUGIN_ID.match(metadata.id):
        problems.append(f"id {metadata.id!r} must match {PLUGIN_ID_PATTERN}")
    if not metadata.name.strip():
        problems.append("name must not be empty")
    if not _SEMVER.match(metadata.version):
        problems.append(f"version {metadata.version!r} is not a semantic version")
    if metadata.api_version != PLUGIN_API_VERSION:
        problems.append(
            f"targets plugin API {metadata.api_version}, this platform provides "
            f"{PLUGIN_API_VERSION}"
        )
    if not metadata.protocols:
        problems.append("must declare at least one protocol")
    # One protocol may be served over both transports, as DNS is.
    protocol_keys = [(spec.name, spec.transport) for spec in metadata.protocols]
    if len(protocol_keys) != len(set(protocol_keys)):
        problems.append("each protocol may be declared once per transport")
    for spec in metadata.protocols:
        if not _PROTOCOL_NAME.match(spec.name):
            problems.append(f"protocol name {spec.name!r} must match {PLUGIN_ID_PATTERN}")
        if not 1 <= spec.default_port <= 65535:
            problems.append(f"protocol {spec.name!r} has an invalid default port")
    if not metadata.interaction_levels:
        problems.append("must declare at least one interaction level")
    elif not all(isinstance(level, InteractionLevel) for level in metadata.interaction_levels):
        problems.append("interaction levels must be InteractionLevel values")
    settings_model: object = metadata.settings_model
    if not (inspect.isclass(settings_model) and issubclass(settings_model, BaseModel)):
        problems.append("settings_model must be a pydantic model class")
    for dependency in metadata.dependencies:
        if not _PLUGIN_ID.match(dependency):
            problems.append(f"dependency {dependency!r} is not a valid plugin id")
        if dependency == metadata.id:
            problems.append("a plugin cannot depend on itself")
    if (
        metadata.security.executes_untrusted_code
        and InteractionLevel.ISOLATED not in metadata.interaction_levels
    ):
        problems.append("plugins that execute untrusted code must run at interaction level 4")
    if issubclass(candidate, NetworkHoneypot):
        transports = {spec.transport for spec in metadata.protocols}
        if (
            Transport.TCP in transports
            and candidate.handle_connection is NetworkHoneypot.handle_connection
        ):
            problems.append("declares a TCP protocol but does not implement handle_connection")
        if (
            Transport.UDP in transports
            and candidate.handle_datagram is NetworkHoneypot.handle_datagram
        ):
            problems.append("declares a UDP protocol but does not implement handle_datagram")
    if problems:
        raise PluginValidationError(f"plugin {name}: " + "; ".join(problems))
    return candidate


class PluginRegistry:
    def __init__(self) -> None:
        self._plugins: dict[str, type[HoneypotPlugin]] = {}
        self.load_errors: dict[str, str] = {}

    def register(self, plugin: object) -> type[HoneypotPlugin]:
        cls = validate_plugin_class(plugin)
        existing = self._plugins.get(cls.metadata.id)
        if existing is cls:
            return cls
        if existing is not None:
            raise PluginValidationError(
                f"plugin id {cls.metadata.id!r} is already registered by "
                f"{existing.__module__}.{existing.__qualname__}"
            )
        self._plugins[cls.metadata.id] = cls
        return cls

    def discover(self, *, include_entry_points: bool = True) -> None:
        """Register built-in plugins and, optionally, installed third-party plugins."""
        for reference in BUILTIN_PLUGINS:
            self.register(_import_reference(reference))
        if not include_entry_points:
            return
        for entry_point in entry_points(group=ENTRY_POINT_GROUP):
            try:
                self.register(entry_point.load())
            except Exception as exc:
                self.load_errors[entry_point.name] = f"{type(exc).__name__}: {exc}"
                logger.warning("could not load plugin %r: %s", entry_point.name, exc)

    def get(self, plugin_id: str) -> type[HoneypotPlugin]:
        try:
            return self._plugins[plugin_id]
        except KeyError:
            if plugin_id in self.load_errors:
                raise PluginNotFoundError(
                    f"plugin {plugin_id!r} failed to load: {self.load_errors[plugin_id]}"
                ) from None
            available = ", ".join(sorted(self._plugins)) or "none"
            raise PluginNotFoundError(
                f"unknown plugin {plugin_id!r} (available: {available})"
            ) from None

    def plugins(self) -> list[type[HoneypotPlugin]]:
        return [self._plugins[key] for key in sorted(self._plugins)]

    def validate_settings(self, instance: HoneypotInstanceConfig, *, base_dir: Path) -> BaseModel:
        plugin = self.get(instance.plugin)
        try:
            return plugin.metadata.settings_model.model_validate(
                instance.settings, context={"base_dir": base_dir}
            )
        except ValidationError as exc:
            raise ConfigurationError(
                format_validation_error(
                    exc, f"invalid settings for honeypot {instance.instance_name!r}"
                )
            ) from exc

    def plan(
        self, instances: Iterable[HoneypotInstanceConfig], *, base_dir: Path
    ) -> list[PlannedInstance]:
        """Validate instances and order them so dependencies start first."""
        planned: dict[str, PlannedInstance] = {}
        for instance in instances:
            plugin = self.get(instance.plugin)
            protocols = {spec.name for spec in plugin.metadata.protocols}
            for entry in instance.listen:
                if entry.protocol is not None and entry.protocol not in protocols:
                    raise ConfigurationError(
                        f"honeypot {instance.instance_name!r}: plugin {plugin.metadata.id!r} "
                        f"has no protocol {entry.protocol!r}"
                    )
                if entry.tls is not None and any(
                    spec.transport is Transport.UDP
                    for spec in plugin.metadata.protocols
                    if entry.protocol in (None, spec.name)
                ):
                    raise ConfigurationError(
                        f"honeypot {instance.instance_name!r}: TLS is not supported for UDP"
                    )
            planned[instance.instance_name] = PlannedInstance(
                config=instance,
                plugin=plugin,
                settings=self.validate_settings(instance, base_dir=base_dir),
            )
        _check_addresses(planned)
        by_plugin: dict[str, list[str]] = {}
        for name, item in planned.items():
            by_plugin.setdefault(item.plugin.metadata.id, []).append(name)
        graph: dict[str, set[str]] = {}
        for name, item in planned.items():
            requirements: set[str] = set()
            for dependency in item.plugin.metadata.dependencies:
                providers = by_plugin.get(dependency)
                if not providers:
                    raise ConfigurationError(
                        f"honeypot {name!r} requires an enabled instance of plugin {dependency!r}"
                    )
                requirements.update(providers)
            graph[name] = requirements
        try:
            order = list(TopologicalSorter(graph).static_order())
        except CycleError as exc:
            raise ConfigurationError(f"circular plugin dependencies: {exc.args[1]}") from exc
        return [planned[name] for name in order]


def _check_addresses(planned: dict[str, PlannedInstance]) -> None:
    """Refuse two listeners on the same address, port and transport.

    A listen entry without a protocol serves every protocol of its plugin, so a plugin
    with two TCP protocols needs one entry per protocol. Port 0 picks a free port and
    never clashes. Addresses are compared as written: 0.0.0.0 and 127.0.0.1 differ.
    """
    owners: dict[tuple[str, int, Transport], str] = {}
    for name, item in planned.items():
        if not issubclass(item.plugin, NetworkHoneypot):
            continue  # only network honeypots open the listeners they are configured with
        listen = item.config.listen
        for spec in item.plugin.metadata.protocols:
            ports = [
                (entry.host, entry.port)
                for entry in listen
                if entry.protocol is None or entry.protocol == spec.name
            ]
            if not listen:
                ports = [("127.0.0.1", spec.default_port)]
            for host, port in ports:
                key = (host, port, spec.transport)
                if port == 0:
                    continue
                if key in owners:
                    raise ConfigurationError(
                        f"honeypot {name!r} ({spec.name}) and {owners[key]} both listen on "
                        f"{host} port {port}/{spec.transport.value}; give each listen entry "
                        f"its own port, and name its protocol if the plugin has several"
                    )
                owners[key] = f"honeypot {name!r} ({spec.name})"


def _import_reference(reference: str) -> object:
    module_name, _, attribute = reference.partition(":")
    try:
        module = importlib.import_module(module_name)
        return getattr(module, attribute)
    except (ImportError, AttributeError) as exc:
        raise PluginError(f"cannot import built-in plugin {reference}: {exc}") from exc


def create_registry(*, include_entry_points: bool = True) -> PluginRegistry:
    registry = PluginRegistry()
    registry.discover(include_entry_points=include_entry_points)
    return registry
