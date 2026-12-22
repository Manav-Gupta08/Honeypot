"""The plugin contract every honeypot implements.

A plugin is a :class:`HoneypotPlugin` subclass with a class-level
:class:`PluginMetadata` declaration. The engine validates the declaration, validates
the instance settings against ``metadata.settings_model`` and then constructs the
plugin with a :class:`PluginContext`. The context is the plugin's only access to the
platform: it can create listeners and sessions and issue canary tokens, but cannot
reach the event pipeline, storage or other plugins directly.
"""

import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import IntEnum, StrEnum
from typing import Any, ClassVar

from pydantic import BaseModel

from honeypot.config.models import HoneypotInstanceConfig, ListenConfig
from honeypot.network.tcp import ConnectionHandler, TCPListener
from honeypot.network.udp import DatagramHandler, UDPListener
from honeypot.sessions.canary import CanaryRegistry
from honeypot.sessions.manager import ServiceIdentity, SessionManager
from honeypot.telemetry.events import Transport

PLUGIN_API_VERSION = 1


class PluginCategory(StrEnum):
    NETWORK = "network"
    WEB = "web"
    DATABASE = "database"
    IOT = "iot"
    ICS = "ics"
    CLOUD = "cloud"
    INFRASTRUCTURE = "infrastructure"
    MALWARE = "malware"
    CLIENT = "client"


class InteractionLevel(IntEnum):
    BASIC = 1
    """L1: protocol-level responses."""
    APPLICATION = 2
    """L2: simulated application state."""
    SYSTEM = 3
    """L3: simulated operating system, filesystem and shell."""
    ISOLATED = 4
    """L4: a disposable, isolated real environment."""


@dataclass(frozen=True)
class ProtocolSpec:
    name: str
    transport: Transport
    default_port: int


@dataclass(frozen=True)
class ResourceRequirements:
    memory_mb: int = 64
    writable_storage: bool = False


@dataclass(frozen=True)
class SecurityRequirements:
    outbound_network: bool = False
    executes_untrusted_code: bool = False


class EmptySettings(BaseModel):
    model_config = {"extra": "forbid", "frozen": True}


@dataclass(frozen=True)
class PluginMetadata:
    id: str
    name: str
    version: str
    description: str
    category: PluginCategory
    protocols: tuple[ProtocolSpec, ...]
    interaction_levels: frozenset[InteractionLevel]
    settings_model: type[BaseModel] = EmptySettings
    dependencies: tuple[str, ...] = ()
    resources: ResourceRequirements = field(default_factory=ResourceRequirements)
    security: SecurityRequirements = field(default_factory=SecurityRequirements)
    api_version: int = PLUGIN_API_VERSION

    def protocol(self, name: str, transport: Transport | None = None) -> ProtocolSpec:
        """The protocol called ``name``; give ``transport`` if it is served over both."""
        for spec in self.protocols:
            if spec.name == name and transport in (None, spec.transport):
                return spec
        raise KeyError(name)


class HealthState(StrEnum):
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    FAILED = "failed"
    STOPPED = "stopped"


@dataclass(frozen=True)
class HealthReport:
    state: HealthState
    detail: str = ""
    metrics: dict[str, Any] = field(default_factory=dict)


class PluginContext:
    """Capabilities the engine grants to one plugin instance."""

    def __init__(
        self,
        *,
        metadata: PluginMetadata,
        instance: HoneypotInstanceConfig,
        settings: BaseModel,
        sensor_id: str,
        sessions: SessionManager,
    ) -> None:
        self.metadata = metadata
        self.instance = instance
        self.settings = settings
        self.sensor_id = sensor_id
        self.logger = logging.getLogger(f"honeypot.plugin.{instance.instance_name}")
        self._sessions = sessions

    @property
    def instance_name(self) -> str:
        return self.instance.instance_name

    @property
    def canaries(self) -> CanaryRegistry:
        """The canary tokens of the platform, to which a honeypot adds the ones it issues."""
        return self._sessions.canaries

    def listen_addresses(self, protocol: ProtocolSpec) -> list[ListenConfig]:
        """Addresses for a protocol: configured entries, or loopback on the default port."""
        configured = [
            entry
            for entry in self.instance.listen
            if entry.protocol is None or entry.protocol == protocol.name
        ]
        if configured or self.instance.listen:
            return configured
        return [ListenConfig(host="127.0.0.1", port=protocol.default_port)]

    def service_identity(
        self, protocol: ProtocolSpec, interaction_level: InteractionLevel
    ) -> ServiceIdentity:
        return ServiceIdentity(
            honeypot=self.metadata.id,
            instance=self.instance_name,
            protocol=protocol.name,
            transport=protocol.transport,
            interaction_level=int(interaction_level),
        )

    def tcp_listener(
        self,
        listen: ListenConfig,
        protocol: ProtocolSpec,
        handler: ConnectionHandler,
        interaction_level: InteractionLevel,
    ) -> TCPListener:
        return TCPListener(
            listen=listen,
            limits=self.instance.limits,
            service=self.service_identity(protocol, interaction_level),
            sessions=self._sessions,
            handler=handler,
        )

    def udp_listener(
        self,
        listen: ListenConfig,
        protocol: ProtocolSpec,
        handler: DatagramHandler,
        interaction_level: InteractionLevel,
    ) -> UDPListener:
        return UDPListener(
            listen=listen,
            limits=self.instance.limits,
            service=self.service_identity(protocol, interaction_level),
            sessions=self._sessions,
            handler=handler,
        )


class HoneypotPlugin(ABC):
    metadata: ClassVar[PluginMetadata]

    def __init__(self, context: PluginContext) -> None:
        self.context = context

    @abstractmethod
    async def start(self) -> None:
        """Acquire resources and begin serving. Return once the plugin is ready."""

    @abstractmethod
    async def stop(self) -> None:
        """Stop serving and release resources. Must be safe to call more than once."""

    @abstractmethod
    async def health(self) -> HealthReport:
        """Report the current state of the plugin."""
