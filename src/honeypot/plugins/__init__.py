"""Plugin contract, base classes and registry."""

from honeypot.plugins.base import (
    PLUGIN_API_VERSION,
    EmptySettings,
    HealthReport,
    HealthState,
    HoneypotPlugin,
    InteractionLevel,
    PluginCategory,
    PluginContext,
    PluginMetadata,
    ProtocolSpec,
    ResourceRequirements,
    SecurityRequirements,
)
from honeypot.plugins.network import NetworkHoneypot
from honeypot.plugins.registry import (
    BUILTIN_PLUGINS,
    ENTRY_POINT_GROUP,
    PlannedInstance,
    PluginRegistry,
    create_registry,
    validate_plugin_class,
)

__all__ = [
    "BUILTIN_PLUGINS",
    "ENTRY_POINT_GROUP",
    "PLUGIN_API_VERSION",
    "EmptySettings",
    "HealthReport",
    "HealthState",
    "HoneypotPlugin",
    "InteractionLevel",
    "NetworkHoneypot",
    "PlannedInstance",
    "PluginCategory",
    "PluginContext",
    "PluginMetadata",
    "PluginRegistry",
    "ProtocolSpec",
    "ResourceRequirements",
    "SecurityRequirements",
    "create_registry",
    "validate_plugin_class",
]
