"""Exception hierarchy shared across the platform."""


class HoneypotError(Exception):
    """Base class for errors raised by the platform."""


class ConfigurationError(HoneypotError):
    """Configuration is missing, malformed or inconsistent."""


class PluginError(HoneypotError):
    """A plugin could not be loaded, validated or run."""


class PluginNotFoundError(PluginError, ConfigurationError):
    """No plugin is registered under the identifier a configuration or command names."""


class PluginValidationError(PluginError):
    """A plugin class does not satisfy the plugin contract."""


class StorageError(HoneypotError):
    """Persistent storage could not be read or written."""
