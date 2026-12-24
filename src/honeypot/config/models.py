"""Validated configuration models.

Configuration is written in YAML and validated into these immutable models before
any component starts. Relative paths are resolved against the directory of the
configuration file (or the working directory when no file is used).
"""

import ipaddress
from pathlib import Path
from typing import Annotated, Any, Literal, Self

from pydantic import Field, PrivateAttr, ValidationInfo, field_validator, model_validator

from honeypot.config.base import IDENTIFIER_PATTERN, ResolvedPath, StrictModel
from honeypot.config.intelligence import InvestigationsConfig, ThreatIntelligenceConfig

__all__ = [
    "IDENTIFIER_PATTERN",
    "PLUGIN_ID_PATTERN",
    "AnalysisConfig",
    "AppConfig",
    "CanaryTokenConfig",
    "CollectionConfig",
    "ConsoleSinkConfig",
    "HealthConfig",
    "HoneypotInstanceConfig",
    "InvestigationsConfig",
    "JsonlSinkConfig",
    "LimitsConfig",
    "ListenConfig",
    "LoggingConfig",
    "ResolvedPath",
    "RetryConfig",
    "SensorConfig",
    "SinkConfig",
    "SqliteSinkConfig",
    "StrictModel",
    "TLSConfig",
    "TelemetryConfig",
    "ThreatIntelligenceConfig",
]

PLUGIN_ID_PATTERN = r"^[a-z][a-z0-9_-]{0,31}$"


class SensorConfig(StrictModel):
    id: str = Field(default="sensor-01", pattern=IDENTIFIER_PATTERN)


class LoggingConfig(StrictModel):
    level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    format: Literal["text", "json"] = "text"


class ConsoleSinkConfig(StrictModel):
    type: Literal["console"] = "console"


class JsonlSinkConfig(StrictModel):
    type: Literal["jsonl"] = "jsonl"
    path: ResolvedPath


class SqliteSinkConfig(StrictModel):
    type: Literal["sqlite"] = "sqlite"
    path: ResolvedPath


SinkConfig = Annotated[
    ConsoleSinkConfig | JsonlSinkConfig | SqliteSinkConfig,
    Field(discriminator="type"),
]


class RetryConfig(StrictModel):
    attempts: int = Field(default=3, ge=1, le=10)
    backoff_seconds: float = Field(default=0.5, gt=0, le=30)


class TelemetryConfig(StrictModel):
    queue_size: int = Field(default=10_000, ge=1, le=1_000_000)
    batch_size: int = Field(default=200, ge=1, le=10_000)
    dedup_cache_size: int = Field(default=10_000, ge=0, le=1_000_000)
    shutdown_timeout_seconds: float = Field(default=10.0, gt=0, le=300)
    retry: RetryConfig = Field(default_factory=RetryConfig)
    sinks: tuple[SinkConfig, ...] = Field(
        default_factory=lambda: (ConsoleSinkConfig(),),
        min_length=1,
    )

    @model_validator(mode="after")
    def _check_sinks(self) -> Self:
        if sum(1 for sink in self.sinks if sink.type == "console") > 1:
            raise ValueError("only one console sink may be configured")
        paths = [sink.path for sink in self.sinks if not isinstance(sink, ConsoleSinkConfig)]
        if len(paths) != len(set(paths)):
            raise ValueError("each file-based sink must use a distinct path")
        return self


class TLSConfig(StrictModel):
    certificate: ResolvedPath
    private_key: ResolvedPath

    @field_validator("certificate", "private_key")
    @classmethod
    def _must_exist(cls, value: Path) -> Path:
        if not value.is_file():
            raise ValueError(f"file not found: {value}")
        return value


class ListenConfig(StrictModel):
    host: str = "127.0.0.1"
    port: int = Field(ge=0, le=65535)
    protocol: str | None = Field(default=None, pattern=PLUGIN_ID_PATTERN)
    tls: TLSConfig | None = None

    @field_validator("host")
    @classmethod
    def _check_host(cls, value: str) -> str:
        if value == "localhost":
            return value
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            raise ValueError("host must be an IP address literal or 'localhost'") from None


class LimitsConfig(StrictModel):
    max_connections: int = Field(default=512, ge=1, le=100_000)
    max_connections_per_source: int = Field(default=32, ge=1, le=100_000)
    connection_rate_per_source: float = Field(default=10.0, gt=0, le=10_000)
    connection_burst_per_source: int = Field(default=20, ge=1, le=100_000)
    idle_timeout_seconds: float = Field(default=60.0, gt=0, le=3600)
    session_timeout_seconds: float = Field(default=600.0, gt=0, le=86_400)
    max_bytes_per_session: int = Field(default=4 * 1024 * 1024, ge=1024, le=1024**3)
    max_response_ratio: float = Field(default=3.0, gt=0, le=100)

    @model_validator(mode="after")
    def _check_consistency(self) -> Self:
        if self.max_connections_per_source > self.max_connections:
            raise ValueError("max_connections_per_source must not exceed max_connections")
        if self.idle_timeout_seconds > self.session_timeout_seconds:
            raise ValueError("idle_timeout_seconds must not exceed session_timeout_seconds")
        return self


class HoneypotInstanceConfig(StrictModel):
    plugin: str = Field(pattern=PLUGIN_ID_PATTERN)
    name: str | None = Field(default=None, pattern=IDENTIFIER_PATTERN)
    enabled: bool = True
    listen: tuple[ListenConfig, ...] = ()
    limits: LimitsConfig = Field(default_factory=LimitsConfig)
    settings: dict[str, Any] = Field(default_factory=dict)

    @property
    def instance_name(self) -> str:
        return self.name or self.plugin

    @model_validator(mode="after")
    def _check_listen(self) -> Self:
        keys = [(entry.host, entry.port, entry.protocol) for entry in self.listen]
        if len(keys) != len(set(keys)):
            raise ValueError("duplicate listen entries")
        return self


class CanaryTokenConfig(StrictModel):
    """A made-up value that the operator planted somewhere an attacker may find it."""

    name: str = Field(pattern=IDENTIFIER_PATTERN)
    value: str = Field(min_length=8, max_length=1024)
    """Recognised anywhere in what a client sends, in upper or lower case."""
    kind: Literal["credential", "url", "hostname", "document", "other"] = "credential"


class AnalysisConfig(StrictModel):
    """Static analysis of collected files, each in a process of its own."""

    enabled: bool = True
    timeout_seconds: float = Field(default=30.0, ge=1, le=600)
    memory_mb: int = Field(default=512, ge=128, le=16_384)
    """Most memory the analysis of one file may use."""
    rules: tuple[ResolvedPath, ...] = Field(default=(), max_length=256)
    """YARA rule files, or directories of them, to use besides the built-in rules."""


class CollectionConfig(StrictModel):
    """Keeps the files that attackers upload. Off unless enabled."""

    enabled: bool = False
    directory: ResolvedPath = Field(default=Path("quarantine"), validate_default=True)
    max_sample_bytes: int = Field(default=32 * 1024 * 1024, ge=1024, le=1024**3)
    max_samples: int = Field(default=10_000, ge=1, le=10_000_000)
    max_total_bytes: int = Field(default=1024**3, ge=1024, le=1024**4)
    max_bytes_per_source: int = Field(default=64 * 1024 * 1024, ge=1024, le=1024**4)
    """Most quarantined content that one source address was the first to send."""
    min_free_bytes: int = Field(default=512 * 1024 * 1024, ge=0, le=1024**4)
    """Nothing is stored once the disk has less room than this."""
    retention_days: int | None = Field(default=None, ge=1, le=36_500)
    """Content not seen for this long is deleted. Its report is kept."""
    analysis: AnalysisConfig = Field(default_factory=AnalysisConfig)


class HealthConfig(StrictModel):
    interval_seconds: float = Field(default=30.0, ge=1, le=3600)
    status_file: ResolvedPath | None = None


class AppConfig(StrictModel):
    version: Literal[1] = 1
    sensor: SensorConfig = Field(default_factory=SensorConfig)
    logging: LoggingConfig = Field(default_factory=LoggingConfig)
    telemetry: TelemetryConfig = Field(default_factory=TelemetryConfig)
    health: HealthConfig = Field(default_factory=HealthConfig)
    collection: CollectionConfig = Field(default_factory=CollectionConfig)
    investigations: InvestigationsConfig = Field(default_factory=InvestigationsConfig)
    threat_intelligence: ThreatIntelligenceConfig = Field(default_factory=ThreatIntelligenceConfig)
    canary_tokens: tuple[CanaryTokenConfig, ...] = Field(default=(), max_length=256)
    honeypots: tuple[HoneypotInstanceConfig, ...] = ()

    _base_dir: Path = PrivateAttr(default_factory=Path.cwd)

    @model_validator(mode="after")
    def _finalize(self, info: ValidationInfo) -> Self:
        names = [instance.instance_name for instance in self.honeypots]
        duplicates = sorted({name for name in names if names.count(name) > 1})
        if duplicates:
            raise ValueError(f"duplicate honeypot instance names: {', '.join(duplicates)}")
        for key in ("name", "value"):
            values = [getattr(token, key).casefold() for token in self.canary_tokens]
            if len(values) != len(set(values)):
                raise ValueError(f"every canary token needs its own {key}")
        context = info.context if isinstance(info.context, dict) else {}
        base_dir = context.get("base_dir")
        if base_dir is not None:
            self._base_dir = Path(base_dir)
        return self

    @property
    def base_dir(self) -> Path:
        """Directory used to resolve relative paths, including those in plugin settings."""
        return self._base_dir

    def enabled_honeypots(self) -> tuple[HoneypotInstanceConfig, ...]:
        return tuple(instance for instance in self.honeypots if instance.enabled)
