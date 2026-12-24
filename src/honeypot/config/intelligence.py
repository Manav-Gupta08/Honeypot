"""Configuration of the analysis of recorded events and of threat intelligence.

Neither concerns a running sensor. The ``investigations`` and ``intelligence`` commands
read these settings.
"""

import ipaddress
from pathlib import Path
from typing import Annotated, Literal, Self
from urllib.parse import urlsplit

from pydantic import Field, field_validator, model_validator

from honeypot.analysis.weights import DEFAULT_WEIGHTS
from honeypot.config.base import IDENTIFIER_PATTERN, ResolvedPath, StrictModel

IndicatorType = Literal["ip", "domain", "url", "sha256"]


class InvestigationsConfig(StrictModel):
    """How sessions are grouped and scored."""

    burst_seconds: float = Field(default=300.0, ge=1, le=86_400)
    """Pause after which sessions of one source no longer count as one visit."""
    window_hours: float = Field(default=24.0, gt=0, le=8_760)
    """Longest time between sessions that share something else."""
    max_shared_sources: int = Field(default=20, ge=2, le=100_000)
    """A value that more source addresses than this share links no two of them."""
    min_login_attempts: int = Field(default=5, ge=2, le=100_000)
    weights: dict[str, Annotated[int, Field(ge=0, le=100)]] = Field(default_factory=dict)
    """Points for single behaviours, instead of the usual ones."""

    @field_validator("weights")
    @classmethod
    def _known(cls, value: dict[str, int]) -> dict[str, int]:
        unknown = sorted(set(value) - set(DEFAULT_WEIGHTS))
        if unknown:
            raise ValueError(
                f"unknown behaviour: {', '.join(unknown)}; known are {', '.join(DEFAULT_WEIGHTS)}"
            )
        return value


class RateLimitConfig(StrictModel):
    """Most requests to one service. Requests of earlier runs count as well."""

    per_minute: int | None = Field(default=None, ge=1, le=100_000)
    per_day: int | None = Field(default=None, ge=1, le=10_000_000)
    per_week: int | None = Field(default=None, ge=1, le=10_000_000)


def _check_url(value: str) -> str:
    """Only accept addresses that keep the API key secret on its way."""
    try:
        parts = urlsplit(value)
        host = parts.hostname
        _ = parts.port
    except ValueError as exc:
        raise ValueError(f"invalid URL: {exc}") from None
    if not host or parts.username is not None or parts.query or parts.fragment:
        raise ValueError("expected a URL without credentials, query and fragment")
    if parts.scheme == "https":
        return value
    try:
        local = host == "localhost" or ipaddress.ip_address(host).is_loopback
    except ValueError:
        local = False
    if parts.scheme != "http" or not local:
        raise ValueError("expected an https URL; http is only accepted for this machine")
    return value


class _ProviderConfig(StrictModel):
    name: str | None = Field(default=None, pattern=IDENTIFIER_PATTERN)
    enabled: bool = True
    timeout_seconds: float = Field(default=15.0, ge=1, le=120)
    ca_file: ResolvedPath | None = None
    """Certificates to trust instead of those of the system."""

    @field_validator("ca_file")
    @classmethod
    def _must_exist(cls, value: Path | None) -> Path | None:
        if value is not None and not value.is_file():
            raise ValueError(f"file not found: {value}")
        return value


class _KeyedConfig(_ProviderConfig):
    api_key_env: str | None = Field(default=None, pattern=r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
    """Environment variable that holds the key."""
    api_key_file: ResolvedPath | None = None

    @model_validator(mode="after")
    def _one_key(self) -> Self:
        if (self.api_key_env is None) == (self.api_key_file is None):
            raise ValueError("set either api_key_env or api_key_file")
        return self


# Services that are asked about one indicator at a time, and so learn what was seen.


class VirusTotalConfig(_KeyedConfig):
    type: Literal["virustotal"] = "virustotal"
    share: tuple[IndicatorType, ...] = Field(min_length=1)
    """Kinds of indicators that may be sent to the service."""
    url: str = "https://www.virustotal.com/api/v3"
    limits: RateLimitConfig = Field(
        default_factory=lambda: RateLimitConfig(per_minute=4, per_day=500)
    )

    _url = field_validator("url")(_check_url)


class AbuseIPDBConfig(_KeyedConfig):
    type: Literal["abuseipdb"] = "abuseipdb"
    share: tuple[Literal["ip"], ...] = Field(min_length=1)
    url: str = "https://api.abuseipdb.com/api/v2"
    max_age_days: int = Field(default=30, ge=1, le=365)
    limits: RateLimitConfig = Field(default_factory=lambda: RateLimitConfig(per_day=1_000))

    _url = field_validator("url")(_check_url)


class GreyNoiseConfig(_KeyedConfig):
    type: Literal["greynoise"] = "greynoise"
    share: tuple[Literal["ip"], ...] = Field(min_length=1)
    url: str = "https://api.greynoise.io/v3/community"
    limits: RateLimitConfig = Field(default_factory=lambda: RateLimitConfig(per_week=50))

    _url = field_validator("url")(_check_url)


# Services whose indicators are downloaded and compared here, and so learn nothing.


class _FeedConfig(StrictModel):
    max_indicators: int = Field(default=200_000, ge=1, le=5_000_000)
    """Most indicators kept from this feed. The oldest are dropped first."""
    max_age_days: int = Field(default=90, ge=1, le=3_650)
    """How far back the first download goes, and how long an indicator is kept."""


class OTXConfig(_KeyedConfig, _FeedConfig):
    type: Literal["otx"] = "otx"
    url: str = "https://otx.alienvault.com"
    limits: RateLimitConfig = Field(default_factory=lambda: RateLimitConfig(per_minute=60))

    _url = field_validator("url")(_check_url)


class MISPConfig(_KeyedConfig, _FeedConfig):
    type: Literal["misp"] = "misp"
    url: str
    published: bool = True
    """Whether only published events count."""
    limits: RateLimitConfig = Field(default_factory=RateLimitConfig)

    _url = field_validator("url")(_check_url)


class TAXIIConfig(_ProviderConfig, _FeedConfig):
    type: Literal["taxii"] = "taxii"
    url: str
    """The collection, such as ``https://example.com/api1/collections/<id>/``."""
    username: str | None = Field(default=None, min_length=1, max_length=256)
    secret_env: str | None = Field(default=None, pattern=r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
    """Holds the password of ``username`` or, without one, a bearer token."""
    secret_file: ResolvedPath | None = None
    limits: RateLimitConfig = Field(default_factory=RateLimitConfig)

    _url = field_validator("url")(_check_url)

    @model_validator(mode="after")
    def _secrets(self) -> Self:
        if self.secret_env is not None and self.secret_file is not None:
            raise ValueError("set only one of secret_env and secret_file")
        if self.username is not None and self.secret_env is None and self.secret_file is None:
            raise ValueError("username needs secret_env or secret_file")
        return self


LookupConfig = VirusTotalConfig | AbuseIPDBConfig | GreyNoiseConfig
FeedConfig = OTXConfig | MISPConfig | TAXIIConfig
ProviderConfig = Annotated[LookupConfig | FeedConfig, Field(discriminator="type")]


class ThreatIntelligenceConfig(StrictModel):
    """Services that know about indicators. None is used unless it is listed."""

    database: ResolvedPath = Field(default=Path("intelligence.db"), validate_default=True)
    """Answers and downloaded indicators."""
    cache_hours: float = Field(default=24.0, ge=0, le=8_760)
    """How long an answer is used before the service is asked again."""
    withhold: tuple[Annotated[str, Field(min_length=3, max_length=253)], ...] = Field(
        default=(), max_length=1_000
    )
    """Text that no indicator sent or exported may contain, such as your own domain, and
    address ranges in CIDR notation."""
    providers: tuple[ProviderConfig, ...] = Field(default=(), max_length=32)

    @model_validator(mode="after")
    def _names(self) -> Self:
        names = [provider.name or provider.type for provider in self.providers]
        duplicates = sorted({name for name in names if names.count(name) > 1})
        if duplicates:
            raise ValueError(f"duplicate provider names: {', '.join(duplicates)}")
        return self
