"""Settings accepted by the Docker honeypot."""

from typing import Self

from pydantic import Field, model_validator

from honeypot.deception.cloud.common import HTTPServerSettings
from honeypot.deception.cloud.containers import DecoyContainer
from honeypot.deception.remote.common import SystemSettings

DEFAULT_CONTAINERS: dict[str, DecoyContainer] = {
    "web": DecoyContainer(
        image="nginx:1.25",
        command=("nginx", "-g", "daemon off;"),
        environment=("NGINX_VERSION=1.25.3",),
    ),
    "webapp": DecoyContainer(
        image="registry.internal/webapp:2.8.1",
        command=("node", "server.js"),
        environment=(
            "NODE_ENV=production",
            "DATABASE_URL=postgres://webapp:{{ password }}@db:5432/webapp",
            "AWS_ACCESS_KEY_ID={{ access_key_id }}",
            "AWS_SECRET_ACCESS_KEY={{ secret_access_key }}",
        ),
    ),
    "db": DecoyContainer(
        image="postgres:15",
        command=("postgres",),
        environment=("POSTGRES_USER=webapp", "POSTGRES_PASSWORD={{ password }}"),
    ),
}


class DockerSettings(HTTPServerSettings, SystemSettings):
    version: str = Field(default="27.5.1", pattern=r"^[0-9]{2}\.[0-9]{1,2}\.[0-9]{1,2}$")
    api_version: str = Field(default="1.47", pattern=r"^1\.[0-9]{2}$")
    build_age_days: float = Field(default=200.0, ge=0, le=3650)
    """How long before the honeypot starts the reported build was made."""
    containers: dict[str, DecoyContainer] = Field(
        default_factory=lambda: dict(DEFAULT_CONTAINERS), max_length=32
    )
    """Containers that run on the decoy, by name. Each source address starts with these."""
    max_containers: int = Field(default=8, ge=1, le=100)
    """Most containers one source address may create."""
    filesystem_quota_bytes: int = Field(default=1024 * 1024, ge=0, le=256 * 1024 * 1024)
    """Most bytes one source may write to the machine and its containers together."""
    max_new_files: int = Field(default=1000, ge=0, le=100_000)
    """Most files one source may create on the machine and in its containers together."""

    max_tracked_sources: int = Field(default=32, ge=1, le=10_000)
    """Source addresses whose changes and credentials are remembered."""

    @model_validator(mode="after")
    def _check_containers(self) -> Self:
        for name in self.containers:
            if not name.replace("-", "").replace("_", "").isalnum() or len(name) > 63:
                raise ValueError(f"invalid container name {name!r}")
        return self
