"""Settings accepted by the Kubernetes honeypot."""

import re
from typing import Self

from pydantic import Field, model_validator

from honeypot.config.models import ResolvedPath, StrictModel
from honeypot.deception.cloud.common import HTTPServerSettings
from honeypot.deception.cloud.containers import DecoyContainer
from honeypot.deception.remote.common import SystemSettings

_OBJECT_NAME = re.compile(
    r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?/[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$"
)

DEFAULT_PODS: dict[str, DecoyContainer] = {
    "default/web-7d4b9c6f5-k2x8p": DecoyContainer(
        image="nginx:1.25", command=("nginx", "-g", "daemon off;")
    ),
    "default/webapp-6c8f7d9b4-qz5tn": DecoyContainer(
        image="registry.internal/webapp:2.8.1",
        command=("node", "server.js"),
        environment=(
            "NODE_ENV=production",
            "DATABASE_URL=postgres://webapp:{{ password }}@db:5432/webapp",
        ),
    ),
    "default/db-0": DecoyContainer(
        image="postgres:15",
        command=("postgres",),
        environment=("POSTGRES_USER=webapp", "POSTGRES_PASSWORD={{ password }}"),
    ),
    "kube-system/coredns-5dd5756b68-9wq4r": DecoyContainer(
        image="registry.k8s.io/coredns/coredns:v1.11.1",
        command=("/coredns", "-conf", "/etc/coredns/Corefile"),
    ),
    "kube-system/kube-proxy-h7m2d": DecoyContainer(
        image="registry.k8s.io/kube-proxy:v1.29.6",
        command=("/usr/local/bin/kube-proxy", "--config=/var/lib/kube-proxy/config.conf"),
    ),
}
DEFAULT_SECRETS: dict[str, dict[str, str]] = {
    "default/webapp-database": {"username": "webapp", "password": "{{ password }}"},
    "default/webapp-aws": {
        "AWS_ACCESS_KEY_ID": "{{ access_key_id }}",
        "AWS_SECRET_ACCESS_KEY": "{{ secret_access_key }}",
    },
}
DEFAULT_CONFIG_MAPS: dict[str, dict[str, str]] = {
    "default/webapp-config": {
        "LOG_LEVEL": "info",
        "DATABASE_HOST": "db.default.svc.cluster.local",
        "S3_BUCKET": "webapp-backups",
    },
}


class TokenSettings(StrictModel):
    token: str = Field(min_length=16, max_length=4096)
    username: str = Field(min_length=1, max_length=256)


class KubernetesSettings(HTTPServerSettings, SystemSettings):
    version: str = Field(default="1.29.6", pattern=r"^1\.[0-9]{1,2}\.[0-9]{1,2}$")
    build_age_days: float = Field(default=200.0, ge=0, le=3650)
    """How long before the honeypot starts the reported build was made."""
    anonymous_access: bool = True
    """Whether requests without credentials may do everything, as in a cluster whose
    owner gave anonymous users administrator rights."""
    tokens: tuple[TokenSettings, ...] = Field(default=(), max_length=256)
    """Bearer tokens that work, besides the ones the honeypot hands out."""
    tls: bool = True
    """Speak HTTPS with a generated certificate, as every cluster does."""
    key_directory: ResolvedPath | None = None
    """Where the certificate is kept. Without it, a new one is made at every start."""
    pods: dict[str, DecoyContainer] = Field(
        default_factory=lambda: dict(DEFAULT_PODS), max_length=50
    )
    """Pods that run on the decoy, by ``namespace/name``."""
    secrets: dict[str, dict[str, str]] = Field(
        default_factory=lambda: {name: dict(data) for name, data in DEFAULT_SECRETS.items()},
        max_length=50,
    )
    """Secrets by ``namespace/name``. Values may contain the placeholders of decoy secrets."""
    config_maps: dict[str, dict[str, str]] = Field(
        default_factory=lambda: {name: dict(data) for name, data in DEFAULT_CONFIG_MAPS.items()},
        max_length=50,
    )
    max_objects: int = Field(default=200, ge=1, le=10_000)
    """Most objects one source address may create."""
    max_pods: int = Field(default=8, ge=1, le=100)
    """Most pods that the objects of one source address may start."""
    storage_quota_bytes: int = Field(default=1024 * 1024, ge=0, le=64 * 1024 * 1024)
    """Most bytes of objects one source address may store."""
    filesystem_quota_bytes: int = Field(default=1024 * 1024, ge=0, le=256 * 1024 * 1024)
    """Most bytes one source may write to the node and its containers together."""
    max_new_files: int = Field(default=1000, ge=0, le=100_000)
    """Most files one source may create on the node and in its containers together."""

    max_tracked_sources: int = Field(default=32, ge=1, le=10_000)
    """Source addresses whose changes and credentials are remembered."""

    @model_validator(mode="after")
    def _check_objects(self) -> Self:
        for names in (self.pods, self.secrets, self.config_maps):
            for name in names:
                if not _OBJECT_NAME.match(name):
                    raise ValueError(f"invalid name {name!r}, expected namespace/name")
        return self
