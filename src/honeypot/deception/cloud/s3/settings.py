"""Settings accepted by the S3 honeypot."""

import re
from typing import Self

from pydantic import Field, field_validator, model_validator

from honeypot.config.models import StrictModel
from honeypot.deception.cloud.common import EXAMPLE_ACCOUNT, HTTPServerSettings

BUCKET_NAME = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
MAX_KEY_LENGTH = 1024


class AccessKeySettings(StrictModel):
    access_key_id: str = Field(pattern=r"^[A-Z0-9]{16,32}$")
    secret_access_key: str = Field(min_length=16, max_length=128)


class BucketSettings(StrictModel):
    public: bool = False
    """Whether anyone may list and read the bucket without a key."""
    objects: dict[str, str] = Field(default_factory=dict, max_length=500)
    """Text of each object by its key. It may contain the placeholders
    ``{{ password }}``, ``{{ access_key_id }}`` and ``{{ secret_access_key }}``."""

    @field_validator("objects")
    @classmethod
    def _check_keys(cls, value: dict[str, str]) -> dict[str, str]:
        for key in value:
            if not 0 < len(key.encode()) <= MAX_KEY_LENGTH:
                raise ValueError("object keys must be 1 to 1024 bytes long")
        return value


DEFAULT_BUCKETS: dict[str, BucketSettings] = {
    "webapp-assets": BucketSettings(
        public=True,
        objects={
            "robots.txt": "User-agent: *\nDisallow: /\n",
            "css/site.css": "body { font-family: sans-serif; margin: 0 auto; max-width: 60em; }\n",
            "js/config.js": 'window.config = { api: "https://api.example.com", debug: false };\n',
        },
    ),
    "webapp-backups": BucketSettings(
        public=True,
        objects={
            "config/webapp.env": (
                "APP_ENV=production\n"
                "DB_HOST=db01.internal\n"
                "DB_USER=webapp\n"
                "DB_PASSWORD={{ password }}\n"
                "AWS_ACCESS_KEY_ID={{ access_key_id }}\n"
                "AWS_SECRET_ACCESS_KEY={{ secret_access_key }}\n"
            ),
            "database/customers.csv": (
                "id,name,email,plan\n"
                "1,Laura Bennett,laura.bennett@example.com,business\n"
                "2,Omar Haddad,omar.haddad@example.com,free\n"
                "3,Mei Tanaka,mei.tanaka@example.com,business\n"
            ),
        },
    ),
    "finance-reports": BucketSettings(
        objects={
            "quarterly/summary.csv": (
                "department,budget,spent\nengineering,420000,398120\nsales,260000,251430\n"
            ),
            "payroll/README.txt": "Payroll exports are encrypted. Ask finance for the key.\n",
        },
    ),
}


class S3Settings(HTTPServerSettings):
    region: str = Field(default="us-east-1", pattern=r"^[a-z0-9-]{3,32}$")
    account_id: str = Field(default=EXAMPLE_ACCOUNT, pattern=r"^[0-9]{12}$")
    buckets: dict[str, BucketSettings] = Field(
        default_factory=lambda: dict(DEFAULT_BUCKETS), max_length=100
    )
    """Decoy buckets by name. Each source address starts with these."""
    credentials: tuple[AccessKeySettings, ...] = Field(default=(), max_length=256)
    """Access keys that work, besides the ones other decoys hand out."""
    accept_issued_keys: bool = True
    """Whether access keys handed out by the honeypots of this platform work."""
    storage_quota_bytes: int = Field(default=2 * 1024 * 1024, ge=0, le=64 * 1024 * 1024)
    """Most bytes one source address may store."""

    max_tracked_sources: int = Field(default=32, ge=1, le=10_000)
    """Source addresses whose changes and credentials are remembered."""

    @model_validator(mode="after")
    def _check_buckets(self) -> Self:
        for name in self.buckets:
            if not BUCKET_NAME.match(name):
                raise ValueError(f"invalid bucket name {name!r}")
        size = sum(
            len(key) + len(text)
            for bucket in self.buckets.values()
            for key, text in bucket.objects.items()
        )
        if size > 1024 * 1024:
            raise ValueError("buckets may hold at most 1 MiB in total")
        return self
