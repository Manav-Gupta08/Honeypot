"""Settings accepted by the cloud metadata honeypot."""

from enum import StrEnum
from ipaddress import IPv4Address

from pydantic import Field

from honeypot.deception.cloud.common import EXAMPLE_ACCOUNT, HTTPServerSettings

_NAME = r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}$"


class Provider(StrEnum):
    AWS = "aws"
    GCP = "gcp"
    AZURE = "azure"


class MetadataSettings(HTTPServerSettings):
    provider: Provider = Provider.AWS
    """Whose metadata service to imitate."""
    account_id: str = Field(default=EXAMPLE_ACCOUNT, pattern=r"^[0-9]{12}$")
    """AWS account number, also used as the Google Cloud project number."""
    project_id: str = Field(default="web-platform-prod", pattern=r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
    """Google Cloud project, also used as the Azure resource group."""
    region: str | None = Field(default=None, pattern=r"^[a-z0-9-]{3,32}$")
    """Defaults to a common region of the provider."""
    instance_name: str = Field(default="web01", pattern=r"^[a-z][a-z0-9-]{0,62}$")
    instance_type: str | None = Field(default=None, pattern=r"^[A-Za-z0-9._-]{1,64}$")
    """Defaults to a common type of the provider."""
    private_address: IPv4Address = IPv4Address("10.0.2.15")
    public_address: IPv4Address = IPv4Address("203.0.113.24")
    role: str = Field(default="web-app-role", pattern=_NAME)
    """The role, service account or identity whose credentials are handed out."""
    credential_lifetime_seconds: int = Field(default=21_600, ge=900, le=86_400)
    require_token: bool = False
    """Refuse AWS requests without a session token, as IMDSv2 only instances do."""
    user_data: str | None = Field(default=None, max_length=16_384)
    """Startup script of the instance. By default one that holds a made-up password."""
    uptime_days: float = Field(default=37.0, ge=0, le=3650)
    """How long the instance appears to have been running when the honeypot starts."""
