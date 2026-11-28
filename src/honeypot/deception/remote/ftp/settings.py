"""Settings accepted by the FTP honeypot."""

from typing import Self

from pydantic import Field, IPvAnyAddress, model_validator

from honeypot.deception.auth import CredentialRule
from honeypot.deception.remote.common import LoginSettings, SystemSettings

ANONYMOUS_CREDENTIALS: tuple[CredentialRule, ...] = (
    CredentialRule(username="anonymous"),
    CredentialRule(username="ftp"),
)


class FTPSettings(SystemSettings, LoginSettings):
    credentials: tuple[CredentialRule, ...] = Field(default=ANONYMOUS_CREDENTIALS, max_length=256)
    banner: str = Field(default="(vsFTPd 3.0.3)", min_length=1, max_length=200)
    """Text of the ``220`` greeting."""
    anonymous_root: str = Field(default="/srv/ftp", pattern=r"^/[A-Za-z0-9._/-]{0,255}$")
    """Directory anonymous users see as ``/``."""
    passive_ports: tuple[int, int] = (30000, 30009)
    """Inclusive range of ports for passive data connections."""
    passive_address: IPvAnyAddress | None = None
    """Address announced in ``PASV`` replies. Defaults to the address the client
    connected to, which is wrong behind NAT."""
    data_timeout_seconds: float = Field(default=30.0, gt=0, le=600)
    max_upload_bytes: int = Field(default=8 * 1024 * 1024, ge=0, le=256 * 1024 * 1024)
    """Uploads larger than this are aborted; the part received is hashed and recorded."""

    @model_validator(mode="after")
    def _check_ports(self) -> Self:
        low, high = self.passive_ports
        if not 1024 <= low <= high <= 65535:
            raise ValueError("passive_ports must be an ascending range within 1024-65535")
        if high - low > 1000:
            raise ValueError("passive_ports may span at most 1001 ports")
        return self
