"""Settings accepted by the SSH honeypot."""

from typing import Literal

from pydantic import Field

from honeypot.config.models import ResolvedPath
from honeypot.deception.remote.common import LoginSettings, SystemSettings

HostKeyType = Literal["rsa", "ecdsa", "ed25519"]


class SSHSettings(SystemSettings, LoginSettings):
    server_version: str = Field(
        default="OpenSSH_8.2p1 Ubuntu-4ubuntu0.11", pattern=r"^[!-,.-~]{1,64}( [ -~]{1,180})?$"
    )
    """Text sent after ``SSH-2.0-``: a software version without spaces or ``-``,
    optionally followed by a space and a comment."""
    host_key_types: tuple[HostKeyType, ...] = Field(
        default=("rsa", "ecdsa", "ed25519"), min_length=1
    )
    host_key_directory: ResolvedPath | None = None
    """Where host keys are kept between restarts. Without it, keys are generated at
    every start, which clients notice as a changed host key."""
    banner: str | None = Field(default=None, max_length=4096)
    """Text sent to clients before authentication."""
    login_timeout_seconds: float = Field(default=120.0, gt=0, le=600)
    max_upload_bytes: int = Field(default=8 * 1024 * 1024, ge=0, le=256 * 1024 * 1024)
    """Most bytes of one uploaded file that are hashed and kept."""
