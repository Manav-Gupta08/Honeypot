"""Settings accepted by the VNC honeypot."""

from typing import Literal

from pydantic import Field

from honeypot.config.models import StrictModel
from honeypot.deception.auth import CredentialRule


class VNCSettings(StrictModel):
    version: Literal["3.3", "3.7", "3.8"] = "3.8"
    """RFB protocol version the server announces. Clients may answer with an older one."""
    authentication: Literal["vnc", "none"] = "vnc"
    """``vnc`` asks for a password; ``none`` lets every client in, as an open server."""
    credentials: tuple[CredentialRule, ...] = Field(default=(), max_length=256)
    """Which passwords are accepted. VNC has no usernames, so the username of a rule
    is ignored. Without an allow rule, passwords are only recorded."""
    failure_delay_seconds: float = Field(default=1.0, ge=0, le=10)
    """Pause before a refused password is answered."""
    desktop_name: str = Field(default="ubuntu:1", pattern=r"^[\x20-\x7e]{1,255}$")
    width: int = Field(default=1024, ge=64, le=4096)
    height: int = Field(default=768, ge=64, le=4096)
    background: str = Field(default="#2c001e", pattern=r"^#[0-9a-fA-F]{6}$")
    """Colour of the desktop clients see after logging in."""

    @property
    def background_rgb(self) -> tuple[int, int, int]:
        value = int(self.background[1:], 16)
        return value >> 16, (value >> 8) & 0xFF, value & 0xFF
