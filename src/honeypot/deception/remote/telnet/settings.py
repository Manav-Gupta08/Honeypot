"""Settings accepted by the Telnet honeypot."""

from pydantic import Field

from honeypot.deception.remote.common import LoginSettings, SystemSettings


class TelnetSettings(SystemSettings, LoginSettings):
    banner: str | None = Field(default=None, max_length=4096)
    """Text shown before the login prompt. Defaults to the profile's ``/etc/issue.net``."""
