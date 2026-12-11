"""What SMB and RDP share about the imitated Windows host: its names and clock."""

from datetime import UTC, datetime

from pydantic import Field, field_validator

from honeypot.config.models import StrictModel
from honeypot.deception import ntlm

NETBIOS_NAME = r"^[A-Za-z0-9][A-Za-z0-9-]{0,14}$"
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
DNS_NAME = rf"^{_LABEL}(?:\.{_LABEL}){{0,8}}$"
OS_VERSION = r"^\d{1,3}\.\d{1,3}\.\d{1,5}$"
_EPOCH_DIFFERENCE = 11_644_473_600


def filetime(moment: datetime) -> int:
    """A Windows FILETIME: 100-nanosecond intervals since 1601."""
    return int((moment.timestamp() + _EPOCH_DIFFERENCE) * 10_000_000)


def now_filetime() -> int:
    return filetime(datetime.now(UTC))


class WindowsHostSettings(StrictModel):
    """The computer and domain a Windows honeypot claims to be."""

    netbios_name: str = Field(default="FILESRV01", pattern=NETBIOS_NAME)
    netbios_domain: str = Field(default="CORP", pattern=NETBIOS_NAME)
    dns_domain: str = Field(default="corp.example.com", pattern=DNS_NAME, max_length=253)
    os_version: str = Field(default="6.1.7601", pattern=OS_VERSION)
    """Windows version in NTLM messages: major, minor and build."""

    @field_validator("os_version")
    @classmethod
    def _version_in_range(cls, value: str) -> str:
        major, minor, build = (int(part) for part in value.split("."))
        if major > 255 or minor > 255 or build > 65535:
            raise ValueError("major and minor must be at most 255, and build at most 65535")
        return value

    @property
    def version_numbers(self) -> tuple[int, int, int]:
        major, minor, build = (int(part) for part in self.os_version.split("."))
        return major, minor, build

    @property
    def dns_computer(self) -> str:
        """The computer's DNS name, as Windows writes it: in lower case."""
        return f"{self.netbios_name.lower()}.{self.dns_domain.lower()}"

    def identity(self) -> ntlm.Identity:
        """The names and version an NTLM challenge announces."""
        return ntlm.Identity(
            netbios_domain=self.netbios_domain.upper(),
            netbios_computer=self.netbios_name.upper(),
            dns_domain=self.dns_domain.lower(),
            dns_computer=self.dns_computer,
            version=ntlm.OSVersion(*self.version_numbers),
        )
