"""Settings accepted by the SMB honeypot."""

import re
from typing import Self

from pydantic import Field, field_validator, model_validator

from honeypot.config.models import StrictModel
from honeypot.deception.auth import CredentialRule
from honeypot.deception.remote.common import LoginSettings

NETBIOS_NAME = r"^[A-Za-z0-9][A-Za-z0-9-]{0,14}$"
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
DNS_NAME = rf"^{_LABEL}(?:\.{_LABEL}){{0,8}}$"
SHARE_NAME = r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,78}\$?$"
_PATH_PART = re.compile(r"^[^\\/:*?\"<>|\x00-\x1f]{1,255}$")
MAX_FILE_CHARACTERS = 65_536


def check_path(path: str) -> str:
    """Normalise a path inside a share to backslashes, refusing ``..`` and bad names."""
    parts = [part for part in re.split(r"[\\/]", path) if part]
    if not parts or len(parts) > 32:
        raise ValueError(f"{path!r} is not a valid path")
    for part in parts:
        if part in (".", "..") or not _PATH_PART.match(part) or part.endswith((" ", ".")):
            raise ValueError(f"{path!r} is not a valid path")
    return "\\".join(parts)


class ShareSettings(StrictModel):
    name: str = Field(pattern=SHARE_NAME)
    """Share name. Windows clients leave names ending in ``$`` out of the share lists
    they show."""
    remark: str = Field(default="", max_length=256, pattern=r"^[^\x00-\x1f]*$")
    writable: bool = False
    """Whether logged-in clients may create, change and delete files. Changes last for
    the connection only."""
    directories: tuple[str, ...] = Field(default=(), max_length=1000)
    files: dict[str, str] = Field(default_factory=dict, max_length=1000)
    """Paths inside the share and their text content."""

    @field_validator("directories")
    @classmethod
    def _check_directories(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(check_path(path) for path in value)

    @field_validator("files")
    @classmethod
    def _check_files(cls, value: dict[str, str]) -> dict[str, str]:
        checked: dict[str, str] = {}
        for path, content in value.items():
            if len(content) > MAX_FILE_CHARACTERS:
                raise ValueError(f"{path!r} is longer than {MAX_FILE_CHARACTERS} characters")
            checked[check_path(path)] = content
        return checked

    @model_validator(mode="after")
    def _check_name(self) -> Self:
        if self.name.upper() == "IPC$":
            raise ValueError("IPC$ is always present and cannot be configured")
        return self


DEFAULT_SHARES: tuple[ShareSettings, ...] = (
    ShareSettings(
        name="ADMIN$", remark="Remote Admin", writable=True, directories=("System32", "Temp")
    ),
    ShareSettings(
        name="C$",
        remark="Default share",
        writable=True,
        directories=("Program Files", "Users", "Windows", "Windows\\Temp"),
    ),
    ShareSettings(
        name="Public",
        remark="",
        writable=True,
        files={"readme.txt": "Scans from the copier are saved in the Scans folder.\r\n"},
        directories=("Scans",),
    ),
    ShareSettings(
        name="Finance",
        remark="Finance department",
        files={
            "Budget\\budget-draft.csv": "Department,Quarter,Amount\r\nIT,Q1,41000\r\n"
            "IT,Q2,38500\r\nSales,Q1,62000\r\n",
            "Invoices\\README.txt": "Scanned invoices are archived by month.\r\n",
        },
    ),
)


class SMBSettings(LoginSettings):
    credentials: tuple[CredentialRule, ...] = Field(default=(), max_length=256)
    """Which logins succeed. Without any allow rule, credentials are only recorded."""
    failure_delay_seconds: float = Field(default=0.0, ge=0, le=10)
    """Pause before a refused login is answered."""
    max_auth_attempts: int = Field(default=10, ge=1, le=100)
    """Failed logins allowed on one connection before it is closed."""
    allow_anonymous: bool = True
    """Accept anonymous (null session) logins. They may only connect to ``IPC$``."""
    netbios_name: str = Field(default="FILESRV01", pattern=NETBIOS_NAME)
    netbios_domain: str = Field(default="CORP", pattern=NETBIOS_NAME)
    dns_domain: str = Field(default="corp.example.com", pattern=DNS_NAME, max_length=253)
    os_version: str = Field(default="6.1.7601", pattern=r"^\d{1,3}\.\d{1,3}\.\d{1,5}$")
    """Windows version in NTLM messages: major, minor and build."""
    shares: tuple[ShareSettings, ...] = Field(default=DEFAULT_SHARES, max_length=64)
    max_upload_bytes: int = Field(default=16 * 1024 * 1024, ge=0, le=256 * 1024 * 1024)
    """Most bytes one connection may write to files. Further writes are refused."""
    max_files: int = Field(default=1000, ge=0, le=100_000)
    """Most files and directories one connection may create."""

    @field_validator("shares")
    @classmethod
    def _unique_shares(cls, value: tuple[ShareSettings, ...]) -> tuple[ShareSettings, ...]:
        names = [share.name.upper() for share in value]
        if len(names) != len(set(names)):
            raise ValueError("share names must be unique, ignoring case")
        return value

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
