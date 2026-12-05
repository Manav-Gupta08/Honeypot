"""Settings accepted by the MySQL honeypot."""

from typing import Literal

from pydantic import Field, field_validator

from honeypot.deception.auth import CredentialRule
from honeypot.deception.database.common import DatabaseSettings, TLSSettings
from honeypot.deception.database.sql.seed import (
    Databases,
    check_databases,
    default_mysql_databases,
)

SYSTEM_DATABASES = frozenset({"information_schema", "mysql", "performance_schema", "sys"})

DEFAULT_CREDENTIALS: tuple[CredentialRule, ...] = (
    CredentialRule(username="root", password="", allow=False),
    CredentialRule(username="root", allow=True),
)


class MySQLSettings(DatabaseSettings, TLSSettings):
    credentials: tuple[CredentialRule, ...] = Field(default=DEFAULT_CREDENTIALS, max_length=256)
    """Which logins succeed. By default ``root`` gets in with any password but an empty one."""
    version: str = Field(default="5.7.44", pattern=r"^5\.7\.[0-9]{1,2}(-[A-Za-z0-9.+~-]{1,48})?$")
    """Version in the greeting and in ``VERSION()``, optionally with a suffix such as ``-log``."""
    version_comment: str = Field(default="MySQL Community Server (GPL)", max_length=128)
    hostname: str = Field(default="db01", min_length=1, max_length=64)
    """Host name reported by ``@@hostname``."""
    uptime_days: float = Field(default=29.0, ge=0, le=3650)
    """How long the server appears to have been running when the honeypot starts."""
    auth_plugin: Literal["mysql_native_password", "mysql_clear_password"] = "mysql_native_password"
    """How clients log in.

    ``mysql_native_password`` never sends the password: it is recorded when it is one
    of the candidates checked. ``mysql_clear_password`` asks clients to send it as it
    is, which records every password but is refused by clients that have not enabled it.
    """
    databases: Databases = Field(default_factory=default_mysql_databases)
    """Decoy tables by database. Each source address starts with these."""
    max_packet_bytes: int = Field(default=1_048_576, ge=4096, le=16 * 1024 * 1024 - 1)
    """Largest packet accepted. A larger one closes the connection."""

    @field_validator("databases")
    @classmethod
    def _check_databases(cls, value: Databases) -> Databases:
        check_databases(value, mysql=True, reserved=SYSTEM_DATABASES)
        return value
