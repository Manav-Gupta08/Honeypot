"""Settings accepted by the PostgreSQL honeypot."""

from ipaddress import IPv4Address
from typing import Literal

from pydantic import Field, field_validator

from honeypot.deception.auth import CredentialRule
from honeypot.deception.database.common import DatabaseSettings, TLSSettings
from honeypot.deception.database.sql.seed import (
    Databases,
    check_databases,
    default_postgresql_databases,
)

TEMPLATE_DATABASES = frozenset({"template0", "template1"})

DEFAULT_CREDENTIALS: tuple[CredentialRule, ...] = (
    CredentialRule(username="postgres", password="", allow=False),
    CredentialRule(username="postgres", allow=True),
)


class PostgreSQLSettings(DatabaseSettings, TLSSettings):
    credentials: tuple[CredentialRule, ...] = Field(default=DEFAULT_CREDENTIALS, max_length=256)
    """Which logins succeed. By default ``postgres`` gets in with any password but an empty one."""
    server_version: str = Field(
        default="13.13 (Debian 13.13-1.pgdg110+1)",
        pattern=r"^(1[0-6])\.[0-9]{1,2}( [ -~]{1,64})?$",
    )
    """Version reported at login and by ``SHOW server_version``, with its packaging suffix."""
    compiler: str = Field(default="gcc (Debian 10.2.1-6) 10.2.1", min_length=1, max_length=128)
    """Compiler named by ``version()``."""
    server_address: IPv4Address = IPv4Address("172.17.0.2")
    """Address reported by ``inet_server_addr()``."""
    hostname: str = Field(default="db01", min_length=1, max_length=64)
    """Host name in ``/etc/hostname``, for clients that read it with ``pg_read_file``."""
    uptime_days: float = Field(default=33.0, ge=0, le=3650)
    """How long the server appears to have been running when the honeypot starts."""
    auth_method: Literal["password", "md5", "scram-sha-256"] = "password"
    """How clients log in.

    ``password`` has clients send the password in clear text, so every one is recorded.
    ``md5`` and ``scram-sha-256`` never send it: it is recorded when it is one of the
    candidates checked. With ``scram-sha-256`` a login also only succeeds then, because
    the server must prove that it knows the password.
    """
    databases: Databases = Field(default_factory=default_postgresql_databases)
    """Decoy tables of the ``public`` schema by database. Each source address starts with these.

    The ``postgres`` database is always there, empty unless it is configured here.
    """
    max_message_bytes: int = Field(default=1_048_576, ge=4096, le=64 * 1024 * 1024)
    """Largest message accepted. A larger one closes the connection."""

    @field_validator("databases")
    @classmethod
    def _check_databases(cls, value: Databases) -> Databases:
        check_databases(value, mysql=False, reserved=TEMPLATE_DATABASES)
        return value
