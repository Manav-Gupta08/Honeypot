"""Settings accepted by the SMTP honeypot."""

import re

from pydantic import Field, field_validator

from honeypot.deception.auth import CredentialRule
from honeypot.deception.database.common import TLSSettings
from honeypot.deception.remote.common import LoginSettings

_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_HOST = rf"^{_LABEL}(?:\.{_LABEL}){{0,8}}$"
_MAILBOX = r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$"


class SMTPSettings(LoginSettings, TLSSettings):
    credentials: tuple[CredentialRule, ...] = Field(default=(), max_length=256)
    """Which ``AUTH`` logins succeed. Without any allow rule, credentials are only recorded."""
    hostname: str = Field(default="mail.example.com", pattern=_HOST, max_length=253)
    """Name in the greeting and in the reply to ``EHLO``."""
    banner: str = Field(default="ESMTP Postfix (Ubuntu)", min_length=1, max_length=200)
    """Text after the hostname in the ``220`` greeting."""
    local_domains: tuple[str, ...] = Field(default=("example.com",), max_length=64)
    """Domains the server accepts mail for. The hostname's own domain is always local."""
    mailboxes: tuple[str, ...] = Field(
        default=("admin", "administrator", "info", "root", "support", "webmaster"),
        max_length=1000,
    )
    """Local parts that exist, besides ``postmaster``. Others are refused as unknown users."""
    open_relay: bool = False
    """Accept mail for other domains from clients that did not log in. Messages are never
    delivered either way."""
    max_message_bytes: int = Field(default=1_048_576, ge=1024, le=64 * 1024 * 1024)
    """Largest message kept. Larger ones are refused with ``552``; the part received is
    hashed and recorded with ``truncated: true``."""
    max_recipients: int = Field(default=100, ge=1, le=1000)
    """Recipients accepted for one message."""
    max_messages_per_connection: int = Field(default=20, ge=1, le=1000)
    max_errors: int = Field(default=10, ge=1, le=100)
    """Commands refused on one connection before it is closed."""

    @field_validator("local_domains")
    @classmethod
    def _check_domains(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        pattern = re.compile(_HOST)
        for domain in value:
            if not pattern.match(domain):
                raise ValueError(f"{domain!r} is not a valid domain name")
        return tuple(domain.lower() for domain in value)

    @field_validator("mailboxes")
    @classmethod
    def _check_mailboxes(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        pattern = re.compile(_MAILBOX)
        for name in value:
            if not pattern.match(name):
                raise ValueError(f"{name!r} is not a valid mailbox name")
        return tuple(name.lower() for name in value)

    @property
    def domains(self) -> frozenset[str]:
        _, _, own = self.hostname.partition(".")
        names = set(self.local_domains)
        if own:
            names.add(own.lower())
        return frozenset(names)
