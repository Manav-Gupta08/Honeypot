"""Decoy mailboxes shared by the POP3 and IMAP honeypots.

A login that the credential rules accept opens a mailbox holding the configured
decoy messages. Each connection works on its own copy: deleting or flagging a message
changes only that copy, and nothing is ever written anywhere. The messages are built
when a connection logs in, so their dates are relative to that moment.
"""

import hashlib
import re
import ssl
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from pathlib import Path

from pydantic import Field

from honeypot.config.models import StrictModel
from honeypot.deception.auth import CredentialRule
from honeypot.deception.database.common import TLSSettings
from honeypot.deception.database.keys import CertificateSpec, server_tls_context
from honeypot.deception.remote.common import LoginSettings
from honeypot.network.stream import StreamBuffer, TLSStream
from honeypot.network.tcp import TCPConnection
from honeypot.sessions.manager import Session
from honeypot.telemetry.events import EventType

_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
HOST_PATTERN = rf"^{_LABEL}(?:\.{_LABEL}){{0,8}}$"
HEADER_TEXT = r"^[\x20-\x7e]{1,200}$"
"""Printable ASCII only, so a header value cannot hold a line break."""
MAX_LINE = 2048
MAX_BODY_CHARACTERS = 65_536


class DecoyMessage(StrictModel):
    sender: str = Field(pattern=HEADER_TEXT)
    """The ``From`` header, for example ``Name <name@example.com>``."""
    subject: str = Field(pattern=HEADER_TEXT)
    body: str = Field(max_length=MAX_BODY_CHARACTERS)
    age_days: float = Field(default=1.0, ge=0, le=3650)
    """How long before the login the message appears to have arrived."""


DEFAULT_MESSAGES: tuple[DecoyMessage, ...] = (
    DecoyMessage(
        sender="IT Support <it-support@example.com>",
        subject="Your mailbox has been migrated",
        body=(
            "Hello,\n\nYour mailbox was moved to the new mail server over the weekend.\n"
            "Nothing changes for you. If anything looks missing, open a ticket.\n\n"
            "IT Support\n"
        ),
        age_days=6,
    ),
    DecoyMessage(
        sender="Accounts <accounts@example.com>",
        subject="Invoice 4471 is overdue",
        body=(
            "Hi,\n\nInvoice 4471 was due last week and is still open. Please send the\n"
            "payment confirmation or let us know if there is a problem.\n\nAccounts\n"
        ),
        age_days=3,
    ),
    DecoyMessage(
        sender="Operations <ops@example.com>",
        subject="Maintenance window on Friday",
        body=(
            "Team,\n\nThe database servers will be restarted on Friday evening. Expect\n"
            "short interruptions. The runbook is on the wiki.\n\nOperations\n"
        ),
        age_days=1,
    ),
)


class MailboxSettings(LoginSettings, TLSSettings):
    """Settings of the honeypots that serve mail to a client."""

    credentials: tuple[CredentialRule, ...] = Field(default=(), max_length=256)
    """Which logins succeed. Without any allow rule, credentials are only recorded."""
    hostname: str = Field(default="mail.example.com", pattern=HOST_PATTERN, max_length=253)
    """Name used for the generated TLS certificate and in message identifiers."""
    domain: str = Field(default="example.com", pattern=HOST_PATTERN, max_length=253)
    """Domain of the address of the user a message is addressed to."""
    messages: tuple[DecoyMessage, ...] = Field(default=DEFAULT_MESSAGES, max_length=100)
    """The messages in every mailbox."""
    max_errors: int = Field(default=10, ge=1, le=100)
    """Refused commands before the connection is closed."""


@dataclass
class MailMessage:
    number: int
    """Position when the mailbox was opened, from 1. Also the IMAP UID."""
    raw: bytes
    received: datetime
    sha256: str
    flags: set[str] = field(default_factory=set)

    @property
    def size(self) -> int:
        return len(self.raw)

    @property
    def header(self) -> bytes:
        return self.raw.partition(b"\r\n\r\n")[0] + b"\r\n\r\n"

    @property
    def text(self) -> bytes:
        return self.raw.partition(b"\r\n\r\n")[2]


def build_mailbox(settings: MailboxSettings, username: str, now: datetime) -> list[MailMessage]:
    """Create the messages of ``username``'s mailbox, oldest first."""
    local_part = re.sub(r"[^A-Za-z0-9._+-]", "", username)[:64] or "user"
    recipient = f"{local_part}@{settings.domain}"
    ordered = sorted(settings.messages, key=lambda item: -item.age_days)
    messages: list[MailMessage] = []
    for number, spec in enumerate(ordered, start=1):
        received = now.astimezone(UTC) - timedelta(days=spec.age_days)
        body = spec.body.replace("\r\n", "\n").replace("\r", "\n").replace("\n", "\r\n")
        header = (
            f"Return-Path: <{spec.sender}>\r\n"
            f"Received: from {settings.hostname} by {settings.hostname}; "
            f"{format_datetime(received)}\r\n"
            f"From: {spec.sender}\r\nTo: {recipient}\r\nSubject: {spec.subject}\r\n"
            f"Date: {format_datetime(received)}\r\n"
            f"Message-ID: <decoy-{number}@{settings.hostname}>\r\n"
            "MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n"
            "Content-Transfer-Encoding: 8bit\r\n\r\n"
        )
        raw = header.encode("ascii") + body.encode("utf-8")
        messages.append(MailMessage(number, raw, received, hashlib.sha256(raw).hexdigest()))
    return messages


def make_tls_context(
    settings: MailboxSettings, prefix: str, directory: Path | None
) -> ssl.SSLContext | None:
    if not settings.tls:
        return None
    spec = CertificateSpec(file_prefix=prefix, common_name=settings.hostname)
    return server_tls_context(spec, directory)


def begin_tls(
    buffer: StreamBuffer, connection: TCPConnection, context: ssl.SSLContext
) -> tuple[TLSStream, bytes]:
    """Read from a new TLS stream from now on; the caller then runs its handshake.

    Returns the stream and the bytes the client sent before the handshake. Those must
    not be read as if they came through TLS (CVE-2011-0411), so they are not fed to the
    stream.
    """
    tls = TLSStream(connection, context)
    return tls, buffer.switch(tls)


def record_message_read(session: Session, message: MailMessage) -> None:
    """Emit ``file.downloaded`` for a message a client reads."""
    if session.closed:
        return
    session.emit(
        EventType.FILE_DOWNLOADED,
        {
            "filename": f"message-{message.number}.eml",
            "size": message.size,
            "sha256": message.sha256,
            "content_type": "message/rfc822",
        },
    )
