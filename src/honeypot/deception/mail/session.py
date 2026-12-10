"""Behaviour shared by the POP3 and IMAP connection handlers."""

import asyncio
import base64
import binascii
import ssl

from honeypot.common.text import decode_bytes
from honeypot.deception.auth import is_allowed, record_login
from honeypot.deception.mail.mailbox import MAX_LINE, MailboxSettings
from honeypot.network.stream import (
    ByteStream,
    IncompleteMessageError,
    MessageTooLargeError,
    StreamBuffer,
)
from honeypot.network.tcp import TCPConnection
from honeypot.sessions.manager import Session
from honeypot.telemetry.events import EventType

EVIDENCE_LIMIT = 512
MAX_COMMAND_RECORD = 4096


class Closed(Exception):
    """The client quit or the connection must end."""


def text(data: bytes) -> str:
    return decode_bytes(data)


def decode_base64(value: str) -> bytes | None:
    if value == "=":
        return b""
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return None


class MailSession:
    """State and helpers of one POP3 or IMAP connection."""

    def __init__(
        self,
        settings: MailboxSettings,
        tls_context: ssl.SSLContext | None,
        connection: TCPConnection,
        session: Session,
    ) -> None:
        self.settings = settings
        self.tls_context = tls_context
        self.connection = connection
        self.session = session
        self.buffer = StreamBuffer(connection)
        self.stream: ByteStream = connection
        self.tls_active = connection.tls
        self.username: str | None = None
        self.errors = 0
        self.auth_failures = 0

    async def send(self, data: bytes) -> None:
        await self.stream.write(data)

    def emit(self, event_type: EventType, data: dict[str, object]) -> None:
        if not self.session.closed:
            self.session.emit(event_type, data)

    def record_command(self, command: str) -> None:
        self.emit(EventType.COMMAND_EXECUTED, {"command": command[:MAX_COMMAND_RECORD]})

    def violation(self, reason: str, detail: str | None = None) -> None:
        self.emit(EventType.PROTOCOL_VIOLATION, {"reason": reason, "detail": detail})

    def finding(self, rule_id: str, description: str, evidence: str) -> None:
        self.emit(
            EventType.EXPLOIT_ATTEMPT,
            {
                "category": "protocol_abuse",
                "rule_id": rule_id,
                "description": description,
                "confidence": "high",
                "location": "command",
                "evidence": evidence[:EVIDENCE_LIMIT],
                "related_event_id": None,
            },
        )

    async def read_line(self, limit: int = MAX_LINE) -> bytes | None:
        """The next line without its line ending; ``None`` at the end of the stream.

        Raises :class:`MessageTooLargeError` for a longer line.
        """
        try:
            line = await self.buffer.read_line(limit)
        except IncompleteMessageError:
            return None
        return None if line is None else line.rstrip(b"\r")

    def check_login(self, method: str, username: str, password: str) -> bool:
        """Record a login and return whether the credential rules accept it."""
        allowed = is_allowed(self.settings.credentials, username, password)
        if not self.session.closed:
            record_login(
                self.session,
                method=method,
                username=username,
                password=password,
                allowed=allowed,
            )
        if allowed:
            self.username = username
        return allowed

    async def failed_login_delay(self) -> bool:
        """Count a failed login and wait; return whether the client may try again."""
        self.auth_failures += 1
        if self.settings.failure_delay_seconds:
            await asyncio.sleep(self.settings.failure_delay_seconds)
        return self.auth_failures < self.settings.max_auth_attempts


__all__ = [
    "Closed",
    "MailSession",
    "MessageTooLargeError",
    "decode_base64",
    "text",
]
