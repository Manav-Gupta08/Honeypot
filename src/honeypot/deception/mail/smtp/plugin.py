"""The SMTP honeypot plugin.

The server looks like Postfix. It accepts messages and records them, and never
delivers, forwards or bounces one: it opens no outbound connection of any kind.
"""

import asyncio
import base64
import binascii
import hashlib
import os
import re
import ssl
from collections.abc import Awaitable, Callable, Iterable

from honeypot.common.errors import PluginError
from honeypot.common.text import decode_bytes
from honeypot.deception.auth import is_allowed, record_login
from honeypot.deception.database.keys import CertificateSpec, server_tls_context
from honeypot.deception.mail.message import Attachment, parse_message
from honeypot.deception.mail.smtp.settings import SMTPSettings
from honeypot.network.stream import (
    ByteStream,
    IncompleteMessageError,
    MessageTooLargeError,
    StreamBuffer,
    TLSStream,
)
from honeypot.network.tcp import TCPConnection
from honeypot.plugins.base import (
    InteractionLevel,
    PluginCategory,
    PluginContext,
    PluginMetadata,
    ProtocolSpec,
)
from honeypot.plugins.network import NetworkHoneypot
from honeypot.sessions.manager import Session
from honeypot.telemetry.events import EventType, Transport

MAX_COMMAND_LINE = 4096
MAX_DATA_LINE = 65_536
MAX_ADDRESS = 320
EVIDENCE_LIMIT = 512
_PATH = re.compile(
    r"^(FROM|TO):[ \t]*(<[^<>]{0,1024}>|[^\s<>]{1,1024})(?:[ \t]+(.{0,1024}))?$", re.I
)
_SIZE_PARAMETER = re.compile(r"^SIZE=(\d{1,12})$", re.I)
_KNOWN_PARAMETERS = frozenset({"BODY", "SMTPUTF8", "AUTH", "RET", "ENVID", "SIZE"})
_EXIM_RUN = re.compile(r"\$\{(?:run|sg|readfile|readsocket|perl)\b", re.I)
_INJECTION = re.compile(r"\$\{|\$\(|`|[|;][ \t]*[A-Za-z/]")
_HTTP_VERBS = frozenset({"GET", "POST", "PUT", "HEAD", "DELETE", "OPTIONS", "CONNECT"})
_HARVEST_THRESHOLD = 5
_HELP = "214 2.0.0 Commands: HELO EHLO MAIL RCPT DATA RSET NOOP QUIT VRFY STARTTLS AUTH"


class _Closed(Exception):
    """The client quit or the connection must end."""


def _text(data: bytes) -> str:
    return decode_bytes(data)


class SMTPSession:
    """One SMTP connection."""

    def __init__(
        self,
        settings: SMTPSettings,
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
        self.helo: str | None = None
        self.authenticated_as: str | None = None
        self.mail_from: str | None = None
        self.recipients: list[str] = []
        self.messages = 0
        self.errors = 0
        self.auth_failures = 0
        self.rejected_recipients = 0
        self.harvest_reported = False
        self._handlers: dict[str, Callable[[str], Awaitable[None]]] = {
            "HELO": self._helo,
            "EHLO": self._ehlo,
            "MAIL": self._mail,
            "RCPT": self._rcpt,
            "DATA": self._data,
            "RSET": self._rset,
            "NOOP": self._fixed("250 2.0.0 Ok"),
            "QUIT": self._quit,
            "VRFY": self._vrfy,
            "EXPN": self._expn,
            "HELP": self._fixed(_HELP),
            "STARTTLS": self._starttls,
            "AUTH": self._auth,
        }

    # Output

    async def reply(self, text: str) -> None:
        await self.stream.write(text.encode("utf-8", "replace") + b"\r\n")

    def _emit(
        self,
        event_type: EventType,
        data: dict[str, object],
        attachments: Iterable[Attachment] = (),
    ) -> str | None:
        if self.session.closed:
            return None
        event = self.session.emit(event_type, data)
        for item in attachments:
            self.session.collect(event, item.data, item.filename)
        return str(event.event_id)

    def _violation(self, reason: str, detail: str | None = None, raw: bytes = b"") -> None:
        data: dict[str, object] = {"reason": reason, "detail": detail}
        if raw:
            data["raw_preview"] = _text(raw[:256])
        self._emit(EventType.PROTOCOL_VIOLATION, data)

    def _finding(
        self,
        rule_id: str,
        category: str,
        description: str,
        evidence: str,
        *,
        confidence: str = "high",
        location: str = "command",
        related: str | None = None,
    ) -> None:
        self._emit(
            EventType.EXPLOIT_ATTEMPT,
            {
                "category": category,
                "rule_id": rule_id,
                "description": description,
                "confidence": confidence,
                "location": location,
                "evidence": evidence[:EVIDENCE_LIMIT],
                "related_event_id": related,
            },
        )

    def _enumeration(self, rule_id: str, description: str, resource: str, category: str) -> None:
        self._emit(
            EventType.SERVICE_ENUMERATED,
            {
                "category": category,
                "rule_id": rule_id,
                "description": description,
                "resource": resource[:EVIDENCE_LIMIT],
            },
        )

    async def _refuse(self, text: str) -> None:
        """Send an error reply, closing the connection after too many of them."""
        self.errors += 1
        if self.errors >= self.settings.max_errors:
            await self.reply(f"421 4.7.0 {self.settings.hostname} Error: too many errors")
            raise _Closed
        await self.reply(text)

    def _fixed(self, text: str) -> Callable[[str], Awaitable[None]]:
        async def handler(argument: str) -> None:
            await self.reply(text)

        return handler

    # Connection

    async def run(self) -> None:
        await self.reply(f"220 {self.settings.hostname} {self.settings.banner}")
        try:
            while True:
                line = await self._read_line()
                if line is None:
                    return
                await self._dispatch(line)
        except _Closed:
            return

    async def _read_line(self) -> bytes | None:
        try:
            line = await self.buffer.read_line(MAX_COMMAND_LINE)
        except MessageTooLargeError:
            self._violation("line_too_long")
            await self.reply("500 5.5.2 Error: line too long")
            raise _Closed from None
        except IncompleteMessageError:
            return None
        return None if line is None else line.rstrip(b"\r")

    async def _dispatch(self, raw: bytes) -> None:
        line = _text(raw).strip()
        verb, _, argument = line.partition(" ")
        verb = verb.upper()
        argument = argument.strip()
        if not verb:
            await self._refuse("500 5.5.2 Error: bad syntax")
            return
        if verb == "AUTH":
            # The mechanism is recorded; the credentials after it are not commands.
            mechanism = argument.partition(" ")[0].upper()
            command = f"AUTH {mechanism}".strip()
        else:
            command = line
        self._emit(EventType.COMMAND_EXECUTED, {"command": command[:MAX_COMMAND_LINE]})
        handler = self._handlers.get(verb)
        if handler is None:
            if verb in _HTTP_VERBS:
                self._violation("http_request_on_smtp", raw=raw)
            else:
                self._violation("unknown_command", verb[:64])
            await self._refuse("502 5.5.2 Error: command not recognized")
            return
        await handler(argument)

    # Greeting

    def _reset_transaction(self) -> None:
        self.mail_from = None
        self.recipients = []

    async def _helo(self, argument: str) -> None:
        if not argument:
            await self._refuse("501 Syntax: HELO hostname")
            return
        self.helo = argument[:255]
        self._reset_transaction()
        await self.reply(f"250 {self.settings.hostname}")

    async def _ehlo(self, argument: str) -> None:
        if not argument:
            await self._refuse("501 Syntax: EHLO hostname")
            return
        self.helo = argument[:255]
        self._reset_transaction()
        lines = [
            self.settings.hostname,
            "PIPELINING",
            f"SIZE {self.settings.max_message_bytes}",
            "VRFY",
        ]
        if self.tls_context is not None and not self.tls_active:
            lines.append("STARTTLS")
        lines += [
            "AUTH PLAIN LOGIN",
            "AUTH=PLAIN LOGIN",
            "ENHANCEDSTATUSCODES",
            "8BITMIME",
            "SMTPUTF8",
        ]
        for text in lines[:-1]:
            await self.reply(f"250-{text}")
        await self.reply(f"250 {lines[-1]}")

    async def _quit(self, argument: str) -> None:
        await self.reply("221 2.0.0 Bye")
        raise _Closed

    async def _rset(self, argument: str) -> None:
        self._reset_transaction()
        await self.reply("250 2.0.0 Ok")

    # Addresses

    def _parse_path(self, keyword: str, argument: str) -> tuple[str, list[str]] | None:
        match = _PATH.match(argument)
        if match is None or match.group(1).upper() != keyword:
            return None
        path = match.group(2)
        if path.startswith("<"):
            path = path[1:-1]
        if path.startswith("@") and ":" in path:
            path = path.partition(":")[2]  # A source route, which servers ignore.
        parameters = match.group(3).split() if match.group(3) else []
        return path, parameters

    def _check_injection(self, address: str, field: str) -> None:
        if _EXIM_RUN.search(address):
            self._finding(
                "smtp-exim-expansion",
                "command_injection",
                "String expansion in an address (Exim, CVE-2019-10149)",
                address,
                location=field,
            )
        elif _INJECTION.search(address):
            self._finding(
                "smtp-address-injection",
                "command_injection",
                "Shell or expansion syntax in an email address",
                address,
                location=field,
            )

    # Transaction

    async def _mail(self, argument: str) -> None:
        if self.helo is None:
            await self._refuse("503 5.5.1 Error: send HELO/EHLO first")
            return
        if self.mail_from is not None:
            await self._refuse("503 5.5.1 Error: nested MAIL command")
            return
        parsed = self._parse_path("FROM", argument)
        if parsed is None:
            await self._refuse("501 5.5.4 Syntax: MAIL FROM:<address> [SIZE=n]")
            return
        address, parameters = parsed
        self._check_injection(address, "sender")
        if len(address) > MAX_ADDRESS:
            await self._refuse("501 5.1.7 Bad sender address syntax")
            return
        for parameter in parameters:
            size = _SIZE_PARAMETER.match(parameter)
            if size is not None and int(size.group(1)) > self.settings.max_message_bytes:
                await self.reply("552 5.3.4 Error: message size exceeds fixed limit")
                return
            if parameter.partition("=")[0].upper() not in _KNOWN_PARAMETERS:
                await self._refuse("555 5.5.4 Unsupported option: " + parameter[:64])
                return
        self.mail_from = address
        self.recipients = []
        await self.reply("250 2.1.0 Ok")

    def _is_local(self, domain: str) -> bool:
        return domain.lower().rstrip(".") in self.settings.domains

    def _mailbox_exists(self, local_part: str) -> bool:
        name = local_part.lower()
        return name == "postmaster" or name in self.settings.mailboxes

    async def _rcpt(self, argument: str) -> None:
        if self.mail_from is None:
            await self._refuse("503 5.5.1 Error: need MAIL command")
            return
        parsed = self._parse_path("TO", argument)
        if parsed is None:
            await self._refuse("501 5.5.4 Syntax: RCPT TO:<address>")
            return
        address = parsed[0]
        self._check_injection(address, "recipient")
        if not address or len(address) > MAX_ADDRESS:
            await self._refuse("501 5.1.3 Bad recipient address syntax")
            return
        if len(self.recipients) >= self.settings.max_recipients:
            await self.reply("452 4.5.3 Error: too many recipients")
            return
        local_part, at, domain = address.rpartition("@")
        if not at:
            if address.lower() == "postmaster":
                self.recipients.append(address)
                await self.reply("250 2.1.5 Ok")
            else:
                await self._refuse(
                    f"504 5.5.2 <{address}>: Recipient address rejected: need fully-qualified "
                    "address"
                )
            return
        if self._is_local(domain):
            if self._mailbox_exists(local_part):
                self.recipients.append(address)
                await self.reply("250 2.1.5 Ok")
                return
            self.rejected_recipients += 1
            if self.rejected_recipients >= _HARVEST_THRESHOLD and not self.harvest_reported:
                self.harvest_reported = True
                self._enumeration(
                    "smtp-recipient-harvest",
                    "Many recipients tried to find which mailboxes exist",
                    address,
                    "user_enumeration",
                )
            await self._refuse(
                f"550 5.1.1 <{address}>: Recipient address rejected: User unknown in local "
                "recipient table"
            )
            return
        self._enumeration(
            "smtp-relay-test",
            "Mail addressed to another domain, as sent to find an open relay",
            address,
            "relay_probe",
        )
        if self.authenticated_as is None and not self.settings.open_relay:
            await self._refuse(f"554 5.7.1 <{address}>: Relay access denied")
            return
        self.recipients.append(address)
        await self.reply("250 2.1.5 Ok")

    async def _data(self, argument: str) -> None:
        if self.mail_from is None:
            await self._refuse("503 5.5.1 Error: need MAIL command")
            return
        if not self.recipients:
            await self._refuse("503 5.5.1 Error: need RCPT command")
            return
        if self.messages >= self.settings.max_messages_per_connection:
            await self.reply("452 4.4.5 Error: too many messages in this session")
            return
        await self.reply("354 End data with <CR><LF>.<CR><LF>")
        kept, total, smuggled = await self._read_message()
        self.messages += 1
        limit = self.settings.max_message_bytes
        truncated = total > limit
        sender, recipients = self.mail_from, self.recipients
        self._reset_transaction()
        digest = hashlib.sha256(kept).hexdigest()
        parsed = await asyncio.to_thread(parse_message, bytes(kept))
        event_id = self._emit(
            EventType.EMAIL_RECEIVED,
            {
                "helo": self.helo,
                "mail_from": sender,
                "recipients": recipients,
                "authenticated_as": self.authenticated_as,
                "subject": parsed.subject,
                "message_id": parsed.message_id,
                "size": total,
                "sha256": digest,
                "headers": parsed.headers,
                "body_preview": parsed.body_preview,
                "truncated": truncated,
                "attachments": [
                    {
                        "filename": item.filename,
                        "content_type": item.content_type,
                        "size": item.size,
                        "sha256": item.sha256,
                    }
                    for item in parsed.attachments
                ],
                "urls": parsed.urls,
            },
            parsed.attachments,
        )
        if smuggled:
            self._finding(
                "smtp-smuggling",
                "protocol_abuse",
                "End-of-data sequence with a bare line feed (SMTP smuggling, CVE-2023-51764)",
                "bare LF before the end-of-data line",
                confidence="medium",
                location="message",
                related=event_id,
            )
        if truncated:
            await self.reply("552 5.3.4 Error: message file too big")
        else:
            await self.reply(f"250 2.0.0 Ok: queued as {os.urandom(5).hex().upper()}")

    async def _read_message(self) -> tuple[bytearray, int, bool]:
        """Read message lines up to the end-of-data line.

        Like Postfix, a line ending in a bare line feed is accepted as a line, but the
        end of the data needs a carriage return and line feed, and so does the line
        before it. Bytes past the size limit are counted and dropped.
        """
        kept = bytearray()
        total = 0
        smuggled = False
        previous_bare = False
        limit = self.settings.max_message_bytes
        while True:
            try:
                line = await self.buffer.read_line(MAX_DATA_LINE)
            except MessageTooLargeError:
                self._violation("line_too_long")
                await self.reply("500 5.5.2 Error: line too long")
                raise _Closed from None
            except IncompleteMessageError:
                raise _Closed from None
            if line is None:
                raise _Closed
            bare = not line.endswith(b"\r")
            if line == b".\r" and not previous_bare:
                return kept, total, smuggled
            if line in (b".", b".\r"):
                smuggled = True
            previous_bare = bare
            body = line[:-1] if not bare else line
            if body.startswith(b".."):
                body = body[1:]
            total += len(body) + 2
            if total <= limit:
                kept += body + b"\r\n"

    # Lookups

    async def _vrfy(self, argument: str) -> None:
        if not argument:
            await self._refuse("501 5.5.4 Syntax: VRFY address")
            return
        address = argument.strip("<> ")
        self._check_injection(address, "command")
        self._enumeration(
            "smtp-vrfy", "VRFY used to check whether a mailbox exists", address, "user_enumeration"
        )
        local_part, at, domain = address.rpartition("@")
        if (not at and self._mailbox_exists(address)) or (
            at and self._is_local(domain) and self._mailbox_exists(local_part)
        ):
            await self.reply(f"252 2.0.0 {address[:MAX_ADDRESS]}")
            return
        await self._refuse(
            f"550 5.1.1 <{address[:MAX_ADDRESS]}>: Recipient address rejected: User unknown in "
            "local recipient table"
        )

    async def _expn(self, argument: str) -> None:
        self._enumeration(
            "smtp-expn",
            "EXPN used to list the members of a mailing list",
            argument,
            "user_enumeration",
        )
        await self._refuse("502 5.5.1 EXPN not implemented")

    # TLS

    async def _starttls(self, argument: str) -> None:
        if self.tls_context is None:
            await self._refuse("502 5.5.1 Error: command not implemented")
            return
        if self.tls_active:
            await self._refuse("503 5.5.1 Error: TLS already active")
            return
        if argument:
            await self._refuse("501 5.5.4 Syntax error (no parameters allowed)")
            return
        await self.reply("220 2.0.0 Ready to start TLS")
        tls = TLSStream(self.connection, self.tls_context)
        injected = self.buffer.switch(tls)
        if injected:
            # Bytes sent before the TLS handshake would otherwise be read as if they
            # came through it (CVE-2011-0411). They are dropped.
            self._finding(
                "smtp-starttls-injection",
                "protocol_abuse",
                "Commands sent in the same packet as STARTTLS (CVE-2011-0411)",
                _text(injected[:EVIDENCE_LIMIT]),
            )
        try:
            await tls.handshake()
        except (ssl.SSLError, OSError) as exc:
            self._violation("tls_handshake_failed", str(exc)[:256])
            raise _Closed from None
        self.stream = tls
        self.tls_active = True
        self.helo = None
        self._reset_transaction()

    # Authentication

    async def _auth_line(self, prompt: str) -> str:
        await self.reply(f"334 {prompt}".rstrip())
        line = await self._read_line()
        if line is None:
            raise _Closed
        return _text(line).strip()

    @staticmethod
    def _decode(value: str) -> bytes | None:
        if value == "=":
            return b""
        try:
            return base64.b64decode(value, validate=True)
        except (binascii.Error, ValueError):
            return None

    async def _auth(self, argument: str) -> None:
        if self.authenticated_as is not None:
            await self._refuse("503 5.5.1 Error: already authenticated")
            return
        if self.helo is None:
            await self._refuse("503 5.5.1 Error: send HELO/EHLO first")
            return
        if self.mail_from is not None:
            await self._refuse("503 5.5.1 Error: MAIL transaction in progress")
            return
        mechanism, _, initial = argument.partition(" ")
        mechanism = mechanism.upper()
        initial = initial.strip()
        if mechanism == "PLAIN":
            response = initial or await self._auth_line("")
            if response == "*":
                await self._refuse("501 5.7.0 Authentication aborted")
                return
            decoded = self._decode(response)
            parts = decoded.split(b"\0") if decoded is not None else []
            if len(parts) != 3:
                await self._refuse("501 5.5.2 Error: malformed authentication response")
                return
            username, password = _text(parts[1]), _text(parts[2])
        elif mechanism == "LOGIN":
            user_response = initial or await self._auth_line("VXNlcm5hbWU6")
            if user_response == "*":
                await self._refuse("501 5.7.0 Authentication aborted")
                return
            password_response = await self._auth_line("UGFzc3dvcmQ6")
            user_bytes = self._decode(user_response)
            password_bytes = self._decode(password_response)
            if user_bytes is None or password_bytes is None:
                await self._refuse("501 5.5.2 Error: malformed authentication response")
                return
            username, password = _text(user_bytes), _text(password_bytes)
        else:
            await self._refuse("504 5.5.4 Unrecognized authentication type")
            return
        allowed = is_allowed(self.settings.credentials, username, password)
        if not self.session.closed:
            record_login(
                self.session,
                method=mechanism.lower(),
                username=username,
                password=password,
                allowed=allowed,
            )
        if allowed:
            self.authenticated_as = username
            await self.reply("235 2.7.0 Authentication successful")
            return
        self.auth_failures += 1
        if self.settings.failure_delay_seconds:
            await asyncio.sleep(self.settings.failure_delay_seconds)
        if self.auth_failures >= self.settings.max_auth_attempts:
            await self.reply(f"421 4.7.0 {self.settings.hostname} Error: too many errors")
            raise _Closed
        await self.reply("535 5.7.8 Error: authentication failed: authentication failure")


class SMTPHoneypot(NetworkHoneypot):
    """SMTP server that records logins, commands and the messages it is sent."""

    metadata = PluginMetadata(
        id="smtp",
        name="SMTP honeypot",
        version="0.1.0",
        description=(
            "SMTP server that records logins, commands and every message sent to it, tests "
            "for open relays and mailbox harvesting, and never delivers anything."
        ),
        category=PluginCategory.NETWORK,
        protocols=(ProtocolSpec(name="smtp", transport=Transport.TCP, default_port=2525),),
        interaction_levels=frozenset({InteractionLevel.APPLICATION}),
        settings_model=SMTPSettings,
    )

    def __init__(self, context: PluginContext) -> None:
        super().__init__(context)
        if not isinstance(context.settings, SMTPSettings):
            raise PluginError("SMTP honeypot received settings of the wrong type")
        self._settings = context.settings
        self._tls: ssl.SSLContext | None = None

    @property
    def interaction_level(self) -> InteractionLevel:
        return InteractionLevel.APPLICATION

    async def prepare(self) -> None:
        settings = self._settings
        if settings.tls:
            spec = CertificateSpec(file_prefix="smtp", common_name=settings.hostname)
            self._tls = await asyncio.to_thread(server_tls_context, spec, settings.key_directory)

    async def handle_connection(self, connection: TCPConnection, session: Session) -> None:
        await SMTPSession(self._settings, self._tls, connection, session).run()
