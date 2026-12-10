"""The POP3 honeypot plugin: a Dovecot-like server over decoy mailboxes."""

import asyncio
import ssl
from datetime import UTC, datetime

from honeypot.common.errors import PluginError
from honeypot.deception.mail.mailbox import (
    MailMessage,
    begin_tls,
    build_mailbox,
    make_tls_context,
    record_message_read,
)
from honeypot.deception.mail.pop3.settings import POP3Settings
from honeypot.deception.mail.session import (
    Closed,
    MailSession,
    MessageTooLargeError,
    decode_base64,
    text,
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
from honeypot.telemetry.events import Transport

_CAPABILITIES = ("TOP", "UIDL", "RESP-CODES", "PIPELINING", "USER", "SASL PLAIN LOGIN")
_MAX_TOP_LINES = 1_000_000
_ANY = frozenset({"QUIT", "CAPA", "NOOP"})
_BEFORE_LOGIN = frozenset({"USER", "PASS", "AUTH", "STLS"})
_AFTER_LOGIN = frozenset({"STAT", "LIST", "UIDL", "RETR", "TOP", "DELE", "RSET"})


def _stuff(data: bytes) -> bytes:
    """Prepare a message for a multi-line reply: stuff dots and end with ``.``."""
    lines = data.split(b"\r\n")
    if lines and lines[-1] == b"":
        lines.pop()
    out = bytearray()
    for line in lines:
        if line.startswith(b"."):
            out += b"."
        out += line + b"\r\n"
    return bytes(out) + b".\r\n"


class POP3Session(MailSession):
    """One POP3 connection."""

    settings: POP3Settings

    def __init__(
        self,
        settings: POP3Settings,
        tls_context: ssl.SSLContext | None,
        connection: TCPConnection,
        session: Session,
    ) -> None:
        super().__init__(settings, tls_context, connection, session)
        self.pending_user: str | None = None
        self.messages: list[MailMessage] | None = None
        self.deleted: set[int] = set()

    async def reply(self, line: str) -> None:
        await self.send(line.encode("utf-8", "replace") + b"\r\n")

    async def error(self, line: str) -> None:
        self.errors += 1
        if self.errors >= self.settings.max_errors:
            await self.reply("-ERR Too many errors, disconnecting.")
            raise Closed
        await self.reply(line)

    async def run(self) -> None:
        await self.reply(f"+OK {self.settings.banner}")
        try:
            while True:
                try:
                    line = await self.read_line()
                except MessageTooLargeError:
                    self.violation("line_too_long")
                    await self.reply("-ERR Line too long.")
                    return
                if line is None:
                    return
                await self.dispatch(text(line).strip())
        except Closed:
            return

    async def dispatch(self, line: str) -> None:
        verb, _, argument = line.partition(" ")
        verb = verb.upper()
        argument = argument.strip()
        if not verb:
            await self.error("-ERR Unknown command.")
            return
        if verb == "PASS":
            self.record_command("PASS")
        elif verb == "AUTH":
            self.record_command(f"AUTH {argument.partition(' ')[0].upper()}".strip())
        else:
            self.record_command(line)
        authenticated = self.messages is not None
        name = verb.lower()
        if verb not in _ANY and verb not in _BEFORE_LOGIN and verb not in _AFTER_LOGIN:
            self.violation("unknown_command", verb[:64])
            await self.error("-ERR Unknown command.")
        elif verb in _BEFORE_LOGIN and authenticated:
            await self.error("-ERR Command not permitted when TRANSACTION.")
        elif verb in _AFTER_LOGIN and not authenticated:
            await self.error("-ERR Authentication required.")
        else:
            await getattr(self, f"cmd_{name}")(argument)

    # Session

    async def cmd_quit(self, argument: str) -> None:
        await self.reply("+OK Logging out.")
        raise Closed

    async def cmd_noop(self, argument: str) -> None:
        await self.reply("+OK")

    async def cmd_capa(self, argument: str) -> None:
        lines = list(_CAPABILITIES)
        if self.messages is not None:
            lines = [item for item in lines if item not in ("USER", "SASL PLAIN LOGIN")]
        elif self.tls_context is not None and not self.tls_active:
            lines.insert(4, "STLS")
        body = "".join(f"{item}\r\n" for item in lines)
        await self.send(f"+OK Capability list follows\r\n{body}.\r\n".encode())

    async def cmd_stls(self, argument: str) -> None:
        if self.tls_context is None:
            await self.error("-ERR TLS support isn't enabled.")
            return
        if self.tls_active:
            await self.error("-ERR TLS is already active.")
            return
        await self.reply("+OK Begin TLS negotiation now.")
        stream, injected = begin_tls(self.buffer, self.connection, self.tls_context)
        if injected:
            self.finding(
                "pop3-stls-injection",
                "Commands sent in the same packet as STLS (CVE-2011-0411)",
                text(injected),
            )
        try:
            await stream.handshake()
        except (ssl.SSLError, OSError) as exc:
            self.violation("tls_handshake_failed", str(exc)[:256])
            raise Closed from None
        self.stream = stream
        self.tls_active = True
        self.pending_user = None

    # Login

    async def cmd_user(self, argument: str) -> None:
        if not argument:
            await self.error("-ERR Missing username.")
            return
        self.pending_user = argument
        await self.reply("+OK")

    async def cmd_pass(self, argument: str) -> None:
        if self.pending_user is None:
            await self.error("-ERR No username given.")
            return
        username, self.pending_user = self.pending_user, None
        await self.finish_login("password", username, argument)

    async def finish_login(self, method: str, username: str, password: str) -> None:
        if self.check_login(method, username, password):
            self.messages = build_mailbox(self.settings, username, datetime.now(UTC))
            count = len(self.messages)
            size = sum(message.size for message in self.messages)
            await self.reply(f"+OK Logged in. {count} messages ({size} octets).")
            return
        if not await self.failed_login_delay():
            await self.reply("-ERR [AUTH] Authentication failed. Too many failures.")
            raise Closed
        await self.reply("-ERR [AUTH] Authentication failed.")

    async def _line(self, challenge: str) -> str:
        await self.reply(f"+ {challenge}".rstrip())
        try:
            line = await self.read_line()
        except MessageTooLargeError:
            self.violation("line_too_long")
            raise Closed from None
        if line is None:
            raise Closed
        return text(line).strip()

    async def cmd_auth(self, argument: str) -> None:
        mechanism, _, initial = argument.partition(" ")
        mechanism = mechanism.upper()
        initial = initial.strip()
        if not mechanism:
            await self.send(b"+OK\r\nPLAIN\r\nLOGIN\r\n.\r\n")
            return
        if mechanism == "PLAIN":
            response = initial or await self._line("")
            decoded = decode_base64(response)
            parts = decoded.split(b"\0") if decoded is not None else []
            if len(parts) != 3:
                await self.error("-ERR Invalid authentication data.")
                return
            await self.finish_login("plain", text(parts[1]), text(parts[2]))
        elif mechanism == "LOGIN":
            user_text = initial or await self._line("VXNlcm5hbWU6")
            password_text = await self._line("UGFzc3dvcmQ6")
            user_bytes, password_bytes = decode_base64(user_text), decode_base64(password_text)
            if user_bytes is None or password_bytes is None:
                await self.error("-ERR Invalid authentication data.")
                return
            await self.finish_login("login", text(user_bytes), text(password_bytes))
        else:
            await self.error("-ERR Unsupported authentication mechanism.")

    # Transaction

    def _live(self) -> list[MailMessage]:
        return [m for m in self.messages or [] if m.number not in self.deleted]

    def _find(self, argument: str) -> MailMessage | None:
        if not argument.isdigit() or len(argument) > 9:
            return None
        number = int(argument)
        for message in self._live():
            if message.number == number:
                return message
        return None

    async def cmd_stat(self, argument: str) -> None:
        live = self._live()
        await self.reply(f"+OK {len(live)} {sum(m.size for m in live)}")

    async def _listing(self, argument: str, value: str) -> None:
        if argument:
            message = self._find(argument)
            if message is None:
                await self.error("-ERR There's no message " + argument[:12] + ".")
                return
            await self.reply(f"+OK {message.number} {self._field(message, value)}")
            return
        live = self._live()
        body = "".join(f"{m.number} {self._field(m, value)}\r\n" for m in live)
        await self.send(f"+OK {len(live)} messages:\r\n{body}.\r\n".encode())

    @staticmethod
    def _field(message: MailMessage, value: str) -> str:
        return str(message.size) if value == "size" else f"{message.number}.{message.sha256[:16]}"

    async def cmd_list(self, argument: str) -> None:
        await self._listing(argument, "size")

    async def cmd_uidl(self, argument: str) -> None:
        await self._listing(argument, "uid")

    async def cmd_retr(self, argument: str) -> None:
        message = self._find(argument)
        if message is None:
            await self.error("-ERR There's no message " + argument[:12] + ".")
            return
        record_message_read(self.session, message)
        await self.send(f"+OK {message.size} octets\r\n".encode() + _stuff(message.raw))

    async def cmd_top(self, argument: str) -> None:
        number, _, lines = argument.partition(" ")
        message = self._find(number)
        if message is None or not lines.strip().isdigit() or len(lines.strip()) > 9:
            await self.error("-ERR Invalid arguments.")
            return
        count = min(int(lines.strip()), _MAX_TOP_LINES)
        body = message.text.split(b"\r\n")[:count]
        data = message.header + b"\r\n".join(body)
        await self.send(b"+OK\r\n" + _stuff(data))

    async def cmd_dele(self, argument: str) -> None:
        message = self._find(argument)
        if message is None:
            await self.error("-ERR There's no message " + argument[:12] + ".")
            return
        self.deleted.add(message.number)
        await self.reply("+OK Marked to be deleted.")

    async def cmd_rset(self, argument: str) -> None:
        self.deleted.clear()
        await self.reply("+OK")


class POP3Honeypot(NetworkHoneypot):
    """POP3 server that records logins and the mail clients read."""

    metadata = PluginMetadata(
        id="pop3",
        name="POP3 honeypot",
        version="0.1.0",
        description=(
            "POP3 server that records logins and commands, and serves decoy messages to "
            "logins the credential rules accept. Changes are never kept."
        ),
        category=PluginCategory.NETWORK,
        protocols=(ProtocolSpec(name="pop3", transport=Transport.TCP, default_port=2110),),
        interaction_levels=frozenset({InteractionLevel.APPLICATION}),
        settings_model=POP3Settings,
    )

    def __init__(self, context: PluginContext) -> None:
        super().__init__(context)
        if not isinstance(context.settings, POP3Settings):
            raise PluginError("POP3 honeypot received settings of the wrong type")
        self._settings = context.settings
        self._tls: ssl.SSLContext | None = None

    @property
    def interaction_level(self) -> InteractionLevel:
        return InteractionLevel.APPLICATION

    async def prepare(self) -> None:
        settings = self._settings
        self._tls = await asyncio.to_thread(
            make_tls_context, settings, "pop3", settings.key_directory
        )

    async def handle_connection(self, connection: TCPConnection, session: Session) -> None:
        await POP3Session(self._settings, self._tls, connection, session).run()
