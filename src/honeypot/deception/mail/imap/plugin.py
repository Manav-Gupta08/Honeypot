"""The IMAP honeypot plugin: a Dovecot-like server over decoy mailboxes."""

import asyncio
import re
import ssl
from collections.abc import Callable
from datetime import UTC, datetime
from email.parser import BytesHeaderParser
from email.utils import getaddresses

from honeypot.common.errors import PluginError
from honeypot.deception.mail.imap.parser import (
    ParseError,
    Token,
    parse_set,
    tokenize,
)
from honeypot.deception.mail.imap.settings import IMAPSettings
from honeypot.deception.mail.mailbox import (
    MailMessage,
    begin_tls,
    build_mailbox,
    make_tls_context,
    record_message_read,
)
from honeypot.deception.mail.session import (
    Closed,
    MailSession,
    MessageTooLargeError,
    decode_base64,
    text,
)
from honeypot.network.stream import IncompleteMessageError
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

MAX_LITERAL = 65_536
MAX_COMMAND = 131_072
MAX_FLAGS = 16
_TAG = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_LITERAL = re.compile(r"\{(\d{1,9})(\+?)\}$")
_BODY_ITEM = re.compile(
    r"^BODY(\.PEEK)?\[([^\]]{0,256})\](?:<(\d{1,9})(?:\.(\d{1,9}))?>)?$", re.IGNORECASE
)
_FLAG = re.compile(r"^\\?[A-Za-z0-9$_-]{1,64}$")
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
_MAILBOXES = ("INBOX", "Drafts", "Sent", "Trash", "Junk")
_SPECIAL_USE = {"Drafts": "\\Drafts", "Sent": "\\Sent", "Trash": "\\Trash", "Junk": "\\Junk"}
_FLAGS = "\\Answered \\Flagged \\Deleted \\Seen \\Draft"
_ANY = frozenset({"CAPABILITY", "NOOP", "LOGOUT"})
_BEFORE_LOGIN = frozenset({"STARTTLS", "AUTHENTICATE", "LOGIN"})
_AUTHENTICATED = frozenset(
    {
        "LIST",
        "LSUB",
        "NAMESPACE",
        "SELECT",
        "EXAMINE",
        "STATUS",
        "CREATE",
        "DELETE",
        "RENAME",
        "SUBSCRIBE",
        "UNSUBSCRIBE",
        "APPEND",
    }
)
_SELECTED = frozenset(
    {"CHECK", "CLOSE", "UNSELECT", "EXPUNGE", "SEARCH", "FETCH", "STORE", "COPY", "UID"}
)


class _Bad(Exception):
    """A command that cannot be carried out; the text goes into a ``BAD`` reply."""


def _quote(value: str | None) -> bytes:
    if value is None:
        return b"NIL"
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return b'"' + escaped.encode("ascii", "replace") + b'"'


def _internal_date(moment: datetime) -> bytes:
    moment = moment.astimezone(UTC)
    return (
        f'"{moment.day:2d}-{_MONTHS[moment.month - 1]}-{moment.year} {moment:%H:%M:%S} +0000"'
    ).encode()


def _addresses(value: str | None) -> bytes:
    pairs = getaddresses([value]) if value else []
    entries = []
    for name, address in pairs:
        mailbox, _, host = address.partition("@")
        entries.append(
            b"("
            + b" ".join([_quote(name or None), b"NIL", _quote(mailbox), _quote(host or None)])
            + b")"
        )
    return b"(" + b"".join(entries) + b")" if entries else b"NIL"


def _envelope(message: MailMessage) -> bytes:
    headers = BytesHeaderParser().parsebytes(message.header)

    def get(name: str) -> str | None:
        value = headers.get(name)
        return None if value is None else str(value)

    sender = _addresses(get("From"))
    parts = [
        _quote(get("Date")),
        _quote(get("Subject")),
        sender,
        sender,
        sender,
        _addresses(get("To")),
        _addresses(get("Cc")),
        _addresses(get("Bcc")),
        _quote(get("In-Reply-To")),
        _quote(get("Message-ID")),
    ]
    return b"(" + b" ".join(parts) + b")"


def _structure(message: MailMessage) -> bytes:
    lines = message.text.count(b"\r\n")
    return (
        b'("TEXT" "PLAIN" ("CHARSET" "utf-8") NIL NIL "8BIT" '
        + str(len(message.text)).encode()
        + b" "
        + str(lines).encode()
        + b")"
    )


def _header_fields(message: MailMessage, names: list[str], *, invert: bool) -> bytes:
    wanted = {name.lower() for name in names}
    kept: list[bytes] = []
    keep = False
    for line in message.header.split(b"\r\n")[:-2]:
        if line[:1] in (b" ", b"\t"):
            if keep:
                kept.append(line)
            continue
        name = line.partition(b":")[0].decode("ascii", "replace").lower()
        keep = (name in wanted) != invert
        if keep:
            kept.append(line)
    return b"".join(item + b"\r\n" for item in kept) + b"\r\n"


def _has_flag(flag: str, present: bool) -> Callable[[MailMessage], bool]:
    return lambda message: (flag in message.flags) == present


def _never(message: MailMessage) -> bool:
    return False


def _negate(tests: list[Callable[[MailMessage], bool]]) -> Callable[[MailMessage], bool]:
    return lambda message: not all(test(message) for test in tests)


def _in_set(wanted: set[int], view: list[MailMessage]) -> Callable[[MailMessage], bool]:
    return lambda message: view.index(message) + 1 in wanted


def _strings(token: Token) -> list[str]:
    if isinstance(token, str):
        return [str(token)]
    return [str(item) for item in token if isinstance(item, str)]


class IMAPSession(MailSession):
    """One IMAP connection."""

    settings: IMAPSettings

    def __init__(
        self,
        settings: IMAPSettings,
        tls_context: ssl.SSLContext | None,
        connection: TCPConnection,
        session: Session,
    ) -> None:
        super().__init__(settings, tls_context, connection, session)
        self.boxes: dict[str, list[MailMessage]] | None = None
        self.selected: str | None = None
        self.read_only = False
        self.read_logged: set[int] = set()
        self.uid_validity = int(datetime.now(UTC).timestamp())
        self.subscribed = set(_MAILBOXES)

    # Output

    async def untagged(self, line: str | bytes) -> None:
        data = line.encode("utf-8", "replace") if isinstance(line, str) else line
        await self.send(b"* " + data + b"\r\n")

    async def done(self, tag: str, status: str, message: str) -> None:
        await self.send(f"{tag} {status} {message}\r\n".encode("utf-8", "replace"))

    async def bad(self, tag: str, message: str) -> None:
        self.errors += 1
        if self.errors >= self.settings.max_errors:
            await self.untagged("BYE Too many errors, disconnecting.")
            raise Closed
        await self.done(tag, "BAD", message)

    def capabilities(self) -> str:
        names = ["IMAP4rev1", "LITERAL+", "SASL-IR"]
        if self.boxes is None:
            if self.tls_context is not None and not self.tls_active:
                names.append("STARTTLS")
            names += ["AUTH=PLAIN", "AUTH=LOGIN"]
        return " ".join(names)

    # Connection

    async def run(self) -> None:
        await self.untagged(f"OK [CAPABILITY {self.capabilities()}] {self.settings.banner}")
        try:
            while True:
                try:
                    line = await self.read_command()
                except MessageTooLargeError:
                    self.violation("line_too_long")
                    await self.untagged("BAD Line too long.")
                    return
                if line is None:
                    return
                await self.dispatch(line)
        except Closed:
            return

    async def read_command(self) -> str | None:
        """The next command with its literals folded into quoted strings."""
        raw = await self.read_line()
        if raw is None:
            return None
        command = text(raw)
        while True:
            match = _LITERAL.search(command)
            if match is None:
                return command
            size = int(match.group(1))
            if size > MAX_LITERAL or len(command) + size > MAX_COMMAND:
                self.violation("literal_too_large", str(size))
                await self.untagged("BAD Literal too large.")
                raise Closed
            if not match.group(2):
                await self.send(b"+ Ready for literal data\r\n")
            try:
                data = await self.buffer.read_exactly(size)
            except IncompleteMessageError:
                return None
            if data is None:
                return None
            quoted = text(data).replace("\\", "\\\\").replace('"', '\\"')
            rest = await self.read_line()
            if rest is None:
                return None
            command = command[: match.start()] + '"' + quoted + '"' + text(rest)

    async def dispatch(self, line: str) -> None:
        tag, _, rest = line.strip().partition(" ")
        if not _TAG.match(tag):
            await self.untagged("BAD Invalid tag.")
            self.errors += 1
            if self.errors >= self.settings.max_errors:
                raise Closed
            return
        name, _, argument = rest.strip().partition(" ")
        name = name.upper()
        try:
            arguments = tokenize(argument)
        except ParseError as exc:
            self.record_command(rest)
            await self.bad(tag, f"Error in IMAP command {name[:32]}: {exc}.")
            return
        self.record_command(self._recorded(name, rest, arguments))
        authenticated = self.boxes is not None
        if name not in _ANY | _BEFORE_LOGIN | _AUTHENTICATED | _SELECTED:
            self.violation("unknown_command", name[:64])
            await self.bad(tag, f"Error in IMAP command {name[:32]}: Unknown command.")
        elif name in _BEFORE_LOGIN and authenticated:
            await self.bad(tag, "Already logged in.")
        elif name in (_AUTHENTICATED | _SELECTED) and not authenticated:
            await self.bad(tag, "Command received in invalid state.")
        elif name in _SELECTED and self.selected is None:
            await self.bad(tag, "No mailbox selected.")
        else:
            try:
                await getattr(self, f"cmd_{name.lower()}")(tag, arguments)
            except _Bad as exc:
                await self.bad(tag, str(exc))

    @staticmethod
    def _recorded(name: str, rest: str, arguments: list[Token]) -> str:
        if name == "LOGIN":
            first = _strings(arguments[0]) if arguments else []
            return f"LOGIN {first[0]}" if first else "LOGIN"
        if name == "AUTHENTICATE":
            first = _strings(arguments[0]) if arguments else []
            return f"AUTHENTICATE {first[0].upper()}" if first else "AUTHENTICATE"
        return rest

    # Any state

    async def cmd_capability(self, tag: str, args: list[Token]) -> None:
        await self.untagged(f"CAPABILITY {self.capabilities()}")
        await self.done(tag, "OK", "Capability completed.")

    async def cmd_noop(self, tag: str, args: list[Token]) -> None:
        await self.done(tag, "OK", "NOOP completed.")

    async def cmd_logout(self, tag: str, args: list[Token]) -> None:
        await self.untagged("BYE Logging out")
        await self.done(tag, "OK", "Logout completed.")
        raise Closed

    # Not authenticated

    async def cmd_starttls(self, tag: str, args: list[Token]) -> None:
        if self.tls_context is None or self.tls_active:
            await self.bad(tag, "TLS is not available.")
            return
        await self.done(tag, "OK", "Begin TLS negotiation now.")
        stream, injected = begin_tls(self.buffer, self.connection, self.tls_context)
        if injected:
            self.finding(
                "imap-starttls-injection",
                "Commands sent in the same packet as STARTTLS (CVE-2011-0411)",
                text(injected),
            )
        try:
            await stream.handshake()
        except (ssl.SSLError, OSError) as exc:
            self.violation("tls_handshake_failed", str(exc)[:256])
            raise Closed from None
        self.stream = stream
        self.tls_active = True

    async def _logged_in(self, tag: str, method: str, username: str, password: str) -> None:
        if self.check_login(method, username, password):
            self.boxes = {name: [] for name in _MAILBOXES}
            self.boxes["INBOX"] = build_mailbox(self.settings, username, datetime.now(UTC))
            await self.done(tag, "OK", f"[CAPABILITY {self.capabilities()}] Logged in")
            return
        if not await self.failed_login_delay():
            await self.untagged("BYE Too many failed logins.")
            raise Closed
        await self.done(tag, "NO", "[AUTHENTICATIONFAILED] Authentication failed.")

    async def cmd_login(self, tag: str, args: list[Token]) -> None:
        if len(args) != 2 or not all(isinstance(item, str) for item in args):
            raise _Bad("Error in IMAP command LOGIN: Invalid arguments.")
        await self._logged_in(tag, "password", str(args[0]), str(args[1]))

    async def _line(self, challenge: str) -> str:
        await self.send(f"+ {challenge}".rstrip().encode() + b"\r\n" if challenge else b"+ \r\n")
        try:
            line = await self.read_line()
        except MessageTooLargeError:
            self.violation("line_too_long")
            raise Closed from None
        if line is None:
            raise Closed
        return text(line).strip()

    async def cmd_authenticate(self, tag: str, args: list[Token]) -> None:
        if not args or not isinstance(args[0], str):
            raise _Bad("Error in IMAP command AUTHENTICATE: Invalid arguments.")
        mechanism = str(args[0]).upper()
        initial = str(args[1]) if len(args) > 1 and isinstance(args[1], str) else ""
        if mechanism == "PLAIN":
            response = initial or await self._line("")
            if response == "*":
                raise _Bad("Authentication aborted.")
            decoded = decode_base64(response)
            parts = decoded.split(b"\0") if decoded is not None else []
            if len(parts) != 3:
                raise _Bad("Invalid authentication data.")
            await self._logged_in(tag, "plain", text(parts[1]), text(parts[2]))
        elif mechanism == "LOGIN":
            user_text = initial or await self._line("VXNlcm5hbWU6")
            if user_text == "*":
                raise _Bad("Authentication aborted.")
            password_text = await self._line("UGFzc3dvcmQ6")
            user_bytes, password_bytes = decode_base64(user_text), decode_base64(password_text)
            if user_bytes is None or password_bytes is None:
                raise _Bad("Invalid authentication data.")
            await self._logged_in(tag, "login", text(user_bytes), text(password_bytes))
        else:
            await self.done(tag, "NO", "[CANNOT] Unsupported authentication mechanism.")

    # Authenticated

    @staticmethod
    def _name(value: Token) -> str:
        if not isinstance(value, str):
            raise _Bad("Invalid mailbox name.")
        return "INBOX" if str(value).upper() == "INBOX" else str(value)

    def _box(self, name: str) -> list[MailMessage] | None:
        return (self.boxes or {}).get(name)

    async def _list(self, tag: str, args: list[Token], command: str, names: set[str]) -> None:
        if len(args) != 2 or not all(isinstance(item, str) for item in args):
            raise _Bad(f"Error in IMAP command {command}: Invalid arguments.")
        reference, pattern = str(args[0]), str(args[1])
        if len(reference) + len(pattern) > 256:
            raise _Bad("Pattern too long.")
        if not pattern and not reference:
            await self.untagged(f'{command} (\\Noselect) "/" ""')
        else:
            expression = re.compile(
                "".join(
                    ".*" if char == "*" else "[^/]*" if char == "%" else re.escape(char)
                    for char in reference + pattern
                ),
                re.IGNORECASE,
            )
            for name in _MAILBOXES:
                if name in names and expression.fullmatch(name):
                    attributes = ["\\HasNoChildren"]
                    if name in _SPECIAL_USE:
                        attributes.append(_SPECIAL_USE[name])
                    await self.untagged(f'{command} ({" ".join(attributes)}) "/" "{name}"')
        await self.done(tag, "OK", f"{command.title()} completed.")

    async def cmd_list(self, tag: str, args: list[Token]) -> None:
        await self._list(tag, args, "LIST", set(_MAILBOXES))

    async def cmd_lsub(self, tag: str, args: list[Token]) -> None:
        await self._list(tag, args, "LSUB", self.subscribed)

    async def cmd_namespace(self, tag: str, args: list[Token]) -> None:
        await self.untagged('NAMESPACE (("" "/")) NIL NIL')
        await self.done(tag, "OK", "Namespace completed.")

    async def _select(self, tag: str, args: list[Token], *, read_only: bool) -> None:
        if len(args) != 1:
            raise _Bad("Error in IMAP command SELECT: Invalid arguments.")
        name = self._name(args[0])
        messages = self._box(name)
        if messages is None:
            self.selected = None
            await self.done(tag, "NO", "[NONEXISTENT] Mailbox doesn't exist: " + name[:64])
            return
        self.selected, self.read_only = name, read_only
        unseen = next((i for i, m in enumerate(messages, 1) if "\\Seen" not in m.flags), None)
        await self.untagged(f"FLAGS ({_FLAGS})")
        await self.untagged(f"OK [PERMANENTFLAGS ({_FLAGS} \\*)] Flags permitted.")
        await self.untagged(f"{len(messages)} EXISTS")
        await self.untagged("0 RECENT")
        if unseen is not None:
            await self.untagged(f"OK [UNSEEN {unseen}] First unseen.")
        await self.untagged(f"OK [UIDVALIDITY {self.uid_validity}] UIDs valid")
        await self.untagged(f"OK [UIDNEXT {len(messages) + 1}] Predicted next UID")
        mode = "READ-ONLY" if read_only else "READ-WRITE"
        await self.done(tag, "OK", f"[{mode}] Select completed.")

    async def cmd_select(self, tag: str, args: list[Token]) -> None:
        await self._select(tag, args, read_only=False)

    async def cmd_examine(self, tag: str, args: list[Token]) -> None:
        await self._select(tag, args, read_only=True)

    async def cmd_status(self, tag: str, args: list[Token]) -> None:
        if len(args) != 2 or not isinstance(args[1], list):
            raise _Bad("Error in IMAP command STATUS: Invalid arguments.")
        name = self._name(args[0])
        messages = self._box(name)
        if messages is None:
            await self.done(tag, "NO", "[NONEXISTENT] Mailbox doesn't exist: " + name[:64])
            return
        values = {
            "MESSAGES": len(messages),
            "RECENT": 0,
            "UIDNEXT": len(messages) + 1,
            "UIDVALIDITY": self.uid_validity,
            "UNSEEN": sum(1 for m in messages if "\\Seen" not in m.flags),
        }
        wanted = [item.upper() for item in _strings(args[1])]
        if any(item not in values for item in wanted):
            raise _Bad("Error in IMAP command STATUS: Invalid status item.")
        body = " ".join(f"{item} {values[item]}" for item in wanted)
        await self.untagged(f'STATUS "{name}" ({body})')
        await self.done(tag, "OK", "Status completed.")

    async def _subscription(self, tag: str, args: list[Token], *, add: bool) -> None:
        if len(args) != 1:
            raise _Bad("Invalid arguments.")
        name = self._name(args[0])
        if name not in _MAILBOXES:
            await self.done(tag, "NO", "[NONEXISTENT] Mailbox doesn't exist.")
            return
        (self.subscribed.add if add else self.subscribed.discard)(name)
        await self.done(tag, "OK", "Subscription changed.")

    async def cmd_subscribe(self, tag: str, args: list[Token]) -> None:
        await self._subscription(tag, args, add=True)

    async def cmd_unsubscribe(self, tag: str, args: list[Token]) -> None:
        await self._subscription(tag, args, add=False)

    async def _refused(self, tag: str, args: list[Token]) -> None:
        await self.done(tag, "NO", "[NOPERM] Permission denied.")

    cmd_create = cmd_delete = cmd_rename = cmd_append = cmd_copy = _refused

    # Selected

    def _view(self) -> list[MailMessage]:
        return self._box(self.selected or "") or []

    async def cmd_check(self, tag: str, args: list[Token]) -> None:
        await self.done(tag, "OK", "Check completed.")

    async def cmd_unselect(self, tag: str, args: list[Token]) -> None:
        self.selected = None
        await self.done(tag, "OK", "Unselect completed.")

    async def cmd_close(self, tag: str, args: list[Token]) -> None:
        if not self.read_only:
            await self._expunge(report=False)
        self.selected = None
        await self.done(tag, "OK", "Close completed.")

    async def _expunge(self, *, report: bool) -> None:
        messages = self._view()
        position = 1
        for message in list(messages):
            if "\\Deleted" in message.flags:
                messages.remove(message)
                if report:
                    await self.untagged(f"{position} EXPUNGE")
            else:
                position += 1

    async def cmd_expunge(self, tag: str, args: list[Token]) -> None:
        if self.read_only:
            await self.done(tag, "NO", "[NOPERM] Mailbox is read-only.")
            return
        await self._expunge(report=True)
        await self.done(tag, "OK", "Expunge completed.")

    def _select_messages(self, set_text: str, *, by_uid: bool) -> list[tuple[int, MailMessage]]:
        messages = self._view()
        if by_uid:
            wanted = parse_set(set_text, len(messages) + 1)
        else:
            wanted = parse_set(set_text, len(messages))
        if wanted is None:
            raise _Bad("Invalid messageset.")
        chosen = set(wanted)
        found: list[tuple[int, MailMessage]] = []
        for position, message in enumerate(messages, 1):
            if (message.number if by_uid else position) in chosen:
                found.append((position, message))
        return found

    async def cmd_uid(self, tag: str, args: list[Token]) -> None:
        if not args or not isinstance(args[0], str):
            raise _Bad("Error in IMAP command UID: Invalid arguments.")
        sub = str(args[0]).upper()
        if sub == "FETCH":
            await self._fetch(tag, args[1:], by_uid=True)
        elif sub == "SEARCH":
            await self._search(tag, args[1:], by_uid=True)
        elif sub == "STORE":
            await self._store(tag, args[1:], by_uid=True)
        elif sub == "COPY":
            await self._refused(tag, args[1:])
        else:
            raise _Bad("Error in IMAP command UID: Unknown UID command.")

    async def cmd_fetch(self, tag: str, args: list[Token]) -> None:
        await self._fetch(tag, args, by_uid=False)

    async def cmd_search(self, tag: str, args: list[Token]) -> None:
        await self._search(tag, args, by_uid=False)

    async def cmd_store(self, tag: str, args: list[Token]) -> None:
        await self._store(tag, args, by_uid=False)

    # Fetch

    @staticmethod
    def _fetch_names(token: Token) -> list[str]:
        if isinstance(token, str):
            macros = {
                "ALL": ["FLAGS", "INTERNALDATE", "RFC822.SIZE", "ENVELOPE"],
                "FAST": ["FLAGS", "INTERNALDATE", "RFC822.SIZE"],
                "FULL": ["FLAGS", "INTERNALDATE", "RFC822.SIZE", "ENVELOPE", "BODY"],
            }
            return macros.get(str(token).upper(), [str(token)])
        return _strings(token)

    def _flags(self, message: MailMessage) -> bytes:
        return b"FLAGS (" + " ".join(sorted(message.flags)).encode() + b")"

    def _section(self, message: MailMessage, section: str) -> bytes:
        upper = section.upper()
        if upper == "":
            return message.raw
        if upper == "HEADER":
            return message.header
        if upper in ("TEXT", "1"):
            return message.text
        match = re.fullmatch(r"HEADER\.FIELDS(\.NOT)? \(([^()]{0,200})\)", upper)
        if match is not None:
            return _header_fields(message, match.group(2).split(), invert=bool(match.group(1)))
        raise _Bad("Invalid body section.")

    def _fetch_one(self, message: MailMessage, names: list[str], *, by_uid: bool) -> bytes:
        parts: list[bytes] = []
        seen_now = False
        want_flags = False
        read = False
        if by_uid and "UID" not in (name.upper() for name in names):
            parts.append(b"UID " + str(message.number).encode())
        for name in names:
            upper = name.upper()
            body = _BODY_ITEM.match(name)
            if upper == "FLAGS":
                want_flags = True
            elif upper == "UID":
                parts.append(b"UID " + str(message.number).encode())
            elif upper == "RFC822.SIZE":
                parts.append(b"RFC822.SIZE " + str(message.size).encode())
            elif upper == "INTERNALDATE":
                parts.append(b"INTERNALDATE " + _internal_date(message.received))
            elif upper == "ENVELOPE":
                parts.append(b"ENVELOPE " + _envelope(message))
            elif upper in ("BODY", "BODYSTRUCTURE"):
                parts.append(upper.encode() + b" " + _structure(message))
            elif upper in ("RFC822", "RFC822.HEADER", "RFC822.TEXT"):
                data = {
                    "RFC822": message.raw,
                    "RFC822.HEADER": message.header,
                    "RFC822.TEXT": message.text,
                }[upper]
                parts.append(upper.encode() + b" {" + str(len(data)).encode() + b"}\r\n" + data)
                read = True
                seen_now |= upper != "RFC822.HEADER"
            elif body is not None:
                data = self._section(message, body.group(2))
                label = f"BODY[{body.group(2)}]"
                if body.group(3) is not None:
                    start = int(body.group(3))
                    count = int(body.group(4)) if body.group(4) is not None else len(data)
                    data = data[start : start + count]
                    label += f"<{start}>"
                parts.append(label.encode() + b" {" + str(len(data)).encode() + b"}\r\n" + data)
                read = True
                seen_now |= body.group(1) is None
            else:
                raise _Bad(f"Error in IMAP command FETCH: Invalid fetch attribute {name[:32]}.")
        if read and message.number not in self.read_logged:
            self.read_logged.add(message.number)
            record_message_read(self.session, message)
        if seen_now and not self.read_only and "\\Seen" not in message.flags:
            message.flags.add("\\Seen")
            want_flags = True
        if want_flags:
            parts.insert(0, self._flags(message))
        return b" ".join(parts)

    async def _fetch(self, tag: str, args: list[Token], *, by_uid: bool) -> None:
        if len(args) != 2 or not isinstance(args[0], str):
            raise _Bad("Error in IMAP command FETCH: Invalid arguments.")
        names = self._fetch_names(args[1])
        chosen = self._select_messages(str(args[0]), by_uid=by_uid)
        for position, message in chosen:
            data = self._fetch_one(message, names, by_uid=by_uid)
            await self.untagged(f"{position} FETCH (".encode() + data + b")")
        await self.done(tag, "OK", "Fetch completed.")

    # Store

    async def _store(self, tag: str, args: list[Token], *, by_uid: bool) -> None:
        if len(args) != 3 or not isinstance(args[0], str) or not isinstance(args[1], str):
            raise _Bad("Error in IMAP command STORE: Invalid arguments.")
        match = re.fullmatch(r"([+-]?)FLAGS(\.SILENT)?", str(args[1]), re.IGNORECASE)
        flags = _strings(args[2])
        if match is None or len(flags) > MAX_FLAGS or not all(_FLAG.match(f) for f in flags):
            raise _Bad("Error in IMAP command STORE: Invalid arguments.")
        if self.read_only:
            await self.done(tag, "NO", "[NOPERM] Mailbox is read-only.")
            return
        chosen = self._select_messages(str(args[0]), by_uid=by_uid)
        for position, message in chosen:
            if match.group(1) == "+":
                message.flags |= set(flags)
            elif match.group(1) == "-":
                message.flags -= set(flags)
            else:
                message.flags = set(flags)
            if not match.group(2):
                extra = f"UID {message.number} " if by_uid else ""
                await self.untagged(
                    f"{position} FETCH ({extra}".encode() + self._flags(message) + b")"
                )
        await self.done(tag, "OK", "Store completed.")

    # Search

    async def _search(self, tag: str, args: list[Token], *, by_uid: bool) -> None:
        criteria = args
        if len(criteria) >= 2 and str(criteria[0]).upper() == "CHARSET":
            criteria = criteria[2:]
        if not criteria:
            raise _Bad("Error in IMAP command SEARCH: Missing search criteria.")
        messages = self._view()
        tests = self._compile(criteria, len(messages))
        found = [
            (m.number if by_uid else position)
            for position, m in enumerate(messages, 1)
            if all(test(m) for test in tests)
        ]
        await self.untagged("SEARCH" + "".join(f" {number}" for number in found))
        await self.done(tag, "OK", "Search completed.")

    def _compile(self, tokens: list[Token], count: int) -> list[Callable[[MailMessage], bool]]:
        tests: list[Callable[[MailMessage], bool]] = []
        position = 0
        flag_keys = {
            "SEEN": ("\\Seen", True),
            "UNSEEN": ("\\Seen", False),
            "DELETED": ("\\Deleted", True),
            "UNDELETED": ("\\Deleted", False),
            "FLAGGED": ("\\Flagged", True),
            "UNFLAGGED": ("\\Flagged", False),
            "ANSWERED": ("\\Answered", True),
            "UNANSWERED": ("\\Answered", False),
            "DRAFT": ("\\Draft", True),
            "UNDRAFT": ("\\Draft", False),
        }
        while position < len(tokens):
            token = tokens[position]
            position += 1
            if isinstance(token, list):
                tests.extend(self._compile(token, count))
                continue
            key = str(token).upper()
            if key == "ALL":
                continue
            if key in flag_keys:
                flag, present = flag_keys[key]
                tests.append(_has_flag(flag, present))
            elif key in ("NEW", "RECENT"):
                tests.append(_never)
            elif key == "OLD":
                continue
            elif key in ("FROM", "TO", "CC", "SUBJECT", "BODY", "TEXT"):
                if position >= len(tokens) or not isinstance(tokens[position], str):
                    raise _Bad("Error in IMAP command SEARCH: Missing search value.")
                needle = str(tokens[position]).lower().encode("utf-8", "replace")
                position += 1
                tests.append(self._contains(key, needle))
            elif key == "NOT":
                if position >= len(tokens):
                    raise _Bad("Error in IMAP command SEARCH: Missing search key.")
                inner = self._compile([tokens[position]], count)
                position += 1
                tests.append(_negate(inner))
            elif parse_set(str(token), max(count, 1)) is not None:
                wanted = set(parse_set(str(token), max(count, 1)) or [])
                view = self._view()
                tests.append(_in_set(wanted, view))
            else:
                raise _Bad(f"Error in IMAP command SEARCH: Unknown search key {key[:32]}.")
        return tests

    def _contains(self, key: str, needle: bytes) -> Callable[[MailMessage], bool]:
        return lambda message: needle in self._haystack(message, key)

    @staticmethod
    def _haystack(message: MailMessage, key: str) -> bytes:
        if key == "BODY":
            return message.text.lower()
        if key == "TEXT":
            return message.raw.lower()
        headers = BytesHeaderParser().parsebytes(message.header)
        return str(headers.get(key.title()) or "").lower().encode("utf-8", "replace")


class IMAPHoneypot(NetworkHoneypot):
    """IMAP server that records logins and the mail clients read."""

    metadata = PluginMetadata(
        id="imap",
        name="IMAP honeypot",
        version="0.1.0",
        description=(
            "IMAP server that records logins and commands, and serves decoy messages to "
            "logins the credential rules accept. Changes are never kept."
        ),
        category=PluginCategory.NETWORK,
        protocols=(ProtocolSpec(name="imap", transport=Transport.TCP, default_port=2143),),
        interaction_levels=frozenset({InteractionLevel.APPLICATION}),
        settings_model=IMAPSettings,
    )

    def __init__(self, context: PluginContext) -> None:
        super().__init__(context)
        if not isinstance(context.settings, IMAPSettings):
            raise PluginError("IMAP honeypot received settings of the wrong type")
        self._settings = context.settings
        self._tls: ssl.SSLContext | None = None

    @property
    def interaction_level(self) -> InteractionLevel:
        return InteractionLevel.APPLICATION

    async def prepare(self) -> None:
        settings = self._settings
        self._tls = await asyncio.to_thread(
            make_tls_context, settings, "imap", settings.key_directory
        )

    async def handle_connection(self, connection: TCPConnection, session: Session) -> None:
        await IMAPSession(self._settings, self._tls, connection, session).run()
