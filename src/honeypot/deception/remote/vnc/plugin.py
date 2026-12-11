"""The VNC honeypot plugin: an RFB server that records passwords and what clients type.

A login the credential rules accept sees a plain desktop. Nothing on it reacts, but
every key typed and all clipboard text sent are recorded.
"""

import asyncio
import os
import struct

from honeypot.common.errors import PluginError
from honeypot.deception.auth import record_login
from honeypot.deception.remote.vnc.rfb import (
    SECURITY_NONE,
    SECURITY_TYPE_NAMES,
    SECURITY_VNC,
    SERVER_PIXEL_FORMAT,
    Keyboard,
    PixelFormat,
    effective_minor,
    john_hash,
    parse_version,
    password_allowed,
    recover_password,
)
from honeypot.deception.remote.vnc.settings import VNCSettings
from honeypot.network.stream import IncompleteMessageError, StreamBuffer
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

SET_PIXEL_FORMAT = 0
SET_ENCODINGS = 2
FRAMEBUFFER_UPDATE_REQUEST = 3
KEY_EVENT = 4
POINTER_EVENT = 5
CLIENT_CUT_TEXT = 6
ENCODING_RAW = 0
ENCODING_RRE = 2
MAX_ENCODINGS = 1024
MAX_CUT_TEXT = 262_144
RAW_UPDATES = 2
"""Full-screen raw updates sent per connection, for clients that offer nothing smaller."""
RAW_PREVIEW_BYTES = 64


class VNCSession:
    """One RFB connection."""

    def __init__(self, settings: VNCSettings, connection: TCPConnection, session: Session) -> None:
        self.settings = settings
        self.connection = connection
        self.session = session
        self.buffer = StreamBuffer(connection)
        self.keyboard = Keyboard()
        self.pixel_format = SERVER_PIXEL_FORMAT
        self.encodings: set[int] = set()
        self.raw_updates = RAW_UPDATES

    def emit(
        self, event_type: EventType, data: dict[str, object], tags: tuple[str, ...] = ()
    ) -> None:
        if not self.session.closed:
            self.session.emit(event_type, data, tags=tags)

    def violation(self, reason: str, detail: str | None = None, raw: bytes = b"") -> None:
        self.emit(
            EventType.PROTOCOL_VIOLATION,
            {
                "reason": reason,
                "detail": detail,
                "raw_preview": raw[:RAW_PREVIEW_BYTES].hex() or None,
            },
        )

    async def read(self, size: int) -> bytes:
        data = await self.buffer.read_exactly(size)
        if data is None:
            raise IncompleteMessageError("connection closed")
        return data

    async def run(self) -> None:
        server_minor = int(self.settings.version.split(".")[1])
        await self.connection.write(f"RFB 003.{server_minor:03d}\n".encode())
        try:
            try:
                line = await self.buffer.read_exactly(12)
            except IncompleteMessageError:
                rest = self.buffer.switch(self.buffer.stream)
                self.violation("vnc_invalid_version", "closed before a version line", rest)
                return
            if line is None:
                return
            version = parse_version(line)
            if version is None:
                self.violation("vnc_invalid_version", None, line)
                return
            self.emit(
                EventType.CLIENT_IDENTIFIED,
                {"software": line.decode("ascii").strip(), "detail": None},
            )
            minor = effective_minor(server_minor, version)
            if not await self._security(minor):
                return
            await self.read(1)  # ClientInit: whether to share the desktop
            await self._server_init()
            await self._messages()
        except IncompleteMessageError:
            return
        finally:
            self._record_typed(self.keyboard.flush())

    # Security

    async def _security(self, minor: int) -> bool:
        offered = SECURITY_VNC if self.settings.authentication == "vnc" else SECURITY_NONE
        if minor == 3:
            await self.connection.write(struct.pack(">I", offered))
            chosen = offered
        else:
            await self.connection.write(bytes([1, offered]))
            chosen = (await self.read(1))[0]
        if chosen != offered:
            name = SECURITY_TYPE_NAMES.get(chosen, str(chosen))
            if chosen == SECURITY_NONE:
                self.emit(
                    EventType.EXPLOIT_ATTEMPT,
                    {
                        "category": "authentication_bypass",
                        "rule_id": "vnc-auth-bypass",
                        "description": "Chose no authentication although the server did not "
                        "offer it, as exploits of CVE-2006-2369 in RealVNC 4.1.1 do",
                        "confidence": "high",
                        "location": "security_type",
                        "evidence": f"offered {SECURITY_TYPE_NAMES[offered]}, chose {name}",
                    },
                )
            else:
                self.violation("vnc_invalid_security_type", name)
            await self._refuse(minor, "Security type not supported")
            return False
        if chosen == SECURITY_NONE:
            record_login(self.session, method="none", username="", allowed=True)
            if minor == 8:
                await self.connection.write(struct.pack(">I", 0))
            return True
        challenge = os.urandom(16)
        await self.connection.write(challenge)
        answer = await self.read(16)
        rules = self.settings.credentials
        password = recover_password(rules, challenge, answer)
        allowed = password_allowed(rules, password)
        if not self.session.closed:
            record_login(
                self.session,
                method="vnc",
                username="",
                password=password,
                credential_hash=john_hash(challenge, answer),
                allowed=allowed,
            )
        if allowed:
            await self.connection.write(struct.pack(">I", 0))
            return True
        if self.settings.failure_delay_seconds:
            await asyncio.sleep(self.settings.failure_delay_seconds)
        await self._refuse(minor, "Authentication failed")
        return False

    async def _refuse(self, minor: int, reason: str) -> None:
        message = struct.pack(">I", 1)
        if minor == 8:
            message += struct.pack(">I", len(reason)) + reason.encode()
        await self.connection.write(message)

    async def _server_init(self) -> None:
        name = self.settings.desktop_name.encode("ascii")
        await self.connection.write(
            struct.pack(">HH", self.settings.width, self.settings.height)
            + SERVER_PIXEL_FORMAT.pack()
            + struct.pack(">I", len(name))
            + name
        )

    # Client messages

    async def _messages(self) -> None:
        while True:
            kind = await self.buffer.read_exactly(1)
            if kind is None:
                return
            message = kind[0]
            if message == SET_PIXEL_FORMAT:
                data = await self.read(19)
                pixel_format = PixelFormat.unpack(data[3:])
                problem = pixel_format.problem
                if problem is not None:
                    self.violation("vnc_unsupported_pixel_format", problem, kind + data)
                    return
                self.pixel_format = pixel_format
            elif message == SET_ENCODINGS:
                (count,) = struct.unpack(">xH", await self.read(3))
                if count > MAX_ENCODINGS:
                    self.violation("vnc_too_many_encodings", str(count))
                    return
                data = await self.read(4 * count)
                self.encodings = set(struct.unpack(f">{count}i", data))
            elif message == FRAMEBUFFER_UPDATE_REQUEST:
                incremental, x, y, width, height = struct.unpack(">BHHHH", await self.read(9))
                if not incremental:
                    await self._update(x, y, width, height)
            elif message == KEY_EVENT:
                down, keysym = struct.unpack(">B2xI", await self.read(7))
                self._record_typed(self.keyboard.event(keysym, bool(down)))
            elif message == POINTER_EVENT:
                await self.read(5)
            elif message == CLIENT_CUT_TEXT:
                (length,) = struct.unpack(">3xI", await self.read(7))
                extended = bool(length & 0x80000000)
                if extended:  # the extended clipboard sends the length negated
                    length = 0x100000000 - length
                if length > MAX_CUT_TEXT:
                    self.violation("vnc_clipboard_too_large", str(length))
                    return
                text = await self.read(length)
                self._record_clipboard(text, extended)
            else:
                self.violation("vnc_unknown_message", f"type {message}", kind)
                return

    async def _update(self, x: int, y: int, width: int, height: int) -> None:
        """Answer a full update request with the plain desktop, clipped to the screen."""
        right = min(x + width, self.settings.width)
        bottom = min(y + height, self.settings.height)
        if right <= x or bottom <= y:
            return
        width, height = right - x, bottom - y
        pixel = self.pixel_format.pixel(self.settings.background_rgb)
        header = struct.pack(">BxHHHHH", 0, 1, x, y, width, height)
        if ENCODING_RRE in self.encodings:
            body = struct.pack(">i", ENCODING_RRE) + struct.pack(">I", 0) + pixel
        elif self.raw_updates > 0:
            self.raw_updates -= 1
            body = struct.pack(">i", ENCODING_RAW) + pixel * (width * height)
        else:
            return
        await self.connection.write(header + body)

    # Recording

    def _record_typed(self, line: str | None) -> None:
        if line:
            self.emit(
                EventType.COMMAND_EXECUTED,
                {"command": line, "working_directory": None},
                ("vnc:keyboard",),
            )

    def _record_clipboard(self, text: bytes, extended: bool) -> None:
        if extended:
            command = f"clipboard in the extended format, {len(text)} bytes"
        else:
            command = text.decode("latin-1")
        if command:
            self.emit(
                EventType.COMMAND_EXECUTED,
                {"command": command, "working_directory": None},
                ("vnc:clipboard",),
            )


class VNCHoneypot(NetworkHoneypot):
    """VNC server that records passwords, keystrokes and clipboard text."""

    metadata = PluginMetadata(
        id="vnc",
        name="VNC honeypot",
        version="0.1.0",
        description=(
            "VNC server that records passwords as crackable hashes and, for logins the "
            "credential rules accept, a plain desktop on which keystrokes and clipboard "
            "text are recorded."
        ),
        category=PluginCategory.NETWORK,
        protocols=(ProtocolSpec(name="vnc", transport=Transport.TCP, default_port=5900),),
        interaction_levels=frozenset({InteractionLevel.APPLICATION}),
        settings_model=VNCSettings,
    )

    def __init__(self, context: PluginContext) -> None:
        super().__init__(context)
        if not isinstance(context.settings, VNCSettings):
            raise PluginError("VNC honeypot received settings of the wrong type")
        self._settings = context.settings

    @property
    def interaction_level(self) -> InteractionLevel:
        return InteractionLevel.APPLICATION

    async def handle_connection(self, connection: TCPConnection, session: Session) -> None:
        await VNCSession(self._settings, connection, session).run()
