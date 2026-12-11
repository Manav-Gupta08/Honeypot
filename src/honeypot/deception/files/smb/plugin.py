"""The SMB honeypot plugin: a Windows file server that speaks SMB 2.0.2 and 2.1.

Clients that offer only SMB1 are recorded and disconnected, as by a server with SMB1
turned off. Clients that offer SMB2 in an SMB1 negotiate are answered in SMB2.
"""

from honeypot.common.errors import PluginError
from honeypot.deception.files.smb.common import Context, new_server_guid
from honeypot.deception.files.smb.files import now_filetime
from honeypot.deception.files.smb.settings import SMBSettings
from honeypot.deception.files.smb.smb2 import MAX_SIZE, SMB2Handler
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
from honeypot.telemetry.events import Transport

MAX_MESSAGE = MAX_SIZE + 65_536
SESSION_MESSAGE = 0x00
SESSION_REQUEST = 0x81
POSITIVE_RESPONSE = 0x82
KEEP_ALIVE = 0x85
SMB1 = b"\xffSMB"
SMB2 = b"\xfeSMB"
SMB1_NEGOTIATE = 0x72


def smb1_dialects(message: bytes) -> list[str] | None:
    """The dialect names of an SMB1 NEGOTIATE request, or ``None`` if it is not one."""
    if len(message) < 35 or message[4] != SMB1_NEGOTIATE or message[32] != 0:
        return None
    count = int.from_bytes(message[33:35], "little")
    data = message[35 : 35 + count]
    dialects: list[str] = []
    for item in data.split(b"\x00"):
        if item.startswith(b"\x02") and len(dialects) < 64:
            dialects.append(item[1:].decode("latin-1"))
    return dialects


class SMBHoneypot(NetworkHoneypot):
    """Windows file server that records logins, share access and file transfers."""

    metadata = PluginMetadata(
        id="smb",
        name="SMB honeypot",
        version="0.1.0",
        description=(
            "SMB 2 file server that records NTLM logins as crackable hashes, share and "
            "pipe access, RPC interface binds and file uploads and downloads."
        ),
        category=PluginCategory.NETWORK,
        protocols=(
            ProtocolSpec(name="smb", transport=Transport.TCP, default_port=2445),
            ProtocolSpec(name="netbios-ssn", transport=Transport.TCP, default_port=2139),
        ),
        interaction_levels=frozenset({InteractionLevel.APPLICATION}),
        settings_model=SMBSettings,
    )

    def __init__(self, context: PluginContext) -> None:
        super().__init__(context)
        if not isinstance(context.settings, SMBSettings):
            raise PluginError("SMB honeypot received settings of the wrong type")
        self._settings = context.settings
        self._guid = b""
        self._boot_time = 0

    @property
    def interaction_level(self) -> InteractionLevel:
        return InteractionLevel.APPLICATION

    async def prepare(self) -> None:
        self._guid = new_server_guid()
        self._boot_time = now_filetime() - 23 * 864_000_000_000

    async def handle_connection(self, connection: TCPConnection, session: Session) -> None:
        context = Context(self._settings, session, self._guid, self._boot_time)
        handler = SMB2Handler(context)
        buffer = StreamBuffer(connection)
        try:
            while not handler.close_connection:
                try:
                    header = await buffer.read_exactly(4)
                    if header is None:
                        return
                    kind = header[0]
                    length = int.from_bytes(header[1:], "big")
                    if kind not in (SESSION_MESSAGE, SESSION_REQUEST, KEEP_ALIVE):
                        context.recorder.violation("netbios_invalid_type", f"type {kind}", header)
                        return
                    if length > MAX_MESSAGE:
                        context.recorder.violation("smb_message_too_large", str(length), header)
                        return
                    message = await buffer.read_exactly(length) if length else b""
                except IncompleteMessageError:
                    return
                if message is None:
                    return
                if kind == KEEP_ALIVE:
                    continue
                if kind == SESSION_REQUEST:
                    await connection.write(bytes([POSITIVE_RESPONSE, 0, 0, 0]))
                    continue
                reply = await self._answer(handler, context, message)
                if reply is None:
                    return
                await connection.write(len(reply).to_bytes(4, "big") + reply)
        finally:
            handler.finish()

    @staticmethod
    async def _answer(handler: SMB2Handler, context: Context, message: bytes) -> bytes | None:
        if message.startswith(SMB2):
            return await handler.handle(message)
        if message.startswith(SMB1):
            dialects = smb1_dialects(message)
            if dialects is None:
                context.recorder.violation(
                    "smb1_not_supported",
                    f"command {message[4]:#04x}" if len(message) > 4 else None,
                    message,
                )
                return None
            names = ", ".join(name or '""' for name in dialects)
            context.recorder.command(f"NEGOTIATE SMB1 {names}"[:1024])
            reply = handler.negotiate_from_smb1(dialects)
            if reply is None:
                context.recorder.violation("smb1_not_supported", "no SMB2 dialect offered")
            return reply
        context.recorder.violation("smb_unknown_protocol", None, message)
        return None
