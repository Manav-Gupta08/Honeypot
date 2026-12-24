"""The S7comm honeypot plugin: a SIMATIC S7 controller.

Anyone can read and change its memory, as on controllers without a password. Changes are
kept in memory for the source address that made them. Blocks that are loaded into it are
hashed and thrown away.
"""

import hashlib
import struct

from honeypot.common.errors import PluginError
from honeypot.deception.auth import record_login
from honeypot.deception.database.common import SourceStates
from honeypot.deception.ics.common import (
    EnumerationLog,
    record_command,
    record_finding,
    record_violation,
)
from honeypot.deception.ics.s7comm.codec import (
    COTP,
    MAX_MESSAGE_BYTES,
    TPKT_HEADER_BYTES,
    Block,
    Function,
    Kind,
    Message,
    S7FrameError,
    connection_confirm,
    cotp_type,
    data_packet,
    disconnect_request,
    parse_connection_request,
    parse_message,
    tpkt_length,
)
from honeypot.deception.ics.s7comm.cpu import CPU, ConnectionState, ControllerState, Request
from honeypot.deception.ics.s7comm.settings import S7commSettings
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

SLOTS = (0, 2)
"""Slots of rack 0 that answer. The CPU is in slot 2; many tools try slot 0 as well."""


class S7Connection:
    """One client: sets up the transport and exchanges messages with the controller."""

    def __init__(
        self, connection: TCPConnection, session: Session, cpu: CPU, state: ControllerState,
        max_block_bytes: int,
    ) -> None:  # fmt: skip
        self._connection = connection
        self._buffer = StreamBuffer(connection)
        self._session = session
        self._cpu = cpu
        self._controller = state
        self._max_block_bytes = max_block_bytes
        self._state = ConnectionState(pdu_size=cpu.device.pdu_size)
        self._enumerations = EnumerationLog()
        self._reference = 0
        self._last = b""

    async def run(self) -> None:
        try:
            if await self._connect():
                while (message := await self._receive()) is not None:
                    await self._answer(message)
        except IncompleteMessageError as exc:
            record_violation(self._session, "s7_incomplete", str(exc), self._last)
        except S7FrameError as exc:
            record_violation(self._session, "s7_malformed", str(exc), self._last)

    async def _packet(self) -> bytes | None:
        header = await self._buffer.read_exactly(TPKT_HEADER_BYTES)
        if header is None:
            return None
        self._last = header
        packet = await self._buffer.read_exactly(tpkt_length(header))
        if packet is None:
            raise IncompleteMessageError("connection closed after a packet header")
        self._last = header + packet
        return packet

    async def _connect(self) -> bool:
        packet = await self._packet()
        if packet is None:
            return False
        if cotp_type(packet) != COTP.CONNECTION_REQUEST:
            raise S7FrameError("the first packet does not ask for a connection")
        request = parse_connection_request(packet)
        target = request.destination
        described = target.hex()
        accepted = len(target) == 2 and target[1] in SLOTS
        if len(target) == 2:
            described += f" (rack {target[1] >> 5}, slot {target[1] & 31})"
        elif target.isascii() and target.decode("ascii").isprintable():
            described = target.decode("ascii")
        record_command(self._session, f"CONNECT tsap={described}", tags=["ics:connect"])
        await self._connection.write(
            connection_confirm(request, 0x4431) if accepted else disconnect_request(request)
        )
        return accepted

    async def _receive(self) -> Message | None:
        """The next message, put together from its packets."""
        raw = b""
        while True:
            packet = await self._packet()
            if packet is None:
                if raw:
                    raise IncompleteMessageError("connection closed between parts of a message")
                return None
            kind = cotp_type(packet)
            if kind == COTP.DISCONNECT_REQUEST:
                return None
            if kind != COTP.DATA or packet[0] < 2:
                raise S7FrameError(f"unexpected COTP packet {packet[1]:#04x}")
            raw += packet[packet[0] + 1 :]
            if len(raw) > MAX_MESSAGE_BYTES:
                raise S7FrameError(f"message longer than {MAX_MESSAGE_BYTES} bytes")
            if packet[2] & 0x80:
                return parse_message(raw)

    async def _send(self, message: Message) -> None:
        await self._connection.write(data_packet(message.encode()))

    async def _answer(self, message: Message) -> None:
        outcome = self._cpu.handle(message, self._state, self._controller)
        self._record(outcome.request)
        await self._send(outcome.answer)
        if outcome.request.download is not None:
            await self._download(outcome.request.download)

    def _record(self, request: Request) -> None:
        record_command(self._session, request.command, tags=[request.tag])
        if request.password is not None:
            password, allowed = request.password
            record_login(
                self._session,
                method="s7-session-password",
                username="",
                password=password,
                allowed=allowed,
            )
        if request.finding is not None:
            record_finding(self._session, request.finding, "request")
        if request.enumeration is not None:
            self._enumerations.record(self._session, request.enumeration, request.command)

    async def _download(self, block: Block) -> None:
        """Fetch a block the client offered. The controller asks for each part."""
        content = bytearray()
        more = truncated = False
        try:
            while True:
                part, more = await self._fetch(block)
                content += part
                if not more:
                    break
                if len(content) >= self._max_block_bytes:
                    truncated = True
                    raise S7FrameError(f"block larger than {self._max_block_bytes} bytes")
        finally:
            if content:
                self._session.emit(
                    EventType.FILE_UPLOADED,
                    {
                        "filename": str(block),
                        "size": len(content),
                        "sha256": hashlib.sha256(content).hexdigest(),
                        "content_type": None,
                        "truncated": truncated or more,
                    },
                    content=content,
                )
        self._cpu.store_block(block, len(content), self._controller)
        await self._ask(Function.DOWNLOAD_ENDED, block)

    async def _fetch(self, block: Block) -> tuple[bytes, bool]:
        answer = await self._ask(Function.DOWNLOAD_BLOCK, block)
        if len(answer.parameters) != 2 or len(answer.data) < 4:
            raise S7FrameError("part of a block cut off")
        (length,) = struct.unpack(">H", answer.data[:2])
        if length != len(answer.data) - 4 or (answer.parameters[1] and not length):
            raise S7FrameError("part of a block has the wrong length")
        return answer.data[4:], bool(answer.parameters[1])

    async def _ask(self, function: Function, block: Block) -> Message:
        self._reference = self._reference % 0xFFFF + 1
        name = block.encode()
        parameters = bytes([function, 0, 1, 0, 0, 0, 0, 0, len(name)]) + name
        await self._send(Message(Kind.JOB, self._reference, parameters))
        answer = await self._receive()
        if answer is None:
            raise IncompleteMessageError("connection closed during a download")
        if (
            answer.kind != Kind.ACK_DATA
            or answer.reference != self._reference
            or answer.parameters[:1] != bytes([function])
            or answer.error
        ):
            raise S7FrameError("the client did not answer a request of a download")
        return answer


class S7commHoneypot(NetworkHoneypot):
    """SIMATIC S7 controller that records reads, writes, programs and control commands."""

    metadata = PluginMetadata(
        id="s7comm",
        name="S7comm honeypot",
        version="0.1.0",
        description=(
            "SIMATIC S7 controller speaking S7comm. It runs a simulated process whose values "
            "anyone can read and change, records every request, password and loaded block, and "
            "recognises writes, stops and changes to the program."
        ),
        category=PluginCategory.ICS,
        protocols=(ProtocolSpec(name="s7comm", transport=Transport.TCP, default_port=10102),),
        interaction_levels=frozenset({InteractionLevel.APPLICATION}),
        settings_model=S7commSettings,
    )

    def __init__(self, context: PluginContext) -> None:
        super().__init__(context)
        if not isinstance(context.settings, S7commSettings):
            raise PluginError("S7comm honeypot received settings of the wrong type")
        self._settings = context.settings
        self._cpu = CPU(context.settings.load_device_profile(), context.settings)
        self._states = SourceStates(ControllerState, context.settings.max_tracked_sources)

    @property
    def interaction_level(self) -> InteractionLevel:
        return InteractionLevel.APPLICATION

    async def handle_connection(self, connection: TCPConnection, session: Session) -> None:
        state = self._states.get(session.source.ip)
        await S7Connection(
            connection, session, self._cpu, state, self._settings.max_block_bytes
        ).run()
