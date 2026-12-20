"""The Modbus/TCP honeypot plugin: a controller whose process anyone can change.

Modbus has no logins, so every request is answered. Writes are kept in memory for the
source address that sent them and change the simulated process it sees.
"""

from honeypot.common.errors import PluginError
from honeypot.deception.database.common import SourceStates
from honeypot.deception.ics.common import (
    EnumerationLog,
    record_command,
    record_finding,
    record_violation,
)
from honeypot.deception.ics.modbus.codec import (
    HEADER_BYTES,
    Exception_,
    Header,
    ModbusFrameError,
    frame,
    function_name,
    parse_header,
)
from honeypot.deception.ics.modbus.device import Controller, DeviceState, Request
from honeypot.deception.ics.modbus.settings import ModbusSettings
from honeypot.deception.iot.common import Enumeration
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

SCAN_THRESHOLD = 5
"""Different units, or addresses the device lacks, that make a session a scan."""


class ScanDetector:
    """Notices sessions that search for units, functions or addresses."""

    def __init__(self) -> None:
        self._seen: dict[str, set[object]] = {}

    def observe(self, request: Request, answer: bytes | None) -> list[Enumeration]:
        refused = answer[1] if answer is not None and answer[0] & 0x80 else 0
        found = self._add("unit", request.unit, "Tried several unit ids to find devices")
        if refused == Exception_.ILLEGAL_FUNCTION:
            found += self._add(
                "function", request.function, "Tried several functions the device does not support"
            )
        if refused == Exception_.ILLEGAL_DATA_ADDRESS:
            found += self._add(
                "address",
                (request.function, request.data[:4]),
                "Tried several addresses the device does not have",
            )
        return found

    def _add(self, kind: str, item: object, description: str) -> list[Enumeration]:
        seen = self._seen.setdefault(kind, set())
        if len(seen) >= SCAN_THRESHOLD or item in seen:
            return []
        seen.add(item)
        if len(seen) < SCAN_THRESHOLD:
            return []
        return [Enumeration(f"modbus-{kind}-scan", "device_enumeration", description)]


class ModbusHoneypot(NetworkHoneypot):
    """Industrial controller that records what is read, written and probed over Modbus."""

    metadata = PluginMetadata(
        id="modbus",
        name="Modbus honeypot",
        version="0.1.0",
        description=(
            "Industrial controller speaking Modbus/TCP. It runs a simulated process whose "
            "values anyone can read and change, records every request, and recognises writes, "
            "attempts to silence or program the controller, and scans."
        ),
        category=PluginCategory.ICS,
        protocols=(ProtocolSpec(name="modbus", transport=Transport.TCP, default_port=5020),),
        interaction_levels=frozenset({InteractionLevel.APPLICATION}),
        settings_model=ModbusSettings,
    )

    def __init__(self, context: PluginContext) -> None:
        super().__init__(context)
        if not isinstance(context.settings, ModbusSettings):
            raise PluginError("Modbus honeypot received settings of the wrong type")
        self._controller = Controller(context.settings.load_device_profile())
        self._states = SourceStates(DeviceState, context.settings.max_tracked_sources)

    @property
    def interaction_level(self) -> InteractionLevel:
        return InteractionLevel.APPLICATION

    async def handle_connection(self, connection: TCPConnection, session: Session) -> None:
        buffer = StreamBuffer(connection)
        scans = ScanDetector()
        enumerations = EnumerationLog()
        while True:
            raw = b""
            try:
                raw = await buffer.read_exactly(HEADER_BYTES) or b""
                if not raw:
                    return
                header = parse_header(raw)
                pdu = await buffer.read_exactly(header.pdu_length)
                if pdu is None:
                    raise IncompleteMessageError("connection closed after the header")
            except IncompleteMessageError as exc:
                record_violation(session, "modbus_incomplete", str(exc), raw)
                return
            except ModbusFrameError as exc:
                record_violation(session, "modbus_malformed", str(exc), raw)
                return
            answer = self._answer(header, pdu, session, scans, enumerations)
            if answer is not None:
                await connection.write(frame(header, answer))

    def _answer(
        self,
        header: Header,
        pdu: bytes,
        session: Session,
        scans: ScanDetector,
        enumerations: EnumerationLog,
    ) -> bytes | None:
        request = Request(header.unit, pdu[0], pdu[1:])
        answer = self._controller.handle(request, self._states.get(session.source.ip))
        name = function_name(request.function)
        arguments = request.arguments or (f"data={request.data.hex()}" if request.data else "")
        record_command(
            session, f"{name} unit={request.unit} {arguments}".rstrip(), tags=[request.tag]
        )
        if request.finding is not None:
            record_finding(session, request.finding, "request")
        found = [request.enumeration] if request.enumeration is not None else []
        for enumeration in found + scans.observe(request, answer):
            enumerations.record(session, enumeration, name)
        return answer
