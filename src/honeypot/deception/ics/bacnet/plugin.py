"""The BACnet/IP honeypot plugin: a building automation controller.

The device answers whoever asks and nobody else: it sends no broadcasts, keeps no
subscriptions and routes nothing, because UDP source addresses can be forged.
"""

from weakref import WeakKeyDictionary

from honeypot.common.errors import PluginError
from honeypot.deception.auth import record_login
from honeypot.deception.database.common import SourceStates
from honeypot.deception.ics.bacnet.codec import (
    BVLC,
    NPDU,
    BACnetError,
    bvlc,
    encode_npdu,
    parse_bvlc,
    parse_npdu,
)
from honeypot.deception.ics.bacnet.device import Device, Outcome, Request
from honeypot.deception.ics.bacnet.objects import DeviceState, Objects
from honeypot.deception.ics.bacnet.settings import BACnetSettings
from honeypot.deception.ics.common import (
    EnumerationLog,
    record_command,
    record_finding,
    record_violation,
)
from honeypot.deception.iot.common import Enumeration, Finding
from honeypot.network.udp import DatagramReply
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

ALL_NETWORKS = 0xFFFF
_REFUSALS = {
    BVLC.WRITE_BROADCAST_TABLE: 0x0010,
    BVLC.READ_BROADCAST_TABLE: 0x0020,
    BVLC.REGISTER_FOREIGN_DEVICE: 0x0030,
    BVLC.READ_FOREIGN_DEVICES: 0x0040,
    BVLC.DELETE_FOREIGN_DEVICE: 0x0050,
    BVLC.DISTRIBUTE_BROADCAST: 0x0060,
}
"""Requests to a broadcast manager, with the code that refuses each."""


class BACnetHoneypot(NetworkHoneypot):
    """Building controller that records what is searched, read, written and controlled."""

    metadata = PluginMetadata(
        id="bacnet",
        name="BACnet honeypot",
        version="0.1.0",
        description=(
            "Building automation controller speaking BACnet/IP. It runs a simulated "
            "ventilation unit whose values anyone can read and change, records every request, "
            "and recognises writes, restarts and attempts to silence the device."
        ),
        category=PluginCategory.ICS,
        protocols=(ProtocolSpec(name="bacnet", transport=Transport.UDP, default_port=47808),),
        interaction_levels=frozenset({InteractionLevel.APPLICATION}),
        settings_model=BACnetSettings,
    )

    def __init__(self, context: PluginContext) -> None:
        super().__init__(context)
        if not isinstance(context.settings, BACnetSettings):
            raise PluginError("BACnet honeypot received settings of the wrong type")
        settings = context.settings
        objects = Objects(settings.load_device_profile(), settings.device_id)
        self._device = Device(objects, settings.password)
        self._states = SourceStates(DeviceState, settings.max_tracked_sources)
        self._enumerations: WeakKeyDictionary[Session, EnumerationLog] = WeakKeyDictionary()

    @property
    def interaction_level(self) -> InteractionLevel:
        return InteractionLevel.APPLICATION

    async def handle_datagram(self, data: bytes, session: Session, reply: DatagramReply) -> None:
        try:
            function, payload = parse_bvlc(data)
            if function in _REFUSALS:
                self._broadcast_management(BVLC(function), payload, session, reply)
                return
            if function == BVLC.FORWARDED:
                # The address of the original sender, which is not trusted to be true.
                payload = payload[6:]
            elif function not in (BVLC.UNICAST, BVLC.BROADCAST):
                record_command(session, f"BVLC FUNCTION {function:#04x}", tags=["ics:connect"])
                return
            npdu = parse_npdu(payload)
        except BACnetError as exc:
            record_violation(session, "bacnet_malformed", str(exc), data)
            return
        if npdu.is_network_message:
            self._network_message(npdu, session)
            return
        outcome = self._device.handle(npdu.payload, self._states.get(session.source.ip))
        if outcome is None:
            record_violation(session, "bacnet_unexpected", "not a request", data)
            return
        self._record(outcome.request, session)
        # The device is not a router, so it ignores requests for other networks.
        if npdu.destination in (None, ALL_NETWORKS):
            self._send(outcome, npdu, reply)

    @staticmethod
    def _send(outcome: Outcome, npdu: NPDU, reply: DatagramReply) -> None:
        """Send the answer, or a short refusal if the limit on replies does not allow it."""
        for answer in (outcome.answer, outcome.abort):
            if outcome.answer is None or answer is None:
                return
            if reply(bvlc(BVLC.UNICAST, encode_npdu(answer, npdu))):
                return

    def _log(self, session: Session) -> EnumerationLog:
        return self._enumerations.setdefault(session, EnumerationLog())

    def _record(self, request: Request, session: Session) -> None:
        record_command(session, request.command, tags=[request.tag])
        if request.password is not None:
            password, allowed = request.password
            record_login(
                session, method="bacnet-password", username="", password=password, allowed=allowed
            )
        if request.finding is not None:
            record_finding(session, request.finding, "request")
        for enumeration in request.enumerations:
            self._log(session).record(session, enumeration, request.command)

    def _network_message(self, npdu: NPDU, session: Session) -> None:
        """Messages between routers, such as the search for them. The device is none."""
        kind = npdu.payload[0]
        command = f"NETWORK MESSAGE {kind:#04x} {npdu.payload[1:].hex()}".rstrip()
        if kind == 0:
            command = "WHO IS ROUTER TO NETWORK"
            self._network_enumeration(command, session)
        record_command(session, command, tags=["ics:connect"])

    def _network_enumeration(self, command: str, session: Session) -> None:
        enumeration = Enumeration(
            "bacnet-network", "network_enumeration", "Asked for other BACnet networks and devices"
        )
        self._log(session).record(session, enumeration, command)

    def _broadcast_management(
        self, function: BVLC, payload: bytes, session: Session, reply: DatagramReply
    ) -> None:
        """Refuse what only a broadcast manager does."""
        command = f"{function.name.replace('_', ' ')} {payload.hex()}".rstrip()
        record_command(session, command, tags=["ics:connect"])
        if function in (BVLC.READ_BROADCAST_TABLE, BVLC.READ_FOREIGN_DEVICES):
            self._network_enumeration(command, session)
        else:
            record_finding(
                session,
                Finding(
                    "bacnet-broadcast-management",
                    "network_intrusion",
                    "Tried to join the BACnet network from outside or to change how it "
                    "distributes broadcasts",
                    "medium",
                    command,
                ),
                "request",
            )
        reply(bvlc(BVLC.RESULT, _REFUSALS[function].to_bytes(2, "big")))
