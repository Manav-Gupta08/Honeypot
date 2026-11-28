"""The DNS honeypot plugin.

Answers queries over UDP and TCP for the configured zones and refuses everything
else, so it can never be used as an open resolver. Over UDP, replies also pass the
listener's amplification guard: when a reply would exceed the source's byte budget,
a truncated reply (TC set, no records) is offered instead, which a real resolver
answers by retrying over TCP.
"""

import struct
import time
from dataclasses import dataclass, field

from honeypot.common.errors import PluginError
from honeypot.deception.infrastructure.dns.message import (
    CD,
    EDNS_SIZE,
    UDP_DEFAULT_SIZE,
    Edns,
    MessageError,
    Opcode,
    Query,
    Rcode,
    Record,
    RecordClass,
    RecordType,
    Response,
    class_name,
    decode_header,
    decode_query,
    lower,
    name_from_text,
    name_to_text,
    opcode_name,
    rcode_name,
    type_name,
)
from honeypot.deception.infrastructure.dns.settings import DNSSettings
from honeypot.deception.infrastructure.dns.zone import Catalog, txt_data
from honeypot.network.tcp import TCPConnection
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
from honeypot.telemetry.events import EventType, Transport

DEFAULT_PORT = 5053
RAW_PREVIEW_BYTES = 128
_VERSION_NAMES = frozenset({name_from_text("version.bind"), name_from_text("version.server")})
_HOSTNAME_NAMES = frozenset({name_from_text("hostname.bind"), name_from_text("id.server")})


@dataclass
class _Exchange:
    """One query, the response chosen for it and what to record about it."""

    response: Response
    query: Query | None = None
    tags: list[str] = field(default_factory=list)
    udp_limit: int = UDP_DEFAULT_SIZE


async def _read_exactly(connection: TCPConnection, size: int) -> bytes | None:
    data = bytearray()
    while len(data) < size:
        chunk = await connection.read(size - len(data))
        if not chunk:
            return None
        data += chunk
    return bytes(data)


class DNSHoneypot(NetworkHoneypot):
    """Authoritative-only DNS server that records every query."""

    metadata = PluginMetadata(
        id="dns",
        name="DNS honeypot",
        version="0.1.0",
        description=(
            "Authoritative DNS server for configured zones over UDP and TCP. Records "
            "queries, zone transfer attempts, version probes and open resolver probes; "
            "never resolves other names."
        ),
        category=PluginCategory.INFRASTRUCTURE,
        protocols=(
            ProtocolSpec(name="dns", transport=Transport.UDP, default_port=DEFAULT_PORT),
            ProtocolSpec(name="dns", transport=Transport.TCP, default_port=DEFAULT_PORT),
        ),
        interaction_levels=frozenset({InteractionLevel.APPLICATION}),
        settings_model=DNSSettings,
    )

    def __init__(self, context: PluginContext) -> None:
        super().__init__(context)
        if not isinstance(context.settings, DNSSettings):
            raise PluginError("DNS honeypot received settings of the wrong type")
        self._settings = context.settings
        self._catalog: Catalog | None = None

    @property
    def interaction_level(self) -> InteractionLevel:
        return InteractionLevel.APPLICATION

    async def prepare(self) -> None:
        self._catalog = self._settings.build_catalog(serial=int(time.time()))

    async def handle_datagram(self, data: bytes, session: Session, reply: DatagramReply) -> None:
        exchange = self._exchange(data, session)
        if exchange is None:
            return
        payload = exchange.response.encode(exchange.udp_limit)
        truncated = exchange.response.truncated()
        if reply(payload):
            if payload == truncated:
                exchange.tags.append("dns:truncated")
        elif len(truncated) < len(payload) and reply(truncated):
            exchange.tags.append("dns:truncated")
        else:
            exchange.tags.append("dns:suppressed")
        self._record(session, exchange)

    async def handle_connection(self, connection: TCPConnection, session: Session) -> None:
        while True:
            prefix = await _read_exactly(connection, 2)
            if prefix is None:
                return
            (length,) = struct.unpack("!H", prefix)
            message = await _read_exactly(connection, length)
            if message is None:
                self._violation(session, "dns_incomplete_message", "connection closed mid-message")
                return
            exchange = self._exchange(message, session)
            if exchange is None:
                return
            payload = exchange.response.encode()
            # Record first: the write fails if the client has already gone.
            self._record(session, exchange)
            await connection.write(struct.pack("!H", len(payload)) + payload)

    def _exchange(self, data: bytes, session: Session) -> _Exchange | None:
        """Choose the response to a message, or ``None`` to send nothing."""
        try:
            header = decode_header(data)
        except MessageError as exc:
            self._violation(session, "dns_malformed", str(exc), data)
            return None
        if header.is_response:
            self._violation(session, "dns_unexpected_response", "message is a response", data)
            return None
        response = Response(
            id=header.id,
            opcode=header.opcode,
            rcode=Rcode.FORMERR,
            recursion_desired=header.recursion_desired,
            checking_disabled=bool(header.flags & CD),
        )
        try:
            query = decode_query(data)
        except MessageError as exc:
            self._violation(session, "dns_malformed", str(exc), data)
            return _Exchange(response)
        exchange = _Exchange(response, query)
        response.question = query.question
        if query.edns is not None:
            # DNSSEC is not offered, so the DO bit is not echoed (RFC 3225).
            response.edns = Edns(udp_size=EDNS_SIZE)
            exchange.udp_limit = min(query.edns.udp_size, EDNS_SIZE)
            if query.edns.version != 0:
                response.rcode = Rcode.BADVERS
                return exchange
        if header.opcode != Opcode.QUERY:
            response.rcode = Rcode.NOTIMP
            return exchange
        if query.question.cls == RecordClass.CH:
            self._chaos(exchange, query, session)
        elif query.question.cls in (RecordClass.IN, RecordClass.ANY):
            self._internet(exchange, query, session)
        else:
            response.rcode = Rcode.REFUSED
        return exchange

    def _internet(self, exchange: _Exchange, query: Query, session: Session) -> None:
        catalog = self._catalog
        if catalog is None:
            raise RuntimeError("DNS honeypot is not prepared")
        question = query.question
        response = exchange.response
        name = name_to_text(question.name)
        if question.type in (RecordType.AXFR, RecordType.IXFR):
            exchange.tags.append("dns:zone-transfer")
            self._enumerated(
                session,
                "zone_transfer",
                "dns-zone-transfer",
                f"Zone transfer request ({type_name(question.type)})",
                name,
            )
            response.rcode = Rcode.REFUSED
            return
        if question.type == RecordType.ANY:
            exchange.tags.append("dns:any")
        answer = catalog.answer(
            question.name, question.type, minimal_any=self._settings.minimal_any
        )
        if answer is None:
            response.rcode = Rcode.REFUSED
            if query.header.recursion_desired:
                exchange.tags.append("dns:open-resolver")
                self._enumerated(
                    session,
                    "open_resolver",
                    "dns-open-resolver-probe",
                    "Recursive query for a name outside the served zones",
                    name,
                )
            return
        response.rcode = answer.rcode
        response.authoritative = True
        response.answers = answer.answers
        response.authority = answer.authority

    def _chaos(self, exchange: _Exchange, query: Query, session: Session) -> None:
        question = query.question
        response = exchange.response
        key = lower(question.name)
        if key in _VERSION_NAMES:
            text = self._settings.version
            rule_id, description = "dns-version-query", "Server software version query"
        elif key in _HOSTNAME_NAMES:
            text = self._settings.hostname
            rule_id, description = "dns-hostname-query", "Server host name query"
        else:
            response.rcode = Rcode.REFUSED
            return
        exchange.tags.append("dns:fingerprint")
        self._enumerated(session, "fingerprinting", rule_id, description, name_to_text(key))
        if text is None:
            response.rcode = Rcode.REFUSED
            return
        response.rcode = Rcode.NOERROR
        response.authoritative = True
        if question.type in (RecordType.TXT, RecordType.ANY):
            response.answers = [
                Record(question.name, RecordType.TXT, RecordClass.CH, 0, txt_data(text))
            ]

    def _record(self, session: Session, exchange: _Exchange) -> None:
        query = exchange.query
        if query is None:
            return
        session.emit(
            EventType.QUERY_RECEIVED,
            {
                "name": name_to_text(query.question.name),
                "query_type": type_name(query.question.type),
                "query_class": class_name(query.question.cls),
                "opcode": opcode_name(query.header.opcode),
                "recursion_desired": query.header.recursion_desired,
                "response_code": rcode_name(exchange.response.rcode),
                "transaction_id": query.header.id,
            },
            tags=exchange.tags,
        )

    @staticmethod
    def _enumerated(
        session: Session, category: str, rule_id: str, description: str, resource: str
    ) -> None:
        session.emit(
            EventType.SERVICE_ENUMERATED,
            {
                "category": category,
                "rule_id": rule_id,
                "description": description,
                "resource": resource,
            },
        )

    @staticmethod
    def _violation(session: Session, reason: str, detail: str, data: bytes = b"") -> None:
        session.emit(
            EventType.PROTOCOL_VIOLATION,
            {
                "reason": reason,
                "detail": detail,
                "raw_preview": data[:RAW_PREVIEW_BYTES].hex() or None,
            },
        )
