"""The CoAP honeypot plugin: an IoT device that anyone can read and control.

Clients list the device's resources, read them and change them over UDP. Changes
are kept per source address, so that an attacker sees their own. Nothing is
forwarded: a request to act as a proxy is recorded and refused.

UDP sources are easily spoofed, and open CoAP devices are used to amplify
reflection attacks. A reply that would exceed the listener's byte budget is
therefore sent in smaller blocks, which only a client that receives them asks for.
"""

import hashlib
import secrets
from collections import OrderedDict
from dataclasses import dataclass, field
from weakref import WeakKeyDictionary

from honeypot.common.errors import PluginError
from honeypot.deception.database.common import SourceStates
from honeypot.deception.iot.coap import rules
from honeypot.deception.iot.coap.codec import (
    ACCEPT,
    BAD_OPTION,
    BAD_REQUEST,
    BLOCK1,
    BLOCK2,
    CHANGED,
    CONTENT,
    CONTENT_FORMAT,
    CONTINUE,
    EMPTY,
    GET,
    IF_MATCH,
    IF_NONE_MATCH,
    LINK_FORMAT,
    METHOD_NAMES,
    METHOD_NOT_ALLOWED,
    NOT_ACCEPTABLE,
    NOT_FOUND,
    OPTION_NAMES,
    POST,
    PRECONDITION_FAILED,
    PROXY_SCHEME,
    PROXY_URI,
    PROXYING_NOT_SUPPORTED,
    PUT,
    REQUEST_ENTITY_INCOMPLETE,
    REQUEST_ENTITY_TOO_LARGE,
    URI_HOST,
    URI_PATH,
    URI_PORT,
    URI_QUERY,
    Block,
    BlockError,
    CoAPError,
    Message,
    Type,
    code_name,
    decode,
    decode_header,
    is_request,
    option_text,
    uint,
)
from honeypot.deception.iot.coap.settings import (
    DISCOVERY_PATH,
    TEXT,
    CoAPSettings,
    Resource,
)
from honeypot.deception.iot.common import (
    DETECTION_CHARACTERS,
    EVIDENCE_LIMIT,
    RAW_PREVIEW_BYTES,
    UPLOAD_THRESHOLD,
    Finding,
    payload_text,
)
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

LARGEST_BLOCK = 6
"""Size exponent of a 1024-byte block, the largest there is."""
STORED_PAYLOAD_LIMIT = 1024
"""A larger body is accepted and recorded, but the resource keeps its old value."""
REMEMBERED_MESSAGES = 16
"""Message ids per session whose retransmissions are answered again, not recorded."""
MAX_SEEN_TRANSFERS = 256
_UNDERSTOOD_CRITICAL = frozenset(
    {
        IF_MATCH,
        URI_HOST,
        IF_NONE_MATCH,
        URI_PORT,
        URI_PATH,
        URI_QUERY,
        ACCEPT,
        BLOCK2,
        BLOCK1,
        PROXY_URI,
        PROXY_SCHEME,
    }
)


@dataclass
class Upload:
    """A request body that is arriving in blocks."""

    path: str
    method: int
    body: bytearray = field(default_factory=bytearray)


@dataclass
class SourceState:
    """What one source address changed, and the body it is sending."""

    values: dict[str, tuple[bytes, int]] = field(default_factory=dict)
    upload: Upload | None = None


@dataclass
class Response:
    code: int
    payload: bytes = b""
    content_format: int | None = None
    block1: Block | None = None
    block2: Block | None = None
    """The block the client asked for, if it asked for one."""


@dataclass
class Prepared:
    """An answered message, kept to answer its retransmissions."""

    digest: bytes
    response: Response
    type: Type
    message_id: int
    token: bytes


@dataclass
class SessionState:
    answered: OrderedDict[int, Prepared] = field(default_factory=OrderedDict)
    seen_rules: set[str] = field(default_factory=set)
    transfers: set[tuple[int, str]] = field(default_factory=set)
    """Transfers in blocks that are already recorded, by option and path."""


def path_segments(message: Message) -> list[str]:
    return [option_text(URI_PATH, value) for value in message.values(URI_PATH)]


def path_text(segments: list[str]) -> str:
    """A path in which a slash inside a segment cannot be taken for a separator."""
    return "/".join(segment.replace("%", "%25").replace("/", "%2F") for segment in segments)


def link_matches(resource: Resource, query: list[str]) -> bool:
    """Whether a resource passes the filter of a discovery request (RFC 6690)."""
    attributes = {
        "href": f"/{resource.path}",
        "rt": resource.resource_type,
        "if": resource.interface,
        "ct": str(resource.content_format),
    }
    for item in query:
        name, separator, wanted = item.partition("=")
        if not separator or name not in attributes:
            continue
        value = attributes[name]
        if value is None:
            return False
        if wanted.endswith("*"):
            if not value.startswith(wanted[:-1]):
                return False
        elif value != wanted:
            return False
    return True


def link(resource: Resource) -> str:
    parts = [f"</{resource.path}>"]
    if resource.resource_type is not None:
        parts.append(f'rt="{resource.resource_type}"')
    if resource.interface is not None:
        parts.append(f'if="{resource.interface}"')
    parts.append(f"ct={resource.content_format}")
    return ";".join(parts)


class CoAPHoneypot(NetworkHoneypot):
    """IoT device that records CoAP requests."""

    metadata = PluginMetadata(
        id="coap",
        name="CoAP honeypot",
        version="0.1.0",
        description=(
            "IoT device with readable and writable CoAP resources over UDP. It records "
            "requests and uploads, recognises discovery, device control, firmware updates "
            "and download commands, and never acts as a proxy."
        ),
        category=PluginCategory.IOT,
        protocols=(ProtocolSpec(name="coap", transport=Transport.UDP, default_port=5683),),
        interaction_levels=frozenset({InteractionLevel.APPLICATION}),
        settings_model=CoAPSettings,
    )

    def __init__(self, context: PluginContext) -> None:
        super().__init__(context)
        if not isinstance(context.settings, CoAPSettings):
            raise PluginError("CoAP honeypot received settings of the wrong type")
        self._settings = context.settings
        self._resources = {resource.path: resource for resource in context.settings.resources}
        self._sources = SourceStates(SourceState, context.settings.max_tracked_sources)
        self._states: WeakKeyDictionary[Session, SessionState] = WeakKeyDictionary()
        self._next_message_id = secrets.randbelow(0x10000)

    @property
    def interaction_level(self) -> InteractionLevel:
        return InteractionLevel.APPLICATION

    async def handle_datagram(self, data: bytes, session: Session, reply: DatagramReply) -> None:
        state = self._states.setdefault(session, SessionState())
        try:
            kind, code, message_id = decode_header(data)
        except CoAPError as exc:
            self._violation(session, "coap_malformed", str(exc), data)
            return
        reset = Message(Type.RST, EMPTY, message_id).encode()
        try:
            message = decode(data)
        except CoAPError as exc:
            self._violation(session, "coap_malformed", str(exc), data)
            if kind is Type.CON:
                reply(reset)
            return
        if code == EMPTY:
            if kind is Type.CON:
                self._ping(session, state)
                reply(reset)
            return
        if not is_request(code) or kind in (Type.ACK, Type.RST):
            # Possibly a reflection off a real device, so it gets no answer.
            self._violation(
                session,
                "coap_unexpected_message",
                f"{kind.name} with code {code_name(code)}",
                data,
            )
            return
        self._request(message, data, session, state, reply)

    def _request(
        self,
        message: Message,
        data: bytes,
        session: Session,
        state: SessionState,
        reply: DatagramReply,
    ) -> None:
        digest = hashlib.sha256(data).digest()
        known = state.answered.get(message.message_id)
        if known is not None and known.digest == digest:
            self._send(known, reply)
            return
        source = self._sources.get(session.source.ip)
        body = message.payload
        complete = True
        try:
            block1 = self._block(message, BLOCK1)
            block2 = self._block(message, BLOCK2)
        except BlockError as exc:
            self._violation(session, "coap_malformed", str(exc), data)
            block1 = block2 = None
            response = Response(BAD_REQUEST)
        else:
            refusal = self._refusal(message)
            if refusal is not None:
                response, complete = Response(refusal), block1 is None
            elif block1 is not None and message.code in (PUT, POST):
                received = self._receive_block(message, block1, source)
                if isinstance(received, Response):
                    response, complete = received, False
                else:
                    body = received
                    response = self._answer(message, body, source)
                    response.block1 = block1
            else:
                response = self._answer(message, body, source)
            response.block2 = block2
        if message.type is Type.CON:
            kind, message_id = Type.ACK, message.message_id
        else:
            kind, message_id = Type.NON, self._new_message_id()
        prepared = Prepared(digest, response, kind, message_id, message.token)
        state.answered[message.message_id] = prepared
        state.answered.move_to_end(message.message_id)
        while len(state.answered) > REMEMBERED_MESSAGES:
            state.answered.popitem(last=False)
        sent = self._send(prepared, reply)
        self._record(session, state, message, block1, block2, body, complete=complete, sent=sent)

    # Answering

    @staticmethod
    def _block(message: Message, number: int) -> Block | None:
        value = message.first(number)
        return None if value is None else Block.decode(value)

    def _new_message_id(self) -> int:
        self._next_message_id = (self._next_message_id + 1) & 0xFFFF
        return self._next_message_id

    @staticmethod
    def _refusal(message: Message) -> int | None:
        """The error for a request whose options rule out a normal answer."""
        numbers = {number for number, _ in message.options}
        if any(number & 1 and number not in _UNDERSTOOD_CRITICAL for number in numbers):
            return BAD_OPTION
        if PROXY_URI in numbers or PROXY_SCHEME in numbers:
            return PROXYING_NOT_SUPPORTED
        return None

    def _receive_block(
        self, message: Message, block: Block, source: SourceState
    ) -> bytes | Response:
        """Add a block to the body. Returns the whole body once it is complete."""
        path = path_text(path_segments(message))
        resource = self._resources.get(path)
        if resource is None or not resource.writable:
            source.upload = None
            return self._answer(message, b"", source)
        if block.number == 0:
            source.upload = Upload(path, message.code)
        upload = source.upload
        if (
            upload is None
            or (upload.path, upload.method) != (path, message.code)
            or block.offset != len(upload.body)
            or (block.more and len(message.payload) != block.size)
            or len(message.payload) > block.size
        ):
            source.upload = None
            return Response(REQUEST_ENTITY_INCOMPLETE, block1=block)
        if len(upload.body) + len(message.payload) > self._settings.max_upload_bytes:
            source.upload = None
            return Response(REQUEST_ENTITY_TOO_LARGE, block1=block)
        upload.body += message.payload
        if block.more:
            return Response(CONTINUE, block1=block)
        source.upload = None
        return bytes(upload.body)

    def _answer(self, message: Message, body: bytes, source: SourceState) -> Response:
        path = path_text(path_segments(message))
        if path == DISCOVERY_PATH:
            if message.code != GET:
                return Response(METHOD_NOT_ALLOWED)
            query = [option_text(URI_QUERY, value) for value in message.values(URI_QUERY)]
            links = ",".join(
                link(resource)
                for resource in self._settings.resources
                if link_matches(resource, query)
            )
            return self._content(message, links.encode(), LINK_FORMAT)
        resource = self._resources.get(path)
        if resource is None:
            # If-Match asks for a resource that exists (RFC 7252, section 5.10.8.1).
            missing = bool(message.values(IF_MATCH)) and message.code != GET
            return Response(PRECONDITION_FAILED if missing else NOT_FOUND)
        if message.code == GET:
            value = source.values.get(path)
            if value is None:
                value = (resource.payload.encode("utf-8"), resource.content_format)
            return self._content(message, *value)
        if message.code not in (PUT, POST) or not resource.writable:
            return Response(METHOD_NOT_ALLOWED)
        # The device sends no ETags, so only an empty If-Match can match.
        etags = message.values(IF_MATCH)
        if message.values(IF_NONE_MATCH) or (etags and b"" not in etags):
            return Response(PRECONDITION_FAILED)
        if len(body) <= STORED_PAYLOAD_LIMIT:
            content_format = message.uint(CONTENT_FORMAT)
            if content_format is None or content_format > 0xFFFF:
                content_format = TEXT
            source.values[path] = (body, content_format)
        return Response(CHANGED)

    @staticmethod
    def _content(message: Message, payload: bytes, content_format: int) -> Response:
        accept = message.uint(ACCEPT)
        if accept is not None and accept != content_format:
            return Response(NOT_ACCEPTABLE)
        return Response(CONTENT, payload, content_format)

    # Sending

    def _send(self, prepared: Prepared, reply: DatagramReply) -> bool:
        """Send the response, in the largest block that the byte budget allows."""
        previous = b""
        for encoded in self._encodings(prepared):
            if encoded == previous:
                continue
            if reply(encoded):
                return True
            previous = encoded
        return False

    @staticmethod
    def _encodings(prepared: Prepared) -> list[bytes]:
        response = prepared.response

        def encode(code: int, options: list[tuple[int, bytes]], payload: bytes = b"") -> bytes:
            if response.block1 is not None:
                options = [*options, (BLOCK1, response.block1.encode())]
            return Message(
                prepared.type, code, prepared.message_id, prepared.token, options, payload
            ).encode()

        if response.code != CONTENT:
            return [encode(response.code, [])]
        wanted = response.block2 or Block(0, False, LARGEST_BLOCK)
        if wanted.offset and wanted.offset >= len(response.payload):
            return [encode(BAD_REQUEST, [])]
        encodings = []
        for exponent in range(wanted.exponent, -1, -1):
            size = 1 << (exponent + 4)
            end = wanted.offset + size
            more = end < len(response.payload)
            options = [(CONTENT_FORMAT, uint(response.content_format or 0))]
            if more or response.block2 is not None:
                block = Block(wanted.offset // size, more, exponent)
                options.append((BLOCK2, block.encode()))
            encodings.append(encode(CONTENT, options, response.payload[wanted.offset : end]))
        return encodings

    # Recording

    def _ping(self, session: Session, state: SessionState) -> None:
        if "coap-ping" in state.seen_rules:
            return
        state.seen_rules.add("coap-ping")
        session.emit(
            EventType.SERVICE_ENUMERATED,
            {
                "category": "fingerprinting",
                "rule_id": "coap-ping",
                "description": "Empty message that tests whether a CoAP server answers",
                "resource": "/",
            },
        )

    def _record(
        self,
        session: Session,
        state: SessionState,
        message: Message,
        block1: Block | None,
        block2: Block | None,
        body: bytes,
        *,
        complete: bool,
        sent: bool,
    ) -> None:
        """Record a request. Later blocks of a transfer are part of its first request."""
        segments = path_segments(message)
        path = path_text(segments)
        query = "&".join(option_text(URI_QUERY, value) for value in message.values(URI_QUERY))
        method = METHOD_NAMES.get(message.code, code_name(message.code))
        related: str | None = None
        if not self._continues(state, path, block1, block2):
            related = self._record_request(session, message, method, path, query, sent=sent)
        in_blocks = block1 is not None and message.code in (PUT, POST)
        if complete and body and (len(body) >= UPLOAD_THRESHOLD or in_blocks):
            session.emit(
                EventType.FILE_UPLOADED,
                {
                    "filename": f"/{path}",
                    "size": len(body),
                    "sha256": hashlib.sha256(body).hexdigest(),
                    "content_type": None,
                    "truncated": False,
                },
                content=body,
            )
        resource = self._resources.get(path)
        text = f"{query} {body[:DETECTION_CHARACTERS].decode('utf-8', 'replace')}".strip()
        findings = rules.request_findings(
            method,
            path,
            segments,
            text,
            writable=resource is not None and resource.writable,
        )
        for finding in findings:
            self._record_finding(session, state, finding, related)
        enumeration = rules.discovery(method, path)
        if enumeration is not None and enumeration.rule_id not in state.seen_rules:
            state.seen_rules.add(enumeration.rule_id)
            self._enumerated(
                session,
                enumeration.category,
                enumeration.rule_id,
                enumeration.description,
                f"/{path}",
                related,
            )
        proxy = message.first(PROXY_URI) or message.first(PROXY_SCHEME)
        if proxy is not None:
            self._enumerated(
                session,
                "proxy_probe",
                "coap-proxy-request",
                "Request that tests whether the device forwards requests to other hosts",
                option_text(PROXY_URI, proxy),
                related,
            )

    @staticmethod
    def _continues(
        state: SessionState, path: str, block1: Block | None, block2: Block | None
    ) -> bool:
        for number, block in ((BLOCK1, block1), (BLOCK2, block2)):
            if block is not None and block.number > 0 and (number, path) in state.transfers:
                return True
        if len(state.transfers) < MAX_SEEN_TRANSFERS - 1:
            state.transfers.update({(BLOCK1, path), (BLOCK2, path)})
        return False

    @staticmethod
    def _record_request(
        session: Session, message: Message, method: str, path: str, query: str, *, sent: bool
    ) -> str:
        host = message.first(URI_HOST)
        payload = message.payload
        event = session.emit(
            EventType.REQUEST_RECEIVED,
            {
                "method": method,
                "target": f"/{path}?{query}" if query else f"/{path}",
                "path": f"/{path}",
                "query": query or None,
                "host": None if host is None else option_text(URI_HOST, host),
                "headers": [
                    (OPTION_NAMES.get(number, f"Option-{number}"), option_text(number, value))
                    for number, value in message.options
                    if number not in (URI_HOST, URI_PATH, URI_QUERY)
                ],
                "body_size": len(payload),
                "body_sha256": hashlib.sha256(payload).hexdigest() if payload else None,
                "body_preview": payload_text(payload) if payload else None,
            },
            tags=[] if sent else ["coap:suppressed"],
        )
        return str(event.event_id)

    @staticmethod
    def _record_finding(
        session: Session, state: SessionState, finding: Finding, related: str | None
    ) -> None:
        if finding.rule_id in state.seen_rules:
            return
        state.seen_rules.add(finding.rule_id)
        session.emit(
            EventType.EXPLOIT_ATTEMPT,
            {
                "category": finding.category,
                "rule_id": finding.rule_id,
                "description": finding.description,
                "confidence": finding.confidence,
                "location": "request",
                "evidence": finding.evidence[:EVIDENCE_LIMIT],
                "related_event_id": related,
            },
        )

    @staticmethod
    def _enumerated(
        session: Session,
        category: str,
        rule_id: str,
        description: str,
        resource: str,
        related: str | None,
    ) -> None:
        session.emit(
            EventType.SERVICE_ENUMERATED,
            {
                "category": category,
                "rule_id": rule_id,
                "description": description,
                "resource": resource,
                "related_event_id": related,
            },
        )

    @staticmethod
    def _violation(session: Session, reason: str, detail: str, data: bytes) -> None:
        session.emit(
            EventType.PROTOCOL_VIOLATION,
            {
                "reason": reason,
                "detail": detail,
                "raw_preview": data[:RAW_PREVIEW_BYTES].hex() or None,
            },
        )
