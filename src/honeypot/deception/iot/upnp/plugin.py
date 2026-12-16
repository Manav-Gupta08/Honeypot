"""The UPnP honeypot plugin: a home router that anyone can configure.

SSDP over UDP finds the router, and an HTTP server describes it and takes SOAP
calls. Port mappings are kept in memory per source address and forward nothing, and
event subscriptions are accepted but never served, so no request makes the honeypot
contact another host.

SSDP is a common vector for reflection attacks. Responses are sent one by one until
the listener's byte budget is used up.
"""

import re
import uuid

from honeypot.common.errors import PluginError
from honeypot.deception.database.common import SourceStates
from honeypot.deception.iot.common import (
    EVIDENCE_LIMIT,
    RAW_PREVIEW_BYTES,
    Enumeration,
    Finding,
)
from honeypot.deception.iot.upnp import rules, soap, ssdp
from honeypot.deception.iot.upnp.device import (
    DESCRIPTION_PATH,
    SERVICES,
    ActionError,
    Device,
    SourceState,
)
from honeypot.deception.iot.upnp.settings import UPnPSettings
from honeypot.deception.web.http.profiles import Response
from honeypot.deception.web.http.server import HTTPRequest, HTTPServer
from honeypot.network.tcp import TCPConnection, TCPListener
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
from honeypot.telemetry.events import Event, EventType, Transport

HTTP_PORT = 5000
SUBSCRIPTION_SECONDS = 1800
MAX_ARGUMENT_CHARACTERS = 1024
_XML = 'text/xml; charset="utf-8"'
_HTML = "text/html"
_SUBSCRIPTION_ID = re.compile(r"^uuid:[0-9a-fA-F-]{36}$")
_REASONS = {
    400: "Bad Request",
    404: "Not Found",
    412: "Precondition Failed",
    413: "Content Too Large",
    501: "Not Implemented",
}


def _record_finding(session: Session, finding: Finding, location: str, related: Event) -> None:
    session.emit(
        EventType.EXPLOIT_ATTEMPT,
        {
            "category": finding.category,
            "rule_id": finding.rule_id,
            "description": finding.description,
            "confidence": finding.confidence,
            "location": location,
            "evidence": finding.evidence[:EVIDENCE_LIMIT],
            "related_event_id": str(related.event_id),
        },
    )


def _record_enumeration(
    session: Session, enumeration: Enumeration, resource: str, related: Event
) -> None:
    session.emit(
        EventType.SERVICE_ENUMERATED,
        {
            "category": enumeration.category,
            "rule_id": enumeration.rule_id,
            "description": enumeration.description,
            "resource": resource,
            "related_event_id": str(related.event_id),
        },
    )


class UPnPServer(HTTPServer):
    """Serves the router's description and answers its SOAP calls."""

    def __init__(self, settings: UPnPSettings, device: Device) -> None:
        super().__init__(settings)
        self.settings = settings
        self.device = device
        self._states = SourceStates(device.new_state, settings.max_tracked_sources)

    def response_headers(self, response: Response, *, keep_alive: bool) -> list[tuple[str, str]]:
        return [
            ("Content-Type", response.content_type),
            ("Connection", "keep-alive" if keep_alive else "close"),
            ("Content-Length", str(len(response.body))),
            ("Server", self.settings.server),
            *response.headers,
        ]

    def error(self, status: int) -> Response:
        reason = _REASONS.get(status, "Error")
        body = (
            f"<HTML><HEAD><TITLE>{status} {reason}</TITLE></HEAD>"
            f"<BODY><H1>{reason}</H1></BODY></HTML>\r\n"
        )
        return Response(status, _HTML, (), body.encode())

    def malformed_response(self) -> bytes:
        """MiniUPnPd repeats the request's HTTP version, which is empty if unreadable."""
        response = self.error(501)
        headers = self.response_headers(response, keep_alive=False)
        lines = "".join(f"{name}: {value}\r\n" for name, value in headers)
        return f" 501 Not Implemented\r\n{lines}\r\n".encode() + response.body

    async def handle(self, request: HTTPRequest, session: Session) -> Response:
        received = self.record_request(request, session)
        if request.method == "POST":
            return self._control(request, session, received)
        if request.body_truncated:
            return self.error(413)
        if request.method in ("GET", "HEAD"):
            document = self.device.documents.get(request.path)
            if document is None:
                return self.error(404)
            if request.path == DESCRIPTION_PATH:
                _record_enumeration(
                    session,
                    Enumeration(
                        "upnp-description",
                        "service_discovery",
                        "Read the description of the UPnP device",
                    ),
                    request.path,
                    received,
                )
            return Response(200, _XML, (), document)
        if request.method in ("SUBSCRIBE", "UNSUBSCRIBE"):
            return self._subscribe(request, session, received)
        return self.error(501)

    # Control

    def _control(self, request: HTTPRequest, session: Session, received: Event) -> Response:
        """Record a SOAP call, wherever it is sent, and answer it if the path exists."""
        call = None
        named = soap.header_action(request.header("soapaction"))
        try:
            call = soap.parse_call(request.body)
        except soap.SOAPError as exc:
            if named is not None:
                session.emit(
                    EventType.PROTOCOL_VIOLATION,
                    {
                        "reason": "upnp_malformed_soap",
                        "detail": str(exc),
                        "raw_preview": request.body[:RAW_PREVIEW_BYTES].hex() or None,
                    },
                )
        action = named[1] if named is not None else call.action if call is not None else None
        arguments = call.arguments if call is not None else {}
        if action is not None and call is not None:
            self._record_call(action, arguments, session, received)
        if request.body_truncated:
            return self.error(413)
        service = next((item for item in SERVICES if item.control_path == request.path), None)
        if service is None:
            return self.error(404)
        if action is None:
            return self.error(400)
        state: SourceState = self._states.get(session.source.ip)
        try:
            if named is not None and named[0] != service.type:
                raise ActionError(401)
            values = self.device.call(service, action, arguments, state)
        except ActionError as exc:
            return Response(500, _XML, (("Ext", ""),), soap.fault(exc.code))
        return Response(200, _XML, (("Ext", ""),), soap.result(service.type, action, values))

    @staticmethod
    def _record_call(
        action: str, arguments: dict[str, str], session: Session, received: Event
    ) -> None:
        listed = ", ".join(
            f"{name}={value[:MAX_ARGUMENT_CHARACTERS]}" for name, value in arguments.items()
        )
        session.emit(
            EventType.COMMAND_EXECUTED,
            {"command": f"{action} {listed}".rstrip(), "working_directory": None},
        )
        for finding in rules.call_findings(action, arguments):
            _record_finding(session, finding, "body", received)
        enumeration = rules.call_enumeration(action)
        if enumeration is not None:
            _record_enumeration(session, enumeration, action, received)

    # Events

    def _subscribe(self, request: HTTPRequest, session: Session, received: Event) -> Response:
        callback = request.header("callback")
        foreign = rules.foreign_callbacks(callback or "", session.source.ip)
        if foreign:
            _record_finding(session, rules.callback_finding(foreign), "header:callback", received)
        if not any(service.event_path == request.path for service in SERVICES):
            return self.error(404)
        subscription = request.header("sid")
        if request.method == "UNSUBSCRIBE":
            known = subscription is not None and _SUBSCRIPTION_ID.match(subscription)
            return Response(200, _HTML, (), b"") if known else self.error(412)
        if subscription is None:
            if callback is None or foreign or "<" not in callback:
                return self.error(412)
            subscription = f"uuid:{uuid.uuid4()}"
        elif not _SUBSCRIPTION_ID.match(subscription):
            return self.error(412)
        headers = (("SID", subscription), ("Timeout", f"Second-{SUBSCRIPTION_SECONDS}"))
        return Response(200, _HTML, headers, b"")


class UPnPHoneypot(NetworkHoneypot):
    """Home router that records discovery, port mappings and attacks on UPnP."""

    metadata = PluginMetadata(
        id="upnp",
        name="UPnP honeypot",
        version="0.1.0",
        description=(
            "Home router with UPnP: SSDP discovery over UDP, and a device description, port "
            "mappings and event subscriptions over HTTP. It records every request, "
            "recognises proxying, command injection and callback abuse, and forwards nothing."
        ),
        category=PluginCategory.IOT,
        protocols=(
            ProtocolSpec(name="ssdp", transport=Transport.UDP, default_port=1900),
            ProtocolSpec(name="upnp", transport=Transport.TCP, default_port=HTTP_PORT),
        ),
        interaction_levels=frozenset({InteractionLevel.APPLICATION}),
        settings_model=UPnPSettings,
    )

    def __init__(self, context: PluginContext) -> None:
        super().__init__(context)
        if not isinstance(context.settings, UPnPSettings):
            raise PluginError("UPnP honeypot received settings of the wrong type")
        self._settings = context.settings
        self._device = Device(context.settings)
        self._server = UPnPServer(context.settings, self._device)

    @property
    def interaction_level(self) -> InteractionLevel:
        return InteractionLevel.APPLICATION

    async def handle_connection(self, connection: TCPConnection, session: Session) -> None:
        await self._server(connection, session)

    async def handle_datagram(self, data: bytes, session: Session, reply: DatagramReply) -> None:
        try:
            request = ssdp.parse_request(data)
        except ssdp.SSDPError as exc:
            # A response may be a reflection off a real device. Neither gets an answer.
            response = isinstance(exc, ssdp.SSDPResponseError)
            session.emit(
                EventType.PROTOCOL_VIOLATION,
                {
                    "reason": "ssdp_unexpected_response" if response else "ssdp_malformed",
                    "detail": str(exc),
                    "raw_preview": data[:RAW_PREVIEW_BYTES].hex() or None,
                },
            )
            return
        target = request.header("st") if request.method == "M-SEARCH" else None
        tags = [] if target is None else self._answer(target, reply)
        received = self._server.record_request(request, session, tags=tags)
        if target is None:
            return
        for finding in rules.search_findings(target):
            _record_finding(session, finding, "header:st", received)
        _record_enumeration(
            session,
            Enumeration("ssdp-search", "service_discovery", "Searched for UPnP devices"),
            target,
            received,
        )

    def _answer(self, target: str, reply: DatagramReply) -> list[str]:
        """Send the responses that fit the byte budget. Returns tags for the request."""
        location = f"http://{self._settings.advertised_address}:{self._port()}{DESCRIPTION_PATH}"
        matches = self._device.search(target)
        for sent, (name, unique) in enumerate(matches):
            if not reply(ssdp.search_response(name, unique, self._settings.server, location)):
                return ["ssdp:limited" if sent else "ssdp:suppressed"]
        return []

    def _port(self) -> int:
        if self._settings.advertised_port is not None:
            return self._settings.advertised_port
        for listener in self.listeners:
            if isinstance(listener, TCPListener) and listener.addresses:
                return listener.addresses[0][1]
        return HTTP_PORT
