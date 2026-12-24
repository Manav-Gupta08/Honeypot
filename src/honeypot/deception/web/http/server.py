"""HTTP/1.1 request handling for the HTTP honeypot and other honeypots that speak HTTP.

Parsing is delegated to h11, a strict and well-tested HTTP/1.1 state machine.
:class:`HTTPServer` runs the request loop and records each request as a
``request.received`` event classified by the detection rules; subclasses answer the
requests. :class:`HTTPConnectionHandler` checks requests for credentials and
uploads and answers from the profile. Nothing in a request is ever executed,
fetched or written to disk.
"""

import base64
import binascii
import hashlib
import http
import re
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from dataclasses import dataclass
from email.utils import formatdate
from typing import ClassVar, Protocol
from urllib.parse import unquote, urlsplit

import h11

from honeypot.common.text import decode_bytes
from honeypot.deception.web.detection import (
    Finding,
    RequestView,
    classify_upload,
    detect,
    detect_enumeration,
    identify_tools,
)
from honeypot.deception.web.forms import (
    FormPart,
    content_type_parameter,
    extract_xmlrpc_credentials,
    media_type,
    parse_json_fields,
    parse_multipart,
    parse_urlencoded,
)
from honeypot.deception.web.http.profiles import LoginCapture, Profile, Response
from honeypot.deception.web.http.settings import HTTPSettings
from honeypot.network.stream import ByteStream
from honeypot.sessions.manager import Session
from honeypot.telemetry.events import Event, EventType

RAW_PREVIEW_BYTES = 512
MAX_UPLOADS_PER_REQUEST = 20
MAX_CREDENTIALS_PER_REQUEST = 100

_ABSOLUTE_TARGET = re.compile(r"^[a-z][a-z0-9+.-]{0,15}://", re.IGNORECASE)


@dataclass(frozen=True)
class HTTPRequest:
    method: str
    target: str
    path: str
    query: str
    http_version: str
    headers: tuple[tuple[str, str], ...]
    body: bytes
    body_size: int
    body_truncated: bool
    absolute_form: bool

    def header(self, name: str) -> str | None:
        wanted = name.lower()
        for key, value in self.headers:
            if key.lower() == wanted:
                return value
        return None


class _RawCapture:
    """Keeps the first bytes of the current request for protocol violation reports."""

    def __init__(self) -> None:
        self._buffer = bytearray()

    def add(self, data: bytes) -> None:
        room = RAW_PREVIEW_BYTES - len(self._buffer)
        if room > 0:
            self._buffer += data[:room]

    def reset(self) -> None:
        self._buffer.clear()

    def preview(self) -> str | None:
        return decode_bytes(bytes(self._buffer)) if self._buffer else None


def split_target(target: str) -> tuple[str, str, bool]:
    """Split a request target into ``(path, query, is_absolute_form)``."""
    if _ABSOLUTE_TARGET.match(target):
        try:
            parts = urlsplit(target)
        except ValueError:
            return "/", "", True
        return parts.path or "/", parts.query, True
    path, _, query = target.partition("?")
    path = path.partition("#")[0]
    query = query.partition("#")[0]
    return path, query, False


def normalize_path(raw_path: str) -> str | None:
    """Decode a path and resolve dot segments like a web server would.

    Returns ``None`` for paths a server would reject: not absolute, containing NUL,
    or climbing above the document root.
    """
    path = unquote(raw_path, errors="replace")
    if not path.startswith("/") or "\x00" in path:
        return None
    segments: list[str] = []
    parts = path.split("/")[1:]
    for part in parts:
        if part in ("", "."):
            continue
        if part == "..":
            if not segments:
                return None
            segments.pop()
        else:
            segments.append(part)
    normalized = "/" + "/".join(segments)
    if segments and parts and parts[-1] in ("", ".", ".."):
        normalized += "/"
    return normalized


def request_head_size(event: h11.Request) -> int:
    """Size in bytes of the request line and headers as they appeared on the wire."""
    size = len(event.method) + len(event.target) + len(b" HTTP/1.1\r\n\r\n") + 1
    for name, value in event.headers.raw_items():
        size += len(name) + len(value) + len(b": \r\n")
    return size


@dataclass(frozen=True)
class SubmittedForm:
    """The fields and files of an HTML form."""

    fields: tuple[tuple[str, str], ...] = ()
    parts: tuple[FormPart, ...] = ()
    """The parts of a multipart form, plain fields included."""


def parse_form(request: HTTPRequest) -> SubmittedForm:
    """Read the body as an HTML form. Other bodies give an empty form."""
    header = request.header("content-type") or ""
    kind = media_type(header)
    if kind == "application/x-www-form-urlencoded":
        return SubmittedForm(tuple(parse_urlencoded(request.body)))
    if kind != "multipart/form-data":
        return SubmittedForm()
    parts = parse_multipart(request.body, content_type_parameter(header, "boundary") or "")
    fields = tuple(
        (part.name or "", decode_bytes(part.data, 4096)) for part in parts if part.filename is None
    )
    return SubmittedForm(fields, tuple(parts))


def parse_basic_credentials(request: HTTPRequest) -> tuple[str, str] | None:
    """The username and password of an ``Authorization: Basic`` header."""
    authorization = request.header("authorization")
    if not authorization or authorization[:6].lower() != "basic ":
        return None
    try:
        decoded = base64.b64decode(authorization[6:].strip(), validate=True)
    except (binascii.Error, ValueError):
        return None
    username, _, password = decode_bytes(decoded).partition(":")
    return username, password


def wants_keep_alive(request: HTTPRequest) -> bool:
    if request.http_version != "1.1":
        return False
    connection = request.header("connection") or ""
    return "close" not in {token.strip().lower() for token in connection.split(",")}


class HTTPStream(ByteStream, Protocol):
    """A connection that HTTP runs on: a plain one, or TLS over one."""

    @property
    def at_eof(self) -> bool:
        """Whether the peer has closed its side."""
        ...


@dataclass(frozen=True)
class StreamingResponse:
    """A response whose body is sent piece by piece while it is produced.

    The status and headers go out before the first piece is ready.
    """

    status: int
    content_type: str
    headers: tuple[tuple[str, str], ...]
    chunks: AsyncIterator[bytes]


@dataclass(frozen=True)
class Takeover:
    """A response after which the connection no longer carries HTTP.

    ``run`` receives the connection and the bytes the client already sent for the
    protocol it switches to. The connection is closed when it returns.
    """

    status: int
    reason: str
    headers: tuple[tuple[str, str], ...]
    run: Callable[[HTTPStream, bytes], Awaitable[None]]


Answer = Response | StreamingResponse | Takeover


class HTTPLimits(Protocol):
    """Limits on the requests an HTTP server accepts."""

    @property
    def max_header_bytes(self) -> int: ...

    @property
    def max_body_bytes(self) -> int: ...

    @property
    def body_preview_bytes(self) -> int: ...

    @property
    def max_requests_per_connection(self) -> int: ...

    @property
    def keep_alive(self) -> bool: ...


class HTTPServer:
    """The HTTP/1.1 request loop. Subclasses answer requests in :meth:`handle`."""

    ignored_rules: ClassVar[frozenset[str]] = frozenset()
    """Web attack rules that describe ordinary requests to this kind of server."""
    inspects_bodies: ClassVar[bool] = True
    """Whether web attack rules apply to request bodies."""

    def __init__(self, limits: HTTPLimits) -> None:
        self.limits = limits

    async def handle(self, request: HTTPRequest, session: Session) -> Answer:
        """Record and answer one request."""
        raise NotImplementedError

    def error(self, status: int) -> Response:
        """The response to a request that cannot be served."""
        raise NotImplementedError

    def malformed_response(self) -> bytes | None:
        """Raw answer to a request that cannot be parsed, instead of :meth:`error`."""
        return None

    def response_headers(self, response: Response, *, keep_alive: bool) -> list[tuple[str, str]]:
        headers = [
            ("Date", formatdate(usegmt=True)),
            ("Content-Type", response.content_type),
            ("Content-Length", str(len(response.body))),
            ("Connection", "keep-alive" if keep_alive else "close"),
        ]
        headers.extend(response.headers)
        return headers

    async def __call__(self, connection: HTTPStream, session: Session) -> None:
        conn = h11.Connection(h11.SERVER, max_incomplete_event_size=self.limits.max_header_bytes)
        raw = _RawCapture()
        handled = 0
        while True:
            try:
                event = await self._next_event(conn, connection, raw)
                if not isinstance(event, h11.Request):
                    return
                if request_head_size(event) > self.limits.max_header_bytes:
                    # h11 only bounds heads that arrive in pieces; a head delivered in
                    # one read is checked here.
                    raise h11.RemoteProtocolError("request head too large", error_status_hint=431)
                handled += 1
                request = await self._read_request(conn, connection, event, raw)
            except h11.RemoteProtocolError as exc:
                await self._reject(conn, connection, session, exc, raw)
                return
            keep_alive = (
                self.limits.keep_alive
                and handled < self.limits.max_requests_per_connection
                and not request.body_truncated
                and wants_keep_alive(request)
            )
            response = await self.handle(request, session)
            if isinstance(response, Takeover):
                await self._hand_over(conn, connection, response)
                return
            head = request.method == "HEAD"
            if isinstance(response, StreamingResponse):
                await self._stream(conn, connection, response, head=head, keep_alive=keep_alive)
            else:
                await self._send(conn, connection, response, head=head, keep_alive=keep_alive)
            if not keep_alive or conn.our_state is not h11.DONE or conn.their_state is not h11.DONE:
                return
            conn.start_next_cycle()
            raw.reset()

    async def _next_event(
        self, conn: h11.Connection, connection: HTTPStream, raw: _RawCapture
    ) -> h11.Event:
        while True:
            event = conn.next_event()
            if event is h11.NEED_DATA:
                data = await connection.read()
                raw.add(data)
                conn.receive_data(data)
                continue
            if isinstance(event, h11.Event):
                return event
            # PAUSED: the peer sent data for a further request before this one finished.
            return h11.ConnectionClosed()

    async def _read_request(
        self,
        conn: h11.Connection,
        connection: HTTPStream,
        event: h11.Request,
        raw: _RawCapture,
    ) -> HTTPRequest:
        if conn.they_are_waiting_for_100_continue:
            await connection.write(
                conn.send(
                    h11.InformationalResponse(status_code=100, headers=[], reason=b"Continue")
                )
            )
        limit = self.limits.max_body_bytes
        body = bytearray()
        size = 0
        truncated = False
        while True:
            part = await self._next_event(conn, connection, raw)
            if isinstance(part, h11.Data):
                size += len(part.data)
                room = limit - len(body)
                if room > 0:
                    body += part.data[:room]
                if size > limit:
                    truncated = True
                    break
            else:
                break
        target = event.target.decode("ascii", errors="backslashreplace")
        path, query, absolute = split_target(target)
        return HTTPRequest(
            method=event.method.decode("ascii", errors="replace"),
            target=target,
            path=path,
            query=query,
            http_version=event.http_version.decode("ascii", errors="replace"),
            headers=tuple(
                (name.decode("latin-1"), decode_bytes(value))
                for name, value in event.headers.raw_items()
            ),
            body=bytes(body),
            body_size=size,
            body_truncated=truncated,
            absolute_form=absolute,
        )

    def record_request(
        self,
        request: HTTPRequest,
        session: Session,
        *,
        form_fields: tuple[tuple[str, str], ...] = (),
        tags: Sequence[str] = (),
    ) -> Event:
        """Emit ``request.received`` and the findings and enumerations of the request.

        ``form_fields`` are the fields of a multipart form, which the detection rules
        read in addition to the raw body. ``tags`` are added to the event's tags.
        """
        content_type = media_type(request.header("content-type") or "")
        all_tags = [*tags, *identify_tools(request.header("user-agent"))]
        if request.absolute_form:
            all_tags.append("proxy-request")
        received = session.emit(
            EventType.REQUEST_RECEIVED,
            {
                "method": request.method,
                "target": request.target,
                "path": request.path,
                "query": request.query or None,
                "http_version": request.http_version,
                "host": request.header("host"),
                "user_agent": request.header("user-agent"),
                "headers": list(request.headers),
                "body_size": request.body_size,
                "body_sha256": hashlib.sha256(request.body).hexdigest() if request.body else None,
                "body_preview": (
                    decode_bytes(request.body, self.limits.body_preview_bytes)
                    if request.body and self.limits.body_preview_bytes
                    else None
                ),
                "body_truncated": request.body_truncated,
            },
            tags=all_tags,
        )

        view = RequestView(
            method=request.method,
            target=request.target,
            path=request.path,
            query=request.query,
            headers=request.headers,
            body=request.body if self.inspects_bodies else b"",
            content_type=content_type,
            form_fields=form_fields,
        )
        for finding in detect(view):
            if finding.rule_id not in self.ignored_rules:
                self.emit_finding(session, finding, received)
        for enumeration in detect_enumeration(request.path):
            session.emit(
                EventType.SERVICE_ENUMERATED,
                {
                    "category": enumeration.category,
                    "rule_id": enumeration.rule_id,
                    "description": enumeration.description,
                    "resource": enumeration.resource,
                    "related_event_id": str(received.event_id),
                },
            )
        if request.absolute_form or request.method == "CONNECT":
            session.emit(
                EventType.SERVICE_ENUMERATED,
                {
                    "category": "proxy_probe",
                    "rule_id": "proxy-connect"
                    if request.method == "CONNECT"
                    else "proxy-absolute-target",
                    "description": "Request that tests whether the server acts as a proxy",
                    "resource": request.target,
                    "related_event_id": str(received.event_id),
                },
            )
        return received

    @staticmethod
    def emit_finding(session: Session, finding: Finding, related: Event) -> None:
        session.emit(
            EventType.EXPLOIT_ATTEMPT,
            {
                "category": finding.category,
                "rule_id": finding.rule_id,
                "description": finding.description,
                "confidence": finding.confidence,
                "location": finding.location,
                "evidence": finding.evidence,
                "related_event_id": str(related.event_id),
            },
        )

    def record_uploads(
        self, request: HTTPRequest, form: SubmittedForm, session: Session, received: Event
    ) -> None:
        """Emit ``file.uploaded`` for the files of a form and for the body of a ``PUT``."""
        uploads: list[tuple[str | None, str | None, bytes]] = [
            (part.filename, part.content_type, part.data)
            for part in form.parts
            if part.filename is not None
        ]
        if request.method == "PUT" and request.body:
            name = unquote(request.path, errors="replace").rstrip("/").rsplit("/", 1)[-1]
            uploads.append((name or None, request.header("content-type"), request.body))
        for filename, content_type, data in uploads[:MAX_UPLOADS_PER_REQUEST]:
            session.emit(
                EventType.FILE_UPLOADED,
                {
                    "filename": filename,
                    "size": len(data),
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "content_type": content_type,
                    "truncated": request.body_truncated,
                },
                content=data,
            )
            for finding in classify_upload(filename, data, "body"):
                self.emit_finding(session, finding, received)

    async def _send(
        self,
        conn: h11.Connection,
        connection: HTTPStream,
        response: Response,
        *,
        head: bool,
        keep_alive: bool,
    ) -> None:
        headers = self.response_headers(response, keep_alive=keep_alive)
        try:
            reason = http.HTTPStatus(response.status).phrase.encode("ascii")
        except ValueError:
            reason = b""
        data = conn.send(h11.Response(status_code=response.status, headers=headers, reason=reason))
        if not head and response.body:
            data += conn.send(h11.Data(data=response.body))
        data += conn.send(h11.EndOfMessage())
        await connection.write(data)

    async def _stream(
        self,
        conn: h11.Connection,
        connection: HTTPStream,
        response: StreamingResponse,
        *,
        head: bool,
        keep_alive: bool,
    ) -> None:
        empty = Response(response.status, response.content_type, response.headers, b"")
        # Without a length, h11 frames the body in chunks, or ends it by closing the
        # connection for clients that speak HTTP/1.0.
        headers = [
            (name, value)
            for name, value in self.response_headers(empty, keep_alive=keep_alive)
            if name.lower() != "content-length"
        ]
        reason = http.HTTPStatus(response.status).phrase.encode("ascii")
        await connection.write(
            conn.send(h11.Response(status_code=response.status, headers=headers, reason=reason))
        )
        if not head:
            async for chunk in response.chunks:
                if chunk:
                    await connection.write(conn.send(h11.Data(data=chunk)))
        await connection.write(conn.send(h11.EndOfMessage()))

    @staticmethod
    async def _hand_over(conn: h11.Connection, connection: HTTPStream, response: Takeover) -> None:
        lines = [f"HTTP/1.1 {response.status} {response.reason}"]
        lines.extend(f"{name}: {value}" for name, value in response.headers)
        await connection.write("\r\n".join([*lines, "", ""]).encode("latin-1"))
        early, _ = conn.trailing_data
        await response.run(connection, early)

    async def _reject(
        self,
        conn: h11.Connection,
        connection: HTTPStream,
        session: Session,
        error: h11.RemoteProtocolError,
        raw: _RawCapture,
    ) -> None:
        session.emit(
            EventType.PROTOCOL_VIOLATION,
            {
                "reason": "incomplete_request" if connection.at_eof else "malformed_request",
                "detail": str(error),
                "raw_preview": raw.preview(),
            },
        )
        if connection.at_eof or conn.our_state not in (h11.IDLE, h11.SEND_RESPONSE):
            return
        malformed = self.malformed_response()
        if malformed is not None:
            await connection.write(malformed)
            return
        await self._send(
            conn,
            connection,
            self.error(error.error_status_hint),
            head=False,
            keep_alive=False,
        )


class HTTPConnectionHandler(HTTPServer):
    """Answers requests from a profile, capturing logins and uploads."""

    def __init__(self, profile: Profile, settings: HTTPSettings) -> None:
        super().__init__(settings)
        self.profile = profile
        self.settings = settings

    def error(self, status: int) -> Response:
        return self.profile.error(status)

    def response_headers(self, response: Response, *, keep_alive: bool) -> list[tuple[str, str]]:
        headers: list[tuple[str, str]] = []
        if self.profile.server:
            headers.append(("Server", self.profile.server))
        headers.extend(super().response_headers(response, keep_alive=keep_alive))
        headers.extend(self.profile.headers)
        return headers

    async def handle(self, request: HTTPRequest, session: Session) -> Response:
        return self._process(request, session)

    def _process(self, request: HTTPRequest, session: Session) -> Response:
        form = parse_form(request)
        received = self.record_request(
            request, session, form_fields=form.fields if form.parts else ()
        )
        self._capture_basic_auth(request, session)
        self.record_uploads(request, form, session, received)
        return self._respond(request, form.fields, session)

    def _respond(
        self, request: HTTPRequest, form_fields: tuple[tuple[str, str], ...], session: Session
    ) -> Response:
        if request.body_truncated:
            return self.profile.error(413)
        if request.method == "CONNECT" or request.target == "*":
            return self.profile.error(400)
        path = normalize_path(request.path)
        if path is None:
            return self.profile.error(400)
        match = self.profile.match(request.method, path)
        if match.route is None:
            return self.profile.not_found()
        if not match.method_allowed:
            return self.profile.error(405)
        if match.route.login is not None:
            self._capture_login(match.route.login, request, form_fields, session, path)
        return match.route.response

    def _capture_login(
        self,
        login: LoginCapture,
        request: HTTPRequest,
        form_fields: tuple[tuple[str, str], ...],
        session: Session,
        path: str,
    ) -> None:
        if login.kind == "xmlrpc":
            credentials = extract_xmlrpc_credentials(request.body)
            for username, password in credentials[:MAX_CREDENTIALS_PER_REQUEST]:
                session.emit(
                    EventType.AUTHENTICATION_ATTEMPT,
                    {
                        "method": "xmlrpc",
                        "username": username,
                        "password": password,
                        "target": path,
                    },
                )
            return
        fields = parse_json_fields(request.body) if login.kind == "json" else dict(form_fields)
        if login.username_field in fields or login.password_field in fields:
            session.emit(
                EventType.AUTHENTICATION_ATTEMPT,
                {
                    "method": login.kind,
                    "username": fields.get(login.username_field, ""),
                    "password": fields.get(login.password_field),
                    "target": path,
                },
            )

    def _capture_basic_auth(self, request: HTTPRequest, session: Session) -> None:
        credentials = parse_basic_credentials(request)
        if credentials is None:
            return
        username, password = credentials
        session.emit(
            EventType.AUTHENTICATION_ATTEMPT,
            {
                "method": "http-basic",
                "username": username,
                "password": password,
                "target": normalize_path(request.path) or request.path,
            },
        )
