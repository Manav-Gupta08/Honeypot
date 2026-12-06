"""The Elasticsearch honeypot plugin."""

import asyncio
import base64
import binascii
import datetime
import time

from honeypot.common.errors import PluginError
from honeypot.common.text import decode_bytes
from honeypot.deception.auth import is_allowed, record_login
from honeypot.deception.database.common import Quota, SourceStates, record_query
from honeypot.deception.database.elasticsearch.api import (
    JSON_TYPE,
    TEXT_TYPE,
    ApiRequest,
    ServerState,
    SourceState,
    handle,
    new_source_state,
    parse_params,
    render,
)
from honeypot.deception.database.elasticsearch.indices import ESError, Indices
from honeypot.deception.database.elasticsearch.settings import ElasticsearchSettings
from honeypot.deception.web.http.profiles import Response
from honeypot.deception.web.http.server import HTTPRequest, HTTPServer, normalize_path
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

STATEMENT_BODY_BYTES = 8192


class ElasticsearchServer(HTTPServer):
    """Answers HTTP requests with the Elasticsearch REST API."""

    def __init__(
        self,
        settings: ElasticsearchSettings,
        server: ServerState,
        states: SourceStates[SourceState],
    ) -> None:
        super().__init__(settings)
        self.settings = settings
        self.server = server
        self.states = states

    def error(self, status: int) -> Response:
        return Response(status, TEXT_TYPE, (), b"")

    def response_headers(self, response: Response, *, keep_alive: bool) -> list[tuple[str, str]]:
        headers = [("X-elastic-product", "Elasticsearch")]
        if not self.server.security:
            headers.append(("Warning", self._security_warning()))
        headers.extend(response.headers)
        headers.append(("content-type", response.content_type))
        headers.append(("content-length", str(len(response.body))))
        if not keep_alive:
            headers.append(("connection", "close"))
        return headers

    def _security_warning(self) -> str:
        server = self.server
        return (
            f'299 Elasticsearch-{server.version}-{server.build_hash} "Elasticsearch built-in '
            "security features are not enabled. Without authentication, your cluster could be "
            "accessible to anyone. See https://www.elastic.co/guide/en/elasticsearch/reference/"
            f"{'.'.join(server.version.split('.')[:2])}/security-minimal-setup.html to enable "
            'security."'
        )

    async def handle(self, request: HTTPRequest, session: Session) -> Response:
        self.record_request(request, session)
        params = parse_params(request.query)
        pretty = params.get("pretty") in ("", "true")
        statement = f"{request.method} {request.target}"
        if request.body:
            statement += "\n" + decode_bytes(request.body, STATEMENT_BODY_BYTES)
        if request.body_truncated:
            record_query(
                session,
                statement=statement,
                operation="request_too_large",
                database=None,
                error="request body too large",
            )
            return Response(413, TEXT_TYPE, (), b"")
        credentials = _basic_credentials(request.header("authorization"))
        user = await self._authenticate(request, session, credentials)
        if isinstance(user, ESError):
            record_query(
                session,
                statement=statement,
                operation="authenticate",
                database=None,
                error=user.reason,
            )
            return Response(
                user.status,
                JSON_TYPE,
                (("WWW-Authenticate", 'Basic realm="security" charset="UTF-8"'),),
                render(user.body(), pretty=pretty).encode(),
            )
        api_request = ApiRequest(
            method=request.method,
            path=request.path,
            params=params,
            body=request.body,
            content_type=request.header("content-type"),
        )
        source = self.states.get(session.source.ip)
        result, classification = handle(self.server, source, api_request, user)
        record_query(
            session,
            statement=statement,
            operation=result.operation,
            database=result.index,
            error=result.error,
            classification=classification,
        )
        if result.body is None:
            body = b""
        elif result.text:
            body = str(result.body).encode()
        else:
            body = render(result.body, pretty=pretty).encode()
        return Response(
            result.status,
            TEXT_TYPE if result.text else JSON_TYPE,
            tuple(result.headers),
            body,
        )

    async def _authenticate(
        self,
        request: HTTPRequest,
        session: Session,
        credentials: tuple[str, str] | None,
    ) -> str | ESError | None:
        """The user a request runs as, or the error to answer with."""
        target = normalize_path(request.path) or request.path
        if not self.server.security:
            if credentials is not None:
                record_login(
                    session,
                    method="http-basic",
                    username=credentials[0],
                    password=credentials[1],
                    target=target,
                    allowed=False,
                )
            return None
        header = {"WWW-Authenticate": ['Basic realm="security" charset="UTF-8"']}
        if credentials is None:
            return ESError(
                401,
                "security_exception",
                f"missing authentication credentials for REST request [{request.target}]",
                header=header,
            )
        username, password = credentials
        allowed = is_allowed(self.settings.credentials, username, password)
        record_login(
            session,
            method="http-basic",
            username=username,
            password=password,
            target=target,
            allowed=allowed,
        )
        if allowed:
            return username
        if self.settings.failure_delay_seconds:
            await asyncio.sleep(self.settings.failure_delay_seconds)
        return ESError(
            401,
            "security_exception",
            f"unable to authenticate user [{username}] for REST request [{request.target}]",
            header=header,
        )


def _basic_credentials(authorization: str | None) -> tuple[str, str] | None:
    if not authorization or authorization[:6].lower() != "basic ":
        return None
    try:
        decoded = base64.b64decode(authorization[6:].strip(), validate=True)
    except (binascii.Error, ValueError):
        return None
    username, _, password = decode_bytes(decoded).partition(":")
    return username, password


class ElasticsearchHoneypot(NetworkHoneypot):
    """Elasticsearch node with indices per source address."""

    metadata = PluginMetadata(
        id="elasticsearch",
        name="Elasticsearch honeypot",
        version="0.1.0",
        description=(
            "Elasticsearch node that records every REST request and recognises scripting "
            "exploits, snapshot abuse, ransom notes, index wiping and reconnaissance."
        ),
        category=PluginCategory.DATABASE,
        protocols=(ProtocolSpec(name="elasticsearch", transport=Transport.TCP, default_port=9200),),
        interaction_levels=frozenset({InteractionLevel.APPLICATION}),
        settings_model=ElasticsearchSettings,
    )

    def __init__(self, context: PluginContext) -> None:
        super().__init__(context)
        if not isinstance(context.settings, ElasticsearchSettings):
            raise PluginError("Elasticsearch honeypot received settings of the wrong type")
        self._settings = context.settings
        self._handler: ElasticsearchServer | None = None

    @property
    def interaction_level(self) -> InteractionLevel:
        return InteractionLevel.APPLICATION

    async def prepare(self) -> None:
        settings = self._settings
        now = time.time()
        started = now - settings.uptime_days * 86_400
        built = datetime.datetime.fromtimestamp(
            started - settings.build_age_days * 86_400, datetime.UTC
        )
        server = ServerState(
            version=settings.version,
            lucene_version=settings.lucene_version,
            build_hash=settings.build_hash,
            build_date=built.isoformat(timespec="microseconds").replace("+00:00", "Z"),
            cluster_name=settings.cluster_name,
            node_name=settings.node_name,
            publish_address=str(settings.publish_address),
            started=started,
            port=9200,
            security=any(rule.allow for rule in settings.credentials),
        )
        seed = Indices(Quota(2**62))
        for name, documents in settings.indices.items():
            index = seed.create(name)
            index.created = int((started - 30 * 86_400) * 1000)
            for document in documents:
                seed.put(name, None, document)
        self._handler = ElasticsearchServer(
            settings,
            server,
            SourceStates(
                lambda: new_source_state(seed, settings.storage_quota_bytes),
                settings.max_tracked_sources,
            ),
        )

    async def handle_connection(self, connection: TCPConnection, session: Session) -> None:
        if self._handler is None:
            raise RuntimeError("Elasticsearch honeypot is not prepared")
        self._handler.server.port = connection.server.port
        await self._handler(connection, session)
