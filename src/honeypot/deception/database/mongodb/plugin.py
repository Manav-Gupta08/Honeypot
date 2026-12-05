"""The MongoDB honeypot plugin."""

import asyncio
import random
from typing import Any

from honeypot.common.errors import PluginError
from honeypot.deception.auth import record_login
from honeypot.deception.database.common import (
    Quota,
    SourceStates,
    record_client,
    record_query,
)
from honeypot.deception.database.mongodb.bson import new_object_id
from honeypot.deception.database.mongodb.commands import (
    ClientState,
    Context,
    ServerState,
    SourceState,
    error,
    new_server_state,
    render,
    reply_error,
    run,
    startup_log,
)
from honeypot.deception.database.mongodb.settings import MongoDBSettings
from honeypot.deception.database.mongodb.store import Store
from honeypot.deception.database.mongodb.wire import (
    OP_MSG,
    OP_QUERY,
    OPCODE_NAMES,
    Request,
    WireError,
    build_msg,
    build_reply,
    parse_msg,
    parse_query,
    read_message,
)
from honeypot.network.stream import IncompleteMessageError, MessageTooLargeError, StreamBuffer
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

# A plain HTTP request on the driver port gets the server's own explanation.
_HTTP_REPLY_BODY = (
    b"It looks like you are trying to access MongoDB over HTTP on the native driver port.\n"
)
_HTTP_REPLY = (
    b"HTTP/1.0 200 OK\r\nConnection: close\r\nContent-Type: text/plain\r\n"
    b"Content-Length: " + str(len(_HTTP_REPLY_BODY)).encode() + b"\r\n\r\n" + _HTTP_REPLY_BODY
)
_HTTP_METHODS = (b"GET ", b"POST", b"HEAD", b"PUT ")
_HELLO_COMMANDS = frozenset({"hello", "isMaster", "ismaster"})
_MAX_AWAIT_SECONDS = 10.0
_RAW_PREVIEW = 256


class MongoDBHoneypot(NetworkHoneypot):
    """MongoDB server with a document store per source address."""

    metadata = PluginMetadata(
        id="mongodb",
        name="MongoDB honeypot",
        version="0.1.0",
        description=(
            "MongoDB server that records every command and login and recognises ransom "
            "notes, server-side JavaScript, user creation and reconnaissance."
        ),
        category=PluginCategory.DATABASE,
        protocols=(ProtocolSpec(name="mongodb", transport=Transport.TCP, default_port=27017),),
        interaction_levels=frozenset({InteractionLevel.APPLICATION}),
        settings_model=MongoDBSettings,
    )

    def __init__(self, context: PluginContext) -> None:
        super().__init__(context)
        if not isinstance(context.settings, MongoDBSettings):
            raise PluginError("MongoDB honeypot received settings of the wrong type")
        self._settings = context.settings
        self._server: ServerState | None = None
        self._states: SourceStates[SourceState] | None = None

    @property
    def interaction_level(self) -> InteractionLevel:
        return InteractionLevel.APPLICATION

    async def prepare(self) -> None:
        settings = self._settings
        server = new_server_state(
            version=settings.version,
            git_version=settings.git_version,
            hostname=settings.hostname,
            os_name=settings.os_name,
            os_version=settings.os_version,
            uptime_days=settings.uptime_days,
            port=27017,
            require_auth=settings.require_auth,
            credentials=settings.credentials,
        )
        self._server = server
        seed = Store(Quota(2**62))
        seed.insert(
            "admin", "system.version", {"_id": "featureCompatibilityVersion", "version": "6.0"}
        )
        seed.create("config", "system.sessions")
        seed.insert("local", "startup_log", startup_log(server))
        for database, collections in settings.databases.items():
            for collection, documents in collections.items():
                seed.ensure(database, collection)
                for document in documents:
                    created = server.started - random.uniform(86_400, 400 * 86_400)  # noqa: S311
                    seed.insert(database, collection, {"_id": new_object_id(created), **document})

        def new_state() -> SourceState:
            return SourceState(store=seed.clone(Quota(settings.storage_quota_bytes)))

        self._states = SourceStates(new_state, settings.max_tracked_sources)

    async def handle_connection(self, connection: TCPConnection, session: Session) -> None:
        server, states = self._server, self._states
        if server is None or states is None:
            raise RuntimeError("MongoDB honeypot is not prepared")
        client = ClientState(
            connection_id=server.next_connection_id,
            address=session.source.ip,
            port=session.source.port,
        )
        server.next_connection_id += 1
        server.port = connection.server.port
        source = states.get(session.source.ip)
        buffer = StreamBuffer(connection)
        start = await buffer.peek(4)
        if start in _HTTP_METHODS:
            try:
                line = await buffer.read_line(_RAW_PREVIEW)
            except (IncompleteMessageError, MessageTooLargeError):
                line = None
            self._violation(session, "http_request", (line or start).decode("latin-1").strip())
            await connection.write(_HTTP_REPLY)
            return
        while True:
            try:
                message = await read_message(buffer, self._settings.max_message_bytes)
                if message is None:
                    return
                if message.opcode == OP_MSG:
                    request = parse_msg(message.body)
                elif message.opcode == OP_QUERY:
                    request = parse_query(message.body)
                else:
                    name = OPCODE_NAMES.get(message.opcode, f"opcode {message.opcode}")
                    self._violation(
                        session, "mongodb_unsupported_opcode", f"{name} is not supported"
                    )
                    return
            except WireError as exc:
                self._violation(session, "mongodb_protocol_error", str(exc))
                return
            except IncompleteMessageError as exc:
                self._violation(session, "incomplete_request", str(exc))
                return
            reply = await self._answer(session, server, source, client, request)
            if request.legacy:
                await connection.write(
                    build_reply(random.getrandbits(31), message.request_id, reply)
                )
            elif not request.more_to_come:
                await connection.write(build_msg(random.getrandbits(31), message.request_id, reply))

    async def _answer(
        self,
        session: Session,
        server: ServerState,
        source: SourceState,
        client: ClientState,
        request: Request,
    ) -> dict[str, Any]:
        name = next(iter(request.document), "")
        if request.legacy and (request.collection != "$cmd" or name not in _HELLO_COMMANDS):
            if request.collection != "$cmd":
                name = "find"
            reply = error(
                352,
                "UnsupportedOpQueryCommand",
                f"Unsupported OP_QUERY command: {name}. The client driver may require an "
                "upgrade. For more details see "
                "https://dochub.mongodb.org/core/legacy-opcode-removal",
            )
            record_query(
                session,
                statement=render(request.document),
                operation=name,
                database=request.database,
                error=reply["errmsg"],
            )
            return reply
        monitoring = name in _HELLO_COMMANDS and self._awaitable(server, request.document)
        if monitoring:
            # A driver's monitor asks the server to hold its reply until the topology
            # changes, which a standalone server's never does, or the wait runs out.
            wait = float(request.document["maxAwaitTimeMS"]) / 1000
            await asyncio.sleep(min(max(wait, 0.0), _MAX_AWAIT_SECONDS))
        ctx = Context(server=server, source=source, client=client, database=request.database)
        outcome = run(ctx, request.document)
        if outcome.client is not None:
            record_client(session, outcome.client.software, outcome.client.detail)
        if outcome.login is not None:
            login = outcome.login
            record_login(
                session,
                method=login.mechanism.lower(),
                username=login.username,
                password=login.password,
                target=login.database,
                allowed=login.allowed,
            )
            if not login.allowed and self._settings.failure_delay_seconds:
                await asyncio.sleep(self._settings.failure_delay_seconds)
        if outcome.record and not monitoring:
            record_query(
                session,
                statement=render(request.document),
                operation=outcome.operation,
                database=request.database,
                error=reply_error(outcome.reply),
                classification=outcome.classification,
            )
        return outcome.reply

    @staticmethod
    def _awaitable(server: ServerState, document: dict[str, Any]) -> bool:
        """Whether a hello is a monitor's request to wait for a topology change."""
        version = document.get("topologyVersion")
        wait = document.get("maxAwaitTimeMS")
        return (
            isinstance(version, dict)
            and version.get("processId") == server.process_object_id
            and isinstance(wait, int | float)
            and not isinstance(wait, bool)
        )

    @staticmethod
    def _violation(session: Session, reason: str, detail: str) -> None:
        session.emit(EventType.PROTOCOL_VIOLATION, {"reason": reason, "detail": detail})
