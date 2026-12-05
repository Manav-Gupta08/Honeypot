"""The Redis honeypot plugin."""

import asyncio
import os
import random
import time

from honeypot.common.errors import PluginError
from honeypot.deception.auth import is_allowed, record_login
from honeypot.deception.database.common import Quota, SourceStates, record_query
from honeypot.deception.database.redis.commands import (
    ClientState,
    Context,
    Many,
    ServerState,
    SourceState,
    config_defaults,
    run,
)
from honeypot.deception.database.redis.keyspace import Entry, Keyspace
from honeypot.deception.database.redis.resp import (
    OK,
    Error,
    ProtocolError,
    RequestReader,
    encode,
    render_command,
)
from honeypot.deception.database.redis.settings import RedisSettings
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

# Redis closes connections whose first word is an HTTP method or header, because a
# browser can be tricked into sending one (cross-protocol scripting).
_HTTP_WORDS = frozenset({b"post", b"host:"})
_RAW_PREVIEW = 256


class RedisHoneypot(NetworkHoneypot):
    """Redis server with an in-memory keyspace per source address."""

    metadata = PluginMetadata(
        id="redis",
        name="Redis honeypot",
        version="0.1.0",
        description=(
            "Redis server that records every command and recognises cron, SSH key and "
            "web shell planting, rogue replication, module loading and Lua sandbox escapes."
        ),
        category=PluginCategory.DATABASE,
        protocols=(ProtocolSpec(name="redis", transport=Transport.TCP, default_port=6379),),
        interaction_levels=frozenset({InteractionLevel.APPLICATION}),
        settings_model=RedisSettings,
    )

    def __init__(self, context: PluginContext) -> None:
        super().__init__(context)
        if not isinstance(context.settings, RedisSettings):
            raise PluginError("Redis honeypot received settings of the wrong type")
        self._settings = context.settings
        self._server: ServerState | None = None
        self._seed = Keyspace(Quota(0))
        self._states: SourceStates[SourceState] | None = None

    @property
    def interaction_level(self) -> InteractionLevel:
        return InteractionLevel.APPLICATION

    @property
    def requires_password(self) -> bool:
        return bool(self._settings.credentials)

    async def prepare(self) -> None:
        settings = self._settings
        uptime = settings.uptime_days * 86_400 + random.uniform(0, 3_600)  # noqa: S311
        self._server = ServerState(
            version=settings.version,
            os=settings.os,
            run_id=os.urandom(20).hex(),
            replication_id=os.urandom(20).hex(),
            process_id=random.randint(600, 1_400),  # noqa: S311
            started=time.time() - uptime,
        )
        seed = Keyspace(Quota(2**62))
        for key, value in settings.keys.items():
            seed.store(0, key.encode(), Entry(value.encode()))
        self._seed = seed
        last_save = int(time.time() - random.uniform(60, 900))  # noqa: S311
        password = "********" if self.requires_password else ""

        def new_state() -> SourceState:
            return SourceState(
                keyspace=self._seed.clone(Quota(settings.storage_quota_bytes)),
                config=config_defaults(password),
                last_save=last_save,
            )

        self._states = SourceStates(new_state, settings.max_tracked_sources)

    def _check_password(self, username: str, password: str) -> bool:
        return is_allowed(self._settings.credentials, username, password)

    async def handle_connection(self, connection: TCPConnection, session: Session) -> None:
        server, states = self._server, self._states
        if server is None or states is None:
            raise RuntimeError("Redis honeypot is not prepared")
        settings = self._settings
        server.connections_received += 1
        client = ClientState(
            client_id=server.next_client_id,
            address=session.source.ip,
            port=session.source.port,
            authenticated=not self.requires_password,
            created=time.monotonic(),
        )
        server.next_client_id += 1
        ctx = Context(
            server=server,
            source=states.get(session.source.ip),
            client=client,
            port=connection.server.port,
            requires_password=self.requires_password,
            check_password=self._check_password,
        )
        buffer = StreamBuffer(connection)
        reader = RequestReader(
            buffer, max_arguments=settings.max_arguments, max_bulk_bytes=settings.max_bulk_bytes
        )
        while True:
            try:
                arguments = await reader.read()
            except ProtocolError as exc:
                self._violation(session, "redis_protocol_error", str(exc))
                await connection.write(encode(Error(f"ERR {exc}")))
                return
            except IncompleteMessageError as exc:
                self._violation(session, "incomplete_request", str(exc))
                return
            if arguments is None:
                return
            first = arguments[0].lower()
            if first == b"quit":
                record_query(session, statement="QUIT", operation="QUIT", database=str(client.db))
                await connection.write(encode(OK))
                return
            if first in _HTTP_WORDS:
                self._violation(session, "http_request", render_command(arguments)[:_RAW_PREVIEW])
                return
            database = str(client.db)
            outcome = run(ctx, arguments)
            reply = outcome.reply
            if outcome.credentials is not None:
                username, password = outcome.credentials
                record_login(
                    session,
                    method="password",
                    username=username,
                    password=password,
                    allowed=reply == OK,
                )
                if reply != OK and self.requires_password and settings.failure_delay_seconds:
                    await asyncio.sleep(settings.failure_delay_seconds)
            else:
                record_query(
                    session,
                    statement=render_command(arguments),
                    operation=outcome.operation,
                    database=database,
                    error=reply.text if isinstance(reply, Error) else None,
                    classification=outcome.classification,
                )
            if isinstance(reply, Many):
                await connection.write(b"".join(encode(item) for item in reply))
            else:
                await connection.write(encode(reply))

    @staticmethod
    def _violation(session: Session, reason: str, detail: str) -> None:
        session.emit(EventType.PROTOCOL_VIOLATION, {"reason": reason, "detail": detail})
