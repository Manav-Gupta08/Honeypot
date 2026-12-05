"""The PostgreSQL honeypot plugin."""

import asyncio
import hashlib
import hmac
import os
import random
import ssl
import time
from dataclasses import dataclass, field
from typing import Any

from honeypot.common.errors import PluginError
from honeypot.deception.auth import WILDCARD, record_login
from honeypot.deception.database.common import (
    Quota,
    SourceStates,
    candidate_passwords,
    login_allowed,
    record_client,
    record_query,
    with_parameters,
)
from honeypot.deception.database.keys import CertificateSpec, server_tls_context
from honeypot.deception.database.postgresql.dialect import (
    DISPLAY_NAMES,
    PostgreSQLDialect,
    Role,
    ServerState,
    SourceState,
    md5_hash,
    now_text,
)
from honeypot.deception.database.postgresql.messages import (
    AUTH_CLEARTEXT,
    AUTH_MD5,
    AUTH_OK,
    AUTH_SASL,
    AUTH_SASL_CONTINUE,
    AUTH_SASL_FINAL,
    BIND_COMPLETE,
    CANCEL_REQUEST,
    CLOSE_COMPLETE,
    COPY_DONE,
    EMPTY_QUERY,
    GSSENC_REQUEST,
    NO_DATA,
    OID_TEXT,
    PARSE_COMPLETE,
    PORTAL_SUSPENDED,
    SSL_REQUEST,
    Message,
    ProtocolError,
    Reader,
    authentication,
    backend_key_data,
    command_complete,
    copy_response,
    copy_text,
    data_row,
    decode_parameter,
    error_response,
    negotiate_protocol_version,
    notice_response,
    parameter_description,
    parameter_status,
    parse_parameters,
    read_message,
    read_startup,
    ready_for_query,
    row_description,
)
from honeypot.deception.database.postgresql.settings import PostgreSQLSettings
from honeypot.deception.database.postgresql.statements import (
    Executed,
    Executor,
    Reply,
)
from honeypot.deception.database.scram import ScramError, parse_client_first
from honeypot.deception.database.sql.classify import classify, operation
from honeypot.deception.database.sql.engine import Catalog, SessionState, SQLError
from honeypot.deception.database.sql.lexer import Kind, LexError, tokenize
from honeypot.deception.database.sql.seed import load_catalog
from honeypot.network.stream import ByteStream, IncompleteMessageError, StreamBuffer, TLSStream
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

MAX_PREPARED = 64
MAX_PORTALS = 64
MAX_COPY_BYTES = 1_048_576
_DETAIL_LIMIT = 512
_SCRAM = "SCRAM-SHA-256"
# Startup parameters that are not settings.
_CONNECTION_PARAMETERS = frozenset({"user", "database", "replication", "options"})


class LoginFailedError(Exception):
    """The client's login was refused; the connection ends."""


@dataclass
class Statement:
    sql: str
    types: list[int]


@dataclass
class Portal:
    statement: Statement
    parameters: list[Any]
    formats: list[int]
    executed: Executed | None = None
    """The result, once ``Describe`` or ``Execute`` has run the portal."""
    sent: int = 0
    """Rows already sent by an ``Execute`` with a row limit."""


@dataclass
class Connection:
    stream: ByteStream
    buffer: StreamBuffer
    state: SessionState
    executor: Executor
    statements: dict[str, Statement] = field(default_factory=dict)
    portals: dict[str, Portal] = field(default_factory=dict)
    failed: bool = False
    """An extended-protocol message failed: messages up to the next ``Sync`` are ignored."""
    output: list[bytes] = field(default_factory=list)

    def send(self, data: bytes) -> None:
        self.output.append(data)

    async def flush(self) -> None:
        if self.output:
            data = b"".join(self.output)
            self.output.clear()
            await self.stream.write(data)


class PostgreSQLHoneypot(NetworkHoneypot):
    """PostgreSQL 13 server with a copy of the decoy databases per source address."""

    metadata = PluginMetadata(
        id="postgresql",
        name="PostgreSQL honeypot",
        version="0.1.0",
        description=(
            "PostgreSQL server that records every login and statement and recognises "
            "COPY ... PROGRAM, server file access, untrusted functions, role changes, "
            "configuration changes and ransom notes."
        ),
        category=PluginCategory.DATABASE,
        protocols=(ProtocolSpec(name="postgresql", transport=Transport.TCP, default_port=5432),),
        interaction_levels=frozenset({InteractionLevel.APPLICATION}),
        settings_model=PostgreSQLSettings,
    )

    def __init__(self, context: PluginContext) -> None:
        super().__init__(context)
        if not isinstance(context.settings, PostgreSQLSettings):
            raise PluginError("PostgreSQL honeypot received settings of the wrong type")
        self._settings = context.settings
        self._server: ServerState | None = None
        self._states: SourceStates[SourceState] | None = None
        self._tls: ssl.SSLContext | None = None

    @property
    def interaction_level(self) -> InteractionLevel:
        return InteractionLevel.APPLICATION

    async def prepare(self) -> None:
        settings = self._settings
        if settings.tls:
            spec = CertificateSpec(file_prefix="postgresql", common_name=settings.hostname)
            self._tls = await asyncio.to_thread(server_tls_context, spec, settings.key_directory)
        password = next(
            (
                rule.password
                for rule in settings.credentials
                if rule.allow and rule.username == "postgres" and rule.password != WILDCARD
            ),
            None,
        )
        postgres_hash = md5_hash(password, "postgres") if password else "md5" + os.urandom(16).hex()
        uptime = settings.uptime_days * 86_400 + random.uniform(0, 3_600)  # noqa: S311
        server = ServerState(
            settings=settings,
            started=time.time() - uptime,
            tls=self._tls is not None,
            postgres_hash=postgres_hash,
            next_pid=random.randint(60, 900),  # noqa: S311
        )
        self._server = server
        seed: Catalog = load_catalog(settings.databases, mysql=False)
        for name in ("postgres", "template1"):
            seed.databases.setdefault(name, {})

        def new_state() -> SourceState:
            roles = {"postgres": Role("postgres", superuser=True, password_hash=postgres_hash)}
            return SourceState(
                catalog=seed.clone(Quota(settings.storage_quota_bytes)),
                roles=roles,
            )

        self._states = SourceStates(new_state, settings.max_tracked_sources)

    async def handle_connection(self, connection: TCPConnection, session: Session) -> None:
        server, states = self._server, self._states
        if server is None or states is None:
            raise RuntimeError("PostgreSQL honeypot is not prepared")
        source = states.get(session.source.ip)
        buffer = StreamBuffer(connection)
        try:
            client = await self._startup(connection, buffer, session, server, source)
            if client is None:
                return
            await self._serve(client, session)
        except ProtocolError as exc:
            self._violation(session, "postgresql_protocol_error", str(exc))
        except IncompleteMessageError as exc:
            self._violation(session, "incomplete_request", str(exc))
        except LoginFailedError:
            return

    # Startup

    async def _startup(
        self,
        connection: TCPConnection,
        buffer: StreamBuffer,
        session: Session,
        server: ServerState,
        source: SourceState,
    ) -> Connection | None:
        stream: ByteStream = connection
        tls_version = ""
        negotiated = False
        while True:
            header = await buffer.peek(1)
            if header and header[0] != 0:
                # The length of a startup packet starts with a zero byte. Text, such as an
                # HTTP request, is a client speaking another protocol: the server logs an
                # invalid length and closes the connection without an answer.
                preview = await buffer.peek(min(buffer.pending, 64))
                self._violation(session, "postgresql_protocol_error", _preview(preview))
                return None
            startup = await read_startup(buffer)
            if startup is None:
                return None
            code, body = startup
            if code == SSL_REQUEST and not negotiated:
                negotiated = True
                if self._tls is None:
                    await stream.write(b"N")
                    continue
                await stream.write(b"S")
                pending = buffer.switch(connection)
                tls = TLSStream(connection, self._tls, pending)
                try:
                    await tls.handshake()
                except (ssl.SSLError, OSError) as exc:
                    self._violation(session, "tls_handshake_failed", str(exc)[:_DETAIL_LIMIT])
                    return None
                stream = tls
                buffer.switch(tls)
                tls_version = tls.version or ""
                continue
            if code == GSSENC_REQUEST:
                await stream.write(b"N")
                continue
            if code == CANCEL_REQUEST:
                return None
            major, minor = code >> 16, code & 0xFFFF
            if major != 3:
                self._violation(session, "postgresql_protocol_error", f"protocol {major}.{minor}")
                await stream.write(
                    error_response(
                        _fatal(
                            "0A000",
                            f"unsupported frontend protocol {major}.{minor}: "
                            "server supports 3.0 to 3.0",
                        )
                    )
                )
                return None
            parameters = parse_parameters(body)
            return await self._login(
                stream, buffer, session, server, source, parameters, minor, tls_version
            )

    async def _login(
        self,
        stream: ByteStream,
        buffer: StreamBuffer,
        session: Session,
        server: ServerState,
        source: SourceState,
        parameters: dict[str, str],
        minor: int,
        tls_version: str,
    ) -> Connection | None:
        username = parameters.get("user", "")
        database = parameters.get("database") or username
        software = parameters.get("application_name", "")
        detail = ", ".join(f"{key}={value}" for key, value in sorted(parameters.items()))
        record_client(session, software or "unknown", detail[:_DETAIL_LIMIT])
        if minor > 0 or any(name.startswith("_pq_.") for name in parameters):
            options = sorted(name for name in parameters if name.startswith("_pq_."))
            await stream.write(negotiate_protocol_version(0, options))
        if not username:
            await stream.write(
                error_response(
                    _fatal("28000", "no PostgreSQL user name specified in startup packet")
                )
            )
            return None
        pid = server.next_pid
        server.next_pid += random.randint(1, 9)  # noqa: S311
        state = SessionState(
            user=username,
            database=database,
            host=session.source.ip,
            connection_id=pid,
            settings={"client_port": session.source.port},
        )
        executor = Executor(PostgreSQLDialect(server, source), state)
        client = Connection(stream=stream, buffer=buffer, state=state, executor=executor)
        replication = parameters.get("replication", "").lower()
        if replication in ("true", "on", "yes", "1", "database"):
            ssl_state = "on" if tls_version else "off"
            await stream.write(
                error_response(
                    _fatal(
                        "28000",
                        f"no pg_hba.conf entry for replication connection from host "
                        f'"{session.source.ip}", user "{username}", SSL {ssl_state}',
                    )
                )
            )
            return None
        await self._authenticate(client, session, source, username, database)
        if database == "template0":
            await stream.write(
                error_response(
                    _fatal("55000", 'database "template0" is not currently accepting connections')
                )
            )
            return None
        dialect = executor.dialect
        if database not in dialect.databases():
            await stream.write(
                error_response(_fatal("3D000", f'database "{database}" does not exist'))
            )
            return None
        if username not in source.roles:
            source.roles[username] = Role(username, superuser=True, oid=dialect.new_oid())
        state.settings["backend_start"] = now_text()
        if tls_version:
            state.settings["ssl_version"] = tls_version
        self._apply_parameters(client, parameters)
        client.send(authentication(AUTH_OK))
        for name in (
            "application_name",
            "client_encoding",
            "datestyle",
            "integer_datetimes",
            "intervalstyle",
            "is_superuser",
            "server_encoding",
            "server_version",
            "session_authorization",
            "standard_conforming_strings",
            "timezone",
        ):
            if name == "session_authorization":
                value = username
            else:
                value = dialect.setting(name, state) or ""
            client.send(parameter_status(DISPLAY_NAMES.get(name, name), value))
        client.send(backend_key_data(pid, random.getrandbits(31)))
        client.send(ready_for_query(executor.status))
        await client.flush()
        return client

    def _apply_parameters(self, client: Connection, parameters: dict[str, str]) -> None:
        """Settings the client gave in its startup packet, such as ``application_name``."""
        executor = client.executor
        settings = {
            name: value for name, value in parameters.items() if name not in _CONNECTION_PARAMETERS
        }
        for option in parameters.get("options", "").split():
            name, separator, value = option.removeprefix("-c").removeprefix("--").partition("=")
            if separator and name:
                settings[name.replace("-", "_")] = value
        for name, value in list(settings.items())[:32]:
            try:
                executor.assign(name, value, default=False)
            except SQLError:
                continue

    async def _authenticate(
        self,
        client: Connection,
        session: Session,
        source: SourceState,
        username: str,
        database: str,
    ) -> None:
        settings = self._settings
        method = settings.auth_method
        role = source.roles.get(username)
        created = role is not None and role.created
        password: str | None = None
        verified = False
        if method == "password":
            client.send(authentication(AUTH_CLEARTEXT))
            await client.flush()
            response = await self._password_message(client)
            password = response.rstrip(b"\x00").decode("utf-8", "replace")
        elif method == "md5":
            salt = os.urandom(4)
            client.send(authentication(AUTH_MD5, salt))
            await client.flush()
            response = (await self._password_message(client)).rstrip(b"\x00")
            token = response.decode("ascii", "replace")
            password = next(
                (
                    candidate
                    for candidate in self._candidates(username, role)
                    if hmac.compare_digest(_md5_token(candidate, username, salt), token)
                ),
                None,
            )
            verified = password is not None
        else:
            password, verified = await self._scram(client, session, source, username, role)
        if created and role is not None:
            allowed = role.login and role.password is not None and password == role.password
        else:
            allowed = login_allowed(settings.credentials, username, password)
            if method == "scram-sha-256" and not verified:
                allowed = False
        record_login(
            session,
            method=method,
            username=username,
            password=password,
            target=database,
            allowed=allowed,
        )
        if allowed:
            return
        if settings.failure_delay_seconds:
            await asyncio.sleep(settings.failure_delay_seconds)
        client.send(
            error_response(_fatal("28P01", f'password authentication failed for user "{username}"'))
        )
        await client.flush()
        raise LoginFailedError

    def _candidates(self, username: str, role: Role | None) -> list[str]:
        candidates = candidate_passwords(self._settings.credentials, username)
        if role is not None and role.password is not None and role.password not in candidates:
            candidates.insert(0, role.password)
        return candidates

    async def _password_message(self, client: Connection) -> bytes:
        message = await read_message(client.buffer, 4096)
        if message is None:
            raise LoginFailedError
        if message.kind != b"p":
            client.send(
                error_response(
                    _fatal(
                        "08P01",
                        f"expected password response, got message type {message.kind[0]}",
                    )
                )
            )
            await client.flush()
            raise LoginFailedError
        return message.body

    async def _scram(
        self,
        client: Connection,
        session: Session,
        source: SourceState,
        username: str,
        role: Role | None,
    ) -> tuple[str | None, bool]:
        """A SCRAM-SHA-256 exchange: the password, if it was a candidate, and whether it was."""
        server = client.executor.server
        client.send(authentication(AUTH_SASL, _SCRAM.encode() + b"\x00\x00"))
        await client.flush()
        reader = Reader(await self._password_message(client))
        mechanism = reader.string()
        length = reader.int32()
        if mechanism != _SCRAM or length < 0:
            client.send(
                error_response(
                    _fatal("08P01", "client selected an invalid SASL authentication mechanism")
                )
            )
            await client.flush()
            raise LoginFailedError
        try:
            first = parse_client_first(reader.take(length))
            conversation = server.scram.start(
                _SCRAM,
                first,
                "",
                self._candidates(username, role),
                username=username,
            )
            client.send(authentication(AUTH_SASL_CONTINUE, conversation.server_first.encode()))
            await client.flush()
            final = await self._password_message(client)
            result = await asyncio.to_thread(server.scram.finish, conversation, final)
        except ScramError as exc:
            self._violation(session, "postgresql_protocol_error", str(exc))
            client.send(error_response(_fatal("08P01", "malformed SCRAM message")))
            await client.flush()
            raise LoginFailedError from exc
        if result is None:
            return None, False
        password, server_final = result
        client.send(authentication(AUTH_SASL_FINAL, server_final))
        return password, True

    # Queries

    async def _serve(self, client: Connection, session: Session) -> None:
        settings = self._settings
        while True:
            message = await read_message(client.buffer, settings.max_message_bytes)
            if message is None:
                return
            kind = message.kind
            if kind == b"X":
                return
            if client.failed and kind != b"S":
                continue
            try:
                keep_open = await self._message(client, session, message)
            except ProtocolError as exc:
                self._violation(session, "postgresql_protocol_error", str(exc))
                client.send(error_response(_fatal("08P01", str(exc))))
                await client.flush()
                return
            if client.state.sleep:
                await asyncio.sleep(client.state.sleep)
                client.state.sleep = 0.0
            if kind in (b"S", b"Q", b"H"):
                await client.flush()
            if not keep_open:
                await client.flush()
                return

    async def _message(self, client: Connection, session: Session, message: Message) -> bool:
        kind = message.kind
        if kind == b"Q":
            client.failed = False
            sql = Reader(message.body).string()
            await self._simple_query(client, session, sql)
            client.send(ready_for_query(client.executor.status))
        elif kind == b"P":
            self._parse(client, session, message.body)
        elif kind == b"B":
            self._bind(client, message.body)
        elif kind == b"D":
            self._describe(client, session, message.body)
        elif kind == b"E":
            await self._execute(client, session, message.body)
        elif kind == b"S":
            client.failed = False
            client.portals.pop("", None)
            client.send(ready_for_query(client.executor.status))
        elif kind == b"H":
            pass
        elif kind == b"C":
            reader = Reader(message.body)
            target, name = reader.take(1), reader.string()
            if target == b"S":
                client.statements.pop(name, None)
            else:
                client.portals.pop(name, None)
            client.send(CLOSE_COMPLETE)
        elif kind == b"F":
            oid = Reader(message.body).int32() & 0xFFFFFFFF
            client.send(
                error_response(SQLError(0, "42883", f"function with OID {oid} does not exist"))
            )
            client.send(ready_for_query(client.executor.status))
            await client.flush()
        elif kind in (b"d", b"c", b"f"):
            # Copy messages outside COPY are ignored, as the server does.
            pass
        else:
            code = kind[0]
            self._violation(session, "postgresql_protocol_error", f"message type {code}")
            client.send(error_response(_fatal("08P01", f"invalid frontend message type {code}")))
            return False
        return True

    async def _simple_query(self, client: Connection, session: Session, sql: str) -> None:
        executor = client.executor
        pieces = executor.split(sql)
        if isinstance(pieces, SQLError):
            self._record_error(session, client, sql, pieces)
            client.send(error_response(pieces))
            return
        if not pieces:
            client.send(EMPTY_QUERY)
            return
        for piece in pieces:
            database = client.state.database
            executed = executor.execute(piece)
            reply = executed.reply
            if reply.copy_in is not None:
                reply = await self._copy_in(client, executed)
                executed.reply = reply
            self._record(session, executed, database)
            self._reply(client, reply, formats=[])
            if reply.error is not None:
                return

    async def _copy_in(self, client: Connection, executed: Executed) -> Reply:
        request = executed.reply.copy_in
        if request is None:
            return executed.reply
        columns = len(request.columns) or self._column_count(client, executed)
        client.send(copy_response(b"G", columns))
        await client.flush()
        data = bytearray()
        while True:
            message = await read_message(client.buffer, self._settings.max_message_bytes)
            if message is None:
                raise IncompleteMessageError("connection closed during COPY")
            if message.kind == b"d":
                if len(data) + len(message.body) > MAX_COPY_BYTES:
                    return client.executor.copy_failed("COPY data is too large")
                data += message.body
            elif message.kind == b"c":
                break
            elif message.kind == b"f":
                return client.executor.copy_failed(Reader(message.body).string())
            elif message.kind in (b"H", b"S"):
                continue
            else:
                raise ProtocolError(
                    f"unexpected message type 0x{message.kind[0]:02x} during COPY from stdin"
                )
        executed.statement = (
            f"{executed.statement}\n{bytes(data[:4096]).decode('utf-8', 'replace')}"
        )
        return client.executor.copy_in(request, bytes(data))

    @staticmethod
    def _column_count(client: Connection, executed: Executed) -> int:
        request = executed.reply.copy_in
        if request is None:
            return 0
        try:
            _, table = client.executor.engine.table(request.table, client.state)
        except SQLError:
            return 0
        return len(table.columns)

    def _reply(
        self, client: Connection, reply: Reply, *, formats: list[int], describe: bool = True
    ) -> None:
        for notice in reply.notices:
            client.send(notice_response(notice))
        if reply.error is not None:
            client.send(error_response(reply.error))
            return
        if reply.empty:
            client.send(EMPTY_QUERY)
            return
        if reply.copy_out is not None:
            columns, rows = reply.copy_out
            client.send(copy_response(b"H", len(columns)))
            for row in rows:
                client.send(copy_text(row, columns))
            client.send(COPY_DONE)
            client.send(command_complete(reply.tag))
            return
        result = reply.result
        if result is not None and result.columns is not None:
            if describe:
                client.send(row_description(result.columns, formats))
            for row in result.rows:
                client.send(data_row(row, result.columns, formats))
        client.send(command_complete(reply.tag))

    # Extended protocol

    def _fail(self, client: Connection, error: SQLError) -> None:
        client.send(error_response(error))
        client.failed = True
        client.executor.mark_failed(Reply(error=error))

    def _parse(self, client: Connection, session: Session, body: bytes) -> None:
        reader = Reader(body)
        name = reader.string()
        sql = reader.string()
        count = reader.int16()
        if count < 0 or count > 65_535:
            raise ProtocolError("invalid number of parameter types")
        types = [reader.int32() & 0xFFFFFFFF for _ in range(count)]
        pieces = client.executor.split(sql)
        if isinstance(pieces, SQLError):
            self._record_error(session, client, sql, pieces)
            self._fail(client, pieces)
            return
        if len(pieces) > 1:
            error = SQLError(
                0, "42601", "cannot insert multiple commands into a prepared statement"
            )
            self._record_error(session, client, sql, error)
            self._fail(client, error)
            return
        if name and name in client.statements:
            self._fail(client, SQLError(0, "42P05", f'prepared statement "{name}" already exists'))
            return
        if len(client.statements) >= MAX_PREPARED and name not in client.statements:
            client.statements.pop(next(iter(client.statements)))
        client.statements[name] = Statement(pieces[0] if pieces else "", types)
        client.send(PARSE_COMPLETE)

    def _bind(self, client: Connection, body: bytes) -> None:
        reader = Reader(body)
        portal_name = reader.string()
        statement_name = reader.string()
        format_count = reader.int16()
        formats = [reader.int16() for _ in range(max(format_count, 0))]
        count = reader.int16()
        statement = client.statements.get(statement_name)
        if statement is None:
            self._fail(
                client,
                SQLError(0, "26000", f'prepared statement "{statement_name}" does not exist'),
            )
            return
        values: list[Any] = []
        for position in range(max(count, 0)):
            length = reader.int32()
            if length < 0:
                values.append(None)
                continue
            data = reader.take(length)
            oid = statement.types[position] if position < len(statement.types) else 0
            binary = (
                formats[position] if len(formats) > 1 else (formats[0] if formats else 0)
            ) == 1
            values.append(decode_parameter(data, oid or OID_TEXT, binary))
        result_count = reader.int16()
        result_formats = [reader.int16() for _ in range(max(result_count, 0))]
        if len(client.portals) >= MAX_PORTALS and portal_name not in client.portals:
            client.portals.pop(next(iter(client.portals)))
        client.portals[portal_name] = Portal(statement, values, result_formats)
        client.send(BIND_COMPLETE)

    def _describe(self, client: Connection, session: Session, body: bytes) -> None:
        reader = Reader(body)
        target, name = reader.take(1), reader.string()
        if target == b"S":
            statement = client.statements.get(name)
            if statement is None:
                self._fail(
                    client, SQLError(0, "26000", f'prepared statement "{name}" does not exist')
                )
                return
            count = max(len(statement.types), _placeholders(statement.sql))
            types = [
                (statement.types[position] if position < len(statement.types) else 0) or OID_TEXT
                for position in range(count)
            ]
            client.send(parameter_description(types))
            saved = client.state.parameters
            client.state.parameters = [None] * count
            try:
                columns = client.executor.describe(statement.sql)
            finally:
                client.state.parameters = saved
            client.send(row_description(columns) if columns is not None else NO_DATA)
            return
        portal = client.portals.get(name)
        if portal is None:
            self._fail(client, SQLError(0, "34000", f'portal "{name}" does not exist'))
            return
        executed = self._run_portal(client, session, portal)
        reply = executed.reply
        if reply.error is not None:
            self._fail(client, reply.error)
            return
        result = reply.result
        if result is not None and result.columns is not None:
            client.send(row_description(result.columns, portal.formats))
        else:
            client.send(NO_DATA)

    def _run_portal(self, client: Connection, session: Session, portal: Portal) -> Executed:
        if portal.executed is not None:
            return portal.executed
        state = client.state
        database = state.database
        state.parameters = portal.parameters
        try:
            executed = client.executor.execute(portal.statement.sql)
        finally:
            state.parameters = []
        executed.statement = with_parameters(executed.statement, portal.parameters)
        portal.executed = executed
        if executed.reply.copy_in is None:
            self._record(session, executed, database)
        return executed

    async def _execute(self, client: Connection, session: Session, body: bytes) -> None:
        reader = Reader(body)
        name = reader.string()
        limit = reader.int32()
        portal = client.portals.get(name)
        if portal is None:
            self._fail(client, SQLError(0, "34000", f'portal "{name}" does not exist'))
            return
        executed = self._run_portal(client, session, portal)
        reply = executed.reply
        if reply.copy_in is not None:
            reply = await self._copy_in(client, executed)
            executed.reply = reply
            self._record(session, executed, client.state.database)
        if reply.error is not None:
            for notice in reply.notices:
                client.send(notice_response(notice))
            self._fail(client, reply.error)
            return
        result = reply.result
        if result is None or result.columns is None:
            if portal.sent:
                client.send(command_complete(reply.tag))
                return
            portal.sent = 1
            self._reply(client, reply, formats=portal.formats, describe=False)
            return
        rows = result.rows[portal.sent :]
        if not portal.sent:
            for notice in reply.notices:
                client.send(notice_response(notice))
        if 0 < limit < len(rows):
            for row in rows[:limit]:
                client.send(data_row(row, result.columns, portal.formats))
            portal.sent += limit
            client.send(PORTAL_SUSPENDED)
            return
        for row in rows:
            client.send(data_row(row, result.columns, portal.formats))
        portal.sent = len(result.rows)
        client.send(command_complete(reply.tag))

    # Recording

    def _record(self, session: Session, executed: Executed, database: str | None) -> None:
        error = executed.reply.error
        record_query(
            session,
            statement=executed.statement,
            operation=executed.operation,
            database=database,
            error=None if error is None else f"ERROR {error.sqlstate}: {error.message}",
            classification=executed.classification,
        )

    def _record_error(
        self, session: Session, client: Connection, sql: str, error: SQLError
    ) -> None:
        record_query(
            session,
            statement=sql,
            operation=operation(None, sql),
            database=client.state.database,
            error=f"ERROR {error.sqlstate}: {error.message}",
            classification=classify(None, sql, prefix="postgresql"),
        )

    @staticmethod
    def _violation(session: Session, reason: str, detail: str) -> None:
        session.emit(EventType.PROTOCOL_VIOLATION, {"reason": reason, "detail": detail})


def _fatal(sqlstate: str, message: str) -> SQLError:
    return SQLError(0, sqlstate, message, severity="FATAL")


def _md5_token(password: str, username: str, salt: bytes) -> str:
    inner = md5_hash(password, username)[3:]
    digest = hashlib.md5(inner.encode() + salt, usedforsecurity=False).hexdigest()
    return "md5" + digest


def _preview(payload: bytes) -> str:
    text = payload.decode("ascii", "replace").splitlines()
    return (text[0] if text else "")[:_DETAIL_LIMIT] or "invalid startup packet"


def _placeholders(sql: str) -> int:
    """The highest ``$n`` placeholder of a statement."""
    try:
        tokens = tokenize(sql, mysql=False)
    except LexError:
        return 0
    numbers = [
        int(token.text[1:])
        for token in tokens
        if token.kind is Kind.PARAMETER and token.text[1:].isdigit()
    ]
    return max(numbers, default=0)
