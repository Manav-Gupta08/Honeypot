"""The MySQL honeypot plugin."""

import asyncio
import hashlib
import hmac
import os
import random
import ssl
import struct
import time
import uuid
from dataclasses import dataclass, field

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
from honeypot.deception.database.mysql.dialect import (
    Account,
    MySQLDialect,
    ServerState,
    SourceState,
    default_accounts,
)
from honeypot.deception.database.mysql.packets import (
    CHARSET_LATIN1,
    CLEAR_PLUGIN,
    CLIENT_DEPRECATE_EOF,
    CLIENT_MULTI_STATEMENTS,
    CLIENT_PLUGIN_AUTH,
    CLIENT_SSL,
    COM_CHANGE_USER,
    COM_DEBUG,
    COM_FIELD_LIST,
    COM_INIT_DB,
    COM_PING,
    COM_PROCESS_INFO,
    COM_PROCESS_KILL,
    COM_QUERY,
    COM_QUIT,
    COM_REFRESH,
    COM_RESET_CONNECTION,
    COM_SET_OPTION,
    COM_SHUTDOWN,
    COM_STATISTICS,
    COM_STMT_CLOSE,
    COM_STMT_EXECUTE,
    COM_STMT_PREPARE,
    COM_STMT_RESET,
    COMMAND_NAMES,
    NATIVE_PLUGIN,
    SCRAMBLE_LENGTH,
    SERVER_CAPABILITIES,
    SERVER_MORE_RESULTS_EXISTS,
    SERVER_STATUS_AUTOCOMMIT,
    SERVER_STATUS_IN_TRANS,
    HandshakeResponse,
    PacketError,
    Writer,
    auth_switch,
    column_definition,
    end_of_rows,
    eof_packet,
    err_packet,
    frame,
    handshake,
    native_hash,
    native_token,
    ok_packet,
    parse_change_user,
    parse_handshake_response,
    read_packet,
    result_set,
    text,
)
from honeypot.deception.database.mysql.prepared import (
    PreparedStatement,
    binary_result_set,
    parse_execute,
)
from honeypot.deception.database.mysql.settings import MySQLSettings
from honeypot.deception.database.mysql.statements import (
    Executed,
    Executor,
    Reply,
    syntax_error_at,
)
from honeypot.deception.database.sql.engine import (
    Catalog,
    ResultColumn,
    SessionState,
    SQLError,
    kind_of_type,
)
from honeypot.deception.database.sql.lexer import Kind, LexError, tokenize
from honeypot.deception.database.sql.parser import ParseError, Select, Show, TableName, parse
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
_DETAIL_LIMIT = 512


class LoginFailedError(Exception):
    """The client's login was refused; the connection ends."""


@dataclass
class Connection:
    """One client connection: its stream, capabilities and session."""

    stream: ByteStream
    buffer: StreamBuffer
    capabilities: int
    scramble: bytes
    state: SessionState
    executor: Executor
    prepared: dict[int, PreparedStatement] = field(default_factory=dict)
    next_statement_id: int = 1

    @property
    def deprecate_eof(self) -> bool:
        return bool(self.capabilities & CLIENT_DEPRECATE_EOF)

    def status(self) -> int:
        if self.state.in_transaction:
            return SERVER_STATUS_AUTOCOMMIT | SERVER_STATUS_IN_TRANS
        return SERVER_STATUS_AUTOCOMMIT


class MySQLHoneypot(NetworkHoneypot):
    """MySQL 5.7 server with a copy of the decoy databases per source address."""

    metadata = PluginMetadata(
        id="mysql",
        name="MySQL honeypot",
        version="0.1.0",
        description=(
            "MySQL server that records every login and statement and recognises file "
            "reads and writes, user-defined functions, account changes, configuration "
            "changes and ransom notes."
        ),
        category=PluginCategory.DATABASE,
        protocols=(ProtocolSpec(name="mysql", transport=Transport.TCP, default_port=3306),),
        interaction_levels=frozenset({InteractionLevel.APPLICATION}),
        settings_model=MySQLSettings,
    )

    def __init__(self, context: PluginContext) -> None:
        super().__init__(context)
        if not isinstance(context.settings, MySQLSettings):
            raise PluginError("MySQL honeypot received settings of the wrong type")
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
            base = settings.version.split("-", 1)[0]
            spec = CertificateSpec(
                file_prefix="mysql",
                common_name=f"MySQL_Server_{base}_Auto_Generated_Server_Certificate",
                issuer_common_name=f"MySQL_Server_{base}_Auto_Generated_CA_Certificate",
            )
            self._tls = await asyncio.to_thread(server_tls_context, spec, settings.key_directory)
        root_password = next(
            (
                rule.password
                for rule in settings.credentials
                if rule.allow and rule.username == "root" and rule.password != WILDCARD
            ),
            None,
        )
        root_hash = (
            native_hash(root_password) if root_password else "*" + os.urandom(20).hex().upper()
        )
        uptime = settings.uptime_days * 86_400 + random.uniform(0, 3_600)  # noqa: S311
        server = ServerState(
            settings=settings,
            started=time.time() - uptime,
            server_uuid=str(uuid.uuid4()),
            root_hash=root_hash,
            tls=self._tls is not None,
            next_connection_id=random.randint(8, 400),  # noqa: S311
        )
        self._server = server
        seed: Catalog = load_catalog(settings.databases, mysql=True)

        def new_state() -> SourceState:
            return SourceState(
                catalog=seed.clone(Quota(settings.storage_quota_bytes)),
                accounts=default_accounts(root_hash),
            )

        self._states = SourceStates(new_state, settings.max_tracked_sources)

    async def handle_connection(self, connection: TCPConnection, session: Session) -> None:
        server, states = self._server, self._states
        if server is None or states is None:
            raise RuntimeError("MySQL honeypot is not prepared")
        server.connections += 1
        connection_id = server.next_connection_id
        server.next_connection_id += 1
        source = states.get(session.source.ip)
        try:
            client = await self._login(connection, session, server, source, connection_id)
            if client is None:
                return
            await self._serve(client, session)
        except PacketError as exc:
            self._violation(session, "mysql_protocol_error", str(exc))
        except IncompleteMessageError as exc:
            self._violation(session, "incomplete_request", str(exc))
        except LoginFailedError:
            return

    # Connection phase

    async def _login(
        self,
        connection: TCPConnection,
        session: Session,
        server: ServerState,
        source: SourceState,
        connection_id: int,
    ) -> Connection | None:
        settings = self._settings
        scramble = bytes(random.randint(1, 127) for _ in range(SCRAMBLE_LENGTH))  # noqa: S311
        capabilities = SERVER_CAPABILITIES | (CLIENT_SSL if self._tls is not None else 0)
        greeting = handshake(
            version=settings.version,
            connection_id=connection_id,
            scramble=scramble,
            capabilities=capabilities,
            charset=CHARSET_LATIN1,
        )
        await connection.write(frame(0, greeting))
        stream: ByteStream = connection
        buffer = StreamBuffer(connection)
        header = await buffer.peek(4)
        if len(header) == 4 and header[3] != 1:
            # The server checks the sequence number before the length, so a client
            # speaking another protocol, such as HTTP, is told its packets are out of order.
            preview = await buffer.peek(min(buffer.pending, 64))
            self._violation(session, "mysql_protocol_error", _preview(preview, "out of order"))
            await stream.write(frame(1, err_packet(1156, "08S01", "Got packets out of order")))
            return None
        packet = await read_packet(buffer, settings.max_packet_bytes)
        if packet is None:
            return None
        try:
            response = parse_handshake_response(packet.payload)
        except PacketError as exc:
            self._violation(session, "mysql_protocol_error", str(exc))
            await stream.write(frame(2, err_packet(1043, "08S01", "Bad handshake")))
            return None
        sequence = packet.sequence
        state = SessionState(
            user="",
            database=None,
            host=session.source.ip,
            connection_id=connection_id,
            settings={"client_port": session.source.port},
        )
        if response.ssl_request:
            if self._tls is None:
                self._violation(session, "mysql_protocol_error", "TLS requested but not offered")
                return None
            pending = buffer.switch(connection)
            tls = TLSStream(connection, self._tls, pending)
            try:
                await tls.handshake()
            except (ssl.SSLError, OSError) as exc:
                self._violation(session, "tls_handshake_failed", str(exc)[:_DETAIL_LIMIT])
                return None
            stream = tls
            buffer.switch(tls)
            state.settings["ssl_version"] = tls.version or ""
            packet = await read_packet(buffer, settings.max_packet_bytes)
            if packet is None:
                return None
            response = parse_handshake_response(packet.payload)
            sequence = packet.sequence
        if response.attributes:
            attributes = response.attributes
            software = " ".join(
                part
                for part in (attributes.get("_client_name"), attributes.get("_client_version"))
                if part
            )
            detail = ", ".join(f"{key}={value}" for key, value in sorted(attributes.items()))
            record_client(session, software or "unknown", detail[:_DETAIL_LIMIT])
        client = Connection(
            stream=stream,
            buffer=buffer,
            capabilities=response.capabilities & capabilities,
            scramble=scramble,
            state=state,
            executor=Executor(MySQLDialect(server, source), state),
        )
        sequence = await self._authenticate(client, session, source, response, sequence)
        state.user = response.username
        if response.database is not None:
            if not self._database_exists(client, response.database):
                error = client.executor.dialect.unknown_database(response.database)
                await stream.write(frame(sequence + 1, _err(error)))
                return None
            state.database = response.database
        await stream.write(frame(sequence + 1, ok_packet(status=client.status())))
        return client

    async def _authenticate(
        self,
        client: Connection,
        session: Session,
        source: SourceState,
        response: HandshakeResponse,
        sequence: int,
    ) -> int:
        """Check the client's credentials; return the sequence number of its last packet."""
        settings = self._settings
        plugin = response.plugin or NATIVE_PLUGIN
        token = response.auth_response
        supports_switch = bool(response.capabilities & CLIENT_PLUGIN_AUTH)
        wanted = settings.auth_plugin if supports_switch else NATIVE_PLUGIN
        if plugin != wanted and supports_switch:
            data = b"" if wanted == CLEAR_PLUGIN else client.scramble + b"\x00"
            await client.stream.write(frame(sequence + 1, auth_switch(wanted, data)))
            reply = await read_packet(client.buffer, settings.max_packet_bytes)
            if reply is None:
                raise LoginFailedError
            token, sequence, plugin = reply.payload, reply.sequence, wanted
        username = response.username
        password, matched = self._check(username, plugin, token, client.scramble, source)
        allowed = matched or login_allowed(settings.credentials, username, password)
        record_login(
            session,
            method=plugin,
            username=username,
            password=password,
            target=response.database,
            allowed=allowed,
        )
        if allowed:
            return sequence
        if settings.failure_delay_seconds:
            await asyncio.sleep(settings.failure_delay_seconds)
        using = "YES" if token.rstrip(b"\x00") else "NO"
        error = SQLError(
            1045,
            "28000",
            f"Access denied for user '{username}'@'{session.source.ip}' (using password: {using})",
        )
        await client.stream.write(frame(sequence + 1, _err(error)))
        raise LoginFailedError

    def _check(
        self, username: str, plugin: str, token: bytes, scramble: bytes, source: SourceState
    ) -> tuple[str | None, bool]:
        """The password the client used, if known, and whether it matches an account it made."""
        if plugin == CLEAR_PLUGIN:
            password: str | None = text(token.rstrip(b"\x00"))
        elif not token:
            password = ""
        else:
            password = next(
                (
                    candidate
                    for candidate in candidate_passwords(self._settings.credentials, username)
                    if hmac.compare_digest(native_token(candidate, scramble), token)
                ),
                None,
            )
        for account in source.accounts.values():
            if account.user != username or not account.created or account.locked:
                continue
            if _account_matches(account, password, token, scramble):
                return (password if password is not None else account.password), True
        return password, False

    def _database_exists(self, client: Connection, name: str) -> bool:
        dialect = client.executor.dialect
        return name in dialect.catalog.databases or dialect.is_system_schema(name)

    # Command phase

    async def _serve(self, client: Connection, session: Session) -> None:
        settings = self._settings
        while True:
            packet = await read_packet(client.buffer, settings.max_packet_bytes)
            if packet is None:
                return
            if not packet.payload:
                self._violation(session, "mysql_protocol_error", "empty command packet")
                return
            command, body = packet.payload[0], packet.payload[1:]
            writer = Writer(packet.sequence)
            if command == COM_QUIT:
                return
            keep_open = await self._command(client, session, command, body, writer)
            if client.state.sleep:
                await asyncio.sleep(client.state.sleep)
                client.state.sleep = 0.0
            if writer.parts:
                await client.stream.write(writer.data())
            if not keep_open:
                return

    async def _command(
        self, client: Connection, session: Session, command: int, body: bytes, writer: Writer
    ) -> bool:
        """Answer one command into ``writer``; return whether to keep the connection open."""
        state = client.state
        if command == COM_QUERY:
            return self._query(client, session, text(body), writer)
        if command == COM_PING:
            writer.add(ok_packet(status=client.status()))
        elif command == COM_INIT_DB:
            name = text(body)
            executed = client.executor.execute(f"USE `{name.replace('`', '``')}`")
            self._record(session, executed, state.database)
            self._reply(client, executed.reply, writer, last=True)
        elif command == COM_FIELD_LIST:
            table = text(body.split(b"\x00", 1)[0])
            self._field_list(client, session, table, writer)
        elif command == COM_STATISTICS:
            server = client.executor.server
            uptime = server.uptime
            writer.add(
                (
                    f"Uptime: {uptime}  Threads: 1  Questions: {server.questions}  "
                    "Slow queries: 0  Opens: 137  Flush tables: 1  Open tables: 112  "
                    f"Queries per second avg: {server.questions / max(uptime, 1):.3f}"
                ).encode()
            )
        elif command == COM_PROCESS_INFO:
            result = client.executor.show_processlist(Show("PROCESSLIST", full=True))
            result_set(
                writer,
                result.columns or [],
                result.rows,
                status=client.status(),
                deprecate_eof=client.deprecate_eof,
            )
        elif command == COM_PROCESS_KILL and len(body) >= 4:
            target = struct.unpack("<I", body[:4])[0]
            executed = client.executor.execute(f"KILL {target}")
            self._record(session, executed, state.database)
            self._reply(client, executed.reply, writer, last=True)
            return not executed.reply.close
        elif command in (COM_REFRESH, COM_RESET_CONNECTION, COM_STMT_RESET):
            if command == COM_RESET_CONNECTION:
                state.variables.clear()
                state.in_transaction = False
                client.prepared.clear()
            writer.add(ok_packet(status=client.status()))
        elif command == COM_DEBUG:
            writer.add(eof_packet(status=client.status()))
        elif command == COM_SHUTDOWN:
            record_query(session, statement="SHUTDOWN", operation="SHUTDOWN", database=None)
            writer.add(eof_packet(status=client.status()))
            return False
        elif command == COM_SET_OPTION and len(body) >= 2:
            if struct.unpack("<H", body[:2])[0] == 0:
                client.capabilities |= CLIENT_MULTI_STATEMENTS
            else:
                client.capabilities &= ~CLIENT_MULTI_STATEMENTS
            writer.add(eof_packet(status=client.status()))
        elif command == COM_CHANGE_USER:
            return await self._change_user(client, session, body, writer)
        elif command == COM_STMT_PREPARE:
            self._prepare(client, session, text(body), writer)
        elif command == COM_STMT_EXECUTE:
            self._execute(client, session, body, writer)
        elif command == COM_STMT_CLOSE:
            if len(body) >= 4:
                client.prepared.pop(struct.unpack("<I", body[:4])[0], None)
        elif command == 0x18:
            # COM_STMT_SEND_LONG_DATA has no reply.
            pass
        else:
            name = COMMAND_NAMES.get(command, f"0x{command:02x}")
            self._violation(session, "mysql_unsupported_command", f"COM_{name}")
            writer.add(err_packet(1047, "08S01", "Unknown command"))
        return True

    def _query(self, client: Connection, session: Session, sql: str, writer: Writer) -> bool:
        multi = bool(client.capabilities & CLIENT_MULTI_STATEMENTS)
        database = client.state.database
        executed = client.executor.run(sql, multi_statements=multi)
        for position, item in enumerate(executed):
            self._record(session, item, database)
            database = client.state.database
            last = position == len(executed) - 1
            self._reply(client, item.reply, writer, last=last)
        return not any(item.reply.close for item in executed)

    def _reply(self, client: Connection, reply: Reply, writer: Writer, *, last: bool) -> None:
        status = client.status() | (0 if last else SERVER_MORE_RESULTS_EXISTS)
        if reply.error is not None:
            writer.add(_err(reply.error))
            return
        result = reply.result
        if result.columns is not None:
            result_set(
                writer,
                result.columns,
                result.rows,
                status=status,
                warnings=result.warnings,
                deprecate_eof=client.deprecate_eof,
            )
            return
        writer.add(
            ok_packet(
                affected=result.affected,
                insert_id=result.insert_id,
                status=status,
                warnings=result.warnings,
                info=reply.info,
            )
        )

    def _record(self, session: Session, executed: Executed, database: str | None) -> None:
        error = executed.reply.error
        record_query(
            session,
            statement=executed.statement,
            operation=executed.operation,
            database=database,
            error=None
            if error is None
            else f"ERROR {error.code} ({error.sqlstate}): {error.message}",
            classification=executed.classification,
        )

    def _field_list(self, client: Connection, session: Session, table: str, writer: Writer) -> None:
        executor = client.executor
        statement = f"SHOW FIELDS FROM `{table.replace('`', '``')}`"
        try:
            system = executor.dialect.system_table(None, table, client.state)
            if system is not None:
                columns = system[0]
            else:
                database, found = executor.engine.table(TableName(None, table), client.state)
                columns = [
                    _table_column(item.name, item.type_name, table, database)
                    for item in found.columns
                ]
        except SQLError as exc:
            record_query(
                session,
                statement=statement,
                operation="SHOW FIELDS",
                database=client.state.database,
                error=f"ERROR {exc.code} ({exc.sqlstate}): {exc.message}",
            )
            writer.add(_err(exc))
            return
        record_query(
            session, statement=statement, operation="SHOW FIELDS", database=client.state.database
        )
        for column in columns:
            writer.add(column_definition(column) + b"\xfb")
        writer.add(
            end_of_rows(status=client.status(), warnings=0, deprecate_eof=client.deprecate_eof)
        )

    async def _change_user(
        self, client: Connection, session: Session, body: bytes, writer: Writer
    ) -> bool:
        change = parse_change_user(body, client.capabilities)
        source = client.executor.source
        plugin = NATIVE_PLUGIN
        password, matched = self._check(
            change.username, plugin, change.auth_response, client.scramble, source
        )
        allowed = matched or login_allowed(self._settings.credentials, change.username, password)
        record_login(
            session,
            method=plugin,
            username=change.username,
            password=password,
            target=change.database,
            allowed=allowed,
        )
        if not allowed:
            using = "YES" if change.auth_response else "NO"
            writer.add(
                _err(
                    SQLError(
                        1045,
                        "28000",
                        f"Access denied for user '{change.username}'@'{session.source.ip}' "
                        f"(using password: {using})",
                    )
                )
            )
            return False
        state = client.state
        state.user = change.username
        state.variables.clear()
        state.in_transaction = False
        client.prepared.clear()
        if change.database is not None:
            if not self._database_exists(client, change.database):
                writer.add(_err(client.executor.dialect.unknown_database(change.database)))
                return False
            state.database = change.database
        writer.add(ok_packet(status=client.status()))
        return True

    # Prepared statements

    def _prepare(self, client: Connection, session: Session, sql: str, writer: Writer) -> None:
        executor = client.executor
        state = client.state
        error: SQLError | None = None
        columns: list[ResultColumn] = []
        parameters = 0
        try:
            statement = parse(sql, mysql=True)
            parameters = _placeholders(sql)
        except (ParseError, LexError) as exc:
            error = syntax_error_at(sql, exc.position)
            statement = None
        if isinstance(statement, Select) and statement.into is None:
            state.parameters = [None] * parameters
            try:
                columns = executor.engine.select(statement, state).columns or []
            except SQLError as exc:
                error = exc
            finally:
                state.parameters = []
        record_query(
            session,
            statement=sql,
            operation="PREPARE",
            database=state.database,
            error=None
            if error is None
            else f"ERROR {error.code} ({error.sqlstate}): {error.message}",
        )
        if error is not None:
            writer.add(_err(error))
            return
        if len(client.prepared) >= MAX_PREPARED:
            writer.add(
                _err(
                    SQLError(
                        1461,
                        "42000",
                        "Can't create more than max_prepared_stmt_count statements "
                        f"(current value: {MAX_PREPARED})",
                    )
                )
            )
            return
        identifier = client.next_statement_id
        client.next_statement_id += 1
        client.prepared[identifier] = PreparedStatement(sql, parameters, list(columns))
        writer.add(b"\x00" + struct.pack("<IHHBH", identifier, len(columns), parameters, 0, 0))
        if parameters:
            for _ in range(parameters):
                writer.add(column_definition(_table_column("?", "", "", "")))
            if not client.deprecate_eof:
                writer.add(eof_packet(status=client.status()))
        if columns:
            for column in columns:
                writer.add(column_definition(column))
            if not client.deprecate_eof:
                writer.add(eof_packet(status=client.status()))

    def _execute(self, client: Connection, session: Session, body: bytes, writer: Writer) -> None:
        if len(body) < 4:
            raise PacketError("COM_STMT_EXECUTE is too short")
        identifier = struct.unpack("<I", body[:4])[0]
        prepared = client.prepared.get(identifier)
        if prepared is None:
            writer.add(
                _err(
                    SQLError(
                        1243,
                        "HY000",
                        f"Unknown prepared statement handler ({identifier}) given to "
                        "mysqld_stmt_execute",
                    )
                )
            )
            return
        values = parse_execute(body, prepared)
        state = client.state
        state.parameters = values
        try:
            executed = client.executor.execute(prepared.sql)
        finally:
            state.parameters = []
        executed.statement = with_parameters(executed.statement, values)
        self._record(session, executed, state.database)
        reply = executed.reply
        if reply.error is None and reply.result.columns is not None:
            binary_result_set(
                writer,
                reply.result.columns,
                reply.result.rows,
                status=client.status(),
                deprecate_eof=client.deprecate_eof,
            )
            return
        self._reply(client, reply, writer, last=True)

    @staticmethod
    def _violation(session: Session, reason: str, detail: str) -> None:
        session.emit(EventType.PROTOCOL_VIOLATION, {"reason": reason, "detail": detail})


def _err(error: SQLError) -> bytes:
    return err_packet(error.code, error.sqlstate, error.message)


def _preview(payload: bytes, fallback: str) -> str:
    return payload[:64].decode("latin-1").strip() or fallback


def _account_matches(account: Account, password: str | None, token: bytes, scramble: bytes) -> bool:
    """Whether a login matches an account a client created, by its stored hash."""
    stored = account.authentication_string
    if password is not None:
        return native_hash(password) == stored
    if not stored.startswith("*") or len(token) != SCRAMBLE_LENGTH:
        return False
    try:
        stage2 = bytes.fromhex(stored[1:])
    except ValueError:
        return False
    mix = hashlib.sha1(scramble + stage2, usedforsecurity=False).digest()
    stage1 = bytes(a ^ b for a, b in zip(token, mix, strict=True))
    return hmac.compare_digest(hashlib.sha1(stage1, usedforsecurity=False).digest(), stage2)


def _placeholders(sql: str) -> int:
    return sum(
        1
        for token in tokenize(sql, mysql=True)
        if token.kind is Kind.OPERATOR and token.text == "?"
    )


def _table_column(name: str, type_name: str, table: str, database: str) -> ResultColumn:
    kind = kind_of_type(type_name) if type_name else "text"
    return ResultColumn(name, kind, table, database, type_name)
