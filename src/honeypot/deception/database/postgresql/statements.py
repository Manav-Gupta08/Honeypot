"""Statements of a PostgreSQL session: parsed, classified and answered.

Queries and data changes go to the shared SQL engine. ``SET``, ``SHOW``, transactions,
``COPY``, roles, extensions, functions and ``ALTER SYSTEM`` are answered here the way
PostgreSQL 13 answers them. Nothing touches the host: files exist only in the source's
own copy of the server, programs never run, and native libraries cannot be loaded.
"""

import base64
import binascii
import csv
import io
import re
import shlex
from dataclasses import dataclass, field
from typing import Any

from honeypot.deception.database.common import Classification
from honeypot.deception.database.postgresql.dialect import (
    BUILTIN_ROLES,
    DATA_DIRECTORY,
    DISPLAY_NAMES,
    LANGUAGES,
    SCHEMA_SEPARATOR,
    SYSTEM_SCHEMAS,
    UNTRUSTED_COMMANDS,
    PostgreSQLDialect,
    Role,
    column,
    md5_hash,
    scram_hash,
    unrecognized_parameter,
)
from honeypot.deception.database.postgresql.messages import text_value
from honeypot.deception.database.sql.classify import classify, operation
from honeypot.deception.database.sql.engine import (
    TABLE_OVERHEAD,
    Engine,
    Result,
    ResultColumn,
    SessionState,
    SQLError,
    Table,
    TableColumn,
    kind_of_type,
)
from honeypot.deception.database.sql.lexer import Kind, LexError, Token, split_statements, tokenize
from honeypot.deception.database.sql.parser import (
    Column,
    Copy,
    CreateDatabase,
    CreateTable,
    Describe,
    Drop,
    Insert,
    Literal,
    LoadData,
    Other,
    ParseError,
    Select,
    SetStatement,
    Show,
    Source,
    Star,
    Statement,
    TableName,
    Transaction,
    Use,
    parse,
)

IDLE = "I"
IN_TRANSACTION = "T"
FAILED = "E"
MAX_COPY_ROWS = 100_000
PROGRAM_HINT = (
    "Anyone can COPY to stdout or from stdin. psql's \\copy command also works for anyone."
)
FILE_HINT = (
    "COPY {direction} instructs the PostgreSQL server process to {verb} a file. "
    "You may want a client-side facility such as psql's \\copy."
)
# Statements answered with their command tag and nothing else.
_ACCEPTED = {
    "ANALYZE": "ANALYZE",
    "CHECKPOINT": "CHECKPOINT",
    "CLUSTER": "CLUSTER",
    "COMMENT": "COMMENT",
    "DISCARD": "DISCARD ALL",
    "LISTEN": "LISTEN",
    "LOCK": "LOCK TABLE",
    "NOTIFY": "NOTIFY",
    "REINDEX": "REINDEX",
    "REFRESH": "REFRESH MATERIALIZED VIEW",
    "SECURITY": "SECURITY LABEL",
    "UNLISTEN": "UNLISTEN",
    "VACUUM": "VACUUM",
    "CREATE INDEX": "CREATE INDEX",
    "CREATE UNIQUE": "CREATE INDEX",
    "CREATE VIEW": "CREATE VIEW",
    "CREATE SEQUENCE": "CREATE SEQUENCE",
    "CREATE TRIGGER": "CREATE TRIGGER",
    "CREATE POLICY": "CREATE POLICY",
    "CREATE TYPE": "CREATE TYPE",
    "CREATE DOMAIN": "CREATE DOMAIN",
    "CREATE RULE": "CREATE RULE",
    "CREATE PUBLICATION": "CREATE PUBLICATION",
    "CREATE MATERIALIZED": "SELECT 0",
    "ALTER DATABASE": "ALTER DATABASE",
    "ALTER SEQUENCE": "ALTER SEQUENCE",
    "ALTER INDEX": "ALTER INDEX",
    "ALTER VIEW": "ALTER VIEW",
    "ALTER FUNCTION": "ALTER FUNCTION",
    "ALTER DEFAULT": "ALTER DEFAULT PRIVILEGES",
    "ALTER SCHEMA": "ALTER SCHEMA",
    "ALTER EXTENSION": "ALTER EXTENSION",
    "DROP INDEX": "DROP INDEX",
    "DROP SEQUENCE": "DROP SEQUENCE",
    "DROP TRIGGER": "DROP TRIGGER",
    "DROP POLICY": "DROP POLICY",
    "DROP TYPE": "DROP TYPE",
    "DROP OWNED": "DROP OWNED",
    "REASSIGN": "REASSIGN OWNED",
}
# Commands a program run by ``COPY ... PROGRAM`` finds on the imitated server.
_SHELLS = frozenset({"sh", "bash", "dash", "/bin/sh", "/bin/bash"})
_KNOWN_COMMANDS = frozenset(
    {
        "id",
        "whoami",
        "hostname",
        "uname",
        "pwd",
        "cat",
        "echo",
        "ls",
        "true",
        "env",
        "ps",
        "sleep",
        "chmod",
        "rm",
        "mkdir",
        "touch",
        "printf",
        "base64",
        "head",
        "tail",
        "grep",
        "wc",
        "nproc",
    }
)
_DO_PROGRAM = re.compile(r"\bcopy\b.*?\bprogram\s+'((?:[^']|'')*)'", re.IGNORECASE | re.DOTALL)
_SUPERUSER_SETTINGS = frozenset(
    {"config_file", "data_directory", "hba_file", "ident_file", "archive_command"}
)
_ROLE_OPTIONS = frozenset(
    {
        "SUPERUSER",
        "NOSUPERUSER",
        "LOGIN",
        "NOLOGIN",
        "CREATEROLE",
        "NOCREATEROLE",
        "CREATEDB",
        "NOCREATEDB",
        "REPLICATION",
        "NOREPLICATION",
        "BYPASSRLS",
        "NOBYPASSRLS",
        "INHERIT",
        "NOINHERIT",
    }
)


@dataclass
class CopyIn:
    """A ``COPY ... FROM STDIN`` waiting for the client's data."""

    table: TableName
    columns: tuple[str, ...]
    csv: bool
    delimiter: str
    header: bool


@dataclass
class Reply:
    result: Result | None = None
    """Rows to send, or ``None`` for a statement that returns none."""
    tag: str = ""
    error: SQLError | None = None
    notices: list[SQLError] = field(default_factory=list)
    copy_out: tuple[list[ResultColumn], list[list[Any]]] | None = None
    copy_in: CopyIn | None = None
    empty: bool = False
    """The statement was empty: the server answers ``EmptyQueryResponse``."""


@dataclass
class Executed:
    statement: str
    operation: str
    reply: Reply
    classification: Classification


@dataclass
class Prepared:
    sql: str
    statement: Statement | None


def syntax_error_at(sql: str, position: int) -> SQLError:
    """PostgreSQL's syntax error for the token starting at ``position``."""
    try:
        tokens = tokenize(sql, mysql=False)
    except LexError:
        tokens = []
    for index, token in enumerate(tokens):
        if token.position < position or token.kind is Kind.END:
            continue
        end = tokens[index + 1].position if index + 1 < len(tokens) else len(sql)
        near = sql[token.position : end].rstrip()
        if token.kind not in (Kind.STRING, Kind.QUOTED):
            near = near.split(None, 1)[0] if near.split() else near
        return SQLError(
            0, "42601", f'syntax error at or near "{near}"', position=token.position + 1
        )
    return SQLError(0, "42601", "syntax error at end of input", position=len(sql) + 1)


def _lex_error(sql: str, error: LexError) -> SQLError:
    rest = sql[error.position :]
    if rest.startswith("'") or rest[:2].upper() == "E'":
        message = f'unterminated quoted string at or near "{rest}"'
    elif rest.startswith('"'):
        message = f'unterminated quoted identifier at or near "{rest}"'
    elif rest.startswith("$"):
        message = f'unterminated dollar-quoted string at or near "{rest}"'
    elif rest.startswith("/*"):
        message = "unterminated /* comment at or near " + f'"{rest}"'
    else:
        return syntax_error_at(sql, error.position)
    return SQLError(0, "42601", message, position=error.position + 1)


def _name(token: Token) -> str:
    return token.text if token.kind is Kind.QUOTED else token.text.lower()


def _words(tokens: list[Token]) -> list[str]:
    """The upper-case words of a statement, padded so that a short one can be indexed."""
    words = [token.text.upper() if token.kind is Kind.WORD else "" for token in tokens]
    return words + [""] * 6


class Executor:
    def __init__(self, dialect: PostgreSQLDialect, session: SessionState) -> None:
        self.dialect = dialect
        self.engine = Engine(dialect)
        self.session = session
        self.server = dialect.server
        self.source = dialect.source
        self.status = IDLE
        self.prepared: dict[str, Prepared] = {}
        self.inner: list[Statement] = []
        """Statements inside the one being run, such as the parts of a ``WITH`` query."""

    # Entry points

    def split(self, sql: str) -> list[str] | SQLError:
        """The statements of a simple query, or the error that stops all of them."""
        try:
            return split_statements(sql, mysql=False)
        except LexError as exc:
            return _lex_error(sql, exc)

    def execute(self, sql: str) -> Executed:
        self.session.settings["current_statement"] = sql
        try:
            tokens = tokenize(sql, mysql=False)
        except LexError as exc:
            reply = Reply(error=_lex_error(sql, exc))
            self.mark_failed(reply)
            classification = classify(None, sql, prefix="postgresql")
            return Executed(sql, operation(None, sql), reply, classification)
        words = _words(tokens)
        if not tokens or tokens[0].kind is Kind.END:
            return Executed(sql, "", Reply(empty=True), Classification())
        if self.status == FAILED and not self._ends_transaction(words):
            error = SQLError(
                0,
                "25P02",
                "current transaction is aborted, commands ignored until end of transaction block",
            )
            return Executed(sql, operation(None, sql), Reply(error=error), Classification())
        statement: Statement | None = None
        self.inner = []
        self.dialect.written = []
        try:
            if words[0] in ("SET", "RESET", "SHOW"):
                statement, reply = self._settings(sql, tokens, words)
            else:
                statement = self._parse(sql, tokens, words)
                reply = self.statement(statement, sql, tokens, words)
        except SQLError as exc:
            reply = Reply(error=exc)
        except RecursionError:
            reply = Reply(error=SQLError(0, "54001", "stack depth limit exceeded"))
        self.mark_failed(reply)
        classification = classify(statement, sql, prefix="postgresql")
        for inner in self.inner:
            classification.merge(classify(inner, sql, prefix="postgresql"))
        name = operation(statement, sql) if statement is not None else operation(None, sql)
        if words[0] in ("SHOW", "RESET"):
            name = words[0]
        classification.files.extend(self.dialect.written)
        return Executed(sql, name, reply, classification)

    def describe(self, sql: str) -> list[ResultColumn] | None:
        """The columns a statement would return, without running it, for ``Describe``."""
        try:
            statement = parse(sql, mysql=False)
        except ParseError:
            return None
        if not isinstance(statement, Select):
            if isinstance(statement, Insert) and statement.returning:
                return [column("?column?") for _ in statement.returning]
            return None
        parameters = self.session.parameters
        try:
            result = self.engine.select(statement, self.session)
        except (SQLError, RecursionError):
            return None
        finally:
            self.session.parameters = parameters
        return result.columns

    def copy_in(self, request: CopyIn, data: bytes) -> Reply:
        """Finish a ``COPY ... FROM STDIN`` with the data the client sent."""
        try:
            count = self._load(
                request.table, request.columns, data.decode("utf-8", "replace"), request
            )
        except SQLError as exc:
            reply = Reply(error=exc)
            self.mark_failed(reply)
            return reply
        return Reply(tag=f"COPY {count}")

    def copy_failed(self, message: str) -> Reply:
        reply = Reply(error=SQLError(0, "57014", f"COPY from stdin failed: {message}"))
        self.mark_failed(reply)
        return reply

    def mark_failed(self, reply: Reply) -> None:
        if reply.error is not None and self.status == IN_TRANSACTION:
            self.status = FAILED

    @staticmethod
    def _ends_transaction(words: list[str]) -> bool:
        return words[0] in ("ROLLBACK", "ABORT", "COMMIT", "END")

    def _parse(self, sql: str, tokens: list[Token], words: list[str]) -> Statement:
        rewritten = self._rewrite(sql, tokens, words)
        try:
            return parse(rewritten, mysql=False)
        except ParseError as exc:
            if rewritten != sql:
                raise syntax_error_at(sql, 0) from exc
            raise syntax_error_at(sql, exc.position) from exc

    @staticmethod
    def _rewrite(sql: str, tokens: list[Token], words: list[str]) -> str:
        """``TABLE name``, as the select it stands for."""
        if words[0] == "TABLE" and len(tokens) >= 2:
            return "SELECT * FROM " + sql[tokens[1].position :]  # noqa: S608 - parsed, never run as text
        return sql

    # Statements

    def statement(
        self, statement: Statement, sql: str, tokens: list[Token], words: list[str]
    ) -> Reply:
        if isinstance(statement, Use | Describe | LoadData):
            raise syntax_error_at(sql, tokens[0].position)
        if isinstance(statement, Select) and statement.into is not None:
            into = next((token for token in tokens if token.is_word("INTO")), tokens[0])
            raise syntax_error_at(sql, into.position)
        if isinstance(statement, Transaction):
            return self._transaction(statement.action, words)
        if isinstance(statement, Copy):
            return self._copy(statement, sql, words)
        if isinstance(statement, Other):
            return self._other(statement, sql, tokens, words)
        if isinstance(statement, CreateDatabase):
            return self._create_database(statement)
        if isinstance(statement, Drop):
            return self._drop(statement)
        notices: list[SQLError] = []
        if isinstance(statement, CreateTable):
            self._check_schema(statement.table)
            if statement.if_not_exists:
                try:
                    self.engine.table(statement.table, self.session)
                except SQLError:
                    pass
                else:
                    notices.append(
                        _notice(
                            "42P07", f'relation "{statement.table.name}" already exists, skipping'
                        )
                    )
        result = self.engine.execute(statement, self.session)
        if result is None:
            raise syntax_error_at(sql, 0)
        if result.columns is None:
            return Reply(tag=result.tag, notices=notices)
        return Reply(result, result.tag, notices=notices)

    def _check_schema(self, table: TableName) -> None:
        if table.schema is None:
            return
        database = self.dialect.resolve_schema(table.schema, self.session)
        if database not in self.dialect.catalog.databases and table.schema not in SYSTEM_SCHEMAS:
            raise SQLError(0, "3F000", f'schema "{table.schema}" does not exist')

    # Transactions

    def _transaction(self, action: str, words: list[str]) -> Reply:
        if action == "BEGIN":
            tag = "START TRANSACTION" if words[0] == "START" else "BEGIN"
            if self.status != IDLE:
                notice = _warning("25001", "there is already a transaction in progress")
                return Reply(tag=tag, notices=[notice])
            self.status = IN_TRANSACTION
            self.session.in_transaction = True
            self.server.transactions += 1
            return Reply(tag=tag)
        if action == "ROLLBACK" and "TO" in words:
            if self.status == IDLE:
                raise SQLError(
                    0, "25P01", "ROLLBACK TO SAVEPOINT can only be used in transaction blocks"
                )
            self.status = IN_TRANSACTION
            return Reply(tag="ROLLBACK")
        return self._end(rollback=action == "ROLLBACK")

    def _end(self, *, rollback: bool) -> Reply:
        failed = self.status == FAILED
        if self.status == IDLE:
            notice = _warning("25P01", "there is no transaction in progress")
            return Reply(tag="ROLLBACK" if rollback else "COMMIT", notices=[notice])
        self.status = IDLE
        self.session.in_transaction = False
        return Reply(tag="ROLLBACK" if rollback or failed else "COMMIT")

    def _outside_transaction(self, what: str) -> None:
        if self.status != IDLE:
            raise SQLError(0, "25001", f"{what} cannot run inside a transaction block")

    # Settings

    def _settings(
        self, sql: str, tokens: list[Token], words: list[str]
    ) -> tuple[Statement | None, Reply]:
        if words[0] == "SHOW":
            return self._show(sql, tokens, words)
        if words[0] == "RESET":
            return self._reset(sql, tokens, words)
        return self._set(sql, tokens, words)

    def _setting_name(self, sql: str, tokens: list[Token], start: int) -> tuple[str, int]:
        words = _words(tokens)
        token = tokens[start] if start < len(tokens) else None
        if token is None or token.kind not in (Kind.WORD, Kind.QUOTED):
            raise syntax_error_at(sql, token.position if token is not None else len(sql))
        pairs = {
            ("TIME", "ZONE"): "timezone",
            ("TRANSACTION", "ISOLATION"): "transaction_isolation",
            ("SESSION", "AUTHORIZATION"): "session_authorization",
        }
        pair = (words[start], words[start + 1] if start + 1 < len(words) else "")
        if pair in pairs:
            end = start + 2
            if pair == ("TRANSACTION", "ISOLATION"):
                end += 1
            return pairs[pair], end
        name = _name(token)
        position = start + 1
        while (
            position + 1 < len(tokens)
            and tokens[position].kind is Kind.OPERATOR
            and tokens[position].text == "."
        ):
            name += "." + _name(tokens[position + 1])
            position += 2
        return name, position

    def _show(self, sql: str, tokens: list[Token], words: list[str]) -> tuple[Statement, Reply]:
        name, position = self._setting_name(sql, tokens, 1)
        self._expect_end(sql, tokens, position)
        statement = Show(name.upper())
        if name == "all":
            rows = [
                [
                    DISPLAY_NAMES.get(key, key),
                    self.dialect.setting(key, self.session),
                    known.description,
                ]
                for key, known in sorted(self.dialect.settings_registry.items())
            ]
            columns = [column("name"), column("setting"), column("description")]
            return statement, Reply(Result(columns, rows), "SHOW")
        if name == "session_authorization":
            value: str | None = self.session.user
        else:
            lowered = self.dialect.setting_name(name)
            if lowered in _SUPERUSER_SETTINGS and not self.dialect.has_role(
                self.session, "pg_read_all_settings"
            ):
                raise SQLError(
                    0,
                    "42501",
                    f'must be superuser or a member of pg_read_all_settings to examine "{lowered}"',
                )
            value = self.dialect.setting(name, self.session)
        label = DISPLAY_NAMES.get(self.dialect.setting_name(name), self.dialect.setting_name(name))
        return statement, Reply(Result([column(label)], [[value]]), "SHOW")

    def _expect_end(self, sql: str, tokens: list[Token], position: int) -> None:
        if position < len(tokens) and tokens[position].kind is not Kind.END:
            raise syntax_error_at(sql, tokens[position].position)

    def _set(self, sql: str, tokens: list[Token], words: list[str]) -> tuple[Statement, Reply]:
        position = 1
        local = False
        if words[position] in ("SESSION", "LOCAL") and words[position + 1] not in (
            "AUTHORIZATION",
            "CHARACTERISTICS",
            "",
        ):
            local = words[position] == "LOCAL"
            position += 1
        if words[position] in ("TRANSACTION", "CONSTRAINTS") or words[position : position + 2] == [
            "SESSION",
            "CHARACTERISTICS",
        ]:
            other = Other(("SET", words[position]), (), tuple(token.text for token in tokens))
            return other, Reply(tag="SET")
        if words[position] == "ROLE" or words[position : position + 2] == [
            "SESSION",
            "AUTHORIZATION",
        ]:
            return self._set_role(sql, tokens, words, position)
        if words[position] == "SCHEMA":
            name, values = "search_path", self._values(sql, tokens, position + 1)
        elif words[position] == "NAMES":
            name, values = "client_encoding", self._values(sql, tokens, position + 1)
        elif words[position] == "XML":
            name, values = "xmloption", self._values(sql, tokens, position + 2)
        else:
            time_zone = words[position : position + 2] == ["TIME", "ZONE"]
            name, after = self._setting_name(sql, tokens, position)
            if not time_zone:
                token = tokens[after] if after < len(tokens) else None
                if token is None or not (
                    token.is_word("TO") or (token.kind is Kind.OPERATOR and token.text == "=")
                ):
                    raise syntax_error_at(sql, token.position if token is not None else len(sql))
                after += 1
            values = self._values(sql, tokens, after)
        value = ", ".join(values)
        statement = SetStatement(((name, "LOCAL" if local else None, Literal(value)),))
        self.assign(name, value, default=values == ["DEFAULT"])
        return statement, Reply(tag="SET")

    def _values(self, sql: str, tokens: list[Token], start: int) -> list[str]:
        """The comma-separated values of ``SET``, as text."""
        values: list[str] = []
        position = start
        expecting = True
        while position < len(tokens):
            token = tokens[position]
            if token.kind is Kind.END or (token.kind is Kind.OPERATOR and token.text == ";"):
                break
            if not expecting:
                if token.kind is not Kind.OPERATOR or token.text != ",":
                    raise syntax_error_at(sql, token.position)
                expecting = True
            elif token.kind is Kind.OPERATOR and token.text == "-":
                following = tokens[position + 1] if position + 1 < len(tokens) else token
                if following.kind is not Kind.NUMBER:
                    raise syntax_error_at(sql, following.position)
                values.append("-" + following.text)
                position += 1
                expecting = False
            elif token.kind is Kind.OPERATOR:
                raise syntax_error_at(sql, token.position)
            else:
                text = token.text
                if token.kind is Kind.WORD and text.upper() in ("DEFAULT", "LOCAL"):
                    text = text.upper()
                values.append(text)
                expecting = False
            position += 1
        if expecting:
            raise syntax_error_at(sql, len(sql))
        return values

    def assign(self, name: str, value: str, *, default: bool) -> None:
        lowered = self.dialect.setting_name(name)
        known = self.dialect.settings_registry.get(lowered)
        if known is None:
            if "." not in lowered:
                raise unrecognized_parameter(name)
        elif known.context == "internal":
            raise SQLError(0, "55P02", f'parameter "{lowered}" cannot be changed')
        elif known.context == "postmaster":
            raise SQLError(
                0, "55P02", f'parameter "{lowered}" cannot be changed without restarting the server'
            )
        elif known.context == "sighup":
            raise SQLError(0, "55P02", f'parameter "{lowered}" cannot be changed now')
        elif known.context == "superuser" and not self.dialect.superuser(self.session):
            raise SQLError(0, "42501", f'permission denied to set parameter "{lowered}"')
        if default or value == "LOCAL":
            self.session.settings.pop(lowered, None)
            return
        if lowered == "client_encoding":
            value = value.upper().replace("-", "")
            if value not in ("UTF8", "UNICODE", "LATIN1", "SQL_ASCII", "WIN1252", "LATIN9"):
                raise SQLError(
                    0, "22023", f'invalid value for parameter "client_encoding": "{value}"'
                )
            value = "UTF8" if value == "UNICODE" else value
        self.session.settings[lowered] = value

    def _set_role(
        self, sql: str, tokens: list[Token], words: list[str], position: int
    ) -> tuple[Statement, Reply]:
        position += 1 if words[position] == "ROLE" else 2
        values = self._values(sql, tokens, position)
        target = values[0]
        statement = Other(("SET", "ROLE"), (target,), tuple(token.text for token in tokens))
        if target.upper() in ("NONE", "DEFAULT"):
            self.session.settings.pop("role", None)
            return statement, Reply(tag="SET")
        role = self.source.roles.get(target)
        if role is None:
            raise SQLError(0, "22023", f'role "{target}" does not exist')
        current = self.source.roles.get(self.session.user)
        if current is not None and not current.superuser and target not in current.member_of:
            raise SQLError(0, "42501", f'permission denied to set role "{target}"')
        self.session.settings["role"] = target
        return statement, Reply(tag="SET")

    def _reset(self, sql: str, tokens: list[Token], words: list[str]) -> tuple[Statement, Reply]:
        if words[1:2] == ["ALL"]:
            self._expect_end(sql, tokens, 2)
            for name in list(self.session.settings):
                if name in self.dialect.settings_registry or name == "role":
                    self.session.settings.pop(name)
            name = "all"
        elif words[1:2] == ["ROLE"] or words[1:3] == ["SESSION", "AUTHORIZATION"]:
            self.session.settings.pop("role", None)
            name = "role"
        else:
            name, position = self._setting_name(sql, tokens, 1)
            self._expect_end(sql, tokens, position)
            self.assign(name, "", default=True)
        statement = SetStatement(((name, None, Literal("DEFAULT")),))
        return statement, Reply(tag="RESET")

    # Databases, schemas and tables

    def _create_database(self, statement: CreateDatabase) -> Reply:
        self._outside_transaction("CREATE DATABASE")
        role = self.dialect.current_role(self.session)
        if not (role.superuser or role.create_database):
            raise SQLError(0, "42501", "permission denied to create database")
        if (
            statement.name in ("template0", "template1")
            or statement.name in self.dialect.catalog.databases
        ):
            raise self.dialect.database_exists(statement.name)
        result = self.engine.create_database(statement, self.session)
        return Reply(tag=result.tag)

    def _drop(self, statement: Drop) -> Reply:
        if statement.kind == "DATABASE":
            return self._drop_database(statement)
        if statement.kind == "SCHEMA":
            return self._drop_schema(statement)
        if statement.kind == "VIEW":
            notices = [
                _notice("00000", f'view "{name}" does not exist, skipping')
                for name in statement.names
            ]
            if not statement.if_exists:
                raise SQLError(0, "42P01", f'view "{statement.names[0]}" does not exist')
            return Reply(tag="DROP VIEW", notices=notices)
        notices = []
        for name in statement.names:
            schema, _, table = name.rpartition(".")
            if schema in SYSTEM_SCHEMAS:
                raise SQLError(0, "42501", f'permission denied: "{table}" is a system catalog')
            try:
                self.engine.table(TableName(schema or None, table), self.session)
            except SQLError:
                if not statement.if_exists:
                    raise SQLError(0, "42P01", f'table "{table}" does not exist') from None
                notices.append(_notice("00000", f'table "{table}" does not exist, skipping'))
        result = self.engine.drop(statement, self.session)
        return Reply(tag=result.tag, notices=notices)

    def _drop_database(self, statement: Drop) -> Reply:
        self._outside_transaction("DROP DATABASE")
        notices = []
        for name in statement.names:
            if name in ("template0", "template1"):
                raise SQLError(0, "42809", "cannot drop a template database")
            if name == self.session.database:
                raise SQLError(0, "55006", "cannot drop the currently open database")
            if name not in self.dialect.catalog.databases or SCHEMA_SEPARATOR in name:
                if not statement.if_exists:
                    raise self.dialect.unknown_database(name)
                notices.append(_notice("00000", f'database "{name}" does not exist, skipping'))
                continue
            if not self.dialect.superuser(self.session):
                raise SQLError(0, "42501", f"must be owner of database {name}")
            for key in [
                key
                for key in self.dialect.catalog.databases
                if key.startswith(name + SCHEMA_SEPARATOR)
            ]:
                self._remove_schema(key)
            self.engine.drop(Drop("DATABASE", (name,), False), self.session)
        return Reply(tag="DROP DATABASE", notices=notices)

    def _drop_schema(self, statement: Drop) -> Reply:
        notices = []
        database = self.session.database or ""
        for name in statement.names:
            if name in SYSTEM_SCHEMAS or name.startswith("pg_"):
                raise SQLError(0, "42501", f"must be owner of schema {name}")
            key = database if name == "public" else f"{database}{SCHEMA_SEPARATOR}{name}"
            tables = self.dialect.catalog.databases.get(key)
            if tables is None or (name == "public" and self.source.dropped_public(database)):
                if not statement.if_exists:
                    raise SQLError(0, "3F000", f'schema "{name}" does not exist')
                notices.append(_notice("00000", f'schema "{name}" does not exist, skipping'))
                continue
            if tables and not statement.cascade:
                raise SQLError(
                    0,
                    "2BP01",
                    f"cannot drop schema {name} because other objects depend on it",
                    f"table {name}.{next(iter(tables))} depends on schema {name}",
                    hint="Use DROP ... CASCADE to drop the dependent objects too.",
                )
            if tables:
                notices.append(
                    _notice(
                        "00000",
                        f"drop cascades to {len(tables)} other object"
                        + ("s" if len(tables) > 1 else ""),
                        "\n".join(f"drop cascades to table {name}.{table}" for table in tables),
                    )
                )
            if name == "public":
                for table in list(tables):
                    self.engine.drop(Drop("TABLE", (table,), True), self.session)
                self.source.dropped_schemas.add(database)
            else:
                self._remove_schema(key)
        return Reply(tag="DROP SCHEMA", notices=notices)

    def _remove_schema(self, key: str) -> None:
        tables = self.dialect.catalog.databases.pop(key, {})
        for table in tables.values():
            self.dialect.catalog.quota.release(table.size + TABLE_OVERHEAD)

    def create_schema(
        self, statement: Other, sql: str, tokens: list[Token], words: list[str]
    ) -> Reply:
        position = 2
        if_not_exists = words[2:5] == ["IF", "NOT", "EXISTS"]
        if if_not_exists:
            position = 5
        if words[position] == "AUTHORIZATION":
            position += 1
        if position >= len(tokens) or tokens[position].kind not in (Kind.WORD, Kind.QUOTED):
            raise syntax_error_at(
                sql, tokens[position].position if position < len(tokens) else len(sql)
            )
        name = _name(tokens[position])
        database = self.session.database or ""
        key = f"{database}{SCHEMA_SEPARATOR}{name}"
        if name.startswith("pg_"):
            raise SQLError(
                0,
                "42939",
                f'unacceptable schema name "{name}"',
                'The prefix "pg_" is reserved for system schemas.',
            )
        exists = (
            key in self.dialect.catalog.databases
            or name in SYSTEM_SCHEMAS
            or (name == "public" and not self.source.dropped_public(database))
        )
        if exists:
            if if_not_exists:
                return Reply(
                    tag="CREATE SCHEMA",
                    notices=[_notice("42P06", f'schema "{name}" already exists, skipping')],
                )
            raise SQLError(0, "42P06", f'schema "{name}" already exists')
        if name == "public":
            self.source.dropped_schemas.discard(database)
        elif not self.dialect.catalog.quota.charge(TABLE_OVERHEAD):
            raise self.dialect.disk_full(name)
        else:
            self.dialect.catalog.databases[key] = {}
        return Reply(tag="CREATE SCHEMA")

    def alter_table(
        self, statement: Other, sql: str, tokens: list[Token], words: list[str]
    ) -> Reply:
        position = 2
        if words[2:4] == ["IF", "EXISTS"]:
            position = 4
        if words[position] == "ONLY":
            position += 1
        name, position = self._table_name(sql, tokens, position)
        try:
            database, table = self.engine.writable(name, self.session)
        except SQLError:
            if words[2:4] == ["IF", "EXISTS"]:
                return Reply(
                    tag="ALTER TABLE",
                    notices=[_notice("00000", f'relation "{name.name}" does not exist, skipping')],
                )
            raise
        rest = words[position:]
        if rest[:2] == ["RENAME", "TO"] and position + 2 < len(tokens):
            new = _name(tokens[position + 2])
            tables = self.dialect.catalog.databases[database]
            if new in tables:
                raise self.dialect.table_exists(new)
            tables[new] = tables.pop(next(key for key, value in tables.items() if value is table))
        elif rest[:1] == ["ADD"]:
            offset = position + (2 if rest[1:2] == ["COLUMN"] else 1)
            if offset < len(tokens) and tokens[offset].kind in (Kind.WORD, Kind.QUOTED):
                column_name = _name(tokens[offset])
                if table.index(column_name) is not None:
                    raise SQLError(
                        0,
                        "42701",
                        f'column "{column_name}" of relation "{name.name}" already exists',
                    )
                type_name = tokens[offset + 1].text.lower() if offset + 1 < len(tokens) else "text"
                table.columns.append(TableColumn(column_name, type_name))
                for row in table.rows:
                    row.append(None)
        return Reply(tag="ALTER TABLE")

    def _table_name(self, sql: str, tokens: list[Token], position: int) -> tuple[TableName, int]:
        if position >= len(tokens) or tokens[position].kind not in (Kind.WORD, Kind.QUOTED):
            raise syntax_error_at(
                sql, tokens[position].position if position < len(tokens) else len(sql)
            )
        first = _name(tokens[position])
        if (
            position + 2 < len(tokens)
            and tokens[position + 1].kind is Kind.OPERATOR
            and tokens[position + 1].text == "."
        ):
            return TableName(first, _name(tokens[position + 2])), position + 3
        return TableName(None, first), position + 1

    # COPY

    def _copy(self, statement: Copy, sql: str, words: list[str]) -> Reply:
        options = _copy_options(words)
        if statement.target in ("STDIN", "STDOUT"):
            if statement.direction == "FROM":
                if statement.table is None:
                    raise syntax_error_at(sql, 0)
                self.engine.writable(statement.table, self.session)
                return Reply(copy_in=CopyIn(statement.table, _copy_columns(sql), *options))
            columns, rows = self._copy_rows(statement, sql)
            return Reply(tag=f"COPY {len(rows)}", copy_out=(columns, rows))
        if statement.target == "PROGRAM":
            if not self.dialect.has_role(self.session, "pg_execute_server_program"):
                raise SQLError(
                    0,
                    "42501",
                    "must be superuser or a member of the pg_execute_server_program role "
                    "to COPY to or from an external program",
                    hint=PROGRAM_HINT,
                )
            return self._program(statement, sql, options)
        return self._file(statement, sql, options)

    def _copy_rows(self, statement: Copy, sql: str) -> tuple[list[ResultColumn], list[list[Any]]]:
        if statement.query is not None:
            select = statement.query
        elif statement.table is not None:
            names = _copy_columns(sql)
            items = tuple((Column(None, name), None) for name in names) or ((Star(), None),)
            select = Select(items, (Source(statement.table, None, None),))
        else:
            raise syntax_error_at(sql, 0)
        result = self.engine.select(select, self.session)
        return result.columns or [], result.rows

    def _program(self, statement: Copy, sql: str, options: tuple[bool, str, bool]) -> Reply:
        command = statement.argument or ""
        if statement.direction == "FROM":
            if statement.table is None:
                raise syntax_error_at(sql, 0)
            self.engine.writable(statement.table, self.session)
        else:
            self._copy_rows(statement, sql)
        status, output = run_program(command, self.dialect)
        if status != 0:
            raise SQLError(
                0,
                "38000",
                f'program "{command}" failed',
                f"child process exited with exit code {status}",
            )
        if statement.direction == "TO" or statement.table is None:
            _, rows = self._copy_rows(statement, sql)
            return Reply(tag=f"COPY {len(rows)}")
        request = CopyIn(statement.table, _copy_columns(sql), *options)
        count = self._load(statement.table, request.columns, output, request)
        return Reply(tag=f"COPY {count}")

    def _file(self, statement: Copy, sql: str, options: tuple[bool, str, bool]) -> Reply:
        path = statement.argument or ""
        reading = statement.direction == "FROM"
        role = "pg_read_server_files" if reading else "pg_write_server_files"
        if not self.dialect.has_role(self.session, role):
            raise SQLError(
                0,
                "42501",
                f"must be superuser or a member of the {role} role "
                f"to COPY {'from' if reading else 'to'} a file",
                hint=PROGRAM_HINT,
            )
        if reading:
            if statement.table is None:
                raise syntax_error_at(sql, 0)
            self.engine.writable(statement.table, self.session)
            content = self.dialect.files().get(self.dialect.path(path))
            if content is None:
                raise SQLError(
                    0,
                    "58P01",
                    f'could not open file "{path}" for reading: No such file or directory',
                    hint=FILE_HINT.format(direction="FROM", verb="read"),
                )
            request = CopyIn(statement.table, _copy_columns(sql), *options)
            count = self._load(statement.table, request.columns, content, request)
            return Reply(tag=f"COPY {count}")
        if not path.startswith("/"):
            raise SQLError(0, "42602", "relative path not allowed for COPY to file")
        columns, rows = self._copy_rows(statement, sql)
        csv_format, delimiter, header = options
        content = _format_rows(
            columns, rows, csv_format=csv_format, delimiter=delimiter, header=header
        )
        try:
            self.dialect.write_file(path, content)
        except SQLError as exc:
            exc.hint = FILE_HINT.format(direction="TO", verb="write")
            raise
        return Reply(tag=f"COPY {len(rows)}")

    def _load(
        self, name: TableName, columns: tuple[str, ...], content: str, request: CopyIn
    ) -> int:
        """Add rows in ``COPY`` text or CSV format to a table; the number added."""
        _, table = self.engine.writable(name, self.session)
        targets = columns or tuple(item.name for item in table.columns)
        kinds = []
        for target in targets:
            position = table.index(target)
            if position is None:
                raise SQLError(
                    0, "42703", f'column "{target}" of relation "{name.name}" does not exist'
                )
            kinds.append(
                (table.columns[position].type_name, kind_of_type(table.columns[position].type_name))
            )
        rows: list[tuple[Literal, ...]] = []
        for fields in _parse_rows(content, request):
            if len(rows) >= MAX_COPY_ROWS:
                break
            if len(fields) < len(targets):
                raise SQLError(0, "22P04", f'missing data for column "{targets[len(fields)]}"')
            if len(fields) > len(targets):
                raise SQLError(0, "22P04", "extra data after last expected column")
            values = [
                _typed(value, type_name, kind)
                for value, (type_name, kind) in zip(fields, kinds, strict=True)
            ]
            rows.append(tuple(Literal(value) for value in values))
        if not rows:
            return 0
        result = self.engine.insert(Insert(name, targets, tuple(rows)), self.session)
        return result.affected

    # Other statements

    def _other(self, statement: Other, sql: str, tokens: list[Token], words: list[str]) -> Reply:
        name = operation(statement, sql)
        handler = _OTHERS.get(name) or _OTHERS.get(words[0])
        if handler is not None:
            reply: Reply = handler(self, statement, sql, tokens, words)
            return reply
        tag = _ACCEPTED.get(name) or _ACCEPTED.get(words[0])
        if tag is not None:
            return Reply(tag=tag)
        raise syntax_error_at(sql, tokens[0].position)

    def end(self, statement: Other, sql: str, tokens: list[Token], words: list[str]) -> Reply:
        return self._end(rollback=words[0] == "ABORT")

    def savepoint(self, statement: Other, sql: str, tokens: list[Token], words: list[str]) -> Reply:
        if self.status == IDLE:
            raise SQLError(0, "25P01", f"{words[0]} can only be used in transaction blocks")
        return Reply(tag="SAVEPOINT" if words[0] == "SAVEPOINT" else "RELEASE")

    def create_role(
        self, statement: Other, sql: str, tokens: list[Token], words: list[str]
    ) -> Reply:
        role = self.dialect.current_role(self.session)
        if not (role.superuser or role.create_role):
            raise SQLError(0, "42501", "permission denied to create role")
        if len(tokens) < 3 or tokens[2].kind not in (Kind.WORD, Kind.QUOTED):
            raise syntax_error_at(sql, tokens[2].position if len(tokens) > 2 else len(sql))
        name = _name(tokens[2])
        if name in self.source.roles or name.startswith("pg_"):
            if name.startswith("pg_") and name not in self.source.roles:
                raise SQLError(
                    0,
                    "42939",
                    f'role name "{name}" is reserved',
                    'Role names starting with "pg_" are reserved.',
                )
            raise SQLError(0, "42710", f'role "{name}" already exists')
        if len(self.source.roles) >= 64:
            raise self.dialect.disk_full("pg_authid")
        new = Role(name, login=words[1] == "USER", created=True, oid=self.dialect.new_oid())
        self._role_options(new, sql, tokens, 3)
        self.source.roles[name] = new
        return Reply(tag="CREATE ROLE")

    def alter_role(
        self, statement: Other, sql: str, tokens: list[Token], words: list[str]
    ) -> Reply:
        if len(tokens) < 3 or tokens[2].kind not in (Kind.WORD, Kind.QUOTED):
            raise syntax_error_at(sql, tokens[2].position if len(tokens) > 2 else len(sql))
        name = _name(tokens[2])
        if words[2] in ("CURRENT_USER", "SESSION_USER"):
            name = self.session.user
        role = self.source.roles.get(name)
        if role is None:
            raise SQLError(0, "42704", f'role "{name}" does not exist')
        current = self.dialect.current_role(self.session)
        own_password = (
            current.name == name
            and "PASSWORD" in words
            and not any(word in _ROLE_OPTIONS for word in words)
        )
        if not current.superuser and not own_password:
            raise SQLError(0, "42501", "permission denied")
        if words[3:5] == ["RENAME", "TO"] and len(tokens) > 5:
            new = _name(tokens[5])
            if new == self.session.user or name == self.session.user:
                raise SQLError(0, "0A000", "session user cannot be renamed")
            if new in self.source.roles:
                raise SQLError(0, "42710", f'role "{new}" already exists')
            role.name = new
            self.source.roles[new] = self.source.roles.pop(name)
            notices = []
            if role.password_hash and role.password_hash.startswith("md5"):
                role.password_hash = None
                notices.append(_notice("00000", "MD5 password cleared because of role rename"))
            return Reply(tag="ALTER ROLE", notices=notices)
        if words[3:4] in (["SET"], ["RESET"]):
            return Reply(tag="ALTER ROLE")
        self._role_options(role, sql, tokens, 3)
        return Reply(tag="ALTER ROLE")

    def _role_options(self, role: Role, sql: str, tokens: list[Token], start: int) -> None:
        position = start
        words = _words(tokens)
        if words[position : position + 1] == ["WITH"]:
            position += 1
        while position < len(tokens) and tokens[position].kind is not Kind.END:
            word = words[position]
            if word in _ROLE_OPTIONS:
                base = word[2:] if word.startswith("NO") else word
                enabled = not word.startswith("NO")
                if base == "SUPERUSER":
                    role.superuser = enabled
                elif base == "LOGIN":
                    role.login = enabled
                elif base == "CREATEROLE":
                    role.create_role = enabled
                elif base == "CREATEDB":
                    role.create_database = enabled
                position += 1
            elif word in ("ENCRYPTED", "UNENCRYPTED"):
                position += 1
            elif word == "PASSWORD" and position + 1 < len(tokens):
                value = tokens[position + 1]
                if value.is_word("NULL"):
                    role.password = role.password_hash = None
                elif value.kind is Kind.STRING:
                    self._password(role, value.text)
                else:
                    raise syntax_error_at(sql, value.position)
                position += 2
            elif word in ("VALID", "CONNECTION") and position + 2 < len(tokens):
                position += 3
            elif word in ("IN", "ROLE", "ADMIN", "USER") and position + 1 < len(tokens):
                if word == "IN":
                    position += 1
                position += 1
                while position < len(tokens) and tokens[position].kind in (Kind.WORD, Kind.QUOTED):
                    member = _name(tokens[position])
                    if word == "IN":
                        if member not in self.source.roles and member not in BUILTIN_ROLES:
                            raise SQLError(0, "42704", f'role "{member}" does not exist')
                        role.member_of.add(member)
                    position += 1
                    if position < len(tokens) and tokens[position].text == ",":
                        position += 1
            elif word == "SYSID" and position + 1 < len(tokens):
                position += 2
            else:
                raise syntax_error_at(sql, tokens[position].position)

    def _password(self, role: Role, password: str) -> None:
        if (password.startswith("md5") and len(password) == 35) or password.startswith(
            "SCRAM-SHA-256$"
        ):
            role.password_hash, role.password = password, None
            return
        role.password = password
        method = self.dialect.setting("password_encryption", self.session) or "md5"
        if method == "scram-sha-256":
            role.password_hash = scram_hash(password)
        else:
            role.password_hash = md5_hash(password, role.name)

    def drop_role(self, statement: Other, sql: str, tokens: list[Token], words: list[str]) -> Reply:
        if not self.dialect.current_role(self.session).superuser:
            raise SQLError(0, "42501", "permission denied to drop role")
        position = 2
        if_exists = words[2:4] == ["IF", "EXISTS"]
        if if_exists:
            position = 4
        notices = []
        while position < len(tokens) and tokens[position].kind in (Kind.WORD, Kind.QUOTED):
            name = _name(tokens[position])
            if name == self.session.user:
                raise SQLError(0, "55006", "current user cannot be dropped")
            if name == "postgres":
                raise SQLError(
                    0,
                    "55006",
                    "cannot drop role postgres because it is required by the database system",
                )
            if name not in self.source.roles:
                if not if_exists:
                    raise SQLError(0, "42704", f'role "{name}" does not exist')
                notices.append(_notice("00000", f'role "{name}" does not exist, skipping'))
            else:
                del self.source.roles[name]
            position += 1
            if position < len(tokens) and tokens[position].text == ",":
                position += 1
        return Reply(tag="DROP ROLE", notices=notices)

    def grant(self, statement: Other, sql: str, tokens: list[Token], words: list[str]) -> Reply:
        revoke = words[0] == "REVOKE"
        target = "FROM" if revoke else "TO"
        if target not in words:
            raise syntax_error_at(sql, len(sql))
        split = words.index(target)
        grantees = [
            _name(token)
            for token in tokens[split + 1 :]
            if token.kind in (Kind.WORD, Kind.QUOTED)
            and not token.is_word(
                "WITH", "GRANT", "OPTION", "ADMIN", "GROUP", "PUBLIC", "CASCADE", "RESTRICT"
            )
        ]
        for grantee in grantees:
            if grantee not in self.source.roles and grantee not in ("current_user", "session_user"):
                raise SQLError(0, "42704", f'role "{grantee}" does not exist')
        if "ON" not in words[:split]:
            granted = [
                _name(token) for token in tokens[1:split] if token.kind in (Kind.WORD, Kind.QUOTED)
            ]
            for name in granted:
                if name not in self.source.roles and name not in BUILTIN_ROLES:
                    raise SQLError(0, "42704", f'role "{name}" does not exist')
            if not self.dialect.superuser(self.session):
                raise SQLError(0, "42501", f'must have admin option on role "{granted[0]}"')
            for grantee in grantees:
                role = self.source.roles.get(grantee)
                if role is None:
                    continue
                if revoke:
                    role.member_of.difference_update(granted)
                else:
                    role.member_of.update(granted)
        return Reply(tag="REVOKE" if revoke else "GRANT")

    def alter_system(
        self, statement: Other, sql: str, tokens: list[Token], words: list[str]
    ) -> Reply:
        if not self.dialect.superuser(self.session):
            raise SQLError(0, "42501", "must be superuser to execute ALTER SYSTEM command")
        self._outside_transaction("ALTER SYSTEM")
        if words[2] == "RESET":
            if words[3:4] == ["ALL"]:
                self.source.auto_conf.clear()
                return Reply(tag="ALTER SYSTEM")
            name, _ = self._setting_name(sql, tokens, 3)
            self.source.auto_conf.pop(self.dialect.setting_name(name), None)
            return Reply(tag="ALTER SYSTEM")
        if words[2] != "SET":
            raise syntax_error_at(sql, tokens[2].position)
        name, position = self._setting_name(sql, tokens, 3)
        token = tokens[position] if position < len(tokens) else None
        if token is None or not (token.is_word("TO") or token.text == "="):
            raise syntax_error_at(sql, token.position if token is not None else len(sql))
        values = self._values(sql, tokens, position + 1)
        lowered = self.dialect.setting_name(name)
        known = self.dialect.settings_registry.get(lowered)
        if known is None:
            raise unrecognized_parameter(name)
        if known.context == "internal":
            raise SQLError(0, "55P02", f'parameter "{lowered}" cannot be changed')
        if values == ["DEFAULT"]:
            self.source.auto_conf.pop(lowered, None)
        else:
            self.source.auto_conf[lowered] = ", ".join(values)
        return Reply(tag="ALTER SYSTEM")

    def create_extension(
        self, statement: Other, sql: str, tokens: list[Token], words: list[str]
    ) -> Reply:
        position = 2
        if_not_exists = words[2:5] == ["IF", "NOT", "EXISTS"]
        if if_not_exists:
            position = 5
        if position >= len(tokens) or tokens[position].kind not in (Kind.WORD, Kind.QUOTED):
            raise syntax_error_at(
                sql, tokens[position].position if position < len(tokens) else len(sql)
            )
        name = _name(tokens[position])
        if name == "plpgsql":
            if if_not_exists:
                notice = _notice("42710", f'extension "{name}" already exists, skipping')
                return Reply(tag="CREATE EXTENSION", notices=[notice])
            raise SQLError(0, "42710", f'extension "{name}" already exists')
        if not self.dialect.superuser(self.session):
            raise SQLError(
                0,
                "42501",
                f'permission denied to create extension "{name}"',
                hint="Must be superuser to create this extension.",
            )
        raise SQLError(
            0,
            "58P01",
            "could not open extension control file "
            f'"/usr/share/postgresql/{self.server.major}/extension/{name}.control": '
            "No such file or directory",
        )

    def create_function(
        self, statement: Other, sql: str, tokens: list[Token], words: list[str]
    ) -> Reply:
        position = 2
        if words[1:3] == ["OR", "REPLACE"]:
            position = 4
        kind = words[position - 1]
        if position >= len(tokens) or tokens[position].kind not in (Kind.WORD, Kind.QUOTED):
            raise syntax_error_at(
                sql, tokens[position].position if position < len(tokens) else len(sql)
            )
        name = _name(tokens[position])
        if position + 2 < len(tokens) and tokens[position + 1].text == ".":
            name = _name(tokens[position + 2])
        language = ""
        if "LANGUAGE" in words:
            index = words.index("LANGUAGE")
            if index + 1 < len(tokens):
                language = _name(tokens[index + 1])
        if not language:
            raise SQLError(0, "42P13", "no language specified")
        self._language(language)
        if language == "c":
            if not self.dialect.superuser(self.session):
                raise SQLError(0, "42501", "permission denied for language c")
            library = statement.strings[0] if statement.strings else ""
            raise _library_error(library, self.dialect)
        if language == "internal":
            symbol = statement.strings[0] if statement.strings else name
            raise SQLError(0, "42883", f'there is no built-in function named "{symbol}"')
        if kind not in ("FUNCTION", "PROCEDURE"):
            return Reply(tag=f"CREATE {kind}")
        replace = words[1:3] == ["OR", "REPLACE"]
        if name in self.source.functions and not replace:
            raise SQLError(0, "42723", f'function "{name}" already exists with same argument types')
        if len(self.source.functions) >= 256:
            raise self.dialect.disk_full("pg_proc")
        self.source.functions.add(name)
        return Reply(tag=f"CREATE {kind}")

    def _language(self, language: str) -> None:
        if language not in LANGUAGES:
            raise SQLError(
                0,
                "42704",
                f'language "{language}" does not exist',
                hint="Use CREATE EXTENSION to load the language into the database.",
            )

    def do(self, statement: Other, sql: str, tokens: list[Token], words: list[str]) -> Reply:
        language = "plpgsql"
        if "LANGUAGE" in words:
            index = words.index("LANGUAGE")
            if index + 1 < len(tokens):
                language = _name(tokens[index + 1])
        self._language(language)
        if language not in ("plpgsql", "sql"):
            raise SQLError(
                0, "0A000", f'language "{language}" does not support inline code execution'
            )
        code = "\n".join(statement.strings)
        match = _DO_PROGRAM.search(code)
        if match is not None:
            command = match.group(1).replace("''", "'")
            if not self.dialect.has_role(self.session, "pg_execute_server_program"):
                raise SQLError(
                    0,
                    "42501",
                    "must be superuser or a member of the pg_execute_server_program role "
                    "to COPY to or from an external program",
                    hint=PROGRAM_HINT,
                )
            status, _ = run_program(command, self.dialect)
            if status != 0:
                raise SQLError(
                    0,
                    "38000",
                    f'program "{command}" failed',
                    f"child process exited with exit code {status}",
                )
        return Reply(tag="DO")

    def load(self, statement: Other, sql: str, tokens: list[Token], words: list[str]) -> Reply:
        if not statement.strings:
            raise syntax_error_at(sql, tokens[1].position if len(tokens) > 1 else len(sql))
        if not self.dialect.superuser(self.session):
            raise SQLError(0, "42501", f'access to library "{statement.strings[0]}" is not allowed')
        raise _library_error(statement.strings[0], self.dialect)

    def call(self, statement: Other, sql: str, tokens: list[Token], words: list[str]) -> Reply:
        name = _name(tokens[1]) if len(tokens) > 1 else ""
        if name not in self.source.functions:
            raise SQLError(
                0,
                "42883",
                f"procedure {name}() does not exist",
                hint=(
                    "No procedure matches the given name and argument types. "
                    "You might need to add explicit type casts."
                ),
            )
        return Reply(tag="CALL")

    def drop_function(
        self, statement: Other, sql: str, tokens: list[Token], words: list[str]
    ) -> Reply:
        position = 4 if words[2:4] == ["IF", "EXISTS"] else 2
        name = _name(tokens[position]) if position < len(tokens) else ""
        if name not in self.source.functions:
            if position == 4:
                return Reply(
                    tag=f"DROP {words[1]}",
                    notices=[_notice("00000", f"function {name}() does not exist, skipping")],
                )
            raise SQLError(0, "42883", f"function {name}() does not exist")
        self.source.functions.discard(name)
        return Reply(tag=f"DROP {words[1]}")

    def drop_extension(
        self, statement: Other, sql: str, tokens: list[Token], words: list[str]
    ) -> Reply:
        position = 4 if words[2:4] == ["IF", "EXISTS"] else 2
        name = _name(tokens[position]) if position < len(tokens) else ""
        if name == "plpgsql":
            raise SQLError(
                0,
                "2BP01",
                "cannot drop extension plpgsql because other objects depend on it",
                hint="Use DROP ... CASCADE to drop the dependent objects too.",
            )
        if position == 4:
            return Reply(
                tag="DROP EXTENSION",
                notices=[_notice("00000", f'extension "{name}" does not exist, skipping')],
            )
        raise SQLError(0, "42704", f'extension "{name}" does not exist')

    def explain(self, statement: Other, sql: str, tokens: list[Token], words: list[str]) -> Reply:
        position = 1
        while position < len(tokens) and words[position] in ("ANALYZE", "VERBOSE"):
            position += 1
        if position < len(tokens) and tokens[position].text == "(":
            while position < len(tokens) and tokens[position].text != ")":
                position += 1
            position += 1
        if position >= len(tokens):
            raise syntax_error_at(sql, len(sql))
        inner = sql[tokens[position].position :]
        try:
            parsed = parse(inner, mysql=False)
        except ParseError as exc:
            raise syntax_error_at(sql, tokens[position].position + exc.position) from exc
        lines = []
        if isinstance(parsed, Select) and parsed.sources:
            for source in parsed.sources:
                if source.table is None:
                    lines.append("Function Scan  (cost=0.00..10.00 rows=1000 width=32)")
                    continue
                count = 0
                try:
                    _, table = self.engine.table(source.table, self.session)
                    count = len(table.rows)
                except SQLError:
                    if (
                        self.dialect.system_table(
                            source.table.schema, source.table.name, self.session
                        )
                        is None
                    ):
                        raise
                lines.append(
                    f"Seq Scan on {source.table.name}  "
                    f"(cost=0.00..{1 + count * 0.01:.2f} rows={count} width=36)"
                )
        else:
            lines.append("Result  (cost=0.00..0.01 rows=1 width=4)")
        return Reply(Result([column("QUERY PLAN")], [[line] for line in lines]), "EXPLAIN")

    def prepare(self, statement: Other, sql: str, tokens: list[Token], words: list[str]) -> Reply:
        if "AS" not in words:
            raise syntax_error_at(sql, len(sql))
        name = _name(tokens[1])
        if name in self.prepared:
            raise SQLError(0, "42P05", f'prepared statement "{name}" already exists')
        body = (
            sql[tokens[words.index("AS") + 1].position :]
            if words.index("AS") + 1 < len(tokens)
            else ""
        )
        try:
            parsed: Statement | None = parse(body, mysql=False)
        except ParseError as exc:
            raise syntax_error_at(
                sql, tokens[words.index("AS") + 1].position + exc.position
            ) from exc
        self.prepared[name] = Prepared(body, parsed)
        return Reply(tag="PREPARE")

    def execute_prepared(
        self, statement: Other, sql: str, tokens: list[Token], words: list[str]
    ) -> Reply:
        name = _name(tokens[1]) if len(tokens) > 1 else ""
        prepared = self.prepared.get(name)
        if prepared is None:
            raise SQLError(0, "26000", f'prepared statement "{name}" does not exist')
        values: list[Any] = []
        if len(tokens) > 2 and tokens[2].text == "(":
            arguments = parse("SELECT " + sql[tokens[2].position + 1 : sql.rfind(")")], mysql=False)
            if isinstance(arguments, Select):
                rows = self.engine.select(arguments, self.session).rows
                values = list(rows[0]) if rows else []
        saved, self.session.parameters = self.session.parameters, values
        try:
            inner = tokenize(prepared.sql, mysql=False)
            return self.statement(
                prepared.statement or parse(prepared.sql, mysql=False),
                prepared.sql,
                inner,
                _words(inner),
            )
        finally:
            self.session.parameters = saved

    def deallocate(
        self, statement: Other, sql: str, tokens: list[Token], words: list[str]
    ) -> Reply:
        names = [
            _name(token)
            for token in tokens[1:]
            if token.kind in (Kind.WORD, Kind.QUOTED) and not token.is_word("PREPARE")
        ]
        if names == ["all"]:
            self.prepared.clear()
            return Reply(tag="DEALLOCATE ALL")
        for name in names:
            if self.prepared.pop(name, None) is None:
                raise SQLError(0, "26000", f'prepared statement "{name}" does not exist')
        return Reply(tag="DEALLOCATE")

    def with_query(
        self, statement: Other, sql: str, tokens: list[Token], words: list[str]
    ) -> Reply:
        """A query with common table expressions: each is computed, then the query runs
        with them standing in for tables of the same name."""
        position = 1
        if words[1] == "RECURSIVE":
            raise SQLError(
                0, "0A000", "recursive queries are not supported", position=tokens[1].position + 1
            )
        definitions: list[tuple[str, tuple[str, ...], str, int]] = []
        while True:
            token = tokens[position]
            if token.kind not in (Kind.WORD, Kind.QUOTED):
                raise syntax_error_at(sql, token.position)
            name = _name(token)
            position += 1
            names: list[str] = []
            if tokens[position].text == "(":
                position += 1
                while tokens[position].kind in (Kind.WORD, Kind.QUOTED):
                    names.append(_name(tokens[position]))
                    position += 1
                    if tokens[position].text != ",":
                        break
                    position += 1
                if tokens[position].text != ")":
                    raise syntax_error_at(sql, tokens[position].position)
                position += 1
            if not tokens[position].is_word("AS"):
                raise syntax_error_at(sql, tokens[position].position)
            position += 1
            while tokens[position].is_word("NOT", "MATERIALIZED"):
                position += 1
            if tokens[position].text != "(":
                raise syntax_error_at(sql, tokens[position].position)
            close = _closing(tokens, position)
            if close is None:
                raise syntax_error_at(sql, len(sql))
            start = tokens[position].position + 1
            definitions.append((name, tuple(names), sql[start : tokens[close].position], start))
            position = close + 1
            if tokens[position].text != ",":
                break
            position += 1
        if tokens[position].kind is Kind.END:
            raise syntax_error_at(sql, len(sql))
        main = sql[tokens[position].position :]
        database = self.session.database or ""
        tables = self.dialect.catalog.databases.setdefault(database, {})
        hidden: dict[str, Table | None] = {}
        try:
            for name, labels_given, body, start in definitions:
                try:
                    inner = parse(body, mysql=False)
                except ParseError as exc:
                    raise syntax_error_at(sql, start + exc.position) from exc
                if not isinstance(inner, Select):
                    raise syntax_error_at(sql, start)
                self.inner.append(inner)
                result = self.engine.select(inner, self.session)
                columns = result.columns or []
                labels = [
                    *labels_given,
                    *(item.name for item in columns[len(labels_given) :]),
                ]
                hidden.setdefault(name, tables.get(name))
                tables[name] = Table(
                    [
                        TableColumn(label, item.type_name or item.kind)
                        for label, item in zip(labels, columns, strict=False)
                    ],
                    [list(row) for row in result.rows],
                )
            main_tokens = tokenize(main, mysql=False)
            main_words = _words(main_tokens)
            parsed = self._parse(main, main_tokens, main_words)
            self.inner.append(parsed)
            if isinstance(parsed, Other):
                raise syntax_error_at(sql, tokens[position].position)
            return self.statement(parsed, main, main_tokens, main_words)
        finally:
            for name, table in hidden.items():
                if table is None:
                    tables.pop(name, None)
                else:
                    tables[name] = table


def _closing(tokens: list[Token], start: int) -> int | None:
    """The index of the parenthesis that closes the one at ``start``."""
    depth = 0
    for index in range(start, len(tokens)):
        if tokens[index].kind is not Kind.OPERATOR:
            continue
        if tokens[index].text == "(":
            depth += 1
        elif tokens[index].text == ")":
            depth -= 1
            if depth == 0:
                return index
    return None


def _notice(sqlstate: str, message: str, detail: str | None = None) -> SQLError:
    return SQLError(0, sqlstate, message, detail, severity="NOTICE")


def _warning(sqlstate: str, message: str) -> SQLError:
    return SQLError(0, sqlstate, message, severity="WARNING")


def _library_error(library: str, dialect: PostgreSQLDialect) -> SQLError:
    path = (
        library if "/" in library else f"/usr/lib/postgresql/{dialect.server.major}/lib/{library}"
    )
    known = path in dialect.files() or path.startswith(("/lib/", "/usr/lib/", "/lib64/"))
    if known and path.split("/")[-1].startswith(
        ("libc.", "libc-", "libm.", "libdl.", "libpthread.")
    ):
        return SQLError(
            0,
            "XX000",
            f'incompatible library "{path}": missing magic block',
            hint="Extension libraries are required to use the PG_MODULE_MAGIC macro.",
        )
    if path in dialect.files():
        return SQLError(0, "58P01", f'could not load library "{path}": {path}: invalid ELF header')
    return SQLError(0, "58P01", f'could not access file "{library}": No such file or directory')


def _copy_options(words: list[str]) -> tuple[bool, str, bool]:
    csv_format = "CSV" in words
    header = "HEADER" in words
    return csv_format, "," if csv_format else "\t", header


def _copy_columns(sql: str) -> tuple[str, ...]:
    """The column list of ``COPY table (a, b) ...``, if there is one."""
    tokens = tokenize(sql, mysql=False)
    position = 1
    while position < len(tokens) and tokens[position].kind in (Kind.WORD, Kind.QUOTED):
        position += 1
        if position < len(tokens) and tokens[position].text == ".":
            position += 1
        else:
            break
    if position >= len(tokens) or tokens[position].text != "(":
        return ()
    names = []
    for token in tokens[position + 1 :]:
        if token.text == ")":
            break
        if token.kind in (Kind.WORD, Kind.QUOTED):
            names.append(_name(token))
    return tuple(names)


def _parse_rows(content: str, request: CopyIn) -> list[list[str | None]]:
    if request.csv:
        reader = csv.reader(io.StringIO(content), delimiter=request.delimiter)
        rows: list[list[str | None]] = [
            [value if value != "" else None for value in row] for row in reader if row
        ]
        return rows[1:] if request.header else rows
    rows = []
    for line in content.split("\n"):
        if line == "\\.":
            break
        if not line:
            continue
        rows.append(
            [
                None if value == "\\N" else _unescape(value)
                for value in line.split(request.delimiter)
            ]
        )
    return rows


def _unescape(value: str) -> str:
    if "\\" not in value:
        return value
    replacements = {"t": "\t", "n": "\n", "r": "\r", "\\": "\\", "b": "\b", "f": "\f", "v": "\v"}
    result = []
    position = 0
    while position < len(value):
        char = value[position]
        if char == "\\" and position + 1 < len(value):
            result.append(replacements.get(value[position + 1], value[position + 1]))
            position += 2
            continue
        result.append(char)
        position += 1
    return "".join(result)


def _typed(value: str | None, type_name: str, kind: str) -> Any:
    if value is None:
        return None
    if kind == "int":
        try:
            return int(value.strip())
        except ValueError:
            raise SQLError(
                0, "22P02", f'invalid input syntax for type integer: "{value}"'
            ) from None
    if kind == "float":
        try:
            return float(value.strip())
        except ValueError:
            raise SQLError(
                0, "22P02", f'invalid input syntax for type numeric: "{value}"'
            ) from None
    if kind == "bool":
        lowered = value.strip().lower()
        if lowered in ("t", "true", "yes", "on", "1"):
            return True
        if lowered in ("f", "false", "no", "off", "0"):
            return False
        raise SQLError(0, "22P02", f'invalid input syntax for type boolean: "{value}"')
    return value


def _format_rows(
    columns: list[ResultColumn],
    rows: list[list[Any]],
    *,
    csv_format: bool,
    delimiter: str,
    header: bool,
) -> str:
    lines = []
    if header and csv_format:
        lines.append(delimiter.join(item.name for item in columns))
    for row in rows:
        fields = []
        for value, item in zip(row, columns, strict=False):
            if value is None:
                fields.append("" if csv_format else "\\N")
                continue
            text = text_value(value, item).decode("utf-8", "replace")
            if csv_format:
                if any(char in text for char in (delimiter, '"', "\n")):
                    text = '"' + text.replace('"', '""') + '"'
            else:
                text = text.replace("\\", "\\\\").replace("\t", "\\t").replace("\n", "\\n")
            fields.append(text)
        lines.append(delimiter.join(fields))
    return "".join(line + "\n" for line in lines)


def run_program(command: str, dialect: PostgreSQLDialect) -> tuple[int, str]:
    """What a shell on the imitated server would print for ``command``, and its status.

    Nothing runs: a few reconnaissance commands are answered from the source's files,
    and download tools are missing, as they are in the server's container image.
    """
    status, output = 0, ""
    parts = _shell_split(command.strip(), ("&&", "||", ";", "\n"))
    separator = ";"
    for index, part in enumerate(parts):
        if index % 2:
            separator = part
            continue
        if (separator == "&&" and status != 0) or (separator == "||" and status == 0):
            continue
        status, text = _pipeline(part, dialect)
        output += text
    return status, output


def _shell_split(command: str, operators: tuple[str, ...]) -> list[str]:
    """Split ``command`` on the operators outside quotes, keeping each operator as an item."""
    parts: list[str] = []
    current: list[str] = []
    quote = ""
    position = 0
    while position < len(command):
        char = command[position]
        if char == "\\" and quote != "'" and position + 1 < len(command):
            current.append(command[position : position + 2])
            position += 2
            continue
        if quote:
            quote = "" if char == quote else quote
        elif char in "'\"":
            quote = char
        else:
            operator = next((op for op in operators if command.startswith(op, position)), None)
            if operator is not None:
                parts.extend(("".join(current).strip(), operator))
                current = []
                position += len(operator)
                continue
        current.append(char)
        position += 1
    parts.append("".join(current).strip())
    return parts


def _pipeline(part: str, dialect: PostgreSQLDialect) -> tuple[int, str]:
    status, text = 0, ""
    for stage in _shell_split(part, ("|",))[::2]:
        if not stage:
            continue
        try:
            words = shlex.split(stage)
        except ValueError:
            return 2, ""
        if not words:
            continue
        program = words[0].rsplit("/", 1)[-1]
        if program in _SHELLS:
            inner = words[words.index("-c") + 1] if "-c" in words[:-1] else ""
            status, text = run_program(inner, dialect) if inner else (0, "")
        elif program in UNTRUSTED_COMMANDS or program not in _KNOWN_COMMANDS:
            status, text = 127, ""
        else:
            # Each stage reads what the one before it printed.
            status, text = _command(program, words[1:], dialect, text)
        if ">" in stage:
            text = ""
    return status, text


def _command(
    program: str, arguments: list[str], dialect: PostgreSQLDialect, stdin: str
) -> tuple[int, str]:
    settings = dialect.server.settings
    if program == "id":
        return 0, "uid=999(postgres) gid=999(postgres) groups=999(postgres),101(ssl-cert)\n"
    if program == "whoami":
        return 0, "postgres\n"
    if program == "hostname":
        return 0, settings.hostname + "\n"
    if program == "uname":
        if "-a" in arguments:
            return (
                0,
                f"Linux {settings.hostname} 5.10.0-26-amd64 #1 SMP Debian 5.10.197-1 "
                "x86_64 GNU/Linux\n",
            )
        return 0, "Linux\n"
    if program == "pwd":
        return 0, DATA_DIRECTORY + "\n"
    if program == "nproc":
        return 0, "2\n"
    if program in ("echo", "printf"):
        return 0, " ".join(
            argument for argument in arguments if not argument.startswith(">")
        ) + "\n"
    if program in _TEXT_TOOLS:
        return _text_tool(program, arguments, dialect, stdin)
    if program == "ls":
        names = [argument for argument in arguments if not argument.startswith("-")]
        output = ""
        for name in names or ["."]:
            entries = dialect.list_directory(name)
            if entries is None:
                return 2, output
            if len(names) > 1:
                output += f"{name}:\n"
            # The server's locale sorts without regard to case or punctuation.
            entries.sort(key=lambda entry: (re.sub(r"[^a-z0-9]", "", entry.lower()), entry))
            output += "".join(entry + "\n" for entry in entries)
        return 0, output
    return 0, ""


_TEXT_TOOLS = frozenset({"cat", "head", "tail", "base64", "grep", "wc"})


def _text_tool(
    program: str, arguments: list[str], dialect: PostgreSQLDialect, stdin: str
) -> tuple[int, str]:
    """``cat``, ``head``, ``tail``, ``base64``, ``grep`` and ``wc`` over files or their input."""
    options: list[str] = []
    operands: list[str] = []
    count = 10
    in_bytes = False
    position = 0
    while position < len(arguments):
        argument = arguments[position]
        position += 1
        if program in ("head", "tail"):
            if argument in ("-n", "-c") and position < len(arguments):
                argument += arguments[position]
                position += 1
            digits = argument[1:].lstrip("nc")
            if argument.startswith("-") and digits.isdigit():
                count = int(digits)
                in_bytes = argument.startswith("-c")
                continue
        if argument.startswith("-") and len(argument) > 1:
            options.extend(argument[1:])
        else:
            operands.append(argument)
    pattern = None
    if program == "grep":
        if not operands:
            return 2, ""
        pattern = operands.pop(0)
    text = stdin
    if operands:
        files = dialect.files()
        contents: list[str] = []
        for name in operands:
            content = files.get(dialect.path(name))
            if content is None:
                return 2 if program == "grep" else 1, "".join(contents)
            contents.append(content)
        text = "".join(contents)
    lines = text.splitlines(keepends=True)
    if in_bytes:
        data = text.encode()
        chosen = data[:count] if program == "head" else data[len(data) - count :]
        return 0, chosen.decode("utf-8", "replace")
    if program == "head":
        return 0, "".join(lines[:count])
    if program == "tail":
        return 0, "".join(lines[-count:]) if count else ""
    if program == "base64":
        if "d" in options:
            try:
                return 0, base64.b64decode(text, validate=False).decode("utf-8", "replace")
            except binascii.Error:
                return 1, ""
        encoded = base64.b64encode(text.encode()).decode()
        return 0, "".join(encoded[i : i + 76] + "\n" for i in range(0, len(encoded), 76))
    if program == "grep" and pattern is not None:
        ignore_case = "i" in options

        def found(line: str) -> bool:
            if ignore_case:
                return pattern.lower() in line.lower()
            return pattern in line

        matched = [line for line in lines if found(line) != ("v" in options)]
        if "c" in options:
            return (0 if matched else 1), f"{len(matched)}\n"
        return (0 if matched else 1), "".join(matched)
    if program == "wc":
        counts = {"l": len(lines), "w": len(text.split()), "c": len(text.encode())}
        wanted = [flag for flag in "lwc" if flag in options] or ["l", "w", "c"]
        values = [counts[flag] for flag in wanted]
        if len(values) == 1:
            line = str(values[0])
        else:
            width = len(str(max(values)))
            line = " ".join(str(value).rjust(width) for value in values)
        name = " ".join(operands)
        return 0, f"{line} {name}\n" if name else f"{line}\n"
    return 0, text


_OTHERS = {
    "END": Executor.end,
    "ABORT": Executor.end,
    "SAVEPOINT": Executor.savepoint,
    "RELEASE": Executor.savepoint,
    "CREATE ROLE": Executor.create_role,
    "CREATE USER": Executor.create_role,
    "CREATE GROUP": Executor.create_role,
    "ALTER ROLE": Executor.alter_role,
    "ALTER USER": Executor.alter_role,
    "DROP ROLE": Executor.drop_role,
    "DROP USER": Executor.drop_role,
    "DROP GROUP": Executor.drop_role,
    "GRANT": Executor.grant,
    "REVOKE": Executor.grant,
    "ALTER SYSTEM": Executor.alter_system,
    "ALTER TABLE": Executor.alter_table,
    "CREATE SCHEMA": Executor.create_schema,
    "CREATE EXTENSION": Executor.create_extension,
    "DROP EXTENSION": Executor.drop_extension,
    "CREATE FUNCTION": Executor.create_function,
    "CREATE PROCEDURE": Executor.create_function,
    "CREATE AGGREGATE": Executor.create_function,
    "CREATE LANGUAGE": Executor.create_function,
    "DROP FUNCTION": Executor.drop_function,
    "DROP PROCEDURE": Executor.drop_function,
    "DO": Executor.do,
    "LOAD": Executor.load,
    "CALL": Executor.call,
    "EXPLAIN": Executor.explain,
    "PREPARE": Executor.prepare,
    "EXECUTE": Executor.execute_prepared,
    "DEALLOCATE": Executor.deallocate,
    "WITH": Executor.with_query,
}
