"""What makes the SQL engine answer like MySQL 5.7: errors, variables, functions and
the system schemas.
"""

import hashlib
import ipaddress
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from honeypot.deception.database.mysql.settings import SYSTEM_DATABASES, MySQLSettings
from honeypot.deception.database.sql.engine import (
    Catalog,
    Dialect,
    ResultColumn,
    SessionState,
    SQLError,
    Table,
    to_number,
    to_text,
)

Rows = tuple[list[ResultColumn], list[list[Any]]]
TableBuilder = Callable[["MySQLDialect", SessionState], Rows]

SECURE_FILE_PRIV = "/var/lib/mysql-files/"
PLUGIN_DIR = "/usr/lib/mysql/plugin/"
SQL_MODE = (
    "ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,"
    "ERROR_FOR_DIVISION_BY_ZERO,NO_AUTO_CREATE_USER,NO_ENGINE_SUBSTITUTION"
)
ALL_PRIVILEGES = (
    "Select",
    "Insert",
    "Update",
    "Delete",
    "Create",
    "Drop",
    "Reload",
    "Shutdown",
    "Process",
    "File",
    "Grant",
    "References",
    "Index",
    "Alter",
    "Show_db",
    "Super",
    "Create_tmp_table",
    "Lock_tables",
    "Execute",
    "Repl_slave",
    "Repl_client",
    "Create_view",
    "Show_view",
    "Create_routine",
    "Alter_routine",
    "Create_user",
    "Event",
    "Trigger",
    "Create_tablespace",
)


@dataclass
class Account:
    user: str
    host: str
    authentication_string: str
    superuser: bool = False
    plugin: str = "mysql_native_password"
    locked: bool = False
    created: bool = False
    """Made by a client, which can then log in with the password it chose."""
    password: str | None = None
    """The password a client gave the account in clear text, if it did."""


@dataclass
class ServerState:
    settings: MySQLSettings
    started: float
    server_uuid: str
    root_hash: str
    tls: bool
    next_connection_id: int = 2
    connections: int = 0
    questions: int = 0

    @property
    def uptime(self) -> int:
        return int(time.time() - self.started)


@dataclass
class SourceState:
    """What one source address has changed: its tables, accounts, variables and files."""

    catalog: Catalog
    accounts: dict[tuple[str, str], Account]
    globals: dict[str, Any] = field(default_factory=dict)
    files: dict[str, str] = field(default_factory=dict)
    """Files written with ``SELECT ... INTO OUTFILE`` in the secure directory."""
    master: str | None = None
    """The replication source set with ``CHANGE MASTER TO``."""


def default_accounts(root_hash: str) -> dict[tuple[str, str], Account]:
    accounts = [
        Account("root", "localhost", root_hash, superuser=True),
        Account("root", "%", root_hash, superuser=True),
        Account(
            "mysql.session",
            "localhost",
            "*THISISNOTAVALIDPASSWORDTHATCANBEUSEDHERE",
            locked=True,
        ),
        Account("mysql.sys", "localhost", "*THISISNOTAVALIDPASSWORDTHATCANBEUSEDHERE", locked=True),
    ]
    return {(account.user, account.host): account for account in accounts}


def default_variables(server: ServerState) -> dict[str, Any]:
    """Global variables of the server: booleans show as ON and OFF."""
    settings = server.settings
    version = settings.version
    return {
        "auto_increment_increment": 1,
        "auto_increment_offset": 1,
        "autocommit": True,
        "basedir": "/usr/",
        "bind_address": "*",
        "character_set_client": "utf8",
        "character_set_connection": "utf8",
        "character_set_database": "latin1",
        "character_set_filesystem": "binary",
        "character_set_results": "utf8",
        "character_set_server": "latin1",
        "character_set_system": "utf8",
        "collation_connection": "utf8_general_ci",
        "collation_database": "latin1_swedish_ci",
        "collation_server": "latin1_swedish_ci",
        "datadir": "/var/lib/mysql/",
        "default_storage_engine": "InnoDB",
        "event_scheduler": False,
        "general_log": False,
        "general_log_file": f"/var/lib/mysql/{settings.hostname}.log",
        "have_dynamic_loading": "YES",
        "have_openssl": "YES" if server.tls else "DISABLED",
        "have_ssl": "YES" if server.tls else "DISABLED",
        "hostname": settings.hostname,
        "init_connect": "",
        "innodb_version": version.split("-", 1)[0],
        "interactive_timeout": 28800,
        "license": "GPL",
        "local_infile": True,
        "log_bin": False,
        "log_bin_trust_function_creators": False,
        "log_error": "/var/log/mysql/error.log",
        "lower_case_table_names": 0,
        "max_allowed_packet": 4_194_304,
        "max_connections": 151,
        "net_buffer_length": 16384,
        "net_write_timeout": 60,
        "performance_schema": True,
        "pid_file": "/var/run/mysqld/mysqld.pid",
        "plugin_dir": PLUGIN_DIR,
        "port": 3306,
        "protocol_version": 10,
        "query_cache_size": 1_048_576,
        "query_cache_type": False,
        "read_only": False,
        "secure_file_priv": SECURE_FILE_PRIV,
        "server_id": 0,
        "server_uuid": server.server_uuid,
        "skip_networking": False,
        "slow_query_log": False,
        "slow_query_log_file": f"/var/lib/mysql/{settings.hostname}-slow.log",
        "socket": "/var/run/mysqld/mysqld.sock",
        "sql_mode": SQL_MODE,
        "ssl_ca": "ca.pem" if server.tls else "",
        "ssl_cert": "server-cert.pem" if server.tls else "",
        "ssl_key": "server-key.pem" if server.tls else "",
        "system_time_zone": "UTC",
        "time_zone": "SYSTEM",
        "tmpdir": "/tmp",  # noqa: S108 - the directory the imitated server reports
        "transaction_isolation": "REPEATABLE-READ",
        "transaction_read_only": False,
        "tx_isolation": "REPEATABLE-READ",
        "tx_read_only": False,
        "version": version,
        "version_comment": settings.version_comment,
        "version_compile_machine": "x86_64",
        "version_compile_os": "Linux",
        "wait_timeout": 28800,
    }


READ_ONLY_VARIABLES = frozenset(
    {
        "basedir",
        "bind_address",
        "character_set_system",
        "datadir",
        "have_dynamic_loading",
        "have_openssl",
        "have_ssl",
        "hostname",
        "innodb_version",
        "license",
        "log_bin",
        "log_error",
        "lower_case_table_names",
        "performance_schema",
        "pid_file",
        "plugin_dir",
        "port",
        "protocol_version",
        "secure_file_priv",
        "server_uuid",
        "skip_networking",
        "socket",
        "ssl_ca",
        "ssl_cert",
        "ssl_key",
        "system_time_zone",
        "tmpdir",
        "version",
        "version_comment",
        "version_compile_machine",
        "version_compile_os",
    }
)
GLOBAL_ONLY_VARIABLES = frozenset(
    {
        "event_scheduler",
        "general_log",
        "general_log_file",
        "local_infile",
        "log_bin_trust_function_creators",
        "max_connections",
        "query_cache_size",
        "read_only",
        "server_id",
        "slow_query_log",
        "slow_query_log_file",
    }
)
SESSION_ONLY_VARIABLES = frozenset({"warning_count", "error_count", "identity", "last_insert_id"})


def show_value(value: Any) -> str:
    """A variable's value as ``SHOW VARIABLES`` prints it."""
    if isinstance(value, bool):
        return "ON" if value else "OFF"
    return to_text(value)


def column(name: str, kind: str = "text", table: str = "", database: str = "") -> ResultColumn:
    return ResultColumn(name, kind, table, database)


def columns(*names: str, table: str = "", database: str = "") -> list[ResultColumn]:
    return [column(name, table=table, database=database) for name in names]


def now_text(utc: bool = False) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime() if utc else time.localtime())


class MySQLDialect(Dialect):
    mysql = True
    case_insensitive_strings = True

    def __init__(self, server: ServerState, source: SourceState) -> None:
        super().__init__(source.catalog)
        self.server = server
        self.source = source
        self.defaults = default_variables(server)

    # Errors

    def syntax_error(self, near: str) -> SQLError:
        return syntax_error(near, 1)

    def no_database(self) -> SQLError:
        return SQLError(1046, "3D000", "No database selected")

    def unknown_database(self, name: str) -> SQLError:
        return SQLError(1049, "42000", f"Unknown database '{name}'")

    def unknown_table(self, database: str, name: str) -> SQLError:
        if not database:
            return SQLError(1051, "42S02", f"Unknown table '{name}'")
        return SQLError(1146, "42S02", f"Table '{database}.{name}' doesn't exist")

    def unknown_column(self, name: str, where: str) -> SQLError:
        return SQLError(1054, "42S22", f"Unknown column '{name}' in '{where}'")

    def unknown_function(self, name: str, arguments: list[Any], session: SessionState) -> SQLError:
        if "." in name:
            return SQLError(1305, "42000", f"FUNCTION {name} does not exist")
        if session.database is None:
            return self.no_database()
        return SQLError(1305, "42000", f"FUNCTION {session.database}.{name} does not exist")

    def table_exists(self, name: str) -> SQLError:
        return SQLError(1050, "42S01", f"Table '{name}' already exists")

    def database_exists(self, name: str) -> SQLError:
        return SQLError(1007, "HY000", f"Can't create database '{name}'; database exists")

    def column_count(self) -> SQLError:
        return SQLError(1136, "21S01", "Column count doesn't match value count at row 1")

    def union_mismatch(self) -> SQLError:
        return SQLError(
            1222, "21000", "The used SELECT statements have a different number of columns"
        )

    def not_null(self, table: str, column: str, *, omitted: bool) -> SQLError:
        if omitted:
            return SQLError(1364, "HY000", f"Field '{column}' doesn't have a default value")
        return SQLError(1048, "23000", f"Column '{column}' cannot be null")

    def duplicate_key(self, table: str, column: str, value: Any) -> SQLError:
        return SQLError(1062, "23000", f"Duplicate entry '{to_text(value)}' for key 'PRIMARY'")

    def disk_full(self, table: str) -> SQLError:
        return SQLError(1114, "HY000", f"The table '{table}' is full")

    def read_only(self, database: str, session: SessionState) -> SQLError:
        return access_denied(session, database)

    # Names

    def resolve_schema(self, schema: str | None, session: SessionState) -> str:
        if schema is None:
            if session.database is None:
                raise self.no_database()
            schema = session.database
        return schema.lower() if schema.lower() in SYSTEM_DATABASES else schema

    def is_system_schema(self, name: str) -> bool:
        return name.lower() in SYSTEM_DATABASES

    # Variables

    def variable(self, name: str, session: SessionState, *, scope: str | None = None) -> Any:
        """A system variable; raises error 1193 for one the server does not have."""
        lowered = name.lower()
        if lowered in ("last_insert_id", "identity"):
            return session.settings.get("last_insert_id", 0)
        if lowered in ("warning_count", "error_count"):
            return session.settings.get(lowered, 0)
        if lowered not in self.defaults:
            raise SQLError(1193, "HY000", f"Unknown system variable '{name}'")
        if scope != "GLOBAL" and lowered in session.settings:
            return session.settings[lowered]
        return self.source.globals.get(lowered, self.defaults[lowered])

    def system_variable(self, name: str, session: SessionState) -> Any:
        scope = None
        if name.startswith("global."):
            scope, name = "GLOBAL", name[len("global.") :]
        value = self.variable(name, session, scope=scope)
        return int(value) if isinstance(value, bool) else value

    def variables(self, session: SessionState, *, scope: str | None) -> list[tuple[str, Any]]:
        names = sorted(self.defaults)
        return [(name, self.variable(name, session, scope=scope)) for name in names]

    # Functions

    def call(self, name: str, arguments: list[Any], session: SessionState) -> Any:
        handler = _FUNCTIONS.get(name)
        if handler is None:
            return NotImplemented
        return handler(self, arguments, session)

    # System tables

    def system_table(self, schema: str | None, name: str, session: SessionState) -> Rows | None:
        if schema is None:
            if session.database is None or not self.is_system_schema(session.database):
                return None
            schema = session.database
        lowered_schema = schema.lower()
        if lowered_schema not in SYSTEM_DATABASES:
            return None
        lowered = name.lower()
        if lowered_schema == "information_schema":
            builder = _INFORMATION_SCHEMA.get(lowered)
            if builder is None:
                if lowered in ("global_variables", "session_variables", "global_status"):
                    raise SQLError(
                        3167,
                        "HY000",
                        f"The 'INFORMATION_SCHEMA.{name.upper()}' feature is disabled; see "
                        "the documentation for 'show_compatibility_56'",
                    )
                raise SQLError(1109, "42S02", f"Unknown table '{name.upper()}' in {schema}")
            return builder(self, session)
        if lowered_schema == "mysql" and name in _MYSQL_TABLES:
            return _MYSQL_TABLES[name](self, session)
        if lowered_schema == "performance_schema" and lowered in (
            "global_variables",
            "session_variables",
        ):
            rows = [
                [variable, show_value(value)]
                for variable, value in self.variables(
                    session, scope="GLOBAL" if lowered.startswith("global") else None
                )
            ]
            return columns("VARIABLE_NAME", "VARIABLE_VALUE", table=lowered), rows
        raise self.unknown_table(lowered_schema, name)

    def table_names(self, database: str) -> list[str]:
        lowered = database.lower()
        if lowered == "information_schema":
            return sorted(name.upper() for name in _INFORMATION_SCHEMA)
        if lowered == "mysql":
            return sorted(_MYSQL_TABLES)
        if lowered == "performance_schema":
            return ["global_variables", "session_variables"]
        if lowered == "sys":
            return []
        tables = self.catalog.databases.get(database)
        if tables is None:
            raise self.unknown_database(database)
        return sorted(tables)

    def databases(self) -> list[str]:
        return sorted([*SYSTEM_DATABASES, *self.catalog.databases])


def syntax_error(near: str, line: int) -> SQLError:
    return SQLError(
        1064,
        "42000",
        "You have an error in your SQL syntax; check the manual that corresponds to your "
        f"MySQL server version for the right syntax to use near '{near[:80]}' at line {line}",
    )


def access_denied(session: SessionState, database: str) -> SQLError:
    return SQLError(
        1044,
        "42000",
        f"Access denied for user '{session.user}'@'{session.host}' to database '{database}'",
    )


# --- Functions ------------------------------------------------------------------------


def _xpath(dialect: MySQLDialect, arguments: list[Any], session: SessionState) -> Any:
    """``EXTRACTVALUE`` and ``UPDATEXML``: an invalid XPath is an error naming it."""
    if len(arguments) < 2:
        raise SQLError(1582, "42000", "Incorrect parameter count in the call to native function")
    path = to_text(arguments[1])
    stripped = path.lstrip()
    if stripped and not (stripped[0] in "/@*." or stripped[0].isalpha()):
        raise SQLError(1105, "HY000", f"XPATH syntax error: '{stripped[:32]}'")
    return "" if len(arguments) == 2 else arguments[0]


def _load_file(dialect: MySQLDialect, arguments: list[Any], session: SessionState) -> Any:
    path = to_text(arguments[0]) if arguments else ""
    if not path.startswith(SECURE_FILE_PRIV):
        return None
    return dialect.source.files.get(path)


def _password(dialect: MySQLDialect, arguments: list[Any], session: SessionState) -> Any:
    text = to_text(arguments[0]) if arguments and arguments[0] is not None else ""
    if not text:
        return ""
    stage = hashlib.sha1(text.encode(), usedforsecurity=False).digest()
    return "*" + hashlib.sha1(stage, usedforsecurity=False).hexdigest().upper()


def _inet_aton(dialect: MySQLDialect, arguments: list[Any], session: SessionState) -> Any:
    try:
        return int(ipaddress.IPv4Address(to_text(arguments[0])))
    except (ValueError, IndexError):
        return None


def _inet_ntoa(dialect: MySQLDialect, arguments: list[Any], session: SessionState) -> Any:
    try:
        return str(ipaddress.IPv4Address(int(to_number(arguments[0]))))
    except (ValueError, IndexError):
        return None


def _elt(dialect: MySQLDialect, arguments: list[Any], session: SessionState) -> Any:
    if not arguments or arguments[0] is None:
        return None
    index = int(to_number(arguments[0]))
    return arguments[index] if 1 <= index < len(arguments) else None


def _field(dialect: MySQLDialect, arguments: list[Any], session: SessionState) -> Any:
    if not arguments or arguments[0] is None:
        return 0
    wanted = to_text(arguments[0]).lower()
    for position, value in enumerate(arguments[1:], start=1):
        if value is not None and to_text(value).lower() == wanted:
            return position
    return 0


def _find_in_set(dialect: MySQLDialect, arguments: list[Any], session: SessionState) -> Any:
    if len(arguments) < 2 or None in arguments[:2]:
        return None
    items = to_text(arguments[1]).lower().split(",")
    wanted = to_text(arguments[0]).lower()
    return items.index(wanted) + 1 if wanted in items else 0


_FUNCTIONS: dict[str, Any] = {
    "version": lambda d, a, s: d.server.settings.version,
    "database": lambda d, a, s: s.database,
    "schema": lambda d, a, s: s.database,
    "user": lambda d, a, s: f"{s.user}@{s.host}",
    "session_user": lambda d, a, s: f"{s.user}@{s.host}",
    "system_user": lambda d, a, s: f"{s.user}@{s.host}",
    "current_user": lambda d, a, s: f"{s.user}@%",
    "connection_id": lambda d, a, s: s.connection_id,
    "last_insert_id": lambda d, a, s: s.settings.get("last_insert_id", 0),
    "found_rows": lambda d, a, s: s.settings.get("found_rows", 0),
    "row_count": lambda d, a, s: s.settings.get("row_count", -1),
    "now": lambda d, a, s: now_text(),
    "sysdate": lambda d, a, s: now_text(),
    "current_timestamp": lambda d, a, s: now_text(),
    "localtime": lambda d, a, s: now_text(),
    "localtimestamp": lambda d, a, s: now_text(),
    "utc_timestamp": lambda d, a, s: now_text(utc=True),
    "curdate": lambda d, a, s: now_text()[:10],
    "current_date": lambda d, a, s: now_text()[:10],
    "utc_date": lambda d, a, s: now_text(utc=True)[:10],
    "curtime": lambda d, a, s: now_text()[11:],
    "current_time": lambda d, a, s: now_text()[11:],
    "uuid": lambda d, a, s: str(uuid.uuid1()),
    "load_file": _load_file,
    "password": _password,
    "extractvalue": _xpath,
    "updatexml": _xpath,
    "get_lock": lambda d, a, s: 1,
    "release_lock": lambda d, a, s: 1,
    "is_free_lock": lambda d, a, s: 1,
    "is_used_lock": lambda d, a, s: None,
    "inet_aton": _inet_aton,
    "inet_ntoa": _inet_ntoa,
    "elt": _elt,
    "field": _field,
    "find_in_set": _find_in_set,
    "charset": lambda d, a, s: "utf8" if a and isinstance(a[0], str) else "binary",
    "collation": lambda d, a, s: "utf8_general_ci" if a and isinstance(a[0], str) else "binary",
    "coercibility": lambda d, a, s: 4,
    "database_size": lambda d, a, s: None,
}


# --- System tables --------------------------------------------------------------------


def _user_tables(dialect: MySQLDialect) -> list[tuple[str, str, Table]]:
    return [
        (database, name, table)
        for database, tables in sorted(dialect.catalog.databases.items())
        for name, table in sorted(tables.items())
    ]


def _schemata(dialect: MySQLDialect, session: SessionState) -> Rows:
    names = (
        "CATALOG_NAME",
        "SCHEMA_NAME",
        "DEFAULT_CHARACTER_SET_NAME",
        "DEFAULT_COLLATION_NAME",
        "SQL_PATH",
    )
    rows = [
        ["def", name, "utf8" if name.lower() in SYSTEM_DATABASES else "latin1", None, None]
        for name in dialect.databases()
    ]
    for row in rows:
        row[3] = "utf8_general_ci" if row[2] == "utf8" else "latin1_swedish_ci"
    return columns(*names, table="SCHEMATA", database="information_schema"), rows


def _tables(dialect: MySQLDialect, session: SessionState) -> Rows:
    names = (
        "TABLE_CATALOG",
        "TABLE_SCHEMA",
        "TABLE_NAME",
        "TABLE_TYPE",
        "ENGINE",
        "VERSION",
        "ROW_FORMAT",
        "TABLE_ROWS",
        "AVG_ROW_LENGTH",
        "DATA_LENGTH",
        "INDEX_LENGTH",
        "AUTO_INCREMENT",
        "CREATE_TIME",
        "TABLE_COLLATION",
        "TABLE_COMMENT",
    )
    created = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(dialect.server.started - 86_400))
    rows: list[list[Any]] = []
    for database in ("information_schema", "mysql", "performance_schema"):
        for name in dialect.table_names(database):
            rows.append(
                [
                    "def",
                    database,
                    name,
                    "SYSTEM VIEW" if database == "information_schema" else "BASE TABLE",
                    "MEMORY" if database == "information_schema" else "MyISAM",
                    10,
                    "Fixed" if database == "information_schema" else "Dynamic",
                    None,
                    0,
                    0,
                    0,
                    None,
                    created,
                    "utf8_general_ci" if database == "information_schema" else "utf8_bin",
                    "",
                ]
            )
    for database, name, table in _user_tables(dialect):
        generated = any(column.generated for column in table.columns)
        rows.append(
            [
                "def",
                database,
                name,
                "BASE TABLE",
                "InnoDB",
                10,
                "Dynamic",
                len(table.rows),
                table.size // len(table.rows) if table.rows else 0,
                16384 * (1 + table.size // 16384),
                0,
                table.next_id if generated else None,
                created,
                "latin1_swedish_ci",
                "",
            ]
        )
    integer = {"VERSION", "TABLE_ROWS", "AVG_ROW_LENGTH", "DATA_LENGTH", "INDEX_LENGTH"}
    result = [
        column(name, "int" if name in integer | {"AUTO_INCREMENT"} else "text", "TABLES")
        for name in names
    ]
    return result, rows


def _columns(dialect: MySQLDialect, session: SessionState) -> Rows:
    names = (
        "TABLE_CATALOG",
        "TABLE_SCHEMA",
        "TABLE_NAME",
        "COLUMN_NAME",
        "ORDINAL_POSITION",
        "COLUMN_DEFAULT",
        "IS_NULLABLE",
        "DATA_TYPE",
        "CHARACTER_MAXIMUM_LENGTH",
        "NUMERIC_PRECISION",
        "COLUMN_TYPE",
        "COLUMN_KEY",
        "EXTRA",
        "PRIVILEGES",
        "COLUMN_COMMENT",
    )
    rows: list[list[Any]] = []
    for database, name, table in _user_tables(dialect):
        for position, definition in enumerate(table.columns, start=1):
            base = definition.type_name.split("(", 1)[0].split()[0]
            size = None
            if "(" in definition.type_name and base in ("varchar", "char"):
                size = int(to_number(definition.type_name.split("(", 1)[1]))
            rows.append(
                [
                    "def",
                    database,
                    name,
                    definition.name,
                    position,
                    None if definition.default is None else to_text(definition.default),
                    "NO" if definition.not_null else "YES",
                    base,
                    size,
                    None,
                    definition.type_name,
                    "PRI" if definition.primary else "",
                    "auto_increment" if definition.generated else "",
                    "select,insert,update,references",
                    "",
                ]
            )
    result = [
        column(name, "int" if name == "ORDINAL_POSITION" else "text", "COLUMNS") for name in names
    ]
    return result, rows


def _user_privileges(dialect: MySQLDialect, session: SessionState) -> Rows:
    rows: list[list[Any]] = []
    for account in dialect.source.accounts.values():
        grantee = f"'{account.user}'@'{account.host}'"
        if account.superuser:
            privileges = [
                "SELECT",
                "INSERT",
                "UPDATE",
                "DELETE",
                "CREATE",
                "DROP",
                "RELOAD",
                "SHUTDOWN",
                "PROCESS",
                "FILE",
                "SUPER",
                "CREATE USER",
            ]
            rows.extend([grantee, "def", privilege, "YES"] for privilege in privileges)
        else:
            rows.append([grantee, "def", "USAGE", "NO"])
    names = ("GRANTEE", "TABLE_CATALOG", "PRIVILEGE_TYPE", "IS_GRANTABLE")
    return columns(*names, table="USER_PRIVILEGES"), rows


def processlist(dialect: MySQLDialect, session: SessionState) -> list[list[Any]]:
    info = session.settings.get("current_statement", "")
    return [
        [
            session.connection_id,
            session.user,
            f"{session.host}:{session.settings.get('client_port', 0)}",
            session.database,
            "Query",
            0,
            "starting",
            info,
        ]
    ]


def _processlist(dialect: MySQLDialect, session: SessionState) -> Rows:
    names = ("ID", "USER", "HOST", "DB", "COMMAND", "TIME", "STATE", "INFO")
    result = [
        column(name, "int" if name in ("ID", "TIME") else "text", "PROCESSLIST") for name in names
    ]
    return result, processlist(dialect, session)


ENGINES: list[tuple[str, str, str, str | None]] = [
    ("InnoDB", "DEFAULT", "Supports transactions, row-level locking, and foreign keys", "YES"),
    ("MRG_MYISAM", "YES", "Collection of identical MyISAM tables", "NO"),
    ("MEMORY", "YES", "Hash based, stored in memory, useful for temporary tables", "NO"),
    ("BLACKHOLE", "YES", "/dev/null storage engine (anything you write to it disappears)", "NO"),
    ("MyISAM", "YES", "MyISAM storage engine", "NO"),
    ("CSV", "YES", "CSV storage engine", "NO"),
    ("ARCHIVE", "YES", "Archive storage engine", "NO"),
    ("PERFORMANCE_SCHEMA", "YES", "Performance Schema", "NO"),
    ("FEDERATED", "NO", "Federated MySQL storage engine", None),
]


def _engines(dialect: MySQLDialect, session: SessionState) -> Rows:
    rows = [
        [name, support, comment, transactions, transactions, transactions]
        for name, support, comment, transactions in ENGINES
    ]
    names = ("ENGINE", "SUPPORT", "COMMENT", "TRANSACTIONS", "XA", "SAVEPOINTS")
    return columns(*names, table="ENGINES"), rows


PLUGINS = [
    ["binlog", "ACTIVE", "STORAGE ENGINE", None, "GPL"],
    ["mysql_native_password", "ACTIVE", "AUTHENTICATION", None, "GPL"],
    ["sha256_password", "ACTIVE", "AUTHENTICATION", None, "GPL"],
    ["CSV", "ACTIVE", "STORAGE ENGINE", None, "GPL"],
    ["MEMORY", "ACTIVE", "STORAGE ENGINE", None, "GPL"],
    ["InnoDB", "ACTIVE", "STORAGE ENGINE", None, "GPL"],
    ["MyISAM", "ACTIVE", "STORAGE ENGINE", None, "GPL"],
    ["MRG_MYISAM", "ACTIVE", "STORAGE ENGINE", None, "GPL"],
    ["PERFORMANCE_SCHEMA", "ACTIVE", "STORAGE ENGINE", None, "GPL"],
    ["ARCHIVE", "ACTIVE", "STORAGE ENGINE", None, "GPL"],
    ["BLACKHOLE", "ACTIVE", "STORAGE ENGINE", None, "GPL"],
    ["FEDERATED", "DISABLED", "STORAGE ENGINE", None, "GPL"],
    ["partition", "ACTIVE", "STORAGE ENGINE", None, "GPL"],
    ["ngram", "ACTIVE", "FTPARSER", None, "GPL"],
]


def _plugins(dialect: MySQLDialect, session: SessionState) -> Rows:
    names = ("PLUGIN_NAME", "PLUGIN_STATUS", "PLUGIN_TYPE", "PLUGIN_LIBRARY", "PLUGIN_LICENSE")
    return columns(*names, table="PLUGINS"), [list(row) for row in PLUGINS]


CHARACTER_SETS = [
    ["latin1", "latin1_swedish_ci", "cp1252 West European", 1],
    ["utf8", "utf8_general_ci", "UTF-8 Unicode", 3],
    ["utf8mb4", "utf8mb4_general_ci", "UTF-8 Unicode", 4],
    ["binary", "binary", "Binary pseudo charset", 1],
    ["ascii", "ascii_general_ci", "US ASCII", 1],
]


def _character_sets(dialect: MySQLDialect, session: SessionState) -> Rows:
    names = ("CHARACTER_SET_NAME", "DEFAULT_COLLATE_NAME", "DESCRIPTION", "MAXLEN")
    result = columns(*names, table="CHARACTER_SETS")
    result[3] = column("MAXLEN", "int", "CHARACTER_SETS")
    return result, [list(row) for row in CHARACTER_SETS]


COLLATIONS = [
    ["latin1_swedish_ci", "latin1", 8, "Yes", "Yes", 1],
    ["latin1_bin", "latin1", 47, "", "Yes", 1],
    ["utf8_general_ci", "utf8", 33, "Yes", "Yes", 1],
    ["utf8_bin", "utf8", 83, "", "Yes", 1],
    ["utf8mb4_general_ci", "utf8mb4", 45, "Yes", "Yes", 1],
    ["utf8mb4_bin", "utf8mb4", 46, "", "Yes", 1],
    ["binary", "binary", 63, "Yes", "Yes", 1],
]


def _collations(dialect: MySQLDialect, session: SessionState) -> Rows:
    names = ("COLLATION_NAME", "CHARACTER_SET_NAME", "ID", "IS_DEFAULT", "IS_COMPILED", "SORTLEN")
    result = columns(*names, table="COLLATIONS")
    result[2] = column("ID", "int", "COLLATIONS")
    result[5] = column("SORTLEN", "int", "COLLATIONS")
    return result, [list(row) for row in COLLATIONS]


def _empty(*names: str, table: str) -> TableBuilder:
    def build(dialect: MySQLDialect, session: SessionState) -> Rows:
        return columns(*names, table=table), []

    return build


_INFORMATION_SCHEMA: dict[str, TableBuilder] = {
    "schemata": _schemata,
    "tables": _tables,
    "columns": _columns,
    "user_privileges": _user_privileges,
    "processlist": _processlist,
    "engines": _engines,
    "plugins": _plugins,
    "character_sets": _character_sets,
    "collations": _collations,
    "views": _empty(
        "TABLE_CATALOG", "TABLE_SCHEMA", "TABLE_NAME", "VIEW_DEFINITION", table="VIEWS"
    ),
    "routines": _empty(
        "SPECIFIC_NAME",
        "ROUTINE_CATALOG",
        "ROUTINE_SCHEMA",
        "ROUTINE_NAME",
        "ROUTINE_TYPE",
        table="ROUTINES",
    ),
    "triggers": _empty(
        "TRIGGER_CATALOG", "TRIGGER_SCHEMA", "TRIGGER_NAME", "EVENT_MANIPULATION", table="TRIGGERS"
    ),
    "schema_privileges": _empty(
        "GRANTEE",
        "TABLE_CATALOG",
        "TABLE_SCHEMA",
        "PRIVILEGE_TYPE",
        "IS_GRANTABLE",
        table="SCHEMA_PRIVILEGES",
    ),
    "table_privileges": _empty(
        "GRANTEE",
        "TABLE_CATALOG",
        "TABLE_SCHEMA",
        "TABLE_NAME",
        "PRIVILEGE_TYPE",
        "IS_GRANTABLE",
        table="TABLE_PRIVILEGES",
    ),
}


def _mysql_user(dialect: MySQLDialect, session: SessionState) -> Rows:
    names = [
        "Host",
        "User",
        *(f"{privilege}_priv" for privilege in ALL_PRIVILEGES),
        "plugin",
        "authentication_string",
        "password_expired",
        "password_last_changed",
        "account_locked",
    ]
    changed = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(dialect.server.started - 86_400))
    rows = [
        [
            account.host,
            account.user,
            *("Y" if account.superuser else "N" for _ in ALL_PRIVILEGES),
            account.plugin,
            account.authentication_string,
            "N",
            changed,
            "Y" if account.locked else "N",
        ]
        for account in dialect.source.accounts.values()
    ]
    return columns(*names, table="user", database="mysql"), rows


_MYSQL_TABLES: dict[str, TableBuilder] = {
    "user": _mysql_user,
    "db": _empty("Host", "Db", "User", "Select_priv", "Insert_priv", table="db"),
    "func": _empty("name", "ret", "dl", "type", table="func"),
    "plugin": _empty("name", "dl", table="plugin"),
    "proxies_priv": _empty("Host", "User", "Proxied_host", "Proxied_user", table="proxies_priv"),
    "tables_priv": _empty("Host", "Db", "User", "Table_name", "Table_priv", table="tables_priv"),
}
