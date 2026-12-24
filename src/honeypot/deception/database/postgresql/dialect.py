"""What makes the SQL engine answer like PostgreSQL 13: errors, settings, functions and
the system catalogs.

Files exist only in the source's own copy of the server: a few the imitated server
would have, and those the client writes with ``COPY ... TO`` or ``lo_export``.
"""

import base64
import binascii
import hashlib
import hmac
import os
import posixpath
import re
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from honeypot.deception.database.postgresql.messages import (
    OID_BOOL,
    OID_BPCHAR,
    OID_BYTEA,
    OID_DATE,
    OID_FLOAT4,
    OID_FLOAT8,
    OID_INT2,
    OID_INT4,
    OID_INT8,
    OID_JSON,
    OID_JSONB,
    OID_NAME,
    OID_NUMERIC,
    OID_OID,
    OID_TEXT,
    OID_TIMESTAMP,
    OID_TIMESTAMPTZ,
    OID_UNKNOWN,
    OID_UUID,
    OID_VARCHAR,
    TYPE_NAMES,
    type_oid,
)
from honeypot.deception.database.postgresql.settings import PostgreSQLSettings
from honeypot.deception.database.scram import ScramServer, plain_secret
from honeypot.deception.database.sql.engine import (
    Catalog,
    Dialect,
    NamedOid,
    ResultColumn,
    SessionState,
    SQLError,
    Table,
    TableColumn,
    array_items,
    to_number,
    to_text,
)
from honeypot.deception.database.sql.parser import (
    Case,
    Cast,
    Column,
    Expression,
    Function,
    Literal,
    Subquery,
)

Rows = tuple[list[ResultColumn], list[list[Any]]]
TableBuilder = Callable[["PostgreSQLDialect", SessionState], Rows]
TableFunction = Callable[["PostgreSQLDialect", list[Any], SessionState], Rows]

DATA_DIRECTORY = "/var/lib/postgresql/data"
SCHEMA_SEPARATOR = "\x00"
SYSTEM_SCHEMAS = frozenset({"pg_catalog", "information_schema", "pg_toast"})
NAMESPACE_OIDS = {"pg_catalog": 11, "pg_toast": 99, "public": 2200, "information_schema": 13151}
BUILTIN_ROLES = (
    "pg_monitor",
    "pg_read_all_settings",
    "pg_read_all_stats",
    "pg_stat_scan_tables",
    "pg_read_server_files",
    "pg_write_server_files",
    "pg_execute_server_program",
    "pg_signal_backend",
)
LANGUAGES = ("internal", "c", "sql", "plpgsql")
UNTRUSTED_COMMANDS = frozenset(
    {"curl", "wget", "python", "python3", "perl", "nc", "ncat", "busybox", "php", "socat"}
)


@dataclass
class Role:
    name: str
    superuser: bool = False
    login: bool = True
    password_hash: str | None = None
    password: str | None = None
    """The password a client gave the role in clear text, if it did."""
    created: bool = False
    oid: int = 10
    member_of: set[str] = field(default_factory=set)
    create_role: bool = False
    create_database: bool = False


@dataclass
class ServerState:
    settings: PostgreSQLSettings
    started: float
    tls: bool
    postgres_hash: str
    scram: ScramServer = field(
        default_factory=lambda: ScramServer(
            iterations={"SCRAM-SHA-256": 4096},
            salt_bytes={"SCRAM-SHA-256": 16},
            secret=plain_secret,
        )
    )
    next_pid: int = 70
    transactions: int = 0

    @property
    def major(self) -> str:
        return self.settings.server_version.split(".", 1)[0]

    @property
    def version_number(self) -> str:
        number = self.settings.server_version.split(" ", 1)[0]
        major, _, minor = number.partition(".")
        return f"{int(major)}{int(minor or 0):04d}"


@dataclass
class SourceState:
    """What one source address has changed: its tables, roles, settings and files."""

    catalog: Catalog
    roles: dict[str, Role]
    auto_conf: dict[str, str] = field(default_factory=dict)
    """Settings changed with ``ALTER SYSTEM``, as ``postgresql.auto.conf`` holds them."""
    files: dict[str, str] = field(default_factory=dict)
    large_objects: dict[int, str] = field(default_factory=dict)
    functions: set[str] = field(default_factory=set)
    dropped_schemas: set[str] = field(default_factory=set)
    """Databases whose ``public`` schema was dropped."""
    next_oid: int = 16_500

    def dropped_public(self, database: str) -> bool:
        return database in self.dropped_schemas


@dataclass(frozen=True)
class Setting:
    default: str
    context: str
    """``internal``, ``postmaster``, ``sighup``, ``superuser`` or ``user``."""
    category: str
    description: str
    unit: str | None = None


def build_settings(server: ServerState) -> dict[str, Setting]:
    settings = server.settings
    version = settings.server_version.split(" ", 1)[0]
    method = settings.auth_method if settings.auth_method != "password" else "md5"
    rows = [
        (
            "application_name",
            "",
            "user",
            "Reporting and Logging / What to Log",
            "Sets the application name.",
        ),
        (
            "archive_command",
            "(disabled)",
            "sighup",
            "Write-Ahead Log / Archiving",
            "Sets the shell command that will be called to archive a WAL file.",
        ),
        (
            "archive_mode",
            "off",
            "postmaster",
            "Write-Ahead Log / Archiving",
            "Allows archiving of WAL files using archive_command.",
        ),
        (
            "client_encoding",
            "UTF8",
            "user",
            "Client Connection Defaults / Locale and Formatting",
            "Sets the client's character set encoding.",
        ),
        (
            "config_file",
            f"{DATA_DIRECTORY}/postgresql.conf",
            "postmaster",
            "File Locations",
            "Sets the server's main configuration file.",
        ),
        (
            "data_directory",
            DATA_DIRECTORY,
            "postmaster",
            "File Locations",
            "Sets the server's data directory.",
        ),
        (
            "datestyle",
            "ISO, MDY",
            "user",
            "Client Connection Defaults / Locale and Formatting",
            "Sets the display format for date and time values.",
        ),
        (
            "dynamic_library_path",
            "$libdir",
            "superuser",
            "Client Connection Defaults / Other Defaults",
            "Sets the path for dynamically loadable modules.",
        ),
        (
            "hba_file",
            f"{DATA_DIRECTORY}/pg_hba.conf",
            "postmaster",
            "File Locations",
            'Sets the server\'s "hba" configuration file.',
        ),
        (
            "ident_file",
            f"{DATA_DIRECTORY}/pg_ident.conf",
            "postmaster",
            "File Locations",
            'Sets the server\'s "ident" configuration file.',
        ),
        ("integer_datetimes", "on", "internal", "Preset Options", "Datetimes are integer based."),
        (
            "intervalstyle",
            "postgres",
            "user",
            "Client Connection Defaults / Locale and Formatting",
            "Sets the display format for interval values.",
        ),
        (
            "is_superuser",
            "on",
            "internal",
            "Preset Options",
            "Shows whether the current user is a superuser.",
        ),
        (
            "lc_messages",
            "en_US.utf8",
            "superuser",
            "Client Connection Defaults / Locale and Formatting",
            "Sets the language in which messages are displayed.",
        ),
        (
            "listen_addresses",
            "*",
            "postmaster",
            "Connections and Authentication / Connection Settings",
            "Sets the host name or IP address(es) to listen to.",
        ),
        (
            "local_preload_libraries",
            "",
            "user",
            "Client Connection Defaults / Shared Library Preloading",
            "Lists unprivileged shared libraries to preload into each backend.",
        ),
        (
            "log_destination",
            "stderr",
            "sighup",
            "Reporting and Logging / Where to Log",
            "Sets the destination for server log output.",
        ),
        (
            "log_statement",
            "none",
            "superuser",
            "Reporting and Logging / What to Log",
            "Sets the type of statements logged.",
        ),
        (
            "logging_collector",
            "off",
            "postmaster",
            "Reporting and Logging / Where to Log",
            "Start a subprocess to capture stderr output and/or csvlogs into log files.",
        ),
        (
            "max_connections",
            "100",
            "postmaster",
            "Connections and Authentication / Connection Settings",
            "Sets the maximum number of concurrent connections.",
        ),
        (
            "max_wal_senders",
            "10",
            "postmaster",
            "Replication / Sending Servers",
            "Sets the maximum number of simultaneously running WAL sender processes.",
        ),
        (
            "password_encryption",
            method,
            "user",
            "Connections and Authentication / Authentication",
            "Chooses the algorithm for encrypting passwords.",
        ),
        (
            "port",
            "5432",
            "postmaster",
            "Connections and Authentication / Connection Settings",
            "Sets the TCP port the server listens on.",
        ),
        (
            "restore_command",
            "",
            "postmaster",
            "Write-Ahead Log / Archive Recovery",
            "Sets the shell command that will be called to retrieve an archived WAL file.",
        ),
        (
            "search_path",
            '"$user", public',
            "user",
            "Client Connection Defaults / Statement Behavior",
            "Sets the schema search order for names that are not schema-qualified.",
        ),
        (
            "server_encoding",
            "UTF8",
            "internal",
            "Client Connection Defaults / Locale and Formatting",
            "Sets the server (database) character set encoding.",
        ),
        ("server_version", version, "internal", "Preset Options", "Shows the server version."),
        (
            "server_version_num",
            server.version_number,
            "internal",
            "Preset Options",
            "Shows the server version as an integer.",
        ),
        (
            "session_preload_libraries",
            "",
            "superuser",
            "Client Connection Defaults / Shared Library Preloading",
            "Lists shared libraries to preload into each backend.",
        ),
        (
            "shared_buffers",
            "16384",
            "postmaster",
            "Resource Usage / Memory",
            "Sets the number of shared memory buffers used by the server.",
            "8kB",
        ),
        (
            "shared_preload_libraries",
            "",
            "postmaster",
            "Client Connection Defaults / Shared Library Preloading",
            "Lists shared libraries to preload into server.",
        ),
        (
            "ssl",
            "on" if server.tls else "off",
            "sighup",
            "Connections and Authentication / SSL",
            "Enables SSL connections.",
        ),
        (
            "ssl_passphrase_command",
            "",
            "sighup",
            "Connections and Authentication / SSL",
            "Command to obtain passphrases for SSL.",
        ),
        (
            "standard_conforming_strings",
            "on",
            "user",
            "Version and Platform Compatibility / Previous PostgreSQL Versions",
            "Causes '...' strings to treat backslashes literally.",
        ),
        (
            "statement_timeout",
            "0",
            "user",
            "Client Connection Defaults / Statement Behavior",
            "Sets the maximum allowed duration of any statement.",
            "ms",
        ),
        (
            "timezone",
            "Etc/UTC",
            "user",
            "Client Connection Defaults / Locale and Formatting",
            "Sets the time zone for displaying and interpreting time stamps.",
        ),
        (
            "transaction_isolation",
            "read committed",
            "user",
            "Client Connection Defaults / Statement Behavior",
            "Sets the current transaction's isolation level.",
        ),
        (
            "unix_socket_directories",
            "/var/run/postgresql",
            "postmaster",
            "Connections and Authentication / Connection Settings",
            "Sets the directories where Unix-domain sockets will be created.",
        ),
        (
            "wal_level",
            "replica",
            "postmaster",
            "Write-Ahead Log / Settings",
            "Sets the level of information written to the WAL.",
        ),
        (
            "work_mem",
            "4096",
            "user",
            "Resource Usage / Memory",
            "Sets the maximum memory to be used for query workspaces.",
            "kB",
        ),
    ]
    return {
        name: Setting(default, context, category, description, *unit)
        for name, default, context, category, description, *unit in rows
    }


# Names that SHOW and SET accept in other spellings.
SETTING_ALIASES = {"datestyle": "datestyle", "timezone": "timezone", "time zone": "timezone"}
DISPLAY_NAMES = {"datestyle": "DateStyle", "intervalstyle": "IntervalStyle", "timezone": "TimeZone"}


def now_text() -> str:
    """The current time as PostgreSQL prints a ``timestamp with time zone``."""
    moment = time.time()
    stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(moment))
    return f"{stamp}.{int(moment % 1 * 1_000_000):06d}+00"


def md5_hash(password: str, username: str) -> str:
    digest = hashlib.md5((password + username).encode(), usedforsecurity=False).hexdigest()
    return "md5" + digest


def scram_hash(password: str) -> str:
    """A ``SCRAM-SHA-256`` verifier, as ``pg_authid`` stores it."""
    salt = os.urandom(16)
    salted = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 4096)
    client = hmac.digest(salted, b"Client Key", "sha256")
    server = hmac.digest(salted, b"Server Key", "sha256")
    stored = hashlib.sha256(client).digest()
    return (
        f"SCRAM-SHA-256$4096:{base64.b64encode(salt).decode()}$"
        f"{base64.b64encode(stored).decode()}:{base64.b64encode(server).decode()}"
    )


def fake_files(
    settings: PostgreSQLSettings, source: SourceState, server: ServerState
) -> dict[str, str]:
    """Files a superuser can read on the imitated server, by absolute path."""
    major = server.major
    auto_conf = (
        "# Do not edit this file manually!\n# It will be overwritten by the ALTER SYSTEM command.\n"
    )
    auto_conf += "".join(f"{name} = '{value}'\n" for name, value in source.auto_conf.items())
    method = settings.auth_method
    files = {
        "/etc/passwd": ACCOUNTS_FILE,
        "/etc/hostname": settings.hostname + "\n",
        "/etc/os-release": OS_RELEASE,
        f"{DATA_DIRECTORY}/PG_VERSION": f"{major}\n",
        f"{DATA_DIRECTORY}/postgresql.auto.conf": auto_conf,
        f"{DATA_DIRECTORY}/postgresql.conf": POSTGRESQL_CONF,
        f"{DATA_DIRECTORY}/pg_ident.conf": "# PostgreSQL User Name Maps\n",
        f"{DATA_DIRECTORY}/pg_hba.conf": (
            "# TYPE  DATABASE        USER            ADDRESS                 METHOD\n"
            "local   all             all                                     trust\n"
            "host    all             all             127.0.0.1/32            trust\n"
            "host    all             all             ::1/128                 trust\n"
            "local   replication     all                                     trust\n"
            "host    replication     all             127.0.0.1/32            trust\n"
            f"host all all all {method}\n"
        ),
    }
    files.update(source.files)
    return files


DATA_DIRECTORY_ENTRIES = (
    "base",
    "global",
    "pg_commit_ts",
    "pg_dynshmem",
    "pg_hba.conf",
    "pg_ident.conf",
    "pg_logical",
    "pg_multixact",
    "pg_notify",
    "pg_replslot",
    "pg_serial",
    "pg_snapshots",
    "pg_stat",
    "pg_stat_tmp",
    "pg_subtrans",
    "pg_tblspc",
    "pg_twophase",
    "PG_VERSION",
    "pg_wal",
    "pg_xact",
    "postgresql.auto.conf",
    "postgresql.conf",
    "postmaster.opts",
    "postmaster.pid",
)
ROOT_ENTRIES = (
    "bin",
    "boot",
    "dev",
    "docker-entrypoint-initdb.d",
    "etc",
    "home",
    "lib",
    "lib64",
    "media",
    "mnt",
    "opt",
    "proc",
    "root",
    "run",
    "sbin",
    "srv",
    "sys",
    "tmp",
    "usr",
    "var",
)
ACCOUNTS_FILE = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "bin:x:2:2:bin:/bin:/usr/sbin/nologin\n"
    "sys:x:3:3:sys:/dev:/usr/sbin/nologin\n"
    "sync:x:4:65534:sync:/bin:/bin/sync\n"
    "games:x:5:60:games:/usr/games:/usr/sbin/nologin\n"
    "man:x:6:12:man:/var/cache/man:/usr/sbin/nologin\n"
    "lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin\n"
    "mail:x:8:8:mail:/var/mail:/usr/sbin/nologin\n"
    "news:x:9:9:news:/var/spool/news:/usr/sbin/nologin\n"
    "uucp:x:10:10:uucp:/var/spool/uucp:/usr/sbin/nologin\n"
    "proxy:x:13:13:proxy:/bin:/usr/sbin/nologin\n"
    "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
    "backup:x:34:34:backup:/var/backups:/usr/sbin/nologin\n"
    "list:x:38:38:Mailing List Manager:/var/list:/usr/sbin/nologin\n"
    "irc:x:39:39:ircd:/run/ircd:/usr/sbin/nologin\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
    "_apt:x:100:65534::/nonexistent:/usr/sbin/nologin\n"
    "postgres:x:999:999::/var/lib/postgresql:/bin/bash\n"
)
OS_RELEASE = (
    'PRETTY_NAME="Debian GNU/Linux 11 (bullseye)"\n'
    'NAME="Debian GNU/Linux"\n'
    'VERSION_ID="11"\n'
    'VERSION="11 (bullseye)"\n'
    "VERSION_CODENAME=bullseye\n"
    "ID=debian\n"
    'HOME_URL="https://www.debian.org/"\n'
)
POSTGRESQL_CONF = (
    "listen_addresses = '*'\n"
    "max_connections = 100\n"
    "shared_buffers = 128MB\n"
    "dynamic_shared_memory_type = posix\n"
    "max_wal_size = 1GB\n"
    "min_wal_size = 80MB\n"
    "log_timezone = 'Etc/UTC'\n"
    "datestyle = 'iso, mdy'\n"
    "timezone = 'Etc/UTC'\n"
    "lc_messages = 'en_US.utf8'\n"
    "lc_monetary = 'en_US.utf8'\n"
    "lc_numeric = 'en_US.utf8'\n"
    "lc_time = 'en_US.utf8'\n"
    "default_text_search_config = 'pg_catalog.english'\n"
)


def column(name: str, kind: str = "text", type_name: str = "") -> ResultColumn:
    return ResultColumn(name, kind, "", "", type_name)


def columns(*names: str) -> list[ResultColumn]:
    return [column(name) for name in names]


class PostgreSQLDialect(Dialect):
    mysql = False
    case_insensitive_strings = False

    def __init__(self, server: ServerState, source: SourceState) -> None:
        super().__init__(source.catalog)
        self.server = server
        self.source = source
        self.settings_registry = build_settings(server)
        self.written: list[tuple[str, bytes]] = []
        """Files the current statement wrote or was refused to write."""

    # Errors

    def syntax_error(self, near: str) -> SQLError:
        if not near:
            return SQLError(0, "42601", "syntax error at end of input")
        return SQLError(0, "42601", f'syntax error at or near "{near}"')

    def no_database(self) -> SQLError:
        return SQLError(0, "3D000", "no database is connected")

    def unknown_database(self, name: str) -> SQLError:
        if SCHEMA_SEPARATOR in name:
            schema = name.split(SCHEMA_SEPARATOR, 1)[1]
            return SQLError(0, "3F000", f'schema "{schema}" does not exist')
        return SQLError(0, "3D000", f'database "{name}" does not exist')

    def unknown_table(self, database: str, name: str) -> SQLError:
        if SCHEMA_SEPARATOR in database:
            schema = database.split(SCHEMA_SEPARATOR, 1)[1]
            return SQLError(0, "42P01", f'relation "{schema}.{name}" does not exist')
        return SQLError(0, "42P01", f'relation "{name}" does not exist')

    def unknown_column(self, name: str, where: str) -> SQLError:
        if "." in name:
            return SQLError(0, "42703", f"column {name} does not exist")
        return SQLError(0, "42703", f'column "{name}" does not exist')

    def unknown_function(self, name: str, arguments: list[Any], session: SessionState) -> SQLError:
        types = ", ".join(_argument_type(value) for value in arguments)
        return SQLError(
            0,
            "42883",
            f"function {name}({types}) does not exist",
            hint=(
                "No function matches the given name and argument types. "
                "You might need to add explicit type casts."
            ),
        )

    def table_exists(self, name: str) -> SQLError:
        return SQLError(0, "42P07", f'relation "{name}" already exists')

    def database_exists(self, name: str) -> SQLError:
        return SQLError(0, "42P04", f'database "{name}" already exists')

    def column_count(self) -> SQLError:
        return SQLError(0, "42601", "INSERT has more expressions than target columns")

    def union_mismatch(self) -> SQLError:
        return SQLError(0, "42601", "each UNION query must have the same number of columns")

    def not_null(self, table: str, column: str, *, omitted: bool) -> SQLError:
        return SQLError(
            0,
            "23502",
            f'null value in column "{column}" of relation "{table}" violates not-null constraint',
        )

    def duplicate_key(self, table: str, column: str, value: Any) -> SQLError:
        return SQLError(
            0,
            "23505",
            f'duplicate key value violates unique constraint "{table}_pkey"',
            f"Key ({column})=({to_text(value)}) already exists.",
        )

    def disk_full(self, table: str) -> SQLError:
        return SQLError(
            0,
            "53100",
            'could not extend file "base/16384/16397": No space left on device',
            hint="Check free disk space.",
        )

    def division_by_zero(self) -> Any:
        raise SQLError(0, "22012", "division by zero")

    def read_only(self, database: str, session: SessionState) -> SQLError:
        return SQLError(0, "42501", f'permission denied: "{database}" is a system catalog')

    def system_variable(self, name: str, session: SessionState) -> Any:
        raise self.syntax_error("@")

    # Privileges

    def current_role(self, session: SessionState) -> Role:
        name = str(session.settings.get("role") or session.user)
        role = self.source.roles.get(name)
        return role if role is not None else Role(name, superuser=True)

    def superuser(self, session: SessionState) -> bool:
        return self.current_role(session).superuser

    def has_role(self, session: SessionState, name: str) -> bool:
        """Whether the current role is a superuser or a member of the built-in role ``name``."""
        role = self.current_role(session)
        return role.superuser or name in role.member_of

    def require_function(self, name: str, session: SessionState, role: str) -> None:
        if not self.has_role(session, role):
            raise SQLError(0, "42501", f"permission denied for function {name}")

    # Names

    def resolve_schema(self, schema: str | None, session: SessionState) -> str:
        database = session.database or "postgres"
        if schema is None or schema == "public":
            return database
        if schema in SYSTEM_SCHEMAS:
            return schema
        return f"{database}{SCHEMA_SEPARATOR}{schema}"

    def is_system_schema(self, name: str) -> bool:
        return name in SYSTEM_SCHEMAS

    def schemas(self, session: SessionState) -> list[str]:
        prefix = (session.database or "") + SCHEMA_SEPARATOR
        return sorted(
            name[len(prefix) :] for name in self.catalog.databases if name.startswith(prefix)
        )

    def databases(self) -> list[str]:
        return sorted(name for name in self.catalog.databases if SCHEMA_SEPARATOR not in name)

    # Settings

    def setting_name(self, name: str) -> str:
        lowered = name.lower()
        return SETTING_ALIASES.get(lowered, lowered)

    def setting(self, name: str, session: SessionState, *, missing_ok: bool = False) -> str | None:
        lowered = self.setting_name(name)
        if lowered in session.settings:
            return str(session.settings[lowered])
        known = self.settings_registry.get(lowered)
        if known is None:
            if missing_ok:
                return None
            raise unrecognized_parameter(name)
        if lowered == "is_superuser":
            role = self.source.roles.get(session.user)
            return "on" if role is None or role.superuser else "off"
        if lowered in self.source.auto_conf and known.context in ("user", "superuser"):
            return self.source.auto_conf[lowered]
        return known.default

    # Functions

    def call(self, name: str, arguments: list[Any], session: SessionState) -> Any:
        handler = _FUNCTIONS.get(name)
        if handler is not None:
            return handler(self, arguments, session)
        if name in self.source.functions:
            return None
        return NotImplemented

    def set_returning(self, name: str) -> bool:
        return name.rsplit(".", 1)[-1] in _TABLE_FUNCTIONS

    def table_function(
        self, function: Function, arguments: list[Any], session: SessionState
    ) -> Rows:
        name = function.name.rsplit(".", 1)[-1]
        handler = _TABLE_FUNCTIONS.get(name)
        if handler is None:
            raise self.unknown_function(function.name, arguments, session)
        return handler(self, arguments, session)

    def cast(self, value: Any, type_name: str, session: SessionState) -> Any:
        if type_name == "regclass":
            return _cast_name(self, value, session)
        if type_name == "regtype":
            if isinstance(value, int) or to_text(value).isdigit():
                oid = int(to_number(value))
                return NamedOid(oid, TYPE_NAMES.get(oid, str(oid)))
            return NamedOid(type_oid(column("", "text", to_text(value).lower())), to_text(value))
        if type_name == "regnamespace":
            oid = int(to_number(value))
            names = {oid: name for name, oid in NAMESPACE_OIDS.items()}
            names.update(
                {17_000 + position: name for position, name in enumerate(self.schemas(session))}
            )
            return NamedOid(oid, names.get(oid, str(oid)))
        if type_name == "regrole":
            if isinstance(value, int) or to_text(value).isdigit():
                oid = int(to_number(value))
                role = next((r for r in self.source.roles.values() if r.oid == oid), None)
                return NamedOid(oid, role.name if role is not None else str(oid))
            role = self.source.roles.get(to_text(value))
            if role is None:
                raise SQLError(0, "42704", f'role "{to_text(value)}" does not exist')
            return NamedOid(role.oid, role.name)
        if type_name in ("oid", "regproc", "regprocedure", "xid"):
            return int(to_number(value)) if type_name != "regproc" else to_text(value)
        return NotImplemented

    def label(self, expression: Expression) -> str | None:
        return _figure_label(expression)[0]

    def files(self) -> dict[str, str]:
        return fake_files(self.server.settings, self.source, self.server)

    def path(self, name: str) -> str:
        if name.startswith("/"):
            return name
        return f"{DATA_DIRECTORY}/{name.removeprefix('./')}".rstrip("/")

    def list_directory(self, name: str) -> list[str] | None:
        """The entries of a directory on the imitated server; ``None`` if it has none."""
        path = posixpath.normpath(self.path(name))
        if path == DATA_DIRECTORY:
            return list(DATA_DIRECTORY_ENTRIES)
        if path == "/":
            return list(ROOT_ENTRIES)
        prefix = path.rstrip("/") + "/"
        entries = {
            file[len(prefix) :].split("/", 1)[0] for file in self.files() if file.startswith(prefix)
        }
        return sorted(entries) or None

    def read_file(self, name: str) -> str:
        path = self.path(name)
        content = self.files().get(path)
        if content is None:
            raise SQLError(
                0, "58P01", f'could not open file "{name}" for reading: No such file or directory'
            )
        return content

    def write_file(self, name: str, content: str) -> None:
        path = self.path(name)
        self.written.append((path, content.encode("utf-8", "surrogateescape")))
        if not path.startswith(("/tmp/", "/var/lib/postgresql/", "/dev/shm/")):  # noqa: S108
            raise SQLError(
                0, "42501", f'could not open file "{name}" for writing: Permission denied'
            )
        if not self.catalog.quota.charge(len(content)):
            raise SQLError(0, "53100", f'could not write to file "{name}": No space left on device')
        self.source.files[path] = content

    def new_oid(self) -> int:
        self.source.next_oid += 1
        return self.source.next_oid

    # System catalogs

    def system_table(self, schema: str | None, name: str, session: SessionState) -> Rows | None:
        if schema == "information_schema":
            builder = _INFORMATION_SCHEMA.get(name)
            if builder is None:
                raise SQLError(0, "42P01", f'relation "information_schema.{name}" does not exist')
            return builder(self, session)
        if schema in (None, "pg_catalog"):
            builder = _PG_CATALOG.get(name)
            if builder is not None:
                result, rows = builder(self, session)
                oid = catalog_oid(name)
                hidden = ResultColumn("tableoid", "int", type_name="oid", hidden=True)
                return [*result, hidden], [[*row, oid] for row in rows]
            if schema == "pg_catalog":
                raise SQLError(0, "42P01", f'relation "pg_catalog.{name}" does not exist')
        return None


def unrecognized_parameter(name: str) -> SQLError:
    return SQLError(0, "42704", f'unrecognized configuration parameter "{name}"')


def _argument_type(value: Any) -> str:
    if isinstance(value, bool):
        return TYPE_NAMES[OID_BOOL]
    if isinstance(value, int):
        return TYPE_NAMES[OID_INT4]
    if isinstance(value, float):
        return TYPE_NAMES[OID_NUMERIC]
    return TYPE_NAMES[OID_UNKNOWN]


def _text(arguments: list[Any], position: int = 0) -> str:
    if position >= len(arguments) or arguments[position] is None:
        return ""
    return to_text(arguments[position])


def _version(dialect: PostgreSQLDialect, arguments: list[Any], session: SessionState) -> str:
    settings = dialect.server.settings
    return (
        f"PostgreSQL {settings.server_version} on x86_64-pc-linux-gnu, "
        f"compiled by {settings.compiler}, 64-bit"
    )


def _current_setting(
    dialect: PostgreSQLDialect, arguments: list[Any], session: SessionState
) -> Any:
    missing_ok = len(arguments) > 1 and bool(arguments[1])
    return dialect.setting(_text(arguments), session, missing_ok=missing_ok)


def _set_config(dialect: PostgreSQLDialect, arguments: list[Any], session: SessionState) -> Any:
    name = dialect.setting_name(_text(arguments))
    value = _text(arguments, 1)
    known = dialect.settings_registry.get(name)
    if known is None and "." not in name:
        raise unrecognized_parameter(name)
    if known is not None and known.context in ("internal", "postmaster", "sighup"):
        raise SQLError(0, "55P02", f'parameter "{name}" cannot be changed now')
    session.settings[name] = value
    return value


def _read_file(dialect: PostgreSQLDialect, arguments: list[Any], session: SessionState) -> Any:
    dialect.require_function("pg_read_file", session, "pg_read_server_files")
    content = dialect.read_file(_text(arguments))
    if len(arguments) >= 3:
        offset = max(int(to_number(arguments[1])), 0)
        length = max(int(to_number(arguments[2])), 0)
        return content[offset : offset + length]
    return content


def _read_binary_file(
    dialect: PostgreSQLDialect, arguments: list[Any], session: SessionState
) -> Any:
    dialect.require_function("pg_read_binary_file", session, "pg_read_server_files")
    return "\\x" + str(_read_file(dialect, arguments, session)).encode().hex()


def _stat_file(dialect: PostgreSQLDialect, arguments: list[Any], session: SessionState) -> Any:
    dialect.require_function("pg_stat_file", session, "pg_read_server_files")
    content = dialect.read_file(_text(arguments))
    stamp = now_text()
    return f"({len(content.encode())},{stamp},{stamp},{stamp},,f)"


def _bytes(value: Any) -> bytes:
    text = to_text(value)
    if text.startswith("\\x"):
        try:
            return bytes.fromhex(text[2:])
        except ValueError:
            return text.encode()
    return text.encode("utf-8", "surrogateescape")


def _lo_import(dialect: PostgreSQLDialect, arguments: list[Any], session: SessionState) -> Any:
    dialect.require_function("lo_import", session, "pg_read_server_files")
    name = _text(arguments)
    content = dialect.files().get(dialect.path(name))
    if content is None:
        raise SQLError(
            0, "58P01", f'could not open server file "{name}": No such file or directory'
        )
    oid = int(to_number(arguments[1])) if len(arguments) > 1 else dialect.new_oid()
    dialect.source.large_objects[oid] = "\\x" + content.encode().hex()
    return oid


def _lo_export(dialect: PostgreSQLDialect, arguments: list[Any], session: SessionState) -> Any:
    dialect.require_function("lo_export", session, "pg_write_server_files")
    oid = int(to_number(arguments[0])) if arguments else 0
    data = dialect.source.large_objects.get(oid)
    if data is None:
        raise SQLError(0, "42704", f"large object {oid} does not exist")
    name = _text(arguments, 1)
    if not dialect.path(name).startswith(("/tmp/", "/var/lib/postgresql/", "/dev/shm/")):  # noqa: S108
        dialect.written.append((dialect.path(name), _bytes(data)))
        raise SQLError(0, "42501", f'could not create server file "{name}": Permission denied')
    dialect.write_file(name, _bytes(data).decode("utf-8", "surrogateescape"))
    return 1


def _lo_create(dialect: PostgreSQLDialect, arguments: list[Any], session: SessionState) -> Any:
    oid = int(to_number(arguments[0])) if arguments and to_number(arguments[0]) else 0
    oid = oid or dialect.new_oid()
    if oid in dialect.source.large_objects:
        raise SQLError(0, "42710", f"large object {oid} already exists")
    dialect.source.large_objects[oid] = "\\x"
    return oid


def _lo_from_bytea(dialect: PostgreSQLDialect, arguments: list[Any], session: SessionState) -> Any:
    oid = _lo_create(dialect, arguments[:1], session)
    data = _bytes(arguments[1]) if len(arguments) > 1 else b""
    if not dialect.catalog.quota.charge(len(data)):
        raise dialect.disk_full("pg_largeobject")
    dialect.source.large_objects[oid] = "\\x" + data.hex()
    return oid


def _lo_put(dialect: PostgreSQLDialect, arguments: list[Any], session: SessionState) -> Any:
    oid = int(to_number(arguments[0])) if arguments else 0
    current = dialect.source.large_objects.get(oid)
    if current is None:
        raise SQLError(0, "42704", f"large object {oid} does not exist")
    offset = int(to_number(arguments[1])) if len(arguments) > 1 else 0
    data = bytearray(_bytes(current))
    chunk = _bytes(arguments[2]) if len(arguments) > 2 else b""
    if not dialect.catalog.quota.charge(len(chunk)):
        raise dialect.disk_full("pg_largeobject")
    data[offset : offset + len(chunk)] = chunk
    dialect.source.large_objects[oid] = "\\x" + bytes(data).hex()
    return ""


def _lo_get(dialect: PostgreSQLDialect, arguments: list[Any], session: SessionState) -> Any:
    oid = int(to_number(arguments[0])) if arguments else 0
    current = dialect.source.large_objects.get(oid)
    if current is None:
        raise SQLError(0, "42704", f"large object {oid} does not exist")
    return current


def _lo_unlink(dialect: PostgreSQLDialect, arguments: list[Any], session: SessionState) -> Any:
    oid = int(to_number(arguments[0])) if arguments else 0
    if dialect.source.large_objects.pop(oid, None) is None:
        raise SQLError(0, "42704", f"large object {oid} does not exist")
    return 1


def _decode(dialect: PostgreSQLDialect, arguments: list[Any], session: SessionState) -> Any:
    text, encoding = _text(arguments), _text(arguments, 1).lower()
    try:
        if encoding == "hex":
            return "\\x" + bytes.fromhex(text).hex()
        if encoding == "base64":
            return "\\x" + base64.b64decode(text, validate=False).hex()
        if encoding == "escape":
            return "\\x" + text.encode("utf-8", "surrogateescape").hex()
    except (ValueError, binascii.Error) as exc:
        raise SQLError(0, "22023", f"invalid {encoding} data") from exc
    raise SQLError(0, "22023", f'unrecognized encoding: "{encoding}"')


def _encode(dialect: PostgreSQLDialect, arguments: list[Any], session: SessionState) -> Any:
    data = _bytes(arguments[0] if arguments else "")
    encoding = _text(arguments, 1).lower()
    if encoding == "hex":
        return data.hex()
    if encoding == "base64":
        return base64.b64encode(data).decode()
    if encoding == "escape":
        return data.decode("utf-8", "replace")
    raise SQLError(0, "22023", f'unrecognized encoding: "{encoding}"')


def _size_pretty(dialect: PostgreSQLDialect, arguments: list[Any], session: SessionState) -> Any:
    size = int(to_number(arguments[0])) if arguments else 0
    for unit in ("bytes", "kB", "MB", "GB"):
        if abs(size) < 10 * 1024 or unit == "GB":
            return f"{size} {unit}"
        size = (size + 512) // 1024
    return f"{size} TB"


def _database_size(dialect: PostgreSQLDialect, arguments: list[Any], session: SessionState) -> Any:
    name = _text(arguments)
    if name == "template0":
        return 7_905_795
    tables = dialect.catalog.databases.get(name)
    if tables is None or SCHEMA_SEPARATOR in name:
        raise dialect.unknown_database(name)
    return 7_901_699 + sum(table.size + 8192 for table in tables.values())


def _relation_size(dialect: PostgreSQLDialect, arguments: list[Any], session: SessionState) -> Any:
    if not arguments or arguments[0] is None:
        return None
    oid = _cast_name(dialect, arguments[0], session)
    for relation in relations(dialect, session):
        if oid == relation.oid:
            return 8192 * (1 + relation.table.size // 8192)
        if oid in (relation.sequence_oid, relation.index_oid):
            return 8192 * 2
    return 0


def _quote_ident(dialect: PostgreSQLDialect, arguments: list[Any], session: SessionState) -> Any:
    text = _text(arguments)
    if text.isidentifier() and text == text.lower():
        return text
    return '"' + text.replace('"', '""') + '"'


def _quote_literal(dialect: PostgreSQLDialect, arguments: list[Any], session: SessionState) -> Any:
    if not arguments or arguments[0] is None:
        return None
    return "'" + _text(arguments).replace("'", "''") + "'"


def _split_part(dialect: PostgreSQLDialect, arguments: list[Any], session: SessionState) -> Any:
    parts = _text(arguments).split(_text(arguments, 1) or "\x00")
    index = int(to_number(arguments[2])) if len(arguments) > 2 else 1
    return parts[index - 1] if 1 <= index <= len(parts) else ""


def _array_to_string(
    dialect: PostgreSQLDialect, arguments: list[Any], session: SessionState
) -> Any:
    if not arguments or arguments[0] is None:
        return None
    items = _text(arguments).strip("{}")
    return _text(arguments, 1).join(item for item in items.split(",") if item) if items else ""


def _format_type(dialect: PostgreSQLDialect, arguments: list[Any], session: SessionState) -> Any:
    if not arguments or arguments[0] is None:
        return None
    modifier = arguments[1] if len(arguments) > 1 and arguments[1] is not None else -1
    return format_type(int(to_number(arguments[0])), int(to_number(modifier)))


def _relation_by_oid(
    dialect: PostgreSQLDialect, session: SessionState, oid: Any, attribute: str = "oid"
) -> "Relation | None":
    if oid is None:
        return None
    wanted = int(to_number(oid))
    return next(
        (item for item in relations(dialect, session) if getattr(item, attribute) == wanted),
        None,
    )


def _indexdef(dialect: PostgreSQLDialect, arguments: list[Any], session: SessionState) -> Any:
    relation = _relation_by_oid(dialect, session, arguments[0] if arguments else None, "index_oid")
    if relation is None:
        return None
    if len(arguments) > 1 and arguments[1] not in (None, 0):
        return relation.primary
    return (
        f"CREATE UNIQUE INDEX {relation.index_name} ON {relation.schema}.{relation.name} "
        f"USING btree ({relation.primary})"
    )


def _constraintdef(dialect: PostgreSQLDialect, arguments: list[Any], session: SessionState) -> Any:
    relation = _relation_by_oid(
        dialect, session, arguments[0] if arguments else None, "constraint_oid"
    )
    return None if relation is None else f"PRIMARY KEY ({relation.primary})"


def _cast_name(dialect: PostgreSQLDialect, value: Any, session: SessionState) -> NamedOid:
    """A ``regclass`` value from an OID or a relation name."""
    found = relations(dialect, session)
    if isinstance(value, int) or to_text(value).isdigit():
        oid = int(to_number(value))
        for relation in found:
            for candidate, name in (
                (relation.oid, relation.name),
                (relation.sequence_oid, relation.sequence),
                (relation.index_oid, relation.index_name),
            ):
                if candidate == oid and name is not None:
                    return NamedOid(oid, name)
        return NamedOid(oid, str(oid))
    text = to_text(value)
    schema, _, name = text.rpartition(".")
    name = name.strip('"') if name.startswith('"') else name.lower()
    for relation in found:
        if schema and schema != relation.schema:
            continue
        for candidate, label in (
            (relation.oid, relation.name),
            (relation.sequence_oid, relation.sequence),
            (relation.index_oid, relation.index_name),
        ):
            if label == name:
                return NamedOid(candidate, label)
    if name in _PG_CATALOG and schema in ("", "pg_catalog"):
        return NamedOid(catalog_oid(name), name)
    raise SQLError(0, "42P01", f'relation "{text}" does not exist')


def _userbyid(dialect: PostgreSQLDialect, arguments: list[Any], session: SessionState) -> Any:
    oid = int(to_number(arguments[0])) if arguments else 10
    role = next((role for role in dialect.source.roles.values() if role.oid == oid), None)
    return role.name if role is not None else f"unknown (OID={oid})"


# OIDs of the system catalogs that other catalogs refer to, as in pg_description.classoid.
_CATALOG_OIDS = {
    "pg_type": 1247,
    "pg_attribute": 1249,
    "pg_proc": 1255,
    "pg_class": 1259,
    "pg_database": 1262,
    "pg_constraint": 2606,
    "pg_language": 2612,
    "pg_namespace": 2615,
    "pg_trigger": 2620,
    "pg_extension": 3079,
}


def catalog_oid(name: str) -> int:
    known = _CATALOG_OIDS.get(name)
    if known is not None:
        return known
    return 1_200 + sorted(_PG_CATALOG).index(name) if name in _PG_CATALOG else 0


def _pg_description(dialect: PostgreSQLDialect, session: SessionState) -> Rows:
    result = typed("objoid oid", "classoid oid", "objsubid integer", "description text")
    rows: list[list[Any]] = [
        [13_428, catalog_oid("pg_extension"), 0, "PL/pgSQL procedural language"],
        [13_427, catalog_oid("pg_language"), 0, "PL/pgSQL procedural language"],
    ]
    if not dialect.source.dropped_public(session.database or ""):
        rows.append([2200, catalog_oid("pg_namespace"), 0, "standard public schema"])
    return result, rows


# Comments PostgreSQL ships with: objects by OID, and databases (shared objects) by -OID.
_DESCRIPTIONS = {
    13_428: "PL/pgSQL procedural language",
    13_427: "PL/pgSQL procedural language",
    2200: "standard public schema",
    -13_442: "default administrative connection database",
    -1: "default template for new databases",
    -13_441: "unmodifiable empty database",
}

_FUNCTIONS: dict[str, Callable[[PostgreSQLDialect, list[Any], SessionState], Any]] = {
    "version": _version,
    "current_database": lambda d, a, s: s.database,
    "current_catalog": lambda d, a, s: s.database,
    "current_schema": lambda d, a, s: "public",
    "current_schemas": lambda d, a, s: "{pg_catalog,public}" if a and a[0] else "{public}",
    "current_user": lambda d, a, s: s.user,
    "current_role": lambda d, a, s: s.user,
    "session_user": lambda d, a, s: s.user,
    "user": lambda d, a, s: s.user,
    "current_setting": _current_setting,
    "set_config": _set_config,
    "pg_backend_pid": lambda d, a, s: s.connection_id,
    "inet_server_addr": lambda d, a, s: str(d.server.settings.server_address),
    "inet_server_port": lambda d, a, s: 5432,
    "inet_client_addr": lambda d, a, s: s.host,
    "inet_client_port": lambda d, a, s: s.settings.get("client_port"),
    "pg_postmaster_start_time": lambda d, a, s: time.strftime(
        "%Y-%m-%d %H:%M:%S.000000+00", time.gmtime(d.server.started)
    ),
    "pg_conf_load_time": lambda d, a, s: time.strftime(
        "%Y-%m-%d %H:%M:%S.000000+00", time.gmtime(d.server.started)
    ),
    "now": lambda d, a, s: now_text(),
    "current_timestamp": lambda d, a, s: now_text(),
    "transaction_timestamp": lambda d, a, s: now_text(),
    "statement_timestamp": lambda d, a, s: now_text(),
    "clock_timestamp": lambda d, a, s: now_text(),
    "localtimestamp": lambda d, a, s: now_text()[:26],
    "current_date": lambda d, a, s: now_text()[:10],
    "current_time": lambda d, a, s: now_text()[11:],
    "localtime": lambda d, a, s: now_text()[11:26],
    "timeofday": lambda d, a, s: time.strftime("%a %b %d %H:%M:%S.000000 %Y UTC", time.gmtime()),
    "pg_is_in_recovery": lambda d, a, s: False,
    "pg_reload_conf": lambda d, a, s: True,
    "pg_rotate_logfile": lambda d, a, s: False,
    "txid_current": lambda d, a, s: 1_200 + d.server.transactions,
    "pg_current_wal_lsn": lambda d, a, s: "0/1C3E5A8",
    "pg_read_file": _read_file,
    "pg_read_binary_file": _read_binary_file,
    "pg_stat_file": _stat_file,
    "lo_import": _lo_import,
    "lo_export": _lo_export,
    "lo_create": _lo_create,
    "lo_creat": _lo_create,
    "lo_from_bytea": _lo_from_bytea,
    "lo_put": _lo_put,
    "lo_get": _lo_get,
    "lo_unlink": _lo_unlink,
    "decode": _decode,
    "encode": _encode,
    "gen_random_uuid": lambda d, a, s: str(uuid.uuid4()),
    "pg_size_pretty": _size_pretty,
    "pg_database_size": _database_size,
    "pg_relation_size": _relation_size,
    "pg_table_size": _relation_size,
    "pg_total_relation_size": _relation_size,
    "quote_ident": _quote_ident,
    "quote_literal": _quote_literal,
    "split_part": _split_part,
    "array_to_string": _array_to_string,
    "format_type": _format_type,
    "pg_get_userbyid": _userbyid,
    "pg_encoding_to_char": lambda d, a, s: "UTF8",
    "pg_table_is_visible": lambda d, a, s: True,
    "pg_function_is_visible": lambda d, a, s: True,
    "has_table_privilege": lambda d, a, s: True,
    "has_database_privilege": lambda d, a, s: True,
    "has_schema_privilege": lambda d, a, s: True,
    "pg_has_role": lambda d, a, s: True,
    "obj_description": lambda d, a, s: _DESCRIPTIONS.get(int(to_number(a[0])) if a else 0),
    "col_description": lambda d, a, s: None,
    "shobj_description": lambda d, a, s: _DESCRIPTIONS.get(
        -int(to_number(a[0])) if a and a[0] is not None else 0
    ),
    "pg_tablespace_location": lambda d, a, s: "",
    "pg_get_expr": lambda d, a, s: a[0] if a else None,
    "pg_get_indexdef": _indexdef,
    "pg_get_constraintdef": _constraintdef,
    "pg_get_triggerdef": lambda d, a, s: None,
    "pg_get_viewdef": lambda d, a, s: None,
    "pg_get_partkeydef": lambda d, a, s: None,
    "pg_relation_is_publishable": lambda d, a, s: False,
    "array_length": lambda d, a, s: (len(array_items(a[0])) or None) if a else None,
    "cardinality": lambda d, a, s: len(array_items(a[0])) if a and a[0] is not None else None,
    "pg_terminate_backend": lambda d, a, s: True,
    "pg_cancel_backend": lambda d, a, s: True,
}


def _ls_dir(dialect: PostgreSQLDialect, arguments: list[Any], session: SessionState) -> Rows:
    dialect.require_function("pg_ls_dir", session, "pg_read_server_files")
    name = _text(arguments)
    entries = dialect.list_directory(name or ".")
    if entries is None:
        raise SQLError(0, "58P01", f'could not open directory "{name}": No such file or directory')
    return [column("pg_ls_dir", type_name="text")], [[entry] for entry in entries]


def _generate_series(
    dialect: PostgreSQLDialect, arguments: list[Any], session: SessionState
) -> Rows:
    start = int(to_number(arguments[0])) if arguments else 0
    stop = int(to_number(arguments[1])) if len(arguments) > 1 else start
    step = int(to_number(arguments[2])) if len(arguments) > 2 else 1
    if step == 0:
        raise SQLError(0, "22023", "step size cannot equal zero")
    values = range(start, stop + (1 if step > 0 else -1), step)
    if len(values) > 10_000:
        values = values[:10_000]
    return [column("generate_series", "int", "integer")], [[value] for value in values]


def _unnest(dialect: PostgreSQLDialect, arguments: list[Any], session: SessionState) -> Rows:
    items = array_items(arguments[0]) if arguments else []
    return [column("unnest")], [[item] for item in items]


def _partition_ancestors(
    dialect: PostgreSQLDialect, arguments: list[Any], session: SessionState
) -> Rows:
    oid = arguments[0] if arguments else None
    rows = [] if oid is None else [[_cast_name(dialect, oid, session)]]
    return [column("relid", "int", "regclass")], rows


_TABLE_FUNCTIONS: dict[str, TableFunction] = {
    "pg_ls_dir": _ls_dir,
    "generate_series": _generate_series,
    "unnest": _unnest,
    "pg_partition_ancestors": _partition_ancestors,
}


# --- Catalog tables ---------------------------------------------------------------------


def database_oid(dialect: PostgreSQLDialect, name: str) -> int:
    fixed = {"template1": 1, "template0": 13441, "postgres": 13442}
    if name in fixed:
        return fixed[name]
    names = [item for item in dialect.databases() if item not in fixed]
    return 16384 + (names.index(name) if name in names else 0)


def _pg_database(dialect: PostgreSQLDialect, session: SessionState) -> Rows:
    result = typed(
        "oid oid",
        "datname name",
        "datdba oid",
        "encoding integer",
        "datcollate name",
        "datctype name",
        "datistemplate boolean",
        "datallowconn boolean",
        "datconnlimit integer",
        "datlastsysoid oid",
        "datfrozenxid xid",
        "datminmxid xid",
        "dattablespace oid",
        "datacl aclitem[]",
    )
    rows = []
    for name in ["template0", *dialect.databases()]:
        template = name.startswith("template")
        acl = "{=c/postgres,postgres=CTc/postgres}" if template else None
        rows.append(
            [
                database_oid(dialect, name),
                name,
                10,
                6,
                "en_US.utf8",
                "en_US.utf8",
                template,
                name != "template0",
                -1,
                13_441,
                "479",
                "1",
                1663,
                acl,
            ]
        )
    return result, rows


def _roles(dialect: PostgreSQLDialect) -> list[Role]:
    builtin = [
        Role(name, login=False, oid=3373 + position) for position, name in enumerate(BUILTIN_ROLES)
    ]
    return [*dialect.source.roles.values(), *builtin]


def _pg_roles(dialect: PostgreSQLDialect, session: SessionState, *, secret: bool) -> Rows:
    names = (
        "rolname",
        "rolsuper",
        "rolinherit",
        "rolcreaterole",
        "rolcreatedb",
        "rolcanlogin",
        "rolreplication",
        "rolconnlimit",
        "rolpassword",
        "rolvaliduntil",
        "rolbypassrls",
        "rolconfig",
        "oid",
    )
    rows = [
        [
            role.name,
            role.superuser,
            True,
            role.superuser,
            role.superuser,
            role.login,
            role.superuser,
            -1,
            (role.password_hash if secret else "********") if role.password_hash else None,
            None,
            role.superuser,
            None,
            role.oid,
        ]
        for role in _roles(dialect)
    ]
    result = columns(*names)
    for position in (1, 2, 3, 4, 5, 6, 10):
        result[position] = column(names[position], "bool", "boolean")
    result[7] = column("rolconnlimit", "int", "integer")
    result[12] = column("oid", "int", "oid")
    result[0] = column("rolname", type_name="name")
    return result, rows


def _pg_user(dialect: PostgreSQLDialect, session: SessionState, *, secret: bool) -> Rows:
    names = (
        "usename",
        "usesysid",
        "usecreatedb",
        "usesuper",
        "userepl",
        "usebypassrls",
        "passwd",
        "valuntil",
        "useconfig",
    )
    rows = [
        [
            role.name,
            role.oid,
            role.superuser,
            role.superuser,
            role.superuser,
            role.superuser,
            (role.password_hash if secret else "********") if role.password_hash else None,
            None,
            None,
        ]
        for role in dialect.source.roles.values()
        if role.login
    ]
    result = columns(*names)
    result[0] = column("usename", type_name="name")
    result[1] = column("usesysid", "int", "oid")
    for position in (2, 3, 4, 5):
        result[position] = column(names[position], "bool", "boolean")
    return result, rows


def _pg_namespace(dialect: PostgreSQLDialect, session: SessionState) -> Rows:
    dropped = dialect.source.dropped_public(session.database or "")
    rows: list[list[Any]] = [
        [oid, name, 10, "{postgres=UC/postgres,=UC/postgres}" if name == "public" else None]
        for name, oid in sorted(NAMESPACE_OIDS.items(), key=lambda item: item[1])
        if not (name == "public" and dropped)
    ]
    for position, name in enumerate(dialect.schemas(session)):
        rows.append([17_000 + position, name, 10, None])
    result = [
        column("oid", "int", "oid"),
        column("nspname", type_name="name"),
        column("nspowner", "int", "oid"),
        column("nspacl"),
    ]
    return result, rows


def _user_tables(dialect: PostgreSQLDialect, session: SessionState) -> list[tuple[str, str, Table]]:
    database = session.database or ""
    found = [
        ("public", name, table)
        for name, table in sorted(dialect.catalog.databases.get(database, {}).items())
    ]
    for schema in dialect.schemas(session):
        tables = dialect.catalog.databases.get(f"{database}{SCHEMA_SEPARATOR}{schema}", {})
        found += [(schema, name, table) for name, table in sorted(tables.items())]
    return found


@dataclass(frozen=True)
class Relation:
    """A user table and the objects PostgreSQL keeps for it, with their OIDs."""

    oid: int
    schema: str
    namespace: int
    name: str
    table: Table
    sequence: str | None
    """The sequence behind its serial column, if it has one."""
    primary: str | None
    """Its primary key column, if it has one."""

    @property
    def sequence_oid(self) -> int:
        return self.oid + 1

    @property
    def index_oid(self) -> int:
        return self.oid + 2

    @property
    def constraint_oid(self) -> int:
        return self.oid + 3

    @property
    def index_name(self) -> str:
        return f"{self.name}_pkey"


def relations(dialect: PostgreSQLDialect, session: SessionState) -> list[Relation]:
    schemas = {name: 17_000 + position for position, name in enumerate(dialect.schemas(session))}
    found = []
    for position, (schema, name, table) in enumerate(_user_tables(dialect, session)):
        generated = next((item.name for item in table.columns if item.generated), None)
        primary = next((item.name for item in table.columns if item.primary), None)
        found.append(
            Relation(
                oid=16_385 + 4 * position,
                schema=schema,
                namespace=NAMESPACE_OIDS["public"] if schema == "public" else schemas[schema],
                name=name,
                table=table,
                sequence=f"{name}_{generated}_seq" if generated else None,
                primary=primary,
            )
        )
    return found


def typed(*specs: str) -> list[ResultColumn]:
    """Result columns from ``name type`` pairs, such as ``oid oid`` or ``relname name``."""
    result = []
    for spec in specs:
        name, _, type_name = spec.partition(" ")
        kind = {
            "oid": "int",
            "integer": "int",
            "smallint": "int",
            "bigint": "int",
            "real": "float",
            "boolean": "bool",
        }.get(type_name, "text")
        result.append(column(name, kind, type_name or "text"))
    return result


_PG_CLASS = typed(
    "oid oid",
    "relname name",
    "relnamespace oid",
    "reltype oid",
    "reloftype oid",
    "relowner oid",
    "relam oid",
    "relfilenode oid",
    "reltablespace oid",
    "relpages integer",
    "reltuples real",
    "relallvisible integer",
    "reltoastrelid oid",
    "relhasindex boolean",
    "relisshared boolean",
    "relpersistence char",
    "relkind char",
    "relnatts smallint",
    "relchecks smallint",
    "relhasrules boolean",
    "relhastriggers boolean",
    "relhassubclass boolean",
    "relrowsecurity boolean",
    "relforcerowsecurity boolean",
    "relispopulated boolean",
    "relreplident char",
    "relispartition boolean",
    "relrewrite oid",
    "relfrozenxid xid",
    "relminmxid xid",
    "relacl aclitem[]",
    "reloptions text[]",
    "relpartbound pg_node_tree",
)


def _class_row(
    oid: int,
    name: str,
    namespace: int,
    kind: str,
    am: int,
    columns: int,
    rows: float,
    pages: int,
    *,
    has_index: bool = False,
) -> list[Any]:
    return [
        oid,
        name,
        namespace,
        0,
        0,
        10,
        am,
        oid,
        0,
        pages,
        rows,
        0,
        0,
        has_index,
        False,
        "p",
        kind,
        columns,
        0,
        False,
        False,
        False,
        False,
        False,
        True,
        "d" if kind == "r" else "n",
        False,
        0,
        "487" if kind == "r" else "0",
        "1" if kind == "r" else "0",
        None,
        None,
        None,
    ]


def _pg_class(dialect: PostgreSQLDialect, session: SessionState) -> Rows:
    rows = []
    for relation in relations(dialect, session):
        table = relation.table
        pages = 1 + table.size // 8192
        rows.append(
            _class_row(
                relation.oid,
                relation.name,
                relation.namespace,
                "r",
                2,
                len(table.columns),
                float(len(table.rows)),
                pages,
                has_index=relation.primary is not None,
            )
        )
        if relation.sequence:
            rows.append(
                _class_row(
                    relation.sequence_oid,
                    relation.sequence,
                    relation.namespace,
                    "S",
                    0,
                    3,
                    1.0,
                    1,
                )
            )
        if relation.primary:
            rows.append(
                _class_row(
                    relation.index_oid,
                    relation.index_name,
                    relation.namespace,
                    "i",
                    403,
                    1,
                    float(len(table.rows)),
                    2,
                )
            )
    return list(_PG_CLASS), rows


def type_modifier(type_name: str) -> int:
    """``atttypmod``: the length of a character type or the precision of a numeric one."""
    sizes = re.search(r"\(\s*(\d+)\s*(?:,\s*(\d+)\s*)?\)", type_name)
    if sizes is None:
        return -1
    first = int(sizes.group(1))
    if "char" in type_name:
        return first + 4
    if "numeric" in type_name or "decimal" in type_name:
        scale = int(sizes.group(2) or 0)
        return ((first << 16) | scale) + 4
    return -1


def _column_type(type_name: str) -> int:
    base = type_name.split("(", 1)[0].replace(" unsigned", "").strip()
    return type_oid(column("", "text", base or "text"))


def _default_text(relation: Relation, item: TableColumn) -> str | None:
    if item.generated:
        return f"nextval('{relation.name}_{item.name}_seq'::regclass)"
    if item.default is None:
        return None
    if isinstance(item.default, bool):
        return "true" if item.default else "false"
    if isinstance(item.default, int | float):
        return to_text(item.default)
    text = to_text(item.default).replace("'", "''")
    return f"'{text}'::{format_type(_column_type(item.type_name), -1)}"


def _pg_attribute(dialect: PostgreSQLDialect, session: SessionState) -> Rows:
    result = typed(
        "attrelid oid",
        "attname name",
        "atttypid oid",
        "attstattarget integer",
        "attlen smallint",
        "attnum smallint",
        "atttypmod integer",
        "attnotnull boolean",
        "atthasdef boolean",
        "attidentity char",
        "attgenerated char",
        "attisdropped boolean",
        "attislocal boolean",
        "attcollation oid",
        "attstorage char",
        "attacl aclitem[]",
        "attoptions text[]",
        "attfdwoptions text[]",
    )
    rows = []
    for relation in relations(dialect, session):
        for position, item in enumerate(relation.table.columns, start=1):
            oid = _column_type(item.type_name)
            textual = oid in (OID_TEXT, OID_VARCHAR, OID_BPCHAR)
            rows.append(
                [
                    relation.oid,
                    item.name,
                    oid,
                    -1,
                    -1 if textual or oid == OID_NUMERIC else 4,
                    position,
                    type_modifier(item.type_name),
                    item.not_null or item.primary or item.generated,
                    item.generated or item.default is not None,
                    "",
                    "",
                    False,
                    True,
                    100 if textual else 0,
                    "x" if textual else "p",
                    None,
                    None,
                    None,
                ]
            )
    return result, rows


def _pg_attrdef(dialect: PostgreSQLDialect, session: SessionState) -> Rows:
    result = typed("oid oid", "adrelid oid", "adnum smallint", "adbin pg_node_tree")
    rows = []
    for relation in relations(dialect, session):
        for position, item in enumerate(relation.table.columns, start=1):
            text = _default_text(relation, item)
            if text is not None:
                rows.append([relation.oid + 1000 + position, relation.oid, position, text])
    return result, rows


def _pg_index(dialect: PostgreSQLDialect, session: SessionState) -> Rows:
    result = typed(
        "indexrelid oid",
        "indrelid oid",
        "indnatts smallint",
        "indnkeyatts smallint",
        "indisunique boolean",
        "indisprimary boolean",
        "indisexclusion boolean",
        "indimmediate boolean",
        "indisclustered boolean",
        "indisvalid boolean",
        "indcheckxmin boolean",
        "indisready boolean",
        "indislive boolean",
        "indisreplident boolean",
        "indkey int2vector",
        "indexprs pg_node_tree",
        "indpred pg_node_tree",
    )
    rows = []
    for relation in relations(dialect, session):
        if relation.primary is None:
            continue
        position = 1 + next(
            index
            for index, item in enumerate(relation.table.columns)
            if item.name == relation.primary
        )
        rows.append(
            [
                relation.index_oid,
                relation.oid,
                1,
                1,
                True,
                True,
                False,
                True,
                False,
                True,
                False,
                True,
                True,
                False,
                str(position),
                None,
                None,
            ]
        )
    return result, rows


def _pg_constraint(dialect: PostgreSQLDialect, session: SessionState) -> Rows:
    result = typed(
        "oid oid",
        "conname name",
        "connamespace oid",
        "contype char",
        "condeferrable boolean",
        "condeferred boolean",
        "convalidated boolean",
        "conrelid oid",
        "contypid oid",
        "conindid oid",
        "conparentid oid",
        "confrelid oid",
        "conislocal boolean",
        "conkey smallint[]",
        "consrc text",
    )
    rows = []
    for relation in relations(dialect, session):
        if relation.primary is None:
            continue
        position = 1 + next(
            index
            for index, item in enumerate(relation.table.columns)
            if item.name == relation.primary
        )
        rows.append(
            [
                relation.constraint_oid,
                relation.index_name,
                relation.namespace,
                "p",
                False,
                False,
                True,
                relation.oid,
                0,
                relation.index_oid,
                0,
                0,
                True,
                f"{{{position}}}",
                None,
            ]
        )
    return result, rows


_INTERNAL_TYPE_NAMES = {
    OID_BOOL: "bool",
    OID_BYTEA: "bytea",
    OID_NAME: "name",
    OID_INT8: "int8",
    OID_INT2: "int2",
    OID_INT4: "int4",
    OID_TEXT: "text",
    OID_OID: "oid",
    OID_JSON: "json",
    OID_FLOAT4: "float4",
    OID_FLOAT8: "float8",
    OID_UNKNOWN: "unknown",
    OID_BPCHAR: "bpchar",
    OID_VARCHAR: "varchar",
    OID_DATE: "date",
    OID_TIMESTAMP: "timestamp",
    OID_TIMESTAMPTZ: "timestamptz",
    OID_NUMERIC: "numeric",
    OID_UUID: "uuid",
    OID_JSONB: "jsonb",
}


def _type_label(type_name: str) -> str:
    """The internal name of a type, such as ``int4`` for ``integer``."""
    base = type_name.removesuffix("[]")
    oid = type_oid(column("", "text", base))
    if oid == OID_TEXT and base != "text":
        return base
    return _INTERNAL_TYPE_NAMES.get(oid, base)


def _figure_label(expression: Expression) -> tuple[str, bool]:
    """PostgreSQL's name for a result column, and whether a name in the query gave it.

    A cast takes the name of its operand when the operand has one, and of its type
    otherwise; values without a name are ``?column?``.
    """
    if isinstance(expression, Column):
        return expression.name, True
    if isinstance(expression, Function):
        return expression.name.split(".")[-1], True
    if isinstance(expression, Subquery) and expression.select.items:
        item, alias = expression.select.items[0]
        return alias or _figure_label(item)[0], True
    if isinstance(expression, Cast):
        name, named = _figure_label(expression.operand)
        return (name, True) if named else (_type_label(expression.type_name), False)
    if isinstance(expression, Case):
        return "case", False
    if isinstance(expression, Literal) and isinstance(expression.value, bool):
        return "bool", False
    return "?column?", False


def _pg_type(dialect: PostgreSQLDialect, session: SessionState) -> Rows:
    result = typed(
        "oid oid",
        "typname name",
        "typnamespace oid",
        "typowner oid",
        "typlen smallint",
        "typtype char",
        "typcategory char",
        "typrelid oid",
        "typelem oid",
        "typarray oid",
        "typbasetype oid",
        "typcollation oid",
    )
    rows = [
        [
            oid,
            name,
            11,
            10,
            -1 if oid in (OID_TEXT, OID_VARCHAR, OID_BPCHAR, OID_NUMERIC, OID_BYTEA) else 4,
            "b",
            "S" if oid in (OID_TEXT, OID_VARCHAR, OID_BPCHAR, OID_NAME) else "N",
            0,
            0,
            0,
            0,
            100 if oid in (OID_TEXT, OID_VARCHAR, OID_BPCHAR) else (950 if oid == OID_NAME else 0),
        ]
        for oid, name in sorted(_INTERNAL_TYPE_NAMES.items())
    ]
    return result, rows


def _pg_am(dialect: PostgreSQLDialect, session: SessionState) -> Rows:
    result = typed("oid oid", "amname name", "amhandler regproc", "amtype char")
    rows: list[list[Any]] = [
        [2, "heap", "heap_tableam_handler", "t"],
        [403, "btree", "bthandler", "i"],
        [405, "hash", "hashhandler", "i"],
        [783, "gist", "gisthandler", "i"],
        [2742, "gin", "ginhandler", "i"],
        [4000, "spgist", "spghandler", "i"],
        [3580, "brin", "brinhandler", "i"],
    ]
    return result, rows


def _pg_collation(dialect: PostgreSQLDialect, session: SessionState) -> Rows:
    result = typed(
        "oid oid",
        "collname name",
        "collnamespace oid",
        "collprovider char",
        "collcollate name",
        "collctype name",
    )
    rows: list[list[Any]] = [
        [100, "default", 11, "d", "", ""],
        [950, "C", 11, "c", "C", "C"],
        [951, "POSIX", 11, "c", "POSIX", "POSIX"],
    ]
    return result, rows


def _pg_tablespace(dialect: PostgreSQLDialect, session: SessionState) -> Rows:
    result = typed("oid oid", "spcname name", "spcowner oid", "spcacl aclitem[]")
    return result, [[1663, "pg_default", 10, None], [1664, "pg_global", 10, None]]


def _pg_sequences(dialect: PostgreSQLDialect, session: SessionState) -> Rows:
    result = typed(
        "schemaname name",
        "sequencename name",
        "sequenceowner name",
        "data_type regtype",
        "start_value bigint",
        "increment_by bigint",
        "last_value bigint",
    )
    rows = []
    for relation in relations(dialect, session):
        if relation.sequence:
            last = relation.table.next_id - 1
            rows.append(
                [
                    relation.schema,
                    relation.sequence,
                    "postgres",
                    "integer",
                    1,
                    1,
                    last if last > 0 else None,
                ]
            )
    return result, rows


def _typed_empty(*specs: str) -> TableBuilder:
    def build(dialect: PostgreSQLDialect, session: SessionState) -> Rows:
        return typed(*specs), []

    return build


def format_type(oid: int, modifier: int) -> str:
    """The SQL name of a type, with its length or precision, as ``format_type`` gives it."""
    name = TYPE_NAMES.get(oid)
    if name is None:
        return "???"
    if oid in (OID_VARCHAR, OID_BPCHAR) and modifier > 4:
        return f"{name}({modifier - 4})"
    if oid == OID_NUMERIC and modifier >= 4:
        value = modifier - 4
        return f"numeric({value >> 16},{value & 0xFFFF})"
    return name


def _pg_tables(dialect: PostgreSQLDialect, session: SessionState) -> Rows:
    names = (
        "schemaname",
        "tablename",
        "tableowner",
        "tablespace",
        "hasindexes",
        "hasrules",
        "hastriggers",
        "rowsecurity",
    )
    rows = [
        [
            schema,
            name,
            "postgres",
            None,
            any(item.primary for item in table.columns),
            False,
            False,
            False,
        ]
        for schema, name, table in _user_tables(dialect, session)
    ]
    result = columns(*names)
    for position in (4, 5, 6, 7):
        result[position] = column(names[position], "bool", "boolean")
    return result, rows


def _pg_settings(dialect: PostgreSQLDialect, session: SessionState) -> Rows:
    names = ("name", "setting", "unit", "category", "short_desc", "context", "vartype", "source")
    rows = []
    for name, known in sorted(dialect.settings_registry.items()):
        value = dialect.setting(name, session) or ""
        kind = "integer" if value.isdigit() else "bool" if value in ("on", "off") else "string"
        rows.append(
            [
                name,
                value,
                known.unit,
                known.category,
                known.description,
                known.context,
                kind,
                "default",
            ]
        )
    return columns(*names), rows


def _pg_stat_activity(dialect: PostgreSQLDialect, session: SessionState) -> Rows:
    names = (
        "datid",
        "datname",
        "pid",
        "usesysid",
        "usename",
        "application_name",
        "client_addr",
        "client_port",
        "backend_start",
        "state",
        "query",
        "backend_type",
    )
    rows = [
        [
            database_oid(dialect, session.database or "postgres"),
            session.database,
            session.connection_id,
            10,
            session.user,
            session.settings.get("application_name", ""),
            session.host,
            session.settings.get("client_port"),
            session.settings.get("backend_start", now_text()),
            "active",
            session.settings.get("current_statement", ""),
            "client backend",
        ]
    ]
    for pid, kind in (
        (53, "autovacuum launcher"),
        (55, "logical replication launcher"),
        (51, "background writer"),
        (50, "checkpointer"),
        (52, "walwriter"),
    ):
        rows.append([None, None, pid, None, None, "", None, None, None, None, "", kind])
    result = columns(*names)
    for position in (0, 2, 3, 7):
        result[position] = column(names[position], "int", "integer")
    return result, rows


def _pg_extension(dialect: PostgreSQLDialect, session: SessionState) -> Rows:
    result = [
        column("oid", "int", "oid"),
        column("extname", type_name="name"),
        column("extowner", "int", "oid"),
        column("extnamespace", "int", "oid"),
        column("extrelocatable", "bool", "boolean"),
        column("extversion"),
    ]
    return result, [[13_428, "plpgsql", 10, 11, False, "1.0"]]


def _pg_available_extensions(dialect: PostgreSQLDialect, session: SessionState) -> Rows:
    result = [
        column("name", type_name="name"),
        column("default_version"),
        column("installed_version"),
        column("comment"),
    ]
    return result, [["plpgsql", "1.0", "1.0", "PL/pgSQL procedural language"]]


def _pg_language(dialect: PostgreSQLDialect, session: SessionState) -> Rows:
    result = typed(
        "oid oid",
        "lanname name",
        "lanowner oid",
        "lanispl boolean",
        "lanpltrusted boolean",
        "lanplcallfoid oid",
        "laninline oid",
        "lanvalidator oid",
        "lanacl aclitem[]",
    )
    rows: list[list[Any]] = [
        [12, "internal", 10, False, False, 0, 0, 2246, None],
        [13, "c", 10, False, False, 0, 0, 2247, None],
        [14, "sql", 10, False, True, 0, 0, 2248, None],
        [13_427, "plpgsql", 10, True, True, 13_424, 13_425, 13_426, None],
    ]
    return result, rows


def _pg_proc(dialect: PostgreSQLDialect, session: SessionState) -> Rows:
    result = [
        column("oid", "int", "oid"),
        column("proname", type_name="name"),
        column("pronamespace", "int", "oid"),
        column("prolang", "int", "oid"),
    ]
    rows = [
        [17_500 + position, name, 2200, 13_427]
        for position, name in enumerate(sorted(dialect.source.functions))
    ]
    return result, rows


def _pg_largeobject_metadata(dialect: PostgreSQLDialect, session: SessionState) -> Rows:
    result = [column("oid", "int", "oid"), column("lomowner", "int", "oid"), column("lomacl")]
    return result, [[oid, 10, None] for oid in sorted(dialect.source.large_objects)]


def _pg_largeobject(dialect: PostgreSQLDialect, session: SessionState) -> Rows:
    result = [
        column("loid", "int", "oid"),
        column("pageno", "int", "integer"),
        column("data", type_name="bytea"),
    ]
    return result, [[oid, 0, data] for oid, data in sorted(dialect.source.large_objects.items())]


def _pg_hba_file_rules(dialect: PostgreSQLDialect, session: SessionState) -> Rows:
    method = dialect.server.settings.auth_method
    result = [
        column("line_number", "int", "integer"),
        column("type"),
        column("database"),
        column("user_name"),
        column("address"),
        column("netmask"),
        column("auth_method"),
        column("options"),
        column("error"),
    ]
    rows = [
        [89, "local", "{all}", "{all}", None, None, "trust", None, None],
        [91, "host", "{all}", "{all}", "127.0.0.1", "255.255.255.255", "trust", None, None],
        [
            93,
            "host",
            "{all}",
            "{all}",
            "::1",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "trust",
            None,
            None,
        ],
        [100, "host", "{all}", "{all}", "all", None, method, None, None],
    ]
    return result, rows


def _info_tables(dialect: PostgreSQLDialect, session: SessionState) -> Rows:
    names = ("table_catalog", "table_schema", "table_name", "table_type", "is_insertable_into")
    rows = [
        [session.database, schema, name, "BASE TABLE", "YES"]
        for schema, name, _ in _user_tables(dialect, session)
    ]
    return columns(*names), rows


def _info_columns(dialect: PostgreSQLDialect, session: SessionState) -> Rows:
    names = (
        "table_catalog",
        "table_schema",
        "table_name",
        "column_name",
        "ordinal_position",
        "column_default",
        "is_nullable",
        "data_type",
        "character_maximum_length",
    )
    rows = []
    for schema, name, table in _user_tables(dialect, session):
        for position, item in enumerate(table.columns, start=1):
            base = item.type_name.split("(", 1)[0]
            size = (
                int(item.type_name.split("(", 1)[1].rstrip(")").split(",")[0])
                if "(" in item.type_name and "char" in base
                else None
            )
            default = (
                f"nextval('{name}_{item.name}_seq'::regclass)"
                if item.generated
                else (None if item.default is None else f"'{to_text(item.default)}'::{base}")
            )
            data_type = "integer" if base == "serial" else base
            rows.append(
                [
                    session.database,
                    schema,
                    name,
                    item.name,
                    position,
                    default,
                    "NO" if item.not_null else "YES",
                    data_type,
                    size,
                ]
            )
    result = columns(*names)
    result[4] = column("ordinal_position", "int", "integer")
    result[8] = column("character_maximum_length", "int", "integer")
    return result, rows


def _info_schemata(dialect: PostgreSQLDialect, session: SessionState) -> Rows:
    names = ("catalog_name", "schema_name", "schema_owner")
    schemas = ["pg_toast", "pg_catalog", "public", "information_schema", *dialect.schemas(session)]
    return columns(*names), [[session.database, name, "postgres"] for name in schemas]


def _empty(*names: str) -> TableBuilder:
    def build(dialect: PostgreSQLDialect, session: SessionState) -> Rows:
        return columns(*names), []

    return build


_PG_CATALOG: dict[str, TableBuilder] = {
    "pg_database": _pg_database,
    "pg_roles": lambda d, s: _pg_roles(d, s, secret=False),
    "pg_authid": lambda d, s: _pg_roles(d, s, secret=True),
    "pg_user": lambda d, s: _pg_user(d, s, secret=False),
    "pg_shadow": lambda d, s: _pg_user(d, s, secret=True),
    "pg_namespace": _pg_namespace,
    "pg_class": _pg_class,
    "pg_tables": _pg_tables,
    "pg_settings": _pg_settings,
    "pg_stat_activity": _pg_stat_activity,
    "pg_extension": _pg_extension,
    "pg_available_extensions": _pg_available_extensions,
    "pg_language": _pg_language,
    "pg_proc": _pg_proc,
    "pg_largeobject_metadata": _pg_largeobject_metadata,
    "pg_largeobject": _pg_largeobject,
    "pg_hba_file_rules": _pg_hba_file_rules,
    "pg_views": _empty("schemaname", "viewname", "viewowner", "definition"),
    "pg_indexes": _empty("schemaname", "tablename", "indexname", "tablespace", "indexdef"),
    "pg_stat_replication": _empty(
        "pid", "usesysid", "usename", "application_name", "client_addr", "state"
    ),
    "pg_replication_slots": _empty(
        "slot_name", "plugin", "slot_type", "datoid", "database", "active"
    ),
    "pg_attribute": _pg_attribute,
    "pg_attrdef": _pg_attrdef,
    "pg_index": _pg_index,
    "pg_constraint": _pg_constraint,
    "pg_type": _pg_type,
    "pg_am": _pg_am,
    "pg_collation": _pg_collation,
    "pg_tablespace": _pg_tablespace,
    "pg_sequences": _pg_sequences,
    "pg_trigger": _typed_empty(
        "oid oid",
        "tgrelid oid",
        "tgparentid oid",
        "tgname name",
        "tgfoid oid",
        "tgtype smallint",
        "tgenabled char",
        "tgisinternal boolean",
        "tgconstraint oid",
    ),
    "pg_inherits": _typed_empty(
        "inhrelid oid", "inhparent oid", "inhseqno integer", "inhdetachpending boolean"
    ),
    "pg_policy": _typed_empty(
        "oid oid",
        "polname name",
        "polrelid oid",
        "polcmd char",
        "polpermissive boolean",
        "polroles oid[]",
        "polqual pg_node_tree",
        "polwithcheck pg_node_tree",
    ),
    "pg_statistic_ext": _typed_empty(
        "oid oid",
        "stxrelid oid",
        "stxname name",
        "stxnamespace oid",
        "stxowner oid",
        "stxstattarget integer",
        "stxkeys int2vector",
        "stxkind char[]",
    ),
    "pg_publication": _typed_empty(
        "oid oid",
        "pubname name",
        "pubowner oid",
        "puballtables boolean",
        "pubinsert boolean",
        "pubupdate boolean",
        "pubdelete boolean",
        "pubtruncate boolean",
        "pubviaroot boolean",
    ),
    "pg_publication_rel": _typed_empty("oid oid", "prpubid oid", "prrelid oid"),
    "pg_depend": _typed_empty(
        "classid oid",
        "objid oid",
        "objsubid integer",
        "refclassid oid",
        "refobjid oid",
        "refobjsubid integer",
        "deptype char",
    ),
    "pg_description": _pg_description,
    "pg_shdescription": _typed_empty("objoid oid", "classoid oid", "description text"),
    "pg_foreign_server": _typed_empty(
        "oid oid",
        "srvname name",
        "srvowner oid",
        "srvfdw oid",
        "srvtype text",
        "srvversion text",
        "srvacl aclitem[]",
        "srvoptions text[]",
    ),
    "pg_foreign_data_wrapper": _typed_empty(
        "oid oid",
        "fdwname name",
        "fdwowner oid",
        "fdwhandler oid",
        "fdwvalidator oid",
        "fdwacl aclitem[]",
        "fdwoptions text[]",
    ),
    "pg_user_mapping": _typed_empty("oid oid", "umuser oid", "umserver oid", "umoptions text[]"),
    "pg_conversion": _typed_empty(
        "oid oid",
        "conname name",
        "connamespace oid",
        "conowner oid",
        "conforencoding integer",
        "contoencoding integer",
        "conproc regproc",
        "condefault boolean",
    ),
    "pg_rewrite": _typed_empty("oid oid", "rulename name", "ev_class oid", "ev_type char"),
    "pg_foreign_table": _typed_empty("ftrelid oid", "ftserver oid", "ftoptions text[]"),
    "pg_partitioned_table": _typed_empty("partrelid oid", "partstrat char"),
    "pg_auth_members": _typed_empty(
        "roleid oid", "member oid", "grantor oid", "admin_option boolean"
    ),
    "pg_event_trigger": _typed_empty("oid oid", "evtname name", "evtevent name"),
    "pg_db_role_setting": _typed_empty("setdatabase oid", "setrole oid", "setconfig text[]"),
    "pg_default_acl": _typed_empty(
        "oid oid",
        "defaclrole oid",
        "defaclnamespace oid",
        "defaclobjtype char",
        "defaclacl aclitem[]",
    ),
    "pg_init_privs": _typed_empty(
        "objoid oid", "classoid oid", "objsubid integer", "privtype char", "initprivs aclitem[]"
    ),
}
_INFORMATION_SCHEMA: dict[str, TableBuilder] = {
    "tables": _info_tables,
    "columns": _info_columns,
    "schemata": _info_schemata,
    "views": _empty("table_catalog", "table_schema", "table_name", "view_definition"),
    "routines": _empty(
        "specific_catalog", "specific_schema", "specific_name", "routine_name", "routine_type"
    ),
    "table_privileges": _empty(
        "grantor", "grantee", "table_catalog", "table_schema", "table_name", "privilege_type"
    ),
    "role_table_grants": _empty(
        "grantor", "grantee", "table_catalog", "table_schema", "table_name", "privilege_type"
    ),
}
