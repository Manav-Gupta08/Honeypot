"""What a SQL statement tried to do: tags, recognised attacks and reconnaissance.

The rules are shared by the MySQL and PostgreSQL honeypots. Rule identifiers start
with the server's name, such as ``mysql-file-write`` or ``postgresql-command-execution``.
"""

import re
from collections.abc import Iterable
from dataclasses import dataclass

from honeypot.deception.database.common import (
    Classification,
    Enumeration,
    Finding,
    detect_ransom_note,
)
from honeypot.deception.database.sql.engine import expressions
from honeypot.deception.database.sql.parser import (
    Copy,
    CreateDatabase,
    CreateTable,
    Delete,
    Describe,
    Drop,
    Function,
    Insert,
    Literal,
    LoadData,
    Other,
    Select,
    SetStatement,
    Show,
    Statement,
    TableName,
    Transaction,
    Truncate,
    Update,
    Use,
    Variable,
)

# Leading keywords that name an operation together with the keyword after them.
_TWO_WORDS = frozenset(
    {
        "ALTER",
        "ANALYZE",
        "CHANGE",
        "CHECK",
        "CREATE",
        "DROP",
        "INSTALL",
        "LOCK",
        "OPTIMIZE",
        "RENAME",
        "REPAIR",
        "RESET",
        "SHOW",
        "START",
        "STOP",
        "UNINSTALL",
        "UNLOCK",
    }
)
_ACCOUNT_OPERATIONS = frozenset(
    {
        "CREATE USER",
        "ALTER USER",
        "RENAME USER",
        "CREATE ROLE",
        "ALTER ROLE",
        "GRANT",
        "SET PASSWORD",
    }
)
_ADMINISTRATION = _ACCOUNT_OPERATIONS | frozenset(
    {
        "DROP USER",
        "DROP ROLE",
        "REVOKE",
        "FLUSH",
        "KILL",
        "SHUTDOWN",
        "INSTALL PLUGIN",
        "UNINSTALL PLUGIN",
        "ALTER SYSTEM",
        "PURGE",
        "RESET MASTER",
        "CHECKPOINT",
        "VACUUM",
        "REINDEX",
        "CREATE EXTENSION",
        "DROP EXTENSION",
        "CREATE SERVER",
        "ALTER DATABASE",
        "SET",
    }
)
_REPLICATION = frozenset(
    {
        "CHANGE MASTER",
        "CHANGE REPLICATION",
        "START SLAVE",
        "START REPLICA",
        "STOP SLAVE",
        "STOP REPLICA",
        "RESET SLAVE",
        "CREATE SUBSCRIPTION",
        "CREATE PUBLICATION",
        "ALTER SUBSCRIPTION",
    }
)
_READ_FILE_FUNCTIONS = frozenset(
    {"load_file", "pg_read_file", "pg_read_binary_file", "pg_ls_dir", "pg_stat_file", "lo_import"}
)
_WRITE_FILE_FUNCTIONS = frozenset({"lo_export", "pg_file_write"})
_COMMAND_FUNCTIONS = frozenset(
    {"sys_exec", "sys_eval", "sys_bineval", "sys_get", "sys_set", "do_system", "xp_cmdshell"}
)
_LOG_FILE_VARIABLES = frozenset({"general_log_file", "slow_query_log_file"})
_COMMAND_SETTINGS = frozenset(
    {
        "archive_command",
        "restore_command",
        "ssl_passphrase_command",
        "shared_preload_libraries",
        "session_preload_libraries",
        "local_preload_libraries",
        "dynamic_library_path",
    }
)
_UNTRUSTED_LANGUAGES = frozenset(
    {"c", "internal", "plpythonu", "plpython2u", "plpython3u", "plperlu", "pltclu", "plsh"}
)
_SYSTEM_SCHEMAS = frozenset(
    {"information_schema", "mysql", "performance_schema", "sys", "pg_catalog"}
)
_USER_TABLES = frozenset(
    {
        "user",
        "pg_shadow",
        "pg_user",
        "pg_roles",
        "pg_authid",
        "pg_auth_members",
        "pg_stat_activity",
        "user_privileges",
    }
)
_INFORMATION_FUNCTIONS = frozenset(
    {
        "version",
        "database",
        "schema",
        "user",
        "current_user",
        "session_user",
        "system_user",
        "current_database",
        "current_schema",
        "current_setting",
        "inet_server_addr",
        "inet_server_port",
        "pg_postmaster_start_time",
        "connection_id",
    }
)
# Variables that describe the server's host and layout. Clients read many other
# variables, such as the character set, while they connect.
_INFORMATION_VARIABLES = frozenset(
    {
        "version",
        "version_compile_os",
        "version_compile_machine",
        "hostname",
        "datadir",
        "basedir",
        "plugin_dir",
        "secure_file_priv",
        "tmpdir",
        "log_error",
        "general_log_file",
        "innodb_version",
        "server_id",
        "port",
        "socket",
        "have_ssl",
    }
)
_ENUMERATION_SHOWS = frozenset(
    {"DATABASES", "SCHEMAS", "TABLES", "COLUMNS", "FIELDS", "TABLE STATUS", "INDEX", "KEYS"}
)
_USER_SHOWS = frozenset({"GRANTS", "PRIVILEGES", "PROCESSLIST"})
# PostgreSQL settings that drivers read while they connect.
_CLIENT_SHOWS = frozenset(
    {
        "APPLICATION_NAME",
        "CLIENT_ENCODING",
        "DATESTYLE",
        "INTERVALSTYLE",
        "LC_COLLATE",
        "LOCK_TIMEOUT",
        "MAX_IDENTIFIER_LENGTH",
        "SEARCH_PATH",
        "SERVER_ENCODING",
        "STANDARD_CONFORMING_STRINGS",
        "STATEMENT_TIMEOUT",
        "TIMEZONE",
        "TRANSACTION_ISOLATION",
    }
)
# Procedural code that reaches the operating system or the file system.
_DANGEROUS_CODE = re.compile(
    r"\bfrom\s+program\b|\blo_export\b|\blo_import\b|\bpg_read_file\b|\bpg_ls_dir\b|"
    r"\bos\.(?:system|popen)\b|\bsubprocess\b|\bsystem\s*\(|\bexec\s*\(|`[^`]+`|\bdblink\b",
    re.IGNORECASE,
)
_RAW_PATTERNS = (
    (re.compile(r"\binto\s+(?:out|dump)file\b", re.IGNORECASE), "file-write"),
    (re.compile(r"\bfrom\s+program\b", re.IGNORECASE), "command-execution"),
    (re.compile(r"\b(?:sys_exec|sys_eval|xp_cmdshell)\s*\(", re.IGNORECASE), "command-execution"),
    (re.compile(r"\b(?:load_file|pg_read_file|pg_ls_dir)\s*\(", re.IGNORECASE), "file-read"),
)
_CATEGORIES = {
    "file-read": ("file_read", "Reads a file on the database server"),
    "file-write": ("file_write", "Writes a file on the database server"),
    "command-execution": ("code_execution", "Runs an operating system command"),
    "user-defined-function": (
        "code_execution",
        "Loads native or untrusted code into the database server",
    ),
    "procedural-code": (
        "code_execution",
        "Procedural code that reaches the operating system or the file system",
    ),
    "account-change": ("persistence", "Creates an account or changes its password or privileges"),
    "configuration-change": ("configuration_tampering", "Changes the server's configuration"),
}


_NAMES: dict[type, str] = {
    Update: "UPDATE",
    Delete: "DELETE",
    CreateTable: "CREATE TABLE",
    CreateDatabase: "CREATE DATABASE",
    Truncate: "TRUNCATE",
    Use: "USE",
    Describe: "DESCRIBE",
    SetStatement: "SET",
    Copy: "COPY",
    LoadData: "LOAD DATA",
}


@dataclass(frozen=True)
class Statistics:
    """The parts of a statement the rules look at."""

    tables: list[TableName]
    functions: list[str]
    strings: list[str]
    variables: list[str]


def _parts(statement: Statement) -> Statistics:
    tables: list[TableName] = []
    functions: list[str] = []
    strings: list[str] = []
    variables: list[str] = []
    for node in expressions(statement):
        if isinstance(node, TableName):
            tables.append(node)
        elif isinstance(node, Function):
            functions.append(node.name.rsplit(".", 1)[-1].lower())
        elif isinstance(node, Literal) and isinstance(node.value, str):
            strings.append(node.value)
        elif isinstance(node, Variable) and node.system:
            variables.append(node.name.lower())
    if isinstance(statement, Other):
        strings.extend(statement.strings)
    return Statistics(tables, functions, strings, variables)


def operation(statement: Statement | None, sql: str) -> str:
    """A short name for what a statement does, such as ``SELECT`` or ``CREATE USER``."""
    if statement is None:
        first = sql.strip().split(None, 1)
        return first[0].upper()[:32] if first else ""
    if isinstance(statement, Select):
        return "SELECT"
    if isinstance(statement, Insert):
        return "REPLACE" if statement.replace else "INSERT"
    if isinstance(statement, Drop):
        return f"DROP {statement.kind}"
    if isinstance(statement, Show):
        return f"SHOW {statement.what}"
    if isinstance(statement, Transaction):
        return statement.action
    if not isinstance(statement, Other):
        return _NAMES[type(statement)]
    words = list(statement.keywords)
    if words[1:3] == ["OR", "REPLACE"]:
        words = [words[0], *words[3:]]
    if not words:
        return ""
    if words[0] in _TWO_WORDS and len(words) > 1:
        return f"{words[0]} {words[1]}"
    if words[0] == "SET" and len(words) > 1 and words[1] == "PASSWORD":
        return "SET PASSWORD"
    return words[0]


class _Rules:
    def __init__(self, prefix: str, sql: str) -> None:
        self.prefix = prefix
        self.sql = sql
        self.result = Classification()

    def find(self, kind: str, evidence: str | None = None, *, confidence: str = "high") -> None:
        category, description = _CATEGORIES[kind]
        self.result.findings.append(
            Finding(
                rule_id=f"{self.prefix}-{kind}",
                category=category,
                description=description,
                confidence="high" if confidence == "high" else "medium",
                evidence=evidence if evidence is not None else self.sql,
            )
        )

    def enumerate(self, kind: str, description: str, resource: str) -> None:
        self.result.enumerations.append(
            Enumeration(rule_id=f"{self.prefix}-{kind}", description=description, resource=resource)
        )

    def schema(self, resource: str) -> None:
        self.result.tag("recon")
        self.enumerate("schema-enumeration", "Lists databases, tables or columns", resource)

    def users(self, resource: str) -> None:
        self.result.tag("recon")
        self.enumerate("user-enumeration", "Lists accounts and their privileges", resource)

    def server(self, resource: str) -> None:
        self.result.tag("recon")
        self.enumerate(
            "server-information", "Reads the server's version, host or settings", resource
        )


def classify(statement: Statement | None, sql: str, *, prefix: str) -> Classification:
    """Classify one statement; ``statement`` is ``None`` when it could not be parsed."""
    rules = _Rules(prefix, sql)
    result = rules.result
    if statement is None:
        for pattern, kind in _RAW_PATTERNS:
            if pattern.search(sql):
                result.tag("file-access" if kind.startswith("file") else "execution")
                rules.find(kind, confidence="medium")
        return result
    parts = _parts(statement)
    name = operation(statement, sql)
    _by_statement(statement, name, parts, rules)
    _by_parts(parts, rules)
    if isinstance(statement, Insert | Update | CreateTable | Other) and parts.strings:
        note = detect_ransom_note(parts.strings, "statement")
        if note is not None:
            result.findings.append(note)
    return result


def _by_statement(statement: Statement, name: str, parts: Statistics, rules: _Rules) -> None:
    result = rules.result
    if isinstance(statement, Select):
        if statement.into is not None and statement.into[0] in ("outfile", "dumpfile"):
            result.tag("write", "file-access")
            rules.find("file-write", f"{statement.into[0]} {statement.into[1]}\n{rules.sql}")
        else:
            result.tag("read")
    elif isinstance(statement, Insert | Update):
        result.tag("write")
        if any(table.name.lower() == "user" and table.schema == "mysql" for table in parts.tables):
            result.tag("administration")
            rules.find("account-change")
    elif isinstance(statement, Delete):
        result.tag("write" if statement.where is not None else "destruction")
    elif isinstance(statement, CreateTable | CreateDatabase):
        result.tag("write")
    elif isinstance(statement, Drop | Truncate):
        result.tag("destruction")
    elif isinstance(statement, Describe):
        result.tag("read")
        rules.schema(str(statement.table))
    elif isinstance(statement, Show):
        _show(statement, rules)
    elif isinstance(statement, SetStatement):
        _set(statement, rules)
    elif isinstance(statement, Copy):
        _copy(statement, rules)
    elif isinstance(statement, LoadData):
        result.tag("write", "file-access")
        if not statement.local:
            rules.find("file-read", statement.path)
    elif isinstance(statement, Other):
        _other(statement, name, rules)


def _show(statement: Show, rules: _Rules) -> None:
    rules.result.tag("read")
    what = statement.what
    if what in _ENUMERATION_SHOWS or what.startswith("CREATE"):
        rules.schema(f"SHOW {what}")
    elif what in _USER_SHOWS:
        rules.users(f"SHOW {what}")
    elif what in ("MASTER STATUS", "SLAVE STATUS", "REPLICA STATUS", "BINARY LOGS"):
        rules.result.tag("recon", "replication")
    elif what not in _CLIENT_SHOWS:
        # PostgreSQL shows one setting; MySQL shows variables and status.
        rules.server(f"SHOW {what}")


def _set(statement: SetStatement, rules: _Rules) -> None:
    result = rules.result
    for name, scope, value in statement.assignments:
        lowered = name.lower().lstrip("@")
        is_global = scope in ("GLOBAL", "PERSIST", "PERSIST_ONLY") or lowered.startswith(
            ("global.", "persist.", "persist_only.")
        )
        variable = lowered.rsplit(".", 1)[-1] if name.startswith("@@") else lowered
        text = value.value if isinstance(value, Literal) else None
        if variable in _LOG_FILE_VARIABLES:
            result.tag("configuration", "file-access")
            rules.find("file-write", f"{variable} = {text}")
        elif variable in _COMMAND_SETTINGS:
            result.tag("configuration", "execution")
            rules.find("command-execution", f"{variable} = {text}")
        if is_global:
            result.tag("configuration")
            rules.find("configuration-change", confidence="medium")


def _copy(statement: Copy, rules: _Rules) -> None:
    result = rules.result
    if statement.target == "PROGRAM":
        result.tag("execution")
        rules.find("command-execution", statement.argument)
    elif statement.target == "FILE":
        result.tag("file-access")
        kind = "file-read" if statement.direction == "FROM" else "file-write"
        rules.find(kind, statement.argument)
    result.tag("write" if statement.direction == "FROM" else "read")


def _other(statement: Other, name: str, rules: _Rules) -> None:
    result = rules.result
    words = [word.lower() for word in statement.words]
    if name in _ADMINISTRATION:
        result.tag("administration")
    if name in _ACCOUNT_OPERATIONS:
        rules.find("account-change")
    if name in _REPLICATION:
        result.tag("replication")
    if name == "ALTER SYSTEM":
        result.tag("configuration")
        settings = [word for word in words if word in _COMMAND_SETTINGS]
        if settings:
            result.tag("execution")
            rules.find("command-execution")
        rules.find("configuration-change", confidence="medium")
    if name in ("CREATE FUNCTION", "CREATE PROCEDURE", "CREATE AGGREGATE", "DO"):
        _routine(statement, words, rules)
    if name in ("INSTALL PLUGIN", "INSTALL COMPONENT"):
        result.tag("execution")
        rules.find("user-defined-function")
    if name == "CREATE EXTENSION":
        result.tag("execution")
        rules.find("user-defined-function", confidence="medium")
    if name in ("CREATE TRIGGER", "CREATE EVENT"):
        result.tag("write")
    if name == "DROP SCHEMA":
        result.tag("destruction")


def _routine(statement: Other, words: list[str], rules: _Rules) -> None:
    result = rules.result
    result.tag("write")
    language = words[words.index("language") + 1] if "language" in words[:-1] else ""
    if "soname" in words or language in _UNTRUSTED_LANGUAGES:
        result.tag("execution")
        rules.find("user-defined-function")
    if any(_DANGEROUS_CODE.search(text) for text in statement.strings):
        result.tag("execution")
        rules.find("procedural-code", "\n".join(statement.strings), confidence="medium")


def _by_parts(parts: Statistics, rules: _Rules) -> None:
    result = rules.result
    for table in parts.tables:
        schema = (table.schema or "").lower()
        lowered = table.name.lower()
        if lowered in _USER_TABLES and (
            schema in ("mysql", "pg_catalog", "information_schema") or (lowered.startswith("pg_"))
        ):
            rules.users(str(table))
        elif schema in _SYSTEM_SCHEMAS or lowered.startswith("pg_"):
            if lowered in ("pg_settings", "global_variables", "session_variables"):
                rules.server(str(table))
            else:
                rules.schema(str(table))
    functions = set(parts.functions)
    for function in sorted(functions & _READ_FILE_FUNCTIONS):
        result.tag("file-access")
        rules.find("file-read", f"{function}(): {_first(parts.strings)}")
    for function in sorted(functions & _WRITE_FILE_FUNCTIONS):
        result.tag("file-access")
        rules.find("file-write", f"{function}(): {_first(parts.strings)}")
    for function in sorted(functions & _COMMAND_FUNCTIONS):
        result.tag("execution")
        rules.find("command-execution", f"{function}(): {_first(parts.strings)}")
    if functions & _INFORMATION_FUNCTIONS:
        rules.server(", ".join(sorted(functions & _INFORMATION_FUNCTIONS)))
    information = sorted(set(parts.variables) & _INFORMATION_VARIABLES)
    if information:
        rules.server(", ".join(f"@@{name}" for name in information))


def _first(strings: Iterable[str]) -> str:
    return next(iter(strings), "")
