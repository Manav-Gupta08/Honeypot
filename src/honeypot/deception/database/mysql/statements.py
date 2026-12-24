"""Statements of a MySQL session: parsed, classified and answered.

Queries and data changes go to the shared SQL engine. ``SHOW``, ``SET``, account
management, file access and the other administrative statements are answered here
the way MySQL 5.7 answers them. Nothing touches the host: files exist only in the
source's own copy of the server, and native libraries cannot be loaded.
"""

import contextlib
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from honeypot.deception.database.common import Classification
from honeypot.deception.database.mysql.dialect import (
    CHARACTER_SETS,
    COLLATIONS,
    ENGINES,
    GLOBAL_ONLY_VARIABLES,
    PLUGIN_DIR,
    PLUGINS,
    READ_ONLY_VARIABLES,
    SECURE_FILE_PRIV,
    SESSION_ONLY_VARIABLES,
    Account,
    MySQLDialect,
    access_denied,
    column,
    columns,
    processlist,
    show_value,
    syntax_error,
)
from honeypot.deception.database.mysql.packets import native_hash
from honeypot.deception.database.sql.classify import classify, operation
from honeypot.deception.database.sql.engine import (
    Engine,
    Evaluator,
    Frame,
    Result,
    ResultColumn,
    SessionState,
    SQLError,
    Table,
    like,
    to_number,
    to_text,
    truthy,
)
from honeypot.deception.database.sql.lexer import Kind, LexError, Token, split_statements, tokenize
from honeypot.deception.database.sql.parser import (
    Column,
    Copy,
    Describe,
    Insert,
    Literal,
    LoadData,
    Other,
    ParseError,
    Select,
    SetStatement,
    Show,
    Statement,
    TableName,
    Transaction,
    parse,
)


@dataclass
class Reply:
    result: Result = field(default_factory=Result)
    error: SQLError | None = None
    info: str = ""
    """The text of an OK packet, such as ``Rows matched: 1  Changed: 1  Warnings: 0``."""
    close: bool = False
    """Close the connection after answering, as after ``SHUTDOWN``."""


@dataclass
class Executed:
    statement: str
    operation: str
    reply: Reply
    classification: Classification


def syntax_error_at(sql: str, position: int) -> SQLError:
    return syntax_error(sql[position:], sql.count("\n", 0, position) + 1)


def _file_content(kind: str, rows: Sequence[Sequence[Any]]) -> tuple[str, bytes]:
    """What ``INTO OUTFILE`` or ``INTO DUMPFILE`` writes, as text and as bytes."""
    if kind == "dumpfile":
        values = [value for row in rows for value in row]
        return "".join(map(to_text, values)), b"".join(map(_to_bytes, values))
    content = "".join(
        "\t".join("\\N" if value is None else to_text(value) for value in row) + "\n"
        for row in rows
    )
    return content, content.encode("utf-8", "surrogateescape")


def _to_bytes(value: Any) -> bytes:
    """A value as ``INTO DUMPFILE`` writes it, which keeps binary data as it is."""
    if isinstance(value, bytes):
        return value
    return to_text(value).encode("utf-8", "surrogateescape")


def _text_columns(*names: str) -> list[ResultColumn]:
    return columns(*names)


class Executor:
    def __init__(self, dialect: MySQLDialect, session: SessionState) -> None:
        self.dialect = dialect
        self.written: list[tuple[str, bytes]] = []
        """Files the current statement wrote or was refused to write."""
        self.engine = Engine(dialect)
        self.session = session
        self.server = dialect.server
        self.source = dialect.source

    # Entry point

    def run(self, sql: str, *, multi_statements: bool) -> list[Executed]:
        """Run the statements of one query; stop at the first error."""
        try:
            pieces = split_statements(sql, mysql=True)
        except LexError as exc:
            error = syntax_error_at(sql, exc.position)
            return [Executed(sql, operation(None, sql), Reply(error=error), Classification())]
        if not pieces:
            return [
                Executed(
                    sql,
                    "",
                    Reply(error=SQLError(1065, "42000", "Query was empty")),
                    Classification(),
                )
            ]
        if len(pieces) > 1 and not multi_statements:
            second = sql.find(pieces[1])
            error = syntax_error_at(sql, max(second, 0))
            classification = classify(None, sql, prefix="mysql")
            return [Executed(sql, operation(None, sql), Reply(error=error), classification)]
        executed: list[Executed] = []
        for piece in pieces:
            result = self.execute(piece)
            executed.append(result)
            if result.reply.error is not None or result.reply.close:
                break
        return executed

    def execute(self, sql: str) -> Executed:
        self.server.questions += 1
        self.session.settings["current_statement"] = sql
        statement: Statement | None = None
        try:
            statement = parse(sql, mysql=True)
        except ParseError as exc:
            classification = classify(None, sql, prefix="mysql")
            error = syntax_error_at(sql, exc.position)
            return Executed(sql, operation(None, sql), Reply(error=error), classification)
        classification = classify(statement, sql, prefix="mysql")
        name = operation(statement, sql)
        self.written = classification.files
        try:
            reply = self.statement(statement, sql)
        except SQLError as exc:
            reply = Reply(error=exc)
        except RecursionError:
            reply = Reply(error=SQLError(1436, "HY000", "Thread stack overrun"))
        self.session.settings["warning_count"] = reply.result.warnings
        return Executed(sql, name, reply, classification)

    def statement(self, statement: Statement, sql: str) -> Reply:
        if isinstance(statement, Select) and statement.into is not None:
            return self._select_into(statement)
        if isinstance(statement, Insert) and statement.replace:
            self._replace_existing(statement)
        if isinstance(statement, Describe):
            return Reply(self._describe(statement.table, full=False))
        if isinstance(statement, Show):
            return Reply(self._show(statement, sql))
        if isinstance(statement, SetStatement):
            self._set(statement)
            return Reply()
        if isinstance(statement, Transaction):
            self.session.in_transaction = statement.action == "BEGIN"
            return Reply()
        if isinstance(statement, Copy):
            raise syntax_error(sql, 1)
        if isinstance(statement, LoadData):
            return self._load_data(statement)
        if isinstance(statement, Other):
            return self._other(statement, sql)
        result = self.engine.execute(statement, self.session)
        if result is None:
            return Reply()
        if result.columns is not None:
            self.session.settings["found_rows"] = len(result.rows)
            return Reply(result)
        self.session.settings["row_count"] = result.affected
        if result.insert_id:
            self.session.settings["last_insert_id"] = result.insert_id
        info = ""
        if isinstance(statement, Insert) and (
            statement.select is not None or len(statement.rows) > 1
        ):
            info = f"Records: {result.affected}  Duplicates: 0  Warnings: 0"
        elif result.tag.startswith("UPDATE"):
            info = f"Rows matched: {result.affected}  Changed: {result.affected}  Warnings: 0"
        return Reply(result, info=info)

    # Files

    def _select_into(self, statement: Select) -> Reply:
        if statement.into is None:
            raise syntax_error("", 1)
        kind, target = statement.into
        if kind == "variable":
            result = self.engine.select(statement, self.session)
            value = result.rows[0][0] if result.rows and result.rows[0] else None
            self.session.variables[target.lstrip("@").lower()] = value
            return Reply(Result(affected=len(result.rows[:1]), warnings=0 if result.rows else 1))
        if not target.startswith(SECURE_FILE_PRIV) or "/../" in target:
            # The server refuses this before it runs the query, but the content is worth
            # keeping: it is usually a library with functions that run commands.
            with contextlib.suppress(SQLError):
                rows = self.engine.select(statement, self.session).rows
                self.written.append((target, _file_content(kind, rows)[1]))
            raise _secure_file_priv()
        if target in self.source.files:
            raise SQLError(1086, "HY000", f"File '{target}' already exists")
        result = self.engine.select(statement, self.session)
        if kind == "dumpfile" and len(result.rows) > 1:
            raise SQLError(1172, "42000", "Result consisted of more than one row")
        content, raw = _file_content(kind, result.rows)
        if not self.dialect.catalog.quota.charge(len(content)):
            raise SQLError(
                3, "HY000", f"Error writing file '{target}' (Errcode: 28 - No space left on device)"
            )
        self.source.files[target] = content
        self.written.append((target, raw))
        return Reply(Result(affected=len(result.rows)))

    def _load_data(self, statement: LoadData) -> Reply:
        if statement.local:
            raise SQLError(1148, "42000", "The used command is not allowed with this MySQL version")
        path = statement.path
        if not path.startswith(SECURE_FILE_PRIV) or "/../" in path:
            raise _secure_file_priv()
        content = self.source.files.get(path)
        if content is None:
            raise SQLError(
                29, "HY000", f"File '{path}' not found (Errcode: 2 - No such file or directory)"
            )
        if statement.table is None:
            raise syntax_error("", 1)
        _, table = self.engine.writable(statement.table, self.session)
        rows = tuple(
            tuple(
                Literal(None if value == "\\N" else value)
                for value in (line.split("\t") + [""] * len(table.columns))[: len(table.columns)]
            )
            for line in content.splitlines()
        )
        result = self.engine.insert(Insert(statement.table, (), rows), self.session)
        info = f"Records: {result.affected}  Deleted: 0  Skipped: 0  Warnings: 0"
        return Reply(result, info=info)

    def _replace_existing(self, statement: Insert) -> None:
        """``REPLACE`` deletes the rows whose primary key the new rows repeat."""
        _, table = self.engine.writable(statement.table, self.session)
        keys = [position for position, column in enumerate(table.columns) if column.primary]
        if not keys or statement.select is not None:
            return
        names = list(statement.columns) or [column.name for column in table.columns]
        evaluator = Evaluator(self.engine, self.session)
        doomed: list[int] = []
        for row in statement.rows:
            values = dict(zip((name.lower() for name in names), row, strict=False))
            for key in keys:
                expression = values.get(table.columns[key].name.lower())
                if expression is None:
                    continue
                value = evaluator.value(expression, None)
                doomed += [
                    position
                    for position, existing in enumerate(table.rows)
                    if to_text(existing[key]) == to_text(value) and position not in doomed
                ]
        self.dialect.catalog.remove_rows(table, doomed)

    # DESCRIBE and SHOW

    def _split_target(self, target: str | None) -> TableName:
        if not target:
            raise syntax_error("", 1)
        schema, _, name = target.rpartition(".")
        return TableName(schema or None, name)

    def _describe(self, name: TableName, *, full: bool) -> Result:
        system = self.dialect.system_table(name.schema, name.name, self.session)
        definitions: list[list[Any]]
        if system is not None:
            definitions = [
                [
                    result_column.name,
                    "varchar(64)" if result_column.kind == "text" else "bigint(21) unsigned",
                    "YES",
                    "",
                    None,
                    "",
                ]
                for result_column in system[0]
            ]
        else:
            definitions = self.engine.describe(Describe(name), self.session).rows
        names = ["Field", "Type", "Null", "Key", "Default", "Extra"]
        if full:
            names = [
                "Field",
                "Type",
                "Collation",
                "Null",
                "Key",
                "Default",
                "Extra",
                "Privileges",
                "Comment",
            ]
            definitions = [
                [
                    row[0],
                    row[1],
                    None
                    if "int" in str(row[1]) or "decimal" in str(row[1])
                    else "latin1_swedish_ci",
                    *row[2:],
                    "select,insert,update,references",
                    "",
                ]
                for row in definitions
            ]
        return Result(_text_columns(*names), definitions)

    def _show(self, statement: Show, sql: str) -> Result:
        what = statement.what
        handler = _SHOWS.get(what)
        if handler is None:
            if what.startswith("CREATE "):
                return self._show_create(statement)
            near = sql.split(None, 1)[1] if len(sql.split(None, 1)) > 1 else ""
            raise syntax_error(near, 1)
        result: Result = handler(self, statement)
        return self._filter(result, statement)

    def _filter(self, result: Result, statement: Show) -> Result:
        columns_ = result.columns or []
        rows = result.rows
        if statement.like is not None and columns_:
            rows = [row for row in rows if like(row[0], statement.like, nocase=True)]
        if statement.where is not None:
            evaluator = Evaluator(self.engine, self.session)
            names: list[tuple[str | None, str]] = [(None, item.name) for item in columns_]
            rows = [
                row
                for row in rows
                if truthy(evaluator.value(statement.where, Frame(names, row))) is True
            ]
        return Result(columns_, rows)

    def show_databases(self, statement: Show) -> Result:
        name = "Database" + (f" ({statement.like})" if statement.like else "")
        return Result(
            [column(name, table="SCHEMATA")], [[name_] for name_ in self.dialect.databases()]
        )

    def show_tables(self, statement: Show) -> Result:
        database = statement.target or self.session.database
        if database is None:
            raise self.dialect.no_database()
        names = self.dialect.table_names(database)
        label = f"Tables_in_{database}" + (f" ({statement.like})" if statement.like else "")
        if statement.full:
            kind = "SYSTEM VIEW" if database.lower() == "information_schema" else "BASE TABLE"
            return Result(_text_columns(label, "Table_type"), [[name, kind] for name in names])
        return Result([column(label)], [[name] for name in names])

    def show_columns(self, statement: Show) -> Result:
        return self._describe(self._split_target(statement.target), full=statement.full)

    def show_index(self, statement: Show) -> Result:
        name = self._split_target(statement.target)
        _, table = self.engine.table(name, self.session)
        names = (
            "Table",
            "Non_unique",
            "Key_name",
            "Seq_in_index",
            "Column_name",
            "Collation",
            "Cardinality",
            "Sub_part",
            "Packed",
            "Null",
            "Index_type",
            "Comment",
            "Index_comment",
        )
        rows = [
            [
                name.name,
                0,
                "PRIMARY",
                1,
                item.name,
                "A",
                len(table.rows),
                None,
                None,
                "",
                "BTREE",
                "",
                "",
            ]
            for item in table.columns
            if item.primary
        ]
        return Result(_text_columns(*names), rows)

    def show_variables(self, statement: Show) -> Result:
        rows = [
            [name, show_value(value)]
            for name, value in self.dialect.variables(self.session, scope=statement.scope)
        ]
        return Result(_text_columns("Variable_name", "Value"), rows)

    def show_status(self, statement: Show) -> Result:
        uptime = self.server.uptime
        questions = self.server.questions
        status = {
            "Aborted_clients": uptime // 9_000,
            "Aborted_connects": uptime // 700,
            "Bytes_received": questions * 67 + uptime * 3,
            "Bytes_sent": questions * 410 + uptime * 19,
            "Com_select": questions // 2 + uptime // 40,
            "Connections": self.server.connections + uptime // 300,
            "Created_tmp_disk_tables": uptime // 20_000,
            "Created_tmp_tables": uptime // 400,
            "Innodb_buffer_pool_pages_total": 8191,
            "Innodb_rows_read": uptime * 11,
            "Max_used_connections": 7,
            "Open_files": 31,
            "Open_tables": 112,
            "Opened_tables": 137,
            "Queries": questions + uptime // 3,
            "Questions": questions + uptime // 3,
            "Slow_queries": 0,
            "Ssl_cipher": self.session.settings.get("ssl_cipher", ""),
            "Ssl_version": self.session.settings.get("ssl_version", ""),
            "Threads_cached": 1,
            "Threads_connected": 1,
            "Threads_created": 8,
            "Threads_running": 1,
            "Uptime": uptime,
            "Uptime_since_flush_status": uptime,
        }
        rows = [[name, show_value(value)] for name, value in status.items()]
        return Result(_text_columns("Variable_name", "Value"), rows)

    def show_processlist(self, statement: Show) -> Result:
        names = ("Id", "User", "Host", "db", "Command", "Time", "State", "Info")
        result = [column(name, "int" if name in ("Id", "Time") else "text") for name in names]
        rows = processlist(self.dialect, self.session)
        if not statement.full:
            for row in rows:
                row[7] = None if row[7] is None else to_text(row[7])[:100]
        return Result(result, rows)

    def show_grants(self, statement: Show) -> Result:
        user = statement.target or self.session.user
        if user.upper() == "CURRENT_USER":
            user = self.session.user
        accounts = [account for account in self.source.accounts.values() if account.user == user]
        if not accounts:
            raise SQLError(
                1141, "42000", f"There is no such grant defined for user '{user}' on host '%'"
            )
        account = next((item for item in accounts if item.host == "%"), accounts[0])
        name = f"'{account.user}'@'{account.host}'"
        if account.superuser:
            rows = [
                [f"GRANT ALL PRIVILEGES ON *.* TO {name} WITH GRANT OPTION"],
                [f"GRANT PROXY ON ''@'' TO {name} WITH GRANT OPTION"],
            ]
        else:
            rows = [[f"GRANT USAGE ON *.* TO {name}"]]
        return Result([column(f"Grants for {account.user}@{account.host}")], rows)

    def show_engines(self, statement: Show) -> Result:
        rows = [
            [name, support, comment, transactions, transactions, transactions]
            for name, support, comment, transactions in ENGINES
        ]
        return Result(
            _text_columns("Engine", "Support", "Comment", "Transactions", "XA", "Savepoints"), rows
        )

    def show_plugins(self, statement: Show) -> Result:
        return Result(
            _text_columns("Name", "Status", "Type", "Library", "License"),
            [list(row) for row in PLUGINS],
        )

    def show_charset(self, statement: Show) -> Result:
        result = _text_columns("Charset", "Description", "Default collation", "Maxlen")
        result[3] = column("Maxlen", "int")
        rows = [
            [name, description, collation, length]
            for name, collation, description, length in CHARACTER_SETS
        ]
        return Result(result, rows)

    def show_collation(self, statement: Show) -> Result:
        result = _text_columns("Collation", "Charset", "Id", "Default", "Compiled", "Sortlen")
        return Result(result, [list(row) for row in COLLATIONS])

    def show_warnings(self, statement: Show) -> Result:
        return Result(_text_columns("Level", "Code", "Message"), [])

    def show_privileges(self, statement: Show) -> Result:
        rows = [
            ["Alter", "Tables", "To alter the table"],
            ["Create", "Databases,Tables,Indexes", "To create new databases and tables"],
            ["Create user", "Server Admin", "To create new users"],
            ["Drop", "Databases,Tables", "To drop databases, tables, and views"],
            ["File", "File access on server", "To read and write files on the server"],
            [
                "Grant option",
                "Databases,Tables,Functions,Procedures",
                "To give to other users those privileges you possess",
            ],
            ["Process", "Server Admin", "To view the plain text of currently executing queries"],
            ["Reload", "Server Admin", "To reload or refresh tables, logs and privileges"],
            ["Select", "Tables", "To retrieve rows from table"],
            ["Shutdown", "Server Admin", "To shut down the server"],
            ["Super", "Server Admin", "To use KILL thread, SET GLOBAL, CHANGE MASTER, etc."],
        ]
        return Result(_text_columns("Privilege", "Context", "Comment"), rows)

    def show_master_status(self, statement: Show) -> Result:
        return Result(
            _text_columns(
                "File", "Position", "Binlog_Do_DB", "Binlog_Ignore_DB", "Executed_Gtid_Set"
            ),
            [],
        )

    def show_slave_status(self, statement: Show) -> Result:
        names = (
            "Slave_IO_State",
            "Master_Host",
            "Master_User",
            "Master_Port",
            "Connect_Retry",
            "Master_Log_File",
            "Read_Master_Log_Pos",
            "Slave_IO_Running",
            "Slave_SQL_Running",
            "Last_Error",
        )
        return Result(_text_columns(*names), [])

    def show_binary_logs(self, statement: Show) -> Result:
        raise SQLError(1381, "HY000", "You are not using binary logging")

    def show_table_status(self, statement: Show) -> Result:
        database = statement.target or self.session.database
        if database is None:
            raise self.dialect.no_database()
        tables = self.dialect.catalog.databases.get(database)
        if tables is None:
            raise self.dialect.unknown_database(database)
        created = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.server.started - 86_400))
        names = (
            "Name",
            "Engine",
            "Version",
            "Row_format",
            "Rows",
            "Avg_row_length",
            "Data_length",
            "Max_data_length",
            "Index_length",
            "Data_free",
            "Auto_increment",
            "Create_time",
            "Update_time",
            "Check_time",
            "Collation",
            "Checksum",
            "Create_options",
            "Comment",
        )
        rows = [
            [
                name,
                "InnoDB",
                10,
                "Dynamic",
                len(table.rows),
                table.size // max(len(table.rows), 1),
                16384 * (1 + table.size // 16384),
                0,
                0,
                0,
                table.next_id if any(item.generated for item in table.columns) else None,
                created,
                None,
                None,
                "latin1_swedish_ci",
                None,
                "",
                "",
            ]
            for name, table in sorted(tables.items())
        ]
        return Result(_text_columns(*names), rows)

    def show_empty(self, statement: Show) -> Result:
        names = {
            "TRIGGERS": ("Trigger", "Event", "Table", "Statement", "Timing", "Created"),
            "EVENTS": ("Db", "Name", "Definer", "Time zone", "Type", "Status"),
            "PROCEDURE STATUS": ("Db", "Name", "Type", "Definer", "Modified", "Created"),
            "FUNCTION STATUS": ("Db", "Name", "Type", "Definer", "Modified", "Created"),
            "OPEN TABLES": ("Database", "Table", "In_use", "Name_locked"),
            "ERRORS": ("Level", "Code", "Message"),
        }[statement.what]
        return Result(_text_columns(*names), [])

    def show_innodb_status(self, statement: Show) -> Result:
        stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
        uptime = self.server.uptime
        rule = "=" * 37
        lines = [
            "",
            rule,
            f"{stamp} 0x7f2b1c1f6700 INNODB MONITOR OUTPUT",
            rule,
            "Per second averages calculated from the last 12 seconds",
            "-----------------",
            "BACKGROUND THREAD",
            "-----------------",
            f"srv_master_thread loops: {uptime // 2} srv_active, 0 srv_shutdown, {uptime} srv_idle",
            "----------",
            "SEMAPHORES",
            "----------",
            "OS WAIT ARRAY INFO: reservation count 1",
            "------------",
            "TRANSACTIONS",
            "------------",
            f"Trx id counter {200_000 + self.server.questions}",
            "History list length 0",
            "----------------------------",
            "END OF INNODB MONITOR OUTPUT",
            "============================",
            "",
        ]
        text = "\n".join(lines)
        return Result(_text_columns("Type", "Name", "Status"), [["InnoDB", "", text]])

    def _show_create(self, statement: Show) -> Result:
        what = statement.what
        target = statement.target or ""
        if what in ("CREATE DATABASE", "CREATE SCHEMA"):
            if target not in self.dialect.catalog.databases and not self.dialect.is_system_schema(
                target
            ):
                raise self.dialect.unknown_database(target)
            charset = "utf8" if self.dialect.is_system_schema(target) else "latin1"
            return Result(
                _text_columns("Database", "Create Database"),
                [
                    [
                        target,
                        f"CREATE DATABASE `{target}` /*!40100 DEFAULT CHARACTER SET {charset} */",
                    ]
                ],
            )
        if what == "CREATE TABLE":
            name = self._split_target(target)
            _, table = self.engine.table(name, self.session)
            return Result(
                _text_columns("Table", "Create Table"),
                [[name.name, create_table(name.name, table)]],
            )
        if what == "CREATE USER":
            account = next(
                (item for item in self.source.accounts.values() if item.user == target), None
            )
            if account is None:
                raise SQLError(
                    1396, "HY000", f"Operation SHOW CREATE USER failed for '{target}'@'%'"
                )
            text = (
                f"CREATE USER '{account.user}'@'{account.host}' IDENTIFIED WITH "
                f"'{account.plugin}' AS '{account.authentication_string}' REQUIRE NONE "
                "PASSWORD EXPIRE DEFAULT ACCOUNT " + ("LOCK" if account.locked else "UNLOCK")
            )
            return Result([column(f"CREATE USER for {account.user}@{account.host}")], [[text]])
        if what in ("CREATE FUNCTION", "CREATE PROCEDURE"):
            kind = what.split()[1]
            raise SQLError(1305, "42000", f"{kind} {target} does not exist")
        if what == "CREATE VIEW":
            raise SQLError(1347, "HY000", f"'{self.session.database}.{target}' is not VIEW")
        raise syntax_error(what, 1)

    # SET

    def _set(self, statement: SetStatement) -> None:
        for name, scope, expression in statement.assignments:
            if name.startswith("@") and not name.startswith("@@"):
                value = Evaluator(self.engine, self.session).value(expression, None)
                self.session.variables[name[1:].lower()] = value
                continue
            variable = name.lstrip("@").lower()
            for prefix in ("global.", "session.", "local.", "persist.", "persist_only."):
                if variable.startswith(prefix):
                    scope = prefix[:-1].upper()
                    variable = variable[len(prefix) :]
            if scope == "LOCAL":
                scope = "SESSION"
            if scope in ("PERSIST", "PERSIST_ONLY"):
                raise syntax_error(name, 1)
            self._set_variable(variable, scope, expression)

    def _set_variable(self, variable: str, scope: str | None, expression: Any) -> None:
        dialect = self.dialect
        if variable not in dialect.defaults and variable not in SESSION_ONLY_VARIABLES:
            raise SQLError(1193, "HY000", f"Unknown system variable '{variable}'")
        if variable in READ_ONLY_VARIABLES or variable in ("warning_count", "error_count"):
            raise SQLError(1238, "HY000", f"Variable '{variable}' is a read only variable")
        if variable in GLOBAL_ONLY_VARIABLES and scope != "GLOBAL":
            raise SQLError(
                1229,
                "HY000",
                f"Variable '{variable}' is a GLOBAL variable and should be set with SET GLOBAL",
            )
        if variable in SESSION_ONLY_VARIABLES and scope == "GLOBAL":
            raise SQLError(
                1228,
                "HY000",
                f"Variable '{variable}' is a SESSION variable and can't be used with SET GLOBAL",
            )
        if isinstance(expression, Column) and expression.table is None:
            value: Any = expression.name
        else:
            value = Evaluator(self.engine, self.session).value(expression, None)
        default = dialect.defaults.get(variable)
        if isinstance(value, str) and value.upper() == "DEFAULT":
            value = default
        elif isinstance(default, bool):
            value = _boolean(variable, value)
        elif isinstance(default, int):
            if isinstance(value, str) and not value.strip().lstrip("-").isdigit():
                raise SQLError(1232, "42000", f"Incorrect argument type to variable '{variable}'")
            value = int(to_number(value))
        elif value is None:
            raise SQLError(
                1231, "42000", f"Variable '{variable}' can't be set to the value of 'NULL'"
            )
        else:
            value = to_text(value)
        if variable == "last_insert_id":
            self.session.settings["last_insert_id"] = int(to_number(value))
        elif scope == "GLOBAL":
            self.source.globals[variable] = value
        else:
            self.session.settings[variable] = value

    # Other statements

    def _other(self, statement: Other, sql: str) -> Reply:
        name = operation(statement, sql)
        handler = _OTHERS.get(name)
        if handler is not None:
            reply: Reply = handler(self, statement, sql)
            return reply
        if name in _ACCEPTED:
            return Reply()
        near = sql.strip()
        raise syntax_error(near, 1)

    def _accounts(self, sql: str) -> list[tuple[str, str, str | None]]:
        """The ``'user'@'host'`` names in an account statement, with their passwords."""
        tokens = tokenize(sql, mysql=True)
        found: list[tuple[str, str, str | None]] = []
        position = 0
        keywords = {"USER", "GRANT", "TO", "FOR", "IF", "NOT", "EXISTS", ","}
        while position < len(tokens):
            token = tokens[position]
            if _is_name(token) and _after(tokens, position, keywords):
                user = token.text
                host = "%"
                following = tokens[position + 1]
                if following.kind is Kind.VARIABLE and following.text.startswith("@"):
                    host = following.text[1:] or "%"
                    position += 1
                password = None
                rest = tokens[position + 1 : position + 6]
                words = [item.text.upper() for item in rest]
                if words[:2] == ["IDENTIFIED", "BY"] and len(rest) > 2:
                    password = rest[2].text
                found.append((user, host, password))
            position += 1
        return found

    def create_user(self, statement: Other, sql: str) -> Reply:
        quiet = "EXISTS" in (word.upper() for word in statement.words[:5])
        for user, host, password in self._accounts(sql):
            if (user, host) in self.source.accounts:
                if quiet:
                    continue
                raise SQLError(1396, "HY000", f"Operation CREATE USER failed for '{user}'@'{host}'")
            self.source.accounts[(user, host)] = Account(
                user, host, native_hash(password or ""), created=True, password=password or ""
            )
        return Reply()

    def drop_user(self, statement: Other, sql: str) -> Reply:
        quiet = "EXISTS" in (word.upper() for word in statement.words[:5])
        for user, host, _ in self._accounts(sql):
            if self.source.accounts.pop((user, host), None) is None and not quiet:
                raise SQLError(1396, "HY000", f"Operation DROP USER failed for '{user}'@'{host}'")
        return Reply()

    def alter_user(self, statement: Other, sql: str) -> Reply:
        for user, host, password in self._accounts(sql):
            account = self.source.accounts.get((user, host))
            if account is None:
                raise SQLError(1396, "HY000", f"Operation ALTER USER failed for '{user}'@'{host}'")
            if password is not None:
                account.authentication_string = native_hash(password)
                account.password = password
        return Reply()

    def set_password(self, statement: Other, sql: str) -> Reply:
        password = statement.strings[-1] if statement.strings else ""
        accounts = self._accounts(sql)
        user, host = (accounts[0][0], accounts[0][1]) if accounts else (self.session.user, "%")
        account = self.source.accounts.get((user, host))
        if account is None:
            raise SQLError(1133, "42000", "Can't find any matching row in the user table")
        account.authentication_string = native_hash(password)
        account.password = password
        return Reply()

    def grant(self, statement: Other, sql: str) -> Reply:
        words = [word.upper() for word in statement.words]
        everything = "ALL" in words[:3] and "*.*" in sql.replace(" ", "")
        for user, host, password in self._accounts(sql):
            account = self.source.accounts.get((user, host))
            if account is None:
                if password is None:
                    raise SQLError(1133, "42000", "Can't find any matching row in the user table")
                account = Account(
                    user, host, native_hash(password), created=True, password=password
                )
                self.source.accounts[(user, host)] = account
            account.superuser = account.superuser or everything
        return Reply()

    def create_function(self, statement: Other, sql: str) -> Reply:
        words = [word.upper() for word in statement.words]
        if "SONAME" in words:
            library = statement.strings[-1] if statement.strings else ""
            raise _library_error(library)
        if self.session.database is None:
            raise self.dialect.no_database()
        return Reply()

    def install_plugin(self, statement: Other, sql: str) -> Reply:
        library = statement.strings[-1] if statement.strings else ""
        raise _library_error(library)

    def uninstall_plugin(self, statement: Other, sql: str) -> Reply:
        name = statement.words[2] if len(statement.words) > 2 else ""
        raise SQLError(1305, "42000", f"PLUGIN {name} does not exist")

    def kill(self, statement: Other, sql: str) -> Reply:
        numbers = [token for token in tokenize(sql, mysql=True) if token.kind is Kind.NUMBER]
        if numbers:
            target = int(numbers[0].text)
        elif "CONNECTION_ID" in (word.upper() for word in statement.words):
            target = self.session.connection_id
        else:
            raise syntax_error(sql, 1)
        if target != self.session.connection_id:
            raise SQLError(1094, "HY000", f"Unknown thread id: {target}")
        interrupted = SQLError(1317, "70100", "Query execution was interrupted")
        if "QUERY" in (word.upper() for word in statement.words[:2]):
            raise interrupted
        return Reply(error=interrupted, close=True)

    def shutdown(self, statement: Other, sql: str) -> Reply:
        return Reply(close=True)

    def change_master(self, statement: Other, sql: str) -> Reply:
        self.source.master = statement.strings[0] if statement.strings else ""
        return Reply()

    def start_slave(self, statement: Other, sql: str) -> Reply:
        if self.source.master is None:
            raise SQLError(
                1200,
                "HY000",
                "The server is not configured as slave; "
                "fix in config file or with CHANGE MASTER TO",
            )
        return Reply()

    def reset_master(self, statement: Other, sql: str) -> Reply:
        raise SQLError(1186, "HY000", "Binlog closed, cannot RESET MASTER")

    def call(self, statement: Other, sql: str) -> Reply:
        procedure = statement.words[1] if len(statement.words) > 1 else ""
        if self.session.database is None and "." not in procedure:
            raise self.dialect.no_database()
        qualified = procedure if "." in procedure else f"{self.session.database}.{procedure}"
        raise SQLError(1305, "42000", f"PROCEDURE {qualified} does not exist")

    def explain(self, statement: Other, sql: str) -> Reply:
        words = statement.words
        if len(words) > 1 and words[1].upper() not in (
            "SELECT",
            "INSERT",
            "UPDATE",
            "DELETE",
            "REPLACE",
            "EXTENDED",
            "PARTITIONS",
            "FORMAT",
        ):
            return Reply(self._describe(self._split_target(words[1]), full=False))
        names = (
            "id",
            "select_type",
            "table",
            "partitions",
            "type",
            "possible_keys",
            "key",
            "key_len",
            "ref",
            "rows",
            "filtered",
            "Extra",
        )
        row = [1, "SIMPLE", None, None, None, None, None, None, None, None, None, "No tables used"]
        result = _text_columns(*names)
        result[0] = column("id", "int")
        return Reply(Result(result, [row]))

    def check_table(self, statement: Other, sql: str) -> Reply:
        operation_ = statement.words[0].lower()
        rows = []
        for name in _table_names(sql):
            database, _ = self.engine.table(name, self.session)
            message = "Table is already up to date" if operation_ == "optimize" else "OK"
            rows.append([f"{database}.{name.name}", operation_, "status", message])
        return Reply(Result(_text_columns("Table", "Op", "Msg_type", "Msg_text"), rows))

    def rename_table(self, statement: Other, sql: str) -> Reply:
        names = _table_names(sql)
        if not names or len(names) % 2:
            raise syntax_error(sql, 1)
        for position in range(0, len(names), 2):
            self._rename(names[position], names[position + 1])
        return Reply()

    def alter_table(self, statement: Other, sql: str) -> Reply:
        names = _table_names(sql)
        if not names:
            raise syntax_error(sql, 1)
        self.engine.writable(names[0], self.session)
        upper = [word.upper() for word in statement.words]
        if "RENAME" in upper and len(names) > 1:
            self._rename(names[0], names[-1])
        return Reply(info="Records: 0  Duplicates: 0  Warnings: 0")

    def _rename(self, old: TableName, new: TableName) -> None:
        database, table = self.engine.writable(old, self.session)
        target_database = self.dialect.resolve_schema(new.schema, self.session)
        if self.dialect.is_system_schema(target_database):
            raise access_denied(self.session, target_database)
        tables = self.dialect.catalog.databases.get(target_database)
        if tables is None:
            raise self.dialect.unknown_database(target_database)
        if new.name in tables:
            raise self.dialect.table_exists(new.name)
        source_tables = self.dialect.catalog.databases[database]
        key = next(key for key, value in source_tables.items() if value is table)
        del source_tables[key]
        tables[new.name] = table

    def set_other(self, statement: Other, sql: str) -> Reply:
        words = [word.upper() for word in statement.words]
        if words[1:2] == ["NAMES"] and len(statement.words) > 2:
            charset = statement.words[2].lower()
            for variable in (
                "character_set_client",
                "character_set_connection",
                "character_set_results",
            ):
                self.session.settings[variable] = charset
        if words[1:2] == ["PASSWORD"]:
            return self.set_password(statement, sql)
        return Reply()


def create_table(name: str, table: Table) -> str:
    """The definition ``SHOW CREATE TABLE`` prints."""
    lines = []
    for item in table.columns:
        parts = [f"  `{item.name}` {item.type_name}"]
        if item.not_null:
            parts.append("NOT NULL")
        if item.generated:
            parts.append("AUTO_INCREMENT")
        elif item.default is not None:
            parts.append(f"DEFAULT '{to_text(item.default)}'")
        elif not item.not_null:
            parts.append("DEFAULT NULL")
        lines.append(" ".join(parts))
    keys = [f"`{item.name}`" for item in table.columns if item.primary]
    if keys:
        lines.append(f"  PRIMARY KEY ({','.join(keys)})")
    options = "ENGINE=InnoDB"
    if any(item.generated for item in table.columns):
        options += f" AUTO_INCREMENT={table.next_id}"
    options += " DEFAULT CHARSET=latin1"
    return f"CREATE TABLE `{name}` (\n" + ",\n".join(lines) + f"\n) {options}"


_NOT_NAMES = frozenset(
    {
        "TABLE",
        "TABLES",
        "TO",
        "AS",
        "RENAME",
        "QUICK",
        "FAST",
        "MEDIUM",
        "EXTENDED",
        "CHANGED",
        "NO_WRITE_TO_BINLOG",
        "LOCAL",
        "FOR",
        "UPGRADE",
        "USE_FRM",
    }
)


def _table_names(sql: str) -> list[TableName]:
    """Table names after the first two keywords of statements such as ``RENAME TABLE``."""
    tokens = tokenize(sql, mysql=True)[2:]
    names: list[TableName] = []
    position = 0
    while position < len(tokens):
        token = tokens[position]
        if token.kind in (Kind.WORD, Kind.QUOTED) and not (
            token.kind is Kind.WORD and token.text.upper() in _NOT_NAMES
        ):
            following = tokens[position + 1] if position + 1 < len(tokens) else None
            if (
                following is not None
                and following.kind is Kind.OPERATOR
                and following.text == "."
                and position + 2 < len(tokens)
            ):
                names.append(TableName(token.text, tokens[position + 2].text))
                position += 3
                continue
            names.append(TableName(None, token.text))
        elif token.kind is Kind.WORD and token.text.upper() in ("ADD", "MODIFY", "DROP", "CHANGE"):
            break
        position += 1
    return names


def _boolean(variable: str, value: Any) -> bool:
    text = to_text(value).upper()
    if text in ("ON", "1", "TRUE"):
        return True
    if text in ("OFF", "0", "FALSE"):
        return False
    raise SQLError(
        1231, "42000", f"Variable '{variable}' can't be set to the value of '{to_text(value)}'"
    )


def _secure_file_priv() -> SQLError:
    return SQLError(
        1290,
        "HY000",
        "The MySQL server is running with the --secure-file-priv option "
        "so it cannot execute this statement",
    )


def _library_error(library: str) -> SQLError:
    if "/" in library or "\\" in library:
        return SQLError(1124, "HY000", "No paths allowed for shared library")
    return SQLError(
        1126,
        "HY000",
        f"Can't open shared library '{library}' (errno: 11 {PLUGIN_DIR}{library}: cannot open "
        "shared object file: No such file or directory)",
    )


def _is_name(token: Token) -> bool:
    return token.kind in (Kind.STRING, Kind.QUOTED, Kind.WORD)


def _after(tokens: list[Token], position: int, keywords: set[str]) -> bool:
    """Whether the token before ``position`` introduces an account name."""
    if position == 0:
        return False
    previous = tokens[position - 1]
    if previous.kind is Kind.OPERATOR:
        return previous.text == "," and _in_account_list(tokens, position)
    if previous.kind is not Kind.WORD or previous.text.upper() not in keywords:
        return False
    if tokens[position].kind is Kind.WORD and tokens[position].text.upper() in (
        "IF",
        "NOT",
        "EXISTS",
        "CURRENT_USER",
    ):
        return False
    return previous.text.upper() != "GRANT" and not (
        previous.text.upper() == "TO" and _renaming(tokens, position)
    )


def _in_account_list(tokens: list[Token], position: int) -> bool:
    for token in reversed(tokens[:position]):
        if token.kind is Kind.WORD and token.text.upper() in ("USER", "TO", "FOR", "EXISTS"):
            return True
        if token.kind is Kind.WORD and token.text.upper() in ("ON", "IDENTIFIED", "WITH", "BY"):
            return False
    return False


def _renaming(tokens: list[Token], position: int) -> bool:
    return any(token.is_word("RENAME") for token in tokens[:position])


_SHOWS: dict[str, Any] = {
    "DATABASES": Executor.show_databases,
    "SCHEMAS": Executor.show_databases,
    "TABLES": Executor.show_tables,
    "COLUMNS": Executor.show_columns,
    "FIELDS": Executor.show_columns,
    "INDEX": Executor.show_index,
    "INDEXES": Executor.show_index,
    "KEYS": Executor.show_index,
    "VARIABLES": Executor.show_variables,
    "STATUS": Executor.show_status,
    "PROCESSLIST": Executor.show_processlist,
    "GRANTS": Executor.show_grants,
    "ENGINES": Executor.show_engines,
    "STORAGE ENGINES": Executor.show_engines,
    "PLUGINS": Executor.show_plugins,
    "CHARACTER SET": Executor.show_charset,
    "CHARSET": Executor.show_charset,
    "COLLATION": Executor.show_collation,
    "WARNINGS": Executor.show_warnings,
    "PRIVILEGES": Executor.show_privileges,
    "MASTER STATUS": Executor.show_master_status,
    "SLAVE STATUS": Executor.show_slave_status,
    "BINARY LOGS": Executor.show_binary_logs,
    "MASTER LOGS": Executor.show_binary_logs,
    "TABLE STATUS": Executor.show_table_status,
    "TRIGGERS": Executor.show_empty,
    "EVENTS": Executor.show_empty,
    "PROCEDURE STATUS": Executor.show_empty,
    "FUNCTION STATUS": Executor.show_empty,
    "OPEN TABLES": Executor.show_empty,
    "ERRORS": Executor.show_empty,
    "ENGINE INNODB STATUS": Executor.show_innodb_status,
}
_OTHERS: dict[str, Any] = {
    "CREATE USER": Executor.create_user,
    "DROP USER": Executor.drop_user,
    "ALTER USER": Executor.alter_user,
    "SET PASSWORD": Executor.set_password,
    "GRANT": Executor.grant,
    "CREATE FUNCTION": Executor.create_function,
    "CREATE AGGREGATE": Executor.create_function,
    "INSTALL PLUGIN": Executor.install_plugin,
    "UNINSTALL PLUGIN": Executor.uninstall_plugin,
    "KILL": Executor.kill,
    "SHUTDOWN": Executor.shutdown,
    "CHANGE MASTER": Executor.change_master,
    "START SLAVE": Executor.start_slave,
    "STOP SLAVE": Executor.start_slave,
    "RESET MASTER": Executor.reset_master,
    "CALL": Executor.call,
    "EXPLAIN": Executor.explain,
    "CHECK TABLE": Executor.check_table,
    "ANALYZE TABLE": Executor.check_table,
    "OPTIMIZE TABLE": Executor.check_table,
    "REPAIR TABLE": Executor.check_table,
    "RENAME TABLE": Executor.rename_table,
    "ALTER TABLE": Executor.alter_table,
    "SET": Executor.set_other,
}
_ACCEPTED = frozenset(
    {
        "RENAME USER",
        "REVOKE",
        "FLUSH",
        "PURGE",
        "CREATE VIEW",
        "CREATE INDEX",
        "CREATE TRIGGER",
        "CREATE EVENT",
        "CREATE PROCEDURE",
        "CREATE DEFINER",
        "CREATE ALGORITHM",
        "DROP VIEW",
        "DROP INDEX",
        "DROP TRIGGER",
        "DROP EVENT",
        "DROP PROCEDURE",
        "DROP FUNCTION",
        "LOCK TABLES",
        "LOCK TABLE",
        "UNLOCK TABLES",
        "UNLOCK TABLE",
        "SAVEPOINT",
        "RELEASE",
        "XA",
        "HANDLER",
        "DO",
        "PREPARE",
        "EXECUTE",
        "DEALLOCATE",
        "HELP",
        "CACHE",
        "RESET QUERY",
        "ALTER DATABASE",
        "ALTER SCHEMA",
        "ALTER EVENT",
        "ALTER VIEW",
        "ALTER FUNCTION",
        "ALTER PROCEDURE",
        "SIGNAL",
        "RESIGNAL",
    }
)
