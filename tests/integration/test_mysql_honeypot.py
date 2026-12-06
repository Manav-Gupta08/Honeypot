import asyncio
import struct
from collections.abc import Callable
from typing import Any, TypeVar

import pymysql
import pytest
from pymysql.constants import CLIENT, COMMAND

from honeypot.telemetry.events import Event, EventType
from tests.integration.conftest import PluginStarter, RunningPlugin

T = TypeVar("T")


async def in_thread(function: Callable[[], T]) -> T:
    """Run a blocking PyMySQL client off the event loop the honeypot runs on."""
    return await asyncio.to_thread(function)


def connect(running: RunningPlugin, **options: Any) -> Any:
    options.setdefault("user", "root")
    options.setdefault("password", "password")
    return pymysql.connect(host="127.0.0.1", port=running.port(), connect_timeout=5, **options)


def fetch(connection: Any, sql: str, parameters: Any = None) -> list[tuple[Any, ...]]:
    with connection.cursor() as cursor:
        cursor.execute(sql, parameters)
        return list(cursor.fetchall())


def error_code(connection: Any, sql: str) -> int:
    with pytest.raises(pymysql.MySQLError) as raised:
        fetch(connection, sql)
    code: int = raised.value.args[0]
    return code


def queries(running: RunningPlugin) -> list[Event]:
    return running.events(EventType.DATABASE_QUERY)


def findings(running: RunningPlugin) -> dict[str, Event]:
    return {event.data["rule_id"]: event for event in running.events(EventType.EXPLOIT_ATTEMPT)}


async def test_queries_and_data_kept_per_source(start_plugin: PluginStarter) -> None:
    running = await start_plugin("mysql")

    def first() -> None:
        connection = connect(running, database="shop", program_name="probe")
        try:
            assert connection.get_server_info() == "5.7.44"
            assert fetch(connection, "SHOW DATABASES") == [
                ("information_schema",),
                ("mysql",),
                ("performance_schema",),
                ("shop",),
                ("sys",),
            ]
            assert fetch(
                connection,
                "SELECT c.first_name, o.total FROM customers c JOIN orders o "
                "ON o.customer_id = c.id WHERE o.total > 100",
            ) == [("Omar", 240)]
            assert fetch(connection, "SELECT count(*) FROM customers") == [(4,)]
            fetch(
                connection,
                "INSERT INTO customers (first_name, last_name, email) "
                "VALUES ('Ana', 'Silva', 'ana@example.com')",
            )
            assert fetch(connection, "SELECT last_insert_id()") == [(5,)]
            assert error_code(connection, "SELECT * FROM nosuch") == 1146
            assert error_code(connection, "SELECT nosuch FROM users") == 1054
            assert error_code(connection, "SELEC 1") == 1064
        finally:
            connection.close()

    def second() -> None:
        connection = connect(running, database="shop")
        try:
            rows = fetch(connection, "SELECT first_name FROM customers WHERE id = %s", (5,))
            assert rows == [("Ana",)]
        finally:
            connection.close()

    await in_thread(first)
    await in_thread(second)
    await running.flush()
    (identified, *_) = running.events(EventType.CLIENT_IDENTIFIED)
    assert identified.data["software"].startswith("pymysql")
    assert "program_name=probe" in identified.data["detail"]
    (insert,) = [event for event in queries(running) if event.data["operation"] == "INSERT"]
    assert insert.data["database"] == "shop"
    assert "database:write" in insert.tags
    (missing,) = [event for event in queries(running) if "nosuch" in event.data["statement"]][:1]
    assert missing.data["error"] == "ERROR 1146 (42S02): Table 'shop.nosuch' doesn't exist"
    enumerated = {event.data["rule_id"] for event in running.events(EventType.SERVICE_ENUMERATED)}
    assert "mysql-schema-enumeration" in enumerated


async def test_logins_and_created_accounts(start_plugin: PluginStarter) -> None:
    running = await start_plugin("mysql")

    def attack() -> None:
        with pytest.raises(pymysql.err.OperationalError) as refused:
            connect(running, password="")
        assert refused.value.args[0] == 1045
        root = connect(running, password="123456")
        try:
            fetch(root, "CREATE USER 'bot'@'%' IDENTIFIED BY 'botpass'")
            fetch(root, "GRANT ALL PRIVILEGES ON *.* TO 'bot'@'%'")
        finally:
            root.close()
        bot = connect(running, user="bot", password="botpass")
        try:
            assert fetch(bot, "SELECT current_user()") == [("bot@%",)]
        finally:
            bot.close()
        with pytest.raises(pymysql.err.OperationalError):
            connect(running, user="bot", password="wrong")

    await in_thread(attack)
    await running.flush()
    attempts = [
        (event.data["username"], event.data["password"])
        for event in running.events(EventType.AUTHENTICATION_ATTEMPT)
    ]
    assert attempts == [("root", ""), ("root", "123456"), ("bot", "botpass"), ("bot", None)]
    successes = [
        event.data["username"] for event in running.events(EventType.AUTHENTICATION_SUCCESS)
    ]
    assert successes == ["root", "bot"]
    assert findings(running)["mysql-account-change"].data["category"] == "persistence"


async def test_clear_text_logins(start_plugin: PluginStarter) -> None:
    running = await start_plugin(
        "mysql",
        {"tls": False, "auth_plugin": "mysql_clear_password", "credentials": [{"username": "*"}]},
    )

    def login() -> None:
        connect(running, user="admin", password="S3cret!").close()

    await in_thread(login)
    await running.flush()
    (attempt,) = running.events(EventType.AUTHENTICATION_ATTEMPT)
    assert attempt.data["method"] == "mysql_clear_password"
    assert attempt.data["password"] == "S3cret!"


async def test_file_and_code_execution_attacks(start_plugin: PluginStarter) -> None:
    running = await start_plugin("mysql")

    def attack() -> None:
        connection = connect(running)
        try:
            assert error_code(connection, "SELECT 'x' INTO OUTFILE '/var/www/html/s.php'") == 1290
            fetch(connection, "SELECT '<?php ?>' INTO OUTFILE '/var/lib/mysql-files/a.txt'")
            assert fetch(connection, "SELECT load_file('/var/lib/mysql-files/a.txt')") == [
                ("<?php ?>\n",)
            ]
            code = error_code(
                connection, "CREATE FUNCTION sys_exec RETURNS int SONAME 'lib_mysqludf_sys.so'"
            )
            assert code == 1126
            fetch(connection, "SET GLOBAL general_log_file = '/var/www/html/x.php'")
            assert fetch(connection, "SELECT @@general_log_file") == [("/var/www/html/x.php",)]
            assert error_code(connection, "SET @@version = 'x'") == 1238
        finally:
            connection.close()

    await in_thread(attack)
    await running.flush()
    found = findings(running)
    assert found["mysql-file-write"].data["category"] == "file_write"
    assert found["mysql-file-read"].data["category"] == "file_read"
    assert found["mysql-user-defined-function"].data["category"] == "code_execution"
    assert found["mysql-configuration-change"].data["category"] == "configuration_tampering"


async def test_ransom_attack_is_recorded(start_plugin: PluginStarter) -> None:
    running = await start_plugin("mysql")

    def attack() -> None:
        connection = connect(running, client_flag=CLIENT.MULTI_STATEMENTS)
        try:
            fetch(connection, "DROP DATABASE shop")
            fetch(connection, "CREATE DATABASE README")
            fetch(connection, "CREATE TABLE README.WARNING (id int, warning text)")
            fetch(
                connection,
                "INSERT INTO README.WARNING VALUES (1, 'To recover your lost databases send "
                "0.03 BTC to bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh')",
            )
            assert ("shop",) not in fetch(connection, "SHOW DATABASES")
        finally:
            connection.close()

    await in_thread(attack)
    await running.flush()
    assert findings(running)["database-ransom-note"].data["confidence"] == "high"
    (drop,) = [event for event in queries(running) if event.data["operation"] == "DROP DATABASE"]
    assert "database:destruction" in drop.tags


async def test_prepared_statements_record_parameters(start_plugin: PluginStarter) -> None:
    running = await start_plugin("mysql", {"tls": False})

    def prepared() -> list[bytes]:
        connection = connect(running, database="shop")
        try:
            sql = "SELECT id, first_name FROM customers WHERE id > ? AND plan = ?"
            connection._execute_command(COMMAND.COM_STMT_PREPARE, sql)
            first = connection._read_packet()
            identifier, columns, parameters = struct.unpack("<IHH", first._data[1:9])
            assert (columns, parameters) == (2, 2)
            for _ in range(parameters + 1 + columns + 1):
                connection._read_packet()
            body = struct.pack("<IBI", identifier, 0, 1) + b"\x00\x01"
            body += struct.pack("<HH", 8, 253) + struct.pack("<q", 1) + b"\x08business"
            connection._execute_command(COMMAND.COM_STMT_EXECUTE, body)
            connection._read_packet()
            for _ in range(columns + 1):
                connection._read_packet()
            rows = []
            while not (packet := connection._read_packet()).is_eof_packet():
                rows.append(bytes(packet._data))
            return rows
        finally:
            connection.close()

    rows = await in_thread(prepared)
    assert len(rows) == 1
    assert rows[0].endswith(b"\x03Mei")
    await running.flush()
    (execute,) = [event for event in queries(running) if "plan = ?" in event.data["statement"]][1:]
    assert execute.data["statement"].endswith('-- parameters: [1, "business"]')


async def test_another_protocol_is_refused(start_plugin: PluginStarter) -> None:
    running = await start_plugin("mysql", {"tls": False})
    reader, writer = await asyncio.open_connection("127.0.0.1", running.port())
    try:
        await reader.read(4096)
        writer.write(b"GET / HTTP/1.1\r\nHost: db\r\n\r\n")
        await writer.drain()
        reply = await asyncio.wait_for(reader.read(4096), 5)
    finally:
        writer.close()
        await writer.wait_closed()
    assert b"Got packets out of order" in reply
    await running.flush()
    (violation,) = running.events(EventType.PROTOCOL_VIOLATION)
    assert violation.data["reason"] == "mysql_protocol_error"
    assert violation.data["detail"].startswith("GET / HTTP/1.1")
