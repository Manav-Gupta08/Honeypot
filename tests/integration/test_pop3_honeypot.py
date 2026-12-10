import asyncio
import hashlib
import poplib
import ssl
from typing import Any

import pytest

from honeypot.telemetry.events import EventType
from tests.integration.conftest import PluginStarter, RunningPlugin

ANY_LOGIN = [{"username": "*"}]


@pytest.fixture
async def pop3(start_plugin: PluginStarter) -> RunningPlugin:
    return await start_plugin("pop3", {"failure_delay_seconds": 0, "credentials": ANY_LOGIN})


async def in_thread(function: Any, *args: Any) -> Any:
    return await asyncio.to_thread(function, *args)


async def raw_session(port: int, lines: list[bytes]) -> bytes:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    received = bytearray(await asyncio.wait_for(reader.readline(), 5))
    for line in lines:
        writer.write(line)
        await writer.drain()
    writer.write(b"QUIT\r\n")
    await writer.drain()
    received += await asyncio.wait_for(reader.read(), 5)
    writer.close()
    return bytes(received)


async def test_login_and_read_mail(pop3: RunningPlugin) -> None:
    def session() -> tuple[bytes, tuple[int, int], list[bytes], list[bytes], list[bytes]]:
        client = poplib.POP3("127.0.0.1", pop3.port(), timeout=5)
        greeting = client.getwelcome()
        client.user("alice")
        client.pass_("hunter2")
        stat = client.stat()
        listing = client.list()[1]
        _, message, _ = client.retr(1)
        client.quit()
        return greeting, stat, listing, message, []

    greeting, stat, listing, message, _ = await in_thread(session)
    assert greeting == b"+OK Dovecot ready."
    assert stat[0] == 3
    assert len(listing) == 3
    assert b"Subject: Your mailbox has been migrated" in message
    assert b"To: alice@example.com" in message
    await pop3.flush()
    (attempt,) = pop3.events(EventType.AUTHENTICATION_ATTEMPT)
    assert attempt.data["method"] == "password"
    assert attempt.data["username"] == "alice"
    assert attempt.data["password"] == "hunter2"
    (download,) = pop3.events(EventType.FILE_DOWNLOADED)
    assert download.data["filename"] == "message-1.eml"
    assert download.data["content_type"] == "message/rfc822"
    commands = [item.data["command"] for item in pop3.events(EventType.COMMAND_EXECUTED)]
    assert "PASS" in commands
    assert not any("hunter2" in command for command in commands)


async def test_retr_matches_the_recorded_hash(pop3: RunningPlugin) -> None:
    def session() -> bytes:
        client = poplib.POP3("127.0.0.1", pop3.port(), timeout=5)
        client.user("a")
        client.pass_("b")
        _, lines, _ = client.retr(2)
        client.quit()
        return b"\r\n".join(lines) + b"\r\n"

    received = await in_thread(session)
    await pop3.flush()
    (download,) = pop3.events(EventType.FILE_DOWNLOADED)
    assert download.data["sha256"] == hashlib.sha256(received).hexdigest()
    assert download.data["size"] == len(received)


async def test_delete_reset_top_and_uidl(pop3: RunningPlugin) -> None:
    def session() -> tuple[tuple[int, int], tuple[int, int], int, list[bytes], list[bytes]]:
        client = poplib.POP3("127.0.0.1", pop3.port(), timeout=5)
        client.user("a")
        client.pass_("b")
        client.dele(1)
        after_delete = client.stat()
        client.rset()
        after_reset = client.stat()
        top = client.top(2, 1)[1]
        uidl = client.uidl()[1]
        missing = 0
        client.dele(2)
        try:
            client.retr(2)
        except poplib.error_proto:
            missing = 1
        client.quit()
        return after_delete, after_reset, missing, top, uidl

    after_delete, after_reset, missing, top, uidl = await in_thread(session)
    assert after_delete[0] == 2
    assert after_reset[0] == 3
    assert missing == 1
    assert top[-1] == b"Hi,"
    assert len(uidl) == 3


async def test_commands_need_a_login(pop3: RunningPlugin) -> None:
    output = await raw_session(pop3.port(), [b"STAT\r\n", b"RETR 1\r\n", b"PASS x\r\n"])
    assert output.count(b"-ERR Authentication required.") == 2
    assert b"-ERR No username given." in output


async def test_failed_logins_close_the_connection(start_plugin: PluginStarter) -> None:
    server = await start_plugin("pop3", {"failure_delay_seconds": 0})
    output = await raw_session(server.port(), [b"USER root\r\n", b"PASS toor\r\n"] * 3)
    assert output.count(b"-ERR [AUTH] Authentication failed.") == 3
    assert b"Too many failures" in output
    await server.flush()
    assert len(server.events(EventType.AUTHENTICATION_ATTEMPT)) == 3
    assert server.events(EventType.AUTHENTICATION_SUCCESS) == []


async def test_sasl_logins_are_recorded(pop3: RunningPlugin) -> None:
    output = await raw_session(
        pop3.port(),
        [b"AUTH PLAIN AGFsaWNlAHB3\r\n", b"AUTH\r\n"],
    )
    assert b"+OK Logged in." in output
    await pop3.flush()
    (attempt,) = pop3.events(EventType.AUTHENTICATION_ATTEMPT)
    assert attempt.data["method"] == "plain"
    assert attempt.data["username"] == "alice"
    assert attempt.data["password"] == "pw"


async def test_sasl_login_exchange(pop3: RunningPlugin) -> None:
    output = await raw_session(pop3.port(), [b"AUTH LOGIN\r\n", b"Ym9i\r\n", b"cHc=\r\n"])
    assert b"+ VXNlcm5hbWU6" in output
    assert b"+ UGFzc3dvcmQ6" in output
    await pop3.flush()
    (attempt,) = pop3.events(EventType.AUTHENTICATION_ATTEMPT)
    assert (attempt.data["method"], attempt.data["username"]) == ("login", "bob")


async def test_capabilities_change_with_state(pop3: RunningPlugin) -> None:
    before = await raw_session(pop3.port(), [b"CAPA\r\n"])
    assert b"STLS" in before
    assert b"USER" in before
    after = await raw_session(pop3.port(), [b"USER a\r\n", b"PASS b\r\n", b"CAPA\r\n"])
    capabilities = after.split(b"Capability list follows")[1]
    assert b"USER" not in capabilities
    assert b"STLS" not in capabilities


async def test_stls_then_login(pop3: RunningPlugin) -> None:
    def session() -> tuple[int, int]:
        client = poplib.POP3("127.0.0.1", pop3.port(), timeout=5)
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        client.stls(context=context)
        client.user("alice")
        client.pass_("x")
        count = client.stat()[0]
        client.quit()
        return count, 0

    assert (await in_thread(session))[0] == 3


async def test_commands_sent_with_stls_are_dropped(pop3: RunningPlugin) -> None:
    reader, writer = await asyncio.open_connection("127.0.0.1", pop3.port())
    await reader.readline()
    writer.write(b"STLS\r\nUSER x\r\n")
    await writer.drain()
    assert (await reader.readline()).startswith(b"+OK Begin TLS")
    writer.close()
    await pop3.flush()
    (finding,) = pop3.events(EventType.EXPLOIT_ATTEMPT)
    assert finding.data["rule_id"] == "pop3-stls-injection"


async def test_stls_can_be_turned_off(start_plugin: PluginStarter) -> None:
    server = await start_plugin("pop3", {"tls": False})
    output = await raw_session(server.port(), [b"CAPA\r\n", b"STLS\r\n"])
    assert b"STLS\r\n.\r\n" not in output
    assert b"-ERR TLS support isn't enabled." in output


async def test_unknown_commands_and_long_lines(pop3: RunningPlugin) -> None:
    output = await raw_session(pop3.port(), [b"WHAT\r\n", b"GET / HTTP/1.1\r\n"])
    assert output.count(b"-ERR Unknown command.") == 2
    await pop3.flush()
    reasons = [item.data["reason"] for item in pop3.events(EventType.PROTOCOL_VIOLATION)]
    assert reasons == ["unknown_command", "unknown_command"]


async def test_long_line_closes_the_connection(pop3: RunningPlugin) -> None:
    output = await raw_session(pop3.port(), [b"NOOP " + b"A" * 5000 + b"\r\n"])
    assert b"-ERR Line too long." in output


async def test_too_many_errors_close_the_connection(start_plugin: PluginStarter) -> None:
    server = await start_plugin("pop3", {"max_errors": 3})
    output = await raw_session(server.port(), [b"X\r\n"] * 5)
    assert b"Too many errors" in output


async def test_custom_messages(start_plugin: PluginStarter) -> None:
    server = await start_plugin(
        "pop3",
        {
            "credentials": ANY_LOGIN,
            "domain": "corp.test",
            "messages": [
                {"sender": "Boss <boss@corp.test>", "subject": "Hello", "body": ".dot\n..two\n"}
            ],
        },
    )

    def session() -> list[bytes]:
        client = poplib.POP3("127.0.0.1", server.port(), timeout=5)
        client.user("carol")
        client.pass_("x")
        lines = client.retr(1)[1]
        client.quit()
        return lines

    lines = await in_thread(session)
    assert lines[-2:] == [b".dot", b"..two"]
    assert b"To: carol@corp.test" in lines
