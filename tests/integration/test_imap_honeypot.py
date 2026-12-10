import asyncio
import hashlib
import imaplib
import ssl
from typing import Any

import pytest

from honeypot.telemetry.events import EventType
from tests.integration.conftest import PluginStarter, RunningPlugin

ANY_LOGIN = [{"username": "*"}]


@pytest.fixture
async def imap(start_plugin: PluginStarter) -> RunningPlugin:
    return await start_plugin("imap", {"failure_delay_seconds": 0, "credentials": ANY_LOGIN})


async def in_thread(function: Any, *args: Any) -> Any:
    return await asyncio.to_thread(function, *args)


def connect(port: int) -> imaplib.IMAP4:
    return imaplib.IMAP4("127.0.0.1", port, timeout=5)


async def raw_session(port: int, lines: list[bytes]) -> bytes:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    received = bytearray(await asyncio.wait_for(reader.readline(), 5))
    for line in lines:
        writer.write(line)
        await writer.drain()
    writer.write(b"z LOGOUT\r\n")
    await writer.drain()
    received += await asyncio.wait_for(reader.read(), 5)
    writer.close()
    return bytes(received)


LOGIN = b'a LOGIN "alice" "pw"\r\n'


async def test_greeting_login_and_select(imap: RunningPlugin) -> None:
    def session() -> tuple[bytes, list[Any], list[Any], list[Any]]:
        client = connect(imap.port())
        greeting = client.welcome
        client.login("alice", "hunter2")
        listing = client.list()[1]
        selected = client.select("INBOX")[1]
        status = client.status("INBOX", "(MESSAGES UNSEEN)")[1]
        client.logout()
        return greeting, listing, selected, status

    greeting, listing, selected, status = await in_thread(session)
    assert greeting.startswith(b"* OK [CAPABILITY IMAP4rev1")
    assert b"Dovecot ready." in greeting
    assert len(listing) == 5
    assert selected == [b"3"]
    assert status == [b'"INBOX" (MESSAGES 3 UNSEEN 3)']
    await imap.flush()
    (attempt,) = imap.events(EventType.AUTHENTICATION_ATTEMPT)
    assert attempt.data["method"] == "password"
    assert (attempt.data["username"], attempt.data["password"]) == ("alice", "hunter2")
    commands = [item.data["command"] for item in imap.events(EventType.COMMAND_EXECUTED)]
    assert "LOGIN alice" in commands
    assert not any("hunter2" in command for command in commands)


async def test_fetch_search_and_flags(imap: RunningPlugin) -> None:
    def session() -> dict[str, Any]:
        client = connect(imap.port())
        client.login("alice", "x")
        client.select("INBOX")
        out: dict[str, Any] = {}
        out["search"] = client.search(None, "SUBJECT", "invoice")[1]
        out["unseen"] = client.search(None, "UNSEEN")[1]
        out["uid"] = client.uid("SEARCH", "ALL")[1]
        out["envelope"] = client.fetch("1", "(ENVELOPE UID)")[1]
        out["full"] = client.fetch("2", "(RFC822)")[1]
        out["flags"] = client.fetch("2", "FLAGS")[1]
        out["header"] = client.fetch("3", "(BODY.PEEK[HEADER.FIELDS (SUBJECT)])")[1]
        out["partial"] = client.fetch("1", "(BODY.PEEK[TEXT]<0.5>)")[1]
        out["store"] = client.store("1", "+FLAGS", "(\\Deleted)")[1]
        out["expunge"] = client.expunge()[1]
        out["after"] = client.search(None, "ALL")[1]
        out["uidfetch"] = client.uid("FETCH", "3", "(UID RFC822.SIZE)")[1]
        client.close()
        client.logout()
        return out

    out = await in_thread(session)
    assert out["search"] == [b"2"]
    assert out["unseen"] == [b"1 2 3"]
    assert out["uid"] == [b"1 2 3"]
    assert b"Your mailbox has been migrated" in out["envelope"][0]
    assert b"UID 1" in out["envelope"][0]
    assert out["full"][0][1].startswith(b"Return-Path: <")
    assert b"\\Seen" in out["flags"][0]
    assert out["header"][0][1] == b"Subject: Maintenance window on Friday\r\n\r\n"
    assert out["partial"][0][1] == b"Hello"
    assert out["store"] == [b"1 (FLAGS (\\Deleted))"]
    assert out["expunge"] == [b"1"]
    assert out["after"] == [b"1 2"]
    assert out["uidfetch"][0].startswith(b"2 (UID 3 RFC822.SIZE ")
    await imap.flush()
    downloads = imap.events(EventType.FILE_DOWNLOADED)
    assert {item.data["filename"] for item in downloads} == {
        "message-1.eml",
        "message-2.eml",
        "message-3.eml",
    }
    full = out["full"][0][1]
    second = next(item for item in downloads if item.data["filename"] == "message-2.eml")
    assert second.data["sha256"] == hashlib.sha256(full).hexdigest()


async def test_peek_does_not_set_seen_but_body_does(imap: RunningPlugin) -> None:
    def session() -> tuple[list[Any], list[Any]]:
        client = connect(imap.port())
        client.login("a", "b")
        client.select("INBOX")
        client.fetch("1", "(BODY.PEEK[])")
        peeked = client.fetch("1", "FLAGS")[1]
        client.fetch("1", "(BODY[])")
        read = client.fetch("1", "FLAGS")[1]
        client.logout()
        return peeked, read

    peeked, read = await in_thread(session)
    assert b"\\Seen" not in peeked[0]
    assert b"\\Seen" in read[0]


async def test_examine_is_read_only(imap: RunningPlugin) -> None:
    output = await raw_session(
        imap.port(),
        [LOGIN, b"b EXAMINE INBOX\r\n", b"c STORE 1 +FLAGS (\\Deleted)\r\n", b"d EXPUNGE\r\n"],
    )
    assert b"b OK [READ-ONLY]" in output
    assert b"c NO [NOPERM] Mailbox is read-only." in output
    assert b"d NO [NOPERM]" in output


async def test_state_is_enforced(imap: RunningPlugin) -> None:
    output = await raw_session(
        imap.port(), [b"a SELECT INBOX\r\n", LOGIN, b"b FETCH 1 FLAGS\r\n", b"c LOGIN a b\r\n"]
    )
    assert b"a BAD Command received in invalid state." in output
    assert b"b BAD No mailbox selected." in output
    assert b"c BAD Already logged in." in output


async def test_unknown_mailbox_and_writes_are_refused(imap: RunningPlugin) -> None:
    output = await raw_session(
        imap.port(),
        [LOGIN, b"b SELECT Secrets\r\n", b"c CREATE Foo\r\n", b"d APPEND INBOX {3}\r\nabc\r\n"],
    )
    assert b"b NO [NONEXISTENT]" in output
    assert b"c NO [NOPERM]" in output
    assert b"d NO [NOPERM]" in output
    assert b"+ Ready for literal data" in output


async def test_login_with_literals(imap: RunningPlugin) -> None:
    output = await raw_session(imap.port(), [b"a LOGIN {5+}\r\nalice {2+}\r\npw\r\n"])
    assert b"a OK [CAPABILITY" in output
    await imap.flush()
    (attempt,) = imap.events(EventType.AUTHENTICATION_ATTEMPT)
    assert (attempt.data["username"], attempt.data["password"]) == ("alice", "pw")


async def test_oversized_literal_is_refused(imap: RunningPlugin) -> None:
    output = await raw_session(imap.port(), [b"a LOGIN {99999999}\r\n"])
    assert b"* BAD Literal too large." in output
    await imap.flush()
    (violation,) = imap.events(EventType.PROTOCOL_VIOLATION)
    assert violation.data["reason"] == "literal_too_large"


async def test_failed_logins_close_the_connection(start_plugin: PluginStarter) -> None:
    server = await start_plugin("imap", {"failure_delay_seconds": 0})
    output = await raw_session(server.port(), [b'a LOGIN "root" "toor"\r\n'] * 3)
    assert output.count(b"NO [AUTHENTICATIONFAILED]") == 2
    assert b"* BYE Too many failed logins." in output
    await server.flush()
    assert len(server.events(EventType.AUTHENTICATION_ATTEMPT)) == 3


async def test_authenticate_plain_and_login(imap: RunningPlugin) -> None:
    plain = await raw_session(imap.port(), [b"a AUTHENTICATE PLAIN AGFsaWNlAHB3\r\n"])
    assert b"a OK [CAPABILITY" in plain
    login = await raw_session(imap.port(), [b"a AUTHENTICATE LOGIN\r\n", b"Ym9i\r\n", b"cHc=\r\n"])
    assert b"+ VXNlcm5hbWU6" in login
    await imap.flush()
    attempts = imap.events(EventType.AUTHENTICATION_ATTEMPT)
    assert [(a.data["method"], a.data["username"], a.data["password"]) for a in attempts] == [
        ("plain", "alice", "pw"),
        ("login", "bob", "pw"),
    ]
    commands = [item.data["command"] for item in imap.events(EventType.COMMAND_EXECUTED)]
    assert "AUTHENTICATE PLAIN" in commands
    assert not any("AGFsaWNl" in command for command in commands)


async def test_starttls_then_login(imap: RunningPlugin) -> None:
    def session() -> list[Any]:
        client = connect(imap.port())
        assert "STARTTLS" in client.capabilities
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        client.starttls(ssl_context=context)
        assert "STARTTLS" not in client.capabilities
        client.login("alice", "x")
        selected = client.select("INBOX")[1]
        client.logout()
        return selected

    assert await in_thread(session) == [b"3"]


async def test_commands_sent_with_starttls_are_dropped(imap: RunningPlugin) -> None:
    reader, writer = await asyncio.open_connection("127.0.0.1", imap.port())
    await reader.readline()
    writer.write(b"a STARTTLS\r\nb NOOP\r\n")
    await writer.drain()
    assert b"a OK Begin TLS" in await reader.readline()
    writer.close()
    await imap.flush()
    (finding,) = imap.events(EventType.EXPLOIT_ATTEMPT)
    assert finding.data["rule_id"] == "imap-starttls-injection"


async def test_syntax_errors_and_unknown_commands(imap: RunningPlugin) -> None:
    output = await raw_session(
        imap.port(),
        [b"a WHAT\r\n", b"b LOGIN (((\r\n", b'c LOGIN "unterminated\r\n', b"bad!tag NOOP\r\n"],
    )
    assert b"a BAD Error in IMAP command WHAT: Unknown command." in output
    assert b"b BAD" in output
    assert b"c BAD" in output
    assert b"* BAD Invalid tag." in output
    await imap.flush()
    reasons = [item.data["reason"] for item in imap.events(EventType.PROTOCOL_VIOLATION)]
    assert reasons == ["unknown_command"]


async def test_too_many_errors_close_the_connection(start_plugin: PluginStarter) -> None:
    server = await start_plugin("imap", {"max_errors": 3})
    output = await raw_session(server.port(), [b"a X\r\n"] * 5)
    assert b"* BYE Too many errors" in output


async def test_deeply_nested_lists_are_refused(imap: RunningPlugin) -> None:
    output = await raw_session(imap.port(), [LOGIN, b"b STATUS INBOX " + b"(" * 50 + b"\r\n"])
    assert b"b BAD" in output
    assert b"nested too deeply" in output
