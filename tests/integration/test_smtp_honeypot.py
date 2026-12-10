import asyncio
import hashlib
import smtplib
import ssl
from email.message import EmailMessage
from typing import Any

import pytest

from honeypot.telemetry.events import EventType
from tests.integration.conftest import PluginStarter, RunningPlugin


@pytest.fixture
async def smtp(start_plugin: PluginStarter) -> RunningPlugin:
    return await start_plugin("smtp", {"failure_delay_seconds": 0})


async def in_thread(function: Any, *args: Any) -> Any:
    return await asyncio.to_thread(function, *args)


def connect(port: int) -> smtplib.SMTP:
    return smtplib.SMTP("127.0.0.1", port, timeout=5)


async def raw_session(port: int, lines: list[bytes], *, read_until: bytes = b"") -> bytes:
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


async def test_greeting_and_extensions(smtp: RunningPlugin) -> None:
    def session() -> tuple[tuple[int, bytes], dict[str, str]]:
        client = connect(smtp.port())
        greeting = client.ehlo("scanner.test")
        features = dict(client.esmtp_features)
        client.quit()
        return greeting, features

    (code, text), features = await in_thread(session)
    assert code == 250
    assert text.startswith(b"mail.example.com")
    assert features["size"] == "1048576"
    assert "starttls" in features
    assert (
        features["auth"].split() == ["PLAIN", "LOGIN", "PLAIN", "LOGIN"][:2]
        or "PLAIN" in features["auth"]
    )


async def test_message_is_recorded_with_attachment_and_links(smtp: RunningPlugin) -> None:
    attachment = b"MZ\x90\x00 payload"
    message = EmailMessage()
    message["From"] = "ceo@bank.test"
    message["To"] = "admin@example.com"
    message["Subject"] = "Urgent invoice"
    message["Message-ID"] = "<abc@bank.test>"
    message.set_content("Please pay at http://198.51.100.7/pay now.")
    message.add_attachment(
        attachment, maintype="application", subtype="octet-stream", filename="invoice.exe"
    )

    def session() -> tuple[int, bytes]:
        client = connect(smtp.port())
        client.ehlo("mailer.test")
        refused = client.sendmail("ceo@bank.test", ["admin@example.com"], message.as_bytes())
        assert refused == {}
        reply = client.docmd("NOOP")
        client.quit()
        return reply

    code, _ = await in_thread(session)
    assert code == 250
    await smtp.flush()
    (event,) = smtp.events(EventType.EMAIL_RECEIVED)
    assert event.data["helo"] == "mailer.test"
    assert event.data["mail_from"] == "ceo@bank.test"
    assert event.data["recipients"] == ["admin@example.com"]
    assert event.data["subject"] == "Urgent invoice"
    assert event.data["message_id"] == "<abc@bank.test>"
    assert event.data["urls"] == ["http://198.51.100.7/pay"]
    assert "Please pay" in event.data["body_preview"]
    (found,) = event.data["attachments"]
    assert found["filename"] == "invoice.exe"
    assert found["sha256"] == hashlib.sha256(attachment).hexdigest()
    assert event.data["truncated"] is False
    commands = [item.data["command"] for item in smtp.events(EventType.COMMAND_EXECUTED)]
    assert [command.split()[0].upper() for command in commands[:4]] == [
        "EHLO",
        "MAIL",
        "RCPT",
        "DATA",
    ]


async def test_dot_stuffing_is_removed(smtp: RunningPlugin) -> None:
    body = b"Subject: dots\r\n\r\n.hidden\r\n..twice\r\n"
    expected = body  # smtplib stuffs the dots; the server must take them out again.

    def session() -> None:
        client = connect(smtp.port())
        client.ehlo("a.test")
        client.sendmail("a@b.test", ["root@example.com"], body)
        client.quit()

    await in_thread(session)
    await smtp.flush()
    (event,) = smtp.events(EventType.EMAIL_RECEIVED)
    assert event.data["sha256"] == hashlib.sha256(expected).hexdigest()


async def test_relay_attempt_is_refused_and_recorded(smtp: RunningPlugin) -> None:
    def session() -> tuple[int, bytes]:
        client = connect(smtp.port())
        client.ehlo("probe.test")
        client.mail("probe@probe.test")
        reply = client.rcpt("victim@elsewhere.test")
        client.quit()
        return reply

    code, text = await in_thread(session)
    assert code == 554
    assert b"Relay access denied" in text
    await smtp.flush()
    (finding,) = smtp.events(EventType.SERVICE_ENUMERATED)
    assert finding.data["rule_id"] == "smtp-relay-test"
    assert finding.data["resource"] == "victim@elsewhere.test"


async def test_open_relay_accepts_but_never_delivers(start_plugin: PluginStarter) -> None:
    relay = await start_plugin("smtp", {"open_relay": True})

    def session() -> dict[str, tuple[int, bytes]]:
        client = connect(relay.port())
        client.ehlo("spam.test")
        refused = client.sendmail("a@spam.test", ["b@elsewhere.test"], b"Subject: x\r\n\r\nbuy\r\n")
        client.quit()
        return refused

    assert await in_thread(session) == {}
    await relay.flush()
    (event,) = relay.events(EventType.EMAIL_RECEIVED)
    assert event.data["recipients"] == ["b@elsewhere.test"]


async def test_unknown_user_and_vrfy(smtp: RunningPlugin) -> None:
    def session() -> list[tuple[int, bytes]]:
        client = connect(smtp.port())
        client.ehlo("probe.test")
        client.mail("a@b.test")
        replies = [client.rcpt("nobody@example.com"), client.verify("root"), client.verify("zed")]
        client.quit()
        return replies

    rcpt, known, unknown = await in_thread(session)
    assert rcpt[0] == 550
    assert known[0] == 252
    assert unknown[0] == 550
    await smtp.flush()
    rules = [item.data["rule_id"] for item in smtp.events(EventType.SERVICE_ENUMERATED)]
    assert rules == ["smtp-vrfy", "smtp-vrfy"]


async def test_recipient_harvesting_is_reported_once(smtp: RunningPlugin) -> None:
    lines = [b"EHLO a\r\n", b"MAIL FROM:<a@b.test>\r\n"]
    lines += [f"RCPT TO:<guess{n}@example.com>\r\n".encode() for n in range(8)]
    await raw_session(smtp.port(), lines)
    await smtp.flush()
    rules = [item.data["rule_id"] for item in smtp.events(EventType.SERVICE_ENUMERATED)]
    assert rules == ["smtp-recipient-harvest"]


async def test_login_is_recorded(start_plugin: PluginStarter) -> None:
    server = await start_plugin(
        "smtp",
        {
            "failure_delay_seconds": 0,
            "credentials": [{"username": "mailer", "password": "letmein"}],
        },
    )

    def session() -> tuple[int, int, int]:
        client = connect(server.port())
        client.ehlo("a.test")
        bad = client.docmd("AUTH PLAIN", "AHJvb3QAMTIzNDU2")  # root / 123456
        client.login("mailer", "letmein")  # AUTH PLAIN or LOGIN, as the library picks
        second = client.docmd("AUTH", "PLAIN")
        client.quit()
        return bad[0], 235, second[0]

    bad, _, second = await in_thread(session)
    assert bad == 535
    assert second == 503
    await server.flush()
    attempts = server.events(EventType.AUTHENTICATION_ATTEMPT)
    assert [(a.data["username"], a.data["password"]) for a in attempts] == [
        ("root", "123456"),
        ("mailer", "letmein"),
    ]
    assert len(server.events(EventType.AUTHENTICATION_SUCCESS)) == 1
    commands = [item.data["command"] for item in server.events(EventType.COMMAND_EXECUTED)]
    assert not any("AHJvb3Q" in command or "letmein" in command for command in commands)


async def test_login_exchange_with_continuation_lines(smtp: RunningPlugin) -> None:
    output = await raw_session(
        smtp.port(),
        [b"EHLO a\r\n", b"AUTH LOGIN\r\n", b"YWRtaW4=\r\n", b"cGFzcw==\r\n"],
    )
    assert b"334 VXNlcm5hbWU6" in output
    assert b"334 UGFzc3dvcmQ6" in output
    assert b"535 5.7.8" in output
    await smtp.flush()
    (attempt,) = smtp.events(EventType.AUTHENTICATION_ATTEMPT)
    assert attempt.data["method"] == "login"
    assert attempt.data["username"] == "admin"
    assert attempt.data["password"] == "pass"


async def test_too_many_failed_logins_close_the_connection(smtp: RunningPlugin) -> None:
    output = await raw_session(smtp.port(), [b"EHLO a\r\n"] + [b"AUTH PLAIN AHgAeQ==\r\n"] * 3)
    assert output.count(b"535 5.7.8") == 2
    assert b"421 4.7.0" in output


async def test_starttls_then_message(smtp: RunningPlugin) -> None:
    def session() -> bytes:
        client = connect(smtp.port())
        client.ehlo("a.test")
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        client.starttls(context=context)
        client.ehlo("a.test")
        client.sendmail("a@b.test", ["admin@example.com"], b"Subject: secure\r\n\r\nhi\r\n")
        client.quit()
        return b""

    await in_thread(session)
    await smtp.flush()
    (event,) = smtp.events(EventType.EMAIL_RECEIVED)
    assert event.data["subject"] == "secure"


async def test_commands_sent_with_starttls_are_dropped(smtp: RunningPlugin) -> None:
    reader, writer = await asyncio.open_connection("127.0.0.1", smtp.port())
    await reader.readline()
    writer.write(b"EHLO a\r\n")
    await writer.drain()
    while not (await reader.readline()).startswith(b"250 "):
        pass
    writer.write(b"STARTTLS\r\nMAIL FROM:<x@y.test>\r\n")
    await writer.drain()
    assert (await reader.readline()).startswith(b"220 2.0.0")
    writer.close()
    await smtp.flush()
    (finding,) = smtp.events(EventType.EXPLOIT_ATTEMPT)
    assert finding.data["rule_id"] == "smtp-starttls-injection"


async def test_tls_can_be_turned_off(start_plugin: PluginStarter) -> None:
    server = await start_plugin("smtp", {"tls": False})

    def session() -> tuple[bool, int]:
        client = connect(server.port())
        client.ehlo("a.test")
        offered = client.has_extn("starttls")
        code = client.docmd("STARTTLS")[0]
        client.quit()
        return offered, code

    assert await in_thread(session) == (False, 502)


async def test_exim_expansion_in_recipient_is_an_exploit_attempt(smtp: RunningPlugin) -> None:
    await raw_session(
        smtp.port(),
        [
            b"EHLO a\r\n",
            b"MAIL FROM:<>\r\n",
            b"RCPT TO:<${run{/bin/sh -c 'id'}}@example.com>\r\n",
        ],
    )
    await smtp.flush()
    (finding,) = smtp.events(EventType.EXPLOIT_ATTEMPT)
    assert finding.data["rule_id"] == "smtp-exim-expansion"
    assert finding.data["location"] == "recipient"


async def test_smuggling_sequence_is_not_an_end_of_data(smtp: RunningPlugin) -> None:
    output = await raw_session(
        smtp.port(),
        [
            b"EHLO a\r\n",
            b"MAIL FROM:<a@b.test>\r\n",
            b"RCPT TO:<root@example.com>\r\n",
            b"DATA\r\n",
            b"Subject: x\r\n\r\nbody\n.\r\nMAIL FROM:<evil@b.test>\r\n.\r\n",
        ],
    )
    assert output.count(b"250 2.0.0 Ok: queued") == 1
    await smtp.flush()
    (event,) = smtp.events(EventType.EMAIL_RECEIVED)
    assert event.data["size"] > 30
    (finding,) = smtp.events(EventType.EXPLOIT_ATTEMPT)
    assert finding.data["rule_id"] == "smtp-smuggling"
    assert finding.data["related_event_id"] == str(event.event_id)


async def test_oversized_message_is_refused_and_hashed(start_plugin: PluginStarter) -> None:
    server = await start_plugin("smtp", {"max_message_bytes": 1024})
    output = await raw_session(
        server.port(),
        [
            b"EHLO a\r\n",
            b"MAIL FROM:<a@b.test>\r\n",
            b"RCPT TO:<root@example.com>\r\n",
            b"DATA\r\n",
            b"Subject: big\r\n\r\n" + b"x" * 100 + b"\r\n" * 1 + (b"y" * 100 + b"\r\n") * 20,
            b".\r\n",
        ],
    )
    assert b"552 5.3.4 Error: message file too big" in output
    await server.flush()
    (event,) = server.events(EventType.EMAIL_RECEIVED)
    assert event.data["truncated"] is True
    assert event.data["size"] > 1024


async def test_declared_size_over_the_limit_is_refused(smtp: RunningPlugin) -> None:
    output = await raw_session(
        smtp.port(), [b"EHLO a\r\n", b"MAIL FROM:<a@b.test> SIZE=99999999\r\n"]
    )
    assert b"552 5.3.4" in output


async def test_command_order_is_enforced(smtp: RunningPlugin) -> None:
    output = await raw_session(
        smtp.port(),
        [
            b"MAIL FROM:<a@b.test>\r\n",
            b"EHLO a\r\n",
            b"RCPT TO:<root@example.com>\r\n",
            b"DATA\r\n",
        ],
    )
    assert b"503 5.5.1 Error: send HELO/EHLO first" in output
    assert output.count(b"503 5.5.1 Error: need MAIL command") == 2


async def test_unknown_commands_and_http_are_violations(smtp: RunningPlugin) -> None:
    output = await raw_session(smtp.port(), [b"GET / HTTP/1.1\r\n", b"WHAT\r\n"])
    assert output.count(b"502 5.5.2") == 2
    await smtp.flush()
    reasons = [item.data["reason"] for item in smtp.events(EventType.PROTOCOL_VIOLATION)]
    assert reasons == ["http_request_on_smtp", "unknown_command"]


async def test_too_many_errors_close_the_connection(start_plugin: PluginStarter) -> None:
    server = await start_plugin("smtp", {"max_errors": 3})
    output = await raw_session(server.port(), [b"X\r\n"] * 5)
    assert b"421 4.7.0 mail.example.com Error: too many errors" in output


async def test_long_command_line_closes_the_connection(smtp: RunningPlugin) -> None:
    output = await raw_session(smtp.port(), [b"NOOP " + b"A" * 5000 + b"\r\n"])
    assert b"500 5.5.2 Error: line too long" in output
    await smtp.flush()
    (violation,) = smtp.events(EventType.PROTOCOL_VIOLATION)
    assert violation.data["reason"] == "line_too_long"
