import asyncio
import base64
import hashlib
import ssl
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
import trustme

from honeypot.config.loader import parse_config
from honeypot.core.engine import Engine
from honeypot.plugins import NetworkHoneypot
from honeypot.plugins.registry import create_registry
from honeypot.telemetry.events import Event, EventType
from tests.helpers import RecordingSink, exchange


@dataclass
class RunningHoneypot:
    engine: Engine
    sink: RecordingSink
    port: int

    async def flush(self) -> None:
        """Stop the engine so that every event has been delivered to the sink."""
        await self.engine.stop()

    def events(self, event_type: EventType) -> list[Event]:
        return self.sink.of_type(event_type)


Starter = Callable[..., Awaitable[RunningHoneypot]]


@pytest.fixture
async def honeypot(tmp_path: Path) -> AsyncIterator[Starter]:
    engines: list[Engine] = []

    async def start(settings: dict[str, Any] | None = None, **listen: Any) -> RunningHoneypot:
        entry: dict[str, Any] = {"host": "127.0.0.1", "port": 0, **listen}
        config = parse_config(
            {
                "honeypots": [
                    {
                        "plugin": "http",
                        "name": "web-01",
                        "listen": [entry],
                        "settings": settings or {},
                    }
                ]
            },
            base_dir=tmp_path,
        )
        sink = RecordingSink()
        engine = Engine(config, create_registry(include_entry_points=False), sinks=[sink])
        await engine.start()
        engines.append(engine)
        plugin = engine.plugins[0].plugin
        assert isinstance(plugin, NetworkHoneypot)
        return RunningHoneypot(engine, sink, plugin.listeners[0].addresses[0][1])

    yield start
    for engine in engines:
        await engine.stop()


def parse_response(raw: bytes) -> tuple[int, dict[str, str], bytes]:
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    status = int(lines[0].split(" ")[1])
    headers = {}
    for line in lines[1:]:
        name, _, value = line.partition(": ")
        headers[name.lower()] = value
    return status, headers, body


async def request(port: int, raw: str | bytes) -> tuple[int, dict[str, str], bytes]:
    payload = raw.encode() if isinstance(raw, str) else raw
    return parse_response(await exchange(port, payload))


def get(path: str, *headers: str, method: str = "GET", body: bytes = b"") -> bytes:
    lines = [f"{method} {path} HTTP/1.1", "Host: honeypot.test", "Connection: close", *headers]
    if body:
        lines.append(f"Content-Length: {len(body)}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode() + body


async def test_default_profile_response(honeypot: Starter) -> None:
    running = await honeypot()
    status, headers, body = await request(running.port, get("/"))
    assert status == 200
    assert headers["server"] == "nginx/1.18.0 (Ubuntu)"
    assert headers["content-type"] == "text/html; charset=UTF-8"
    assert int(headers["content-length"]) == len(body)
    assert headers["connection"] == "close"
    assert headers["date"].endswith(" GMT")
    assert b"Welcome to nginx!" in body
    await running.flush()
    (event,) = running.events(EventType.REQUEST_RECEIVED)
    assert event.data["method"] == "GET"
    assert event.data["host"] == "honeypot.test"
    assert ["Host", "honeypot.test"] in event.data["headers"]
    assert "user-agent:missing" in event.tags
    assert "source:loopback" in event.tags


async def test_status_line_and_not_found_page(honeypot: Starter) -> None:
    running = await honeypot()
    raw = await exchange(running.port, get("/missing"))
    assert raw.startswith(b"HTTP/1.1 404 Not Found\r\n")
    _, _, body = parse_response(raw)
    assert b"<title>404 Not Found</title>" in body
    assert b"<center>nginx/1.18.0 (Ubuntu)</center>" in body


async def test_head_has_headers_but_no_body(honeypot: Starter) -> None:
    running = await honeypot()
    _, get_headers, get_body = await request(running.port, get("/"))
    status, headers, body = await request(running.port, get("/", method="HEAD"))
    assert status == 200
    assert body == b""
    assert headers["content-length"] == get_headers["content-length"] == str(len(get_body))


async def test_keep_alive_and_pipelining(honeypot: Starter) -> None:
    running = await honeypot()
    pipelined = (
        b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"
        b"GET /missing HTTP/1.1\r\nHost: a\r\n\r\n"
        b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n"
    )
    raw = await exchange(running.port, pipelined)
    assert raw.count(b"HTTP/1.1 200 OK") == 2
    assert raw.count(b"HTTP/1.1 404 Not Found") == 1
    assert raw.count(b"Connection: keep-alive") == 2
    await running.flush()
    requests = running.events(EventType.REQUEST_RECEIVED)
    assert [event.data["path"] for event in requests] == ["/", "/missing", "/"]
    assert len({event.session_id for event in requests}) == 1


async def test_http_10_closes_after_response(honeypot: Starter) -> None:
    running = await honeypot()
    raw = await exchange(running.port, b"GET / HTTP/1.0\r\n\r\nGET / HTTP/1.0\r\n\r\n")
    assert raw.count(b"HTTP/1.1 200 OK") == 1
    assert b"Connection: close" in raw


async def test_requests_per_connection_are_limited(honeypot: Starter) -> None:
    running = await honeypot({"max_requests_per_connection": 2})
    raw = await exchange(running.port, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n" * 5)
    assert raw.count(b"HTTP/1.1 200 OK") == 2


async def test_malformed_request(honeypot: Starter) -> None:
    running = await honeypot()
    status, headers, body = await request(running.port, b"\x16\x03\x01\x02\x00\x01\r\n\r\n")
    assert status == 400
    assert headers["connection"] == "close"
    assert b"400 Bad Request" in body
    await running.flush()
    (violation,) = running.events(EventType.PROTOCOL_VIOLATION)
    assert violation.data["reason"] == "malformed_request"
    assert violation.data["raw_preview"].startswith("\x16\x03\x01")


async def test_incomplete_request_is_recorded_without_reply(honeypot: Starter) -> None:
    running = await honeypot()
    assert await exchange(running.port, b"GET / HTTP/1.1\r\nHost: a\r\n") == b""
    await running.flush()
    (violation,) = running.events(EventType.PROTOCOL_VIOLATION)
    assert violation.data["reason"] == "incomplete_request"


async def test_silent_connection_is_not_a_violation(honeypot: Starter) -> None:
    running = await honeypot()
    assert await exchange(running.port, b"") == b""
    await running.flush()
    assert running.events(EventType.PROTOCOL_VIOLATION) == []
    assert running.events(EventType.SESSION_ENDED)[0].data["reason"] == "completed"


async def test_oversized_headers(honeypot: Starter) -> None:
    running = await honeypot({"max_header_bytes": 1024})
    status, _, _ = await request(running.port, get("/", "X-Fill: " + "a" * 4000))
    assert status == 431


async def test_oversized_body(honeypot: Starter) -> None:
    running = await honeypot({"max_body_bytes": 100})
    status, _, _ = await request(running.port, get("/", method="POST", body=b"z" * 1000))
    assert status == 413
    await running.flush()
    (event,) = running.events(EventType.REQUEST_RECEIVED)
    assert event.data["body_truncated"] is True
    assert event.data["body_sha256"] == hashlib.sha256(b"z" * 100).hexdigest()


async def test_expect_continue(honeypot: Starter) -> None:
    running = await honeypot({"profile": "wordpress"})
    reader, writer = await asyncio.open_connection("127.0.0.1", running.port)
    writer.write(
        b"POST /wp-login.php HTTP/1.1\r\nHost: a\r\nConnection: close\r\nExpect: 100-continue\r\n"
        b"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 13\r\n\r\n"
    )
    await writer.drain()
    async with asyncio.timeout(5):
        interim = await reader.readuntil(b"\r\n\r\n")
        assert interim.startswith(b"HTTP/1.1 100 Continue")
        writer.write(b"log=a&pwd=bbb")
        await writer.drain()
        final = await reader.read()
    writer.close()
    assert final.startswith(b"HTTP/1.1 200 OK")


async def test_wordpress_login_capture(honeypot: Starter) -> None:
    running = await honeypot({"profile": "wordpress", "variables": {"site_title": "Acme"}})
    status, headers, body = await request(
        running.port,
        get(
            "/wp-login.php",
            "Content-Type: application/x-www-form-urlencoded",
            "User-Agent: python-requests/2.31",
            method="POST",
            body=b"log=admin&pwd=S3cret%21&wp-submit=Log+In",
        ),
    )
    assert status == 200
    assert b"login_error" in body
    assert headers["x-powered-by"] == "PHP/7.4.3"
    await running.flush()
    (attempt,) = running.events(EventType.AUTHENTICATION_ATTEMPT)
    assert attempt.data == {
        "method": "form",
        "username": "admin",
        "password": "S3cret!",
        "target": "/wp-login.php",
        "key_fingerprint": None,
        "domain": None,
        "workstation": None,
        "credential_hash": None,
    }
    (received,) = running.events(EventType.REQUEST_RECEIVED)
    assert "tool:python-requests" in received.tags


async def test_wordpress_multipart_login_capture(honeypot: Starter) -> None:
    running = await honeypot({"profile": "wordpress"})
    body = (
        b'--B\r\nContent-Disposition: form-data; name="log"\r\n\r\neditor\r\n'
        b'--B\r\nContent-Disposition: form-data; name="pwd"\r\n\r\nqwerty\r\n--B--\r\n'
    )
    await request(
        running.port,
        get(
            "/wp-login.php",
            "Content-Type: multipart/form-data; boundary=B",
            method="POST",
            body=body,
        ),
    )
    await running.flush()
    (attempt,) = running.events(EventType.AUTHENTICATION_ATTEMPT)
    assert (attempt.data["username"], attempt.data["password"]) == ("editor", "qwerty")


async def test_wordpress_xmlrpc_capture(honeypot: Starter) -> None:
    running = await honeypot({"profile": "wordpress"})
    call = (
        b'<?xml version="1.0"?><methodCall><methodName>wp.getUsersBlogs</methodName><params>'
        b"<param><value><string>admin</string></value></param>"
        b"<param><value><string>letmein</string></value></param></params></methodCall>"
    )
    status, headers, body = await request(
        running.port, get("/xmlrpc.php", "Content-Type: text/xml", method="POST", body=call)
    )
    assert status == 200
    assert headers["content-type"] == "text/xml; charset=UTF-8"
    assert b"Incorrect username or password." in body
    status, _, body = await request(running.port, get("/xmlrpc.php"))
    assert status == 405
    assert body == b"XML-RPC server accepts POST requests only."
    await running.flush()
    (attempt,) = running.events(EventType.AUTHENTICATION_ATTEMPT)
    assert (attempt.data["method"], attempt.data["username"], attempt.data["password"]) == (
        "xmlrpc",
        "admin",
        "letmein",
    )


async def test_phpmyadmin_login_capture(honeypot: Starter) -> None:
    running = await honeypot({"profile": "phpmyadmin"})
    status, headers, _ = await request(running.port, get("/phpmyadmin"))
    assert status == 301
    assert headers["location"] == "/phpmyadmin/"
    status, _, body = await request(
        running.port,
        get(
            "/phpmyadmin/index.php",
            "Content-Type: application/x-www-form-urlencoded",
            method="POST",
            body=b"pma_username=root&pma_password=mysql&server=1",
        ),
    )
    assert status == 200
    assert b"Cannot log in to the MySQL server" in body
    await running.flush()
    (attempt,) = running.events(EventType.AUTHENTICATION_ATTEMPT)
    assert (attempt.data["method"], attempt.data["username"], attempt.data["password"]) == (
        "form",
        "root",
        "mysql",
    )


async def test_router_asks_for_basic_auth(honeypot: Starter) -> None:
    running = await honeypot({"profile": "router"})
    status, headers, body = await request(running.port, get("/"))
    assert status == 401
    assert headers["server"] == "Boa/0.94.14rc21"
    assert headers["www-authenticate"] == 'Basic realm="Broadband Router"'
    assert b"401 Unauthorized" in body
    token = base64.b64encode(b"admin:admin").decode()
    status, _, _ = await request(running.port, get("/", f"Authorization: Basic {token}"))
    assert status == 401
    await running.flush()
    (attempt,) = running.events(EventType.AUTHENTICATION_ATTEMPT)
    assert (attempt.data["method"], attempt.data["username"], attempt.data["password"]) == (
        "http-basic",
        "admin",
        "admin",
    )


async def test_api_gateway_json_login_capture(honeypot: Starter) -> None:
    running = await honeypot({"profile": "api-gateway"})
    status, headers, body = await request(
        running.port,
        get(
            "/api/v1/auth/login",
            "Content-Type: application/json",
            method="POST",
            body=b'{"username": "svc-deploy", "password": "Welcome1!"}',
        ),
    )
    assert status == 401
    assert headers["content-type"].startswith("application/json")
    assert b"invalid_credentials" in body
    status, headers, _ = await request(running.port, get("/api/v1/users"))
    assert status == 401
    assert headers["www-authenticate"] == 'Bearer realm="api"'
    await running.flush()
    (attempt,) = running.events(EventType.AUTHENTICATION_ATTEMPT)
    assert attempt.data == {
        "method": "json",
        "username": "svc-deploy",
        "password": "Welcome1!",
        "target": "/api/v1/auth/login",
        "key_fingerprint": None,
        "domain": None,
        "workstation": None,
        "credential_hash": None,
    }


async def test_basic_auth_capture(honeypot: Starter) -> None:
    running = await honeypot()
    token = base64.b64encode(b"root:toor").decode()
    await request(running.port, get("/admin", f"Authorization: Basic {token}"))
    await request(running.port, get("/admin", "Authorization: Basic not-base64!"))
    await running.flush()
    (attempt,) = running.events(EventType.AUTHENTICATION_ATTEMPT)
    assert (attempt.data["method"], attempt.data["username"], attempt.data["password"]) == (
        "http-basic",
        "root",
        "toor",
    )


async def test_exploit_attempts_reference_their_request(honeypot: Starter) -> None:
    running = await honeypot()
    await request(
        running.port,
        get("/index.php?page=../../../../etc/passwd", "User-Agent: Nikto/2.5.0"),
    )
    await running.flush()
    (received,) = running.events(EventType.REQUEST_RECEIVED)
    attempts = running.events(EventType.EXPLOIT_ATTEMPT)
    assert {a.data["rule_id"] for a in attempts} >= {"traversal-dot-segment", "lfi-unix-file"}
    assert {a.data["related_event_id"] for a in attempts} == {str(received.event_id)}
    assert "tool:nikto" in received.tags


async def test_enumeration_and_proxy_probes(honeypot: Starter) -> None:
    running = await honeypot()
    await request(running.port, get("/.git/config"))
    await request(running.port, get("http://198.51.100.1/check"))
    await request(
        running.port, b"CONNECT example.org:443 HTTP/1.1\r\nHost: example.org:443\r\n\r\n"
    )
    await running.flush()
    rules = [event.data["rule_id"] for event in running.events(EventType.SERVICE_ENUMERATED)]
    assert rules == ["enum-source-control", "proxy-absolute-target", "proxy-connect"]
    proxied = running.events(EventType.REQUEST_RECEIVED)[1]
    assert "proxy-request" in proxied.tags


async def test_traversal_above_root_is_rejected(honeypot: Starter) -> None:
    running = await honeypot()
    status, _, body = await request(running.port, get("/../../etc/passwd"))
    assert status == 400
    assert b"root:" not in body
    status, _, _ = await request(running.port, get("/%2e%2e/%2e%2e/etc/passwd"))
    assert status == 400


async def test_wrong_method_is_405(honeypot: Starter) -> None:
    running = await honeypot()
    status, _, _ = await request(running.port, get("/", method="DELETE"))
    assert status == 405


async def test_multipart_upload(honeypot: Starter) -> None:
    running = await honeypot()
    shell = b"<?php system($_GET['c']); ?>"
    body = (
        b'--X\r\nContent-Disposition: form-data; name="file"; filename="cmd.php"\r\n'
        b"Content-Type: application/x-php\r\n\r\n" + shell + b"\r\n--X--\r\n"
    )
    await request(
        running.port,
        get("/upload", "Content-Type: multipart/form-data; boundary=X", method="POST", body=body),
    )
    await running.flush()
    (upload,) = running.events(EventType.FILE_UPLOADED)
    assert upload.data == {
        "filename": "cmd.php",
        "size": len(shell),
        "sha256": hashlib.sha256(shell).hexdigest(),
        "content_type": "application/x-php",
        "truncated": False,
    }
    rules = {event.data["rule_id"] for event in running.events(EventType.EXPLOIT_ATTEMPT)}
    assert {"upload-executable-extension", "upload-script-content"} <= rules


async def test_put_upload(honeypot: Starter) -> None:
    running = await honeypot()
    await request(running.port, get("/shell.jsp", method="PUT", body=b"<% out.println(1); %>"))
    await running.flush()
    (upload,) = running.events(EventType.FILE_UPLOADED)
    assert upload.data["filename"] == "shell.jsp"
    rules = {event.data["rule_id"] for event in running.events(EventType.EXPLOIT_ATTEMPT)}
    assert "upload-executable-extension" in rules


async def test_https_listener(honeypot: Starter, tmp_path: Path) -> None:
    authority = trustme.CA()
    certificate = authority.issue_cert("localhost")
    certificate.cert_chain_pems[0].write_to_path(tmp_path / "cert.pem")
    certificate.private_key_pem.write_to_path(tmp_path / "key.pem")
    running = await honeypot(tls={"certificate": "cert.pem", "private_key": "key.pem"})
    context = ssl.create_default_context()
    authority.configure_trust(context)
    reader, writer = await asyncio.open_connection(
        "127.0.0.1", running.port, ssl=context, server_hostname="localhost"
    )
    writer.write(get("/"))
    await writer.drain()
    async with asyncio.timeout(5):
        raw = await reader.read()
    writer.close()
    assert raw.startswith(b"HTTP/1.1 200 OK")
    await running.flush()
    assert running.events(EventType.CONNECTION_OPENED)[0].data["tls"] is True
