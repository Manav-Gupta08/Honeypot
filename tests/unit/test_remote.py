import asyncio
from collections import deque
from typing import Any, cast

import pytest
from pydantic import ValidationError

from honeypot.deception.remote.ftp.settings import FTPSettings
from honeypot.deception.remote.ssh.settings import SSHSettings
from honeypot.deception.remote.telnet.settings import TelnetSettings
from honeypot.deception.remote.telnet.terminal import (
    DO,
    DONT,
    IAC,
    IP,
    MAX_SUBNEGOTIATION_BYTES,
    SB,
    SE,
    WILL,
    WONT,
    TelnetTerminal,
)
from honeypot.deception.remote.terminal import MAX_LINE_BYTES, LineEnd
from honeypot.network.bridge import run_protocol
from honeypot.network.tcp import TCPConnection
from honeypot.plugins.base import InteractionLevel
from honeypot.telemetry.events import Endpoint

NAWS, TTYPE, ECHO = 31, 24, 1


class FakeConnection:
    """Enough of a TCPConnection for the terminal and the bridge."""

    def __init__(self, *chunks: bytes | BaseException) -> None:
        self.chunks: deque[bytes | BaseException] = deque(chunks)
        self.sent = bytearray()
        self.client = Endpoint(ip="203.0.113.5", port=40000)
        self.server = Endpoint(ip="192.0.2.1", port=22)

    async def read(self, max_bytes: int = 4096) -> bytes:
        await asyncio.sleep(0)
        if not self.chunks:
            return b""
        chunk = self.chunks.popleft()
        if isinstance(chunk, BaseException):
            raise chunk
        return chunk

    async def write(self, data: bytes) -> None:
        self.sent += data

    def write_nowait(self, data: bytes) -> None:
        self.sent += data

    async def drain(self) -> None:
        await asyncio.sleep(0)


def terminal(*chunks: bytes) -> tuple[TelnetTerminal, FakeConnection]:
    connection = FakeConnection(*chunks)
    return TelnetTerminal(cast(TCPConnection, connection)), connection


# Telnet terminal


async def test_line_endings_and_echo() -> None:
    term, connection = terminal(b"ls\r\x00pwd\r\nid\n")
    assert await term.read_line() == (LineEnd.LINE, b"ls")
    assert await term.read_line() == (LineEnd.LINE, b"pwd")
    assert await term.read_line() == (LineEnd.LINE, b"id")
    assert await term.read_line() == (LineEnd.EOF, b"")
    assert bytes(connection.sent) == b"ls\r\npwd\r\nid\r\n"


async def test_passwords_are_not_echoed() -> None:
    term, connection = terminal(b"secret\r\n")
    assert await term.read_line(echo=False) == (LineEnd.LINE, b"secret")
    assert bytes(connection.sent) == b"\r\n"


async def test_editing_keys() -> None:
    term, _ = terminal("abcé\x7f\x08x\r".encode())
    assert await term.read_line() == (LineEnd.LINE, b"abx")
    term, _ = terminal(b"junk\x15ok\x1b[A\x1bOB\r")
    assert await term.read_line() == (LineEnd.LINE, b"ok")
    term, connection = terminal(b"half\x03")
    assert await term.read_line() == (LineEnd.INTERRUPT, b"")
    assert bytes(connection.sent).endswith(b"^C\r\n")
    term, _ = terminal(bytes([IAC, IP]))
    assert await term.read_line() == (LineEnd.INTERRUPT, b"")
    term, _ = terminal(b"\x04")
    assert await term.read_line() == (LineEnd.EOF, b"")


async def test_lines_are_bounded() -> None:
    term, _ = terminal(b"a" * (MAX_LINE_BYTES + 100) + b"\r")
    end, line = await term.read_line()
    assert end is LineEnd.LINE
    assert len(line) == MAX_LINE_BYTES


async def test_option_negotiation() -> None:
    term, connection = terminal(
        bytes([IAC, DO, ECHO, IAC, DO, NAWS, IAC, WILL, TTYPE, IAC, WONT, ECHO, IAC, DONT, ECHO])
        + b"x\r"
    )
    assert await term.read_line() == (LineEnd.LINE, b"x")
    assert bytes(connection.sent) == bytes([IAC, WONT, NAWS, IAC, DONT, TTYPE]) + b"x\r\n"


async def test_subnegotiation_is_skipped_and_bounded() -> None:
    term, _ = terminal(bytes([IAC, SB, TTYPE, 0]) + b"xterm" + bytes([IAC, SE]) + b"ok\r")
    assert await term.read_line() == (LineEnd.LINE, b"ok")
    # An unterminated subnegotiation ends after the bound instead of eating everything.
    flood = bytes([IAC, SB]) + b"z" * MAX_SUBNEGOTIATION_BYTES + b"after\r"
    term, _ = terminal(flood)
    assert await term.read_line() == (LineEnd.LINE, b"after")


async def test_iac_is_escaped_both_ways() -> None:
    term, connection = terminal(bytes([ord("a"), IAC, IAC, ord("b"), 13]))
    assert await term.read_line(echo=False) == (LineEnd.LINE, bytes([ord("a"), IAC, ord("b")]))
    await term.write(bytes([1, IAC, 2]))
    assert bytes(connection.sent).endswith(bytes([1, IAC, IAC, 2]))


# Bridge


class RecordingProtocol(asyncio.Protocol):
    def __init__(self, *, reply: bytes = b"", close_after: int | None = None) -> None:
        self.reply = reply
        self.close_after = close_after
        self.received: list[bytes] = []
        self.eof = False
        self.lost: list[Exception | None] = []
        self.transport: asyncio.Transport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        assert isinstance(transport, asyncio.Transport)
        self.transport = transport

    def data_received(self, data: bytes) -> None:
        self.received.append(data)
        assert self.transport is not None
        self.transport.write(self.reply)
        if self.close_after is not None and len(self.received) >= self.close_after:
            self.transport.close()

    def eof_received(self) -> bool | None:
        self.eof = True
        return None

    def connection_lost(self, exc: Exception | None) -> None:
        self.lost.append(exc)


async def test_bridge_carries_data_until_eof() -> None:
    connection = FakeConnection(b"one", b"two")
    protocol = RecordingProtocol(reply=b"ack")
    calls: list[int] = []
    await run_protocol(protocol, cast(TCPConnection, connection), on_data=lambda: calls.append(1))
    assert protocol.received == [b"one", b"two"]
    assert protocol.eof
    assert bytes(connection.sent) == b"ackack"
    assert len(calls) == 2
    assert protocol.transport is not None
    assert protocol.transport.get_extra_info("peername") == ("203.0.113.5", 40000)
    assert protocol.transport.is_closing()


async def test_bridge_stops_when_the_protocol_closes() -> None:
    connection = FakeConnection(b"one", b"two", b"three")
    protocol = RecordingProtocol(close_after=1)
    await run_protocol(protocol, cast(TCPConnection, connection))
    assert protocol.received == [b"one"]
    assert not protocol.eof
    assert protocol.transport is not None
    protocol.transport.write(b"late")
    assert bytes(connection.sent) == b""


async def test_bridge_reports_connection_errors() -> None:
    connection = FakeConnection(b"one", TimeoutError("idle"))
    protocol = RecordingProtocol()
    with pytest.raises(TimeoutError):
        await run_protocol(protocol, cast(TCPConnection, connection))
    assert len(protocol.lost) == 1
    assert isinstance(protocol.lost[0], TimeoutError)


# Settings


def test_interaction_level_follows_the_credentials() -> None:
    assert TelnetSettings().interaction_level is InteractionLevel.SYSTEM
    capture = TelnetSettings.model_validate({"credentials": []})
    assert capture.interaction_level is InteractionLevel.APPLICATION
    denied = SSHSettings.model_validate({"credentials": [{"username": "*", "allow": False}]})
    assert denied.interaction_level is InteractionLevel.APPLICATION


@pytest.mark.parametrize(
    ("model", "settings", "message"),
    [
        (SSHSettings, {"server_version": "OpenSSH-8"}, "server_version"),
        (SSHSettings, {"server_version": ""}, "server_version"),
        (SSHSettings, {"server_version": "x\r\nSSH-2.0-other"}, "server_version"),
        (SSHSettings, {"host_key_types": []}, "host_key_types"),
        (SSHSettings, {"host_key_types": ["dsa"]}, "host_key_types"),
        (SSHSettings, {"system_profile": "missing"}, "unknown system profile"),
        (SSHSettings, {"system_profile": "../etc"}, "system_profile"),
        (
            TelnetSettings,
            {"system_profile": "ubuntu-server", "system_profile_path": "/tmp"},
            "not both",
        ),
        (TelnetSettings, {"max_auth_attempts": 0}, "max_auth_attempts"),
        (FTPSettings, {"passive_ports": [40000, 30000]}, "ascending range"),
        (FTPSettings, {"passive_ports": [80, 90]}, "ascending range"),
        (FTPSettings, {"passive_ports": [30000, 40000]}, "at most 1001"),
        (FTPSettings, {"anonymous_root": "relative"}, "anonymous_root"),
        (FTPSettings, {"unknown": 1}, "unknown"),
    ],
)
def test_invalid_settings(model: Any, settings: dict[str, Any], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        model.model_validate(settings)


def test_ftp_defaults_allow_anonymous_logins() -> None:
    settings = FTPSettings()
    assert settings.accepts_logins
    assert settings.passive_ports == (30000, 30009)
    assert [rule.username for rule in settings.credentials] == ["anonymous", "ftp"]
