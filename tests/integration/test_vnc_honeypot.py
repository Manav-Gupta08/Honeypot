import asyncio
import struct
from typing import Any

import pytest
from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
from cryptography.hazmat.primitives.ciphers import Cipher, modes

from honeypot.telemetry.events import EventType
from tests.integration.conftest import PluginStarter, RunningPlugin

SECRET = [{"username": "*", "password": "s3cret"}]
NO_DELAY: dict[str, Any] = {"failure_delay_seconds": 0}


def answer(password: str, challenge: bytes) -> bytes:
    """A VNC client's answer, written independently of the honeypot's code."""
    key = bytearray(password.encode("latin-1")[:8].ljust(8, b"\x00"))
    for index, byte in enumerate(key):
        key[index] = int(f"{byte:08b}"[::-1], 2)
    encryptor = Cipher(TripleDES(bytes(key) * 3), modes.ECB()).encryptor()  # noqa: S305
    return encryptor.update(challenge) + encryptor.finalize()


class Client:
    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.reader = reader
        self.writer = writer

    @classmethod
    async def connect(cls, port: int) -> "Client":
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        return cls(reader, writer)

    async def read(self, size: int) -> bytes:
        return await asyncio.wait_for(self.reader.readexactly(size), 5)

    async def send(self, data: bytes) -> None:
        self.writer.write(data)
        await self.writer.drain()

    async def closed(self) -> bool:
        return await asyncio.wait_for(self.reader.read(), 5) == b""

    async def close(self) -> None:
        self.writer.close()
        await self.writer.wait_closed()

    async def handshake(self, version: bytes = b"RFB 003.008\n") -> bytes:
        server_version = await self.read(12)
        await self.send(version)
        return server_version

    async def vnc_login(self, password: str) -> int:
        """Log in at RFB 3.8 with VNC authentication; return the security result."""
        await self.handshake()
        assert await self.read(2) == b"\x01\x02"
        await self.send(b"\x02")
        challenge = await self.read(16)
        await self.send(answer(password, challenge))
        return int(struct.unpack(">I", await self.read(4))[0])

    async def server_init(self) -> tuple[int, int, bytes, str]:
        await self.send(b"\x01")
        width, height = struct.unpack(">HH", await self.read(4))
        pixel_format = await self.read(16)
        (length,) = struct.unpack(">I", await self.read(4))
        return width, height, pixel_format, (await self.read(length)).decode()

    async def key(self, keysym: int) -> None:
        await self.send(struct.pack(">BBxxI", 4, 1, keysym) + struct.pack(">BBxxI", 4, 0, keysym))

    async def type(self, text: str) -> None:
        for character in text:
            await self.key(ord(character))


@pytest.fixture
async def vnc(start_plugin: PluginStarter) -> RunningPlugin:
    return await start_plugin("vnc", {"credentials": SECRET, **NO_DELAY})


async def test_accepted_password_opens_a_desktop(vnc: RunningPlugin) -> None:
    client = await Client.connect(vnc.port())
    assert await client.vnc_login("s3cret") == 0
    width, height, pixel_format, name = await client.server_init()
    assert (width, height, name) == (1024, 768, "ubuntu:1")
    assert pixel_format[:4] == bytes([32, 24, 0, 1])
    # RRE: one rectangle of the background colour, whatever the screen size.
    await client.send(struct.pack(">BxHi", 2, 1, 2))
    await client.send(struct.pack(">BBHHHH", 3, 0, 0, 0, 1024, 768))
    update = await client.read(4 + 12 + 4 + 4)
    assert struct.unpack(">BxH", update[:4]) == (0, 1)
    assert struct.unpack(">HHHHi", update[4:16]) == (0, 0, 1024, 768, 2)
    assert update[16:20] == bytes(4)
    assert update[20:24] == bytes([0x1E, 0x00, 0x2C, 0x00])  # #2c001e, little-endian
    await client.close()
    await vnc.flush()
    (attempt,) = vnc.events(EventType.AUTHENTICATION_ATTEMPT)
    assert attempt.data["method"] == "vnc"
    assert attempt.data["password"] == "s3cret"
    assert attempt.data["credential_hash"].startswith("$vnc$*")
    (success,) = vnc.events(EventType.AUTHENTICATION_SUCCESS)
    assert success.data["method"] == "vnc"
    (client_event,) = vnc.events(EventType.CLIENT_IDENTIFIED)
    assert client_event.data["software"] == "RFB 003.008"


async def test_recorded_hash_holds_the_challenge_and_answer(vnc: RunningPlugin) -> None:
    client = await Client.connect(vnc.port())
    await client.handshake()
    await client.read(2)
    await client.send(b"\x02")
    challenge = await client.read(16)
    response = answer("unknown-pw", challenge)
    await client.send(response)
    assert struct.unpack(">I", await client.read(4))[0] == 1
    (length,) = struct.unpack(">I", await client.read(4))
    assert await client.read(length) == b"Authentication failed"
    assert await client.closed()
    await client.close()
    await vnc.flush()
    (attempt,) = vnc.events(EventType.AUTHENTICATION_ATTEMPT)
    assert attempt.data["password"] is None
    assert attempt.data["credential_hash"] == (
        f"$vnc$*{challenge.hex().upper()}*{response.hex().upper()}"
    )
    assert vnc.events(EventType.AUTHENTICATION_SUCCESS) == []


async def test_common_passwords_are_recovered(vnc: RunningPlugin) -> None:
    for password in ("123456", "password"):
        client = await Client.connect(vnc.port())
        assert await client.vnc_login(password) == 1
        await client.close()
    await vnc.flush()
    recovered = [event.data["password"] for event in vnc.events(EventType.AUTHENTICATION_ATTEMPT)]
    assert recovered == ["123456", "password"]


async def test_only_eight_characters_count(start_plugin: PluginStarter) -> None:
    running = await start_plugin(
        "vnc", {"credentials": [{"username": "*", "password": "Summer2024!"}], **NO_DELAY}
    )
    client = await Client.connect(running.port())
    assert await client.vnc_login("Summer20-anything") == 0
    await client.close()
    await running.flush()
    (attempt,) = running.events(EventType.AUTHENTICATION_ATTEMPT)
    assert attempt.data["password"] == "Summer20"


async def test_any_password_rule(start_plugin: PluginStarter) -> None:
    running = await start_plugin("vnc", {"credentials": [{"username": "*"}], **NO_DELAY})
    client = await Client.connect(running.port())
    assert await client.vnc_login("not-a-common-one") == 0
    await client.close()


async def test_keystrokes_and_clipboard_are_recorded(vnc: RunningPlugin) -> None:
    client = await Client.connect(vnc.port())
    assert await client.vnc_login("s3cret") == 0
    await client.server_init()
    await client.type("whoamx")
    await client.key(0xFF08)  # BackSpace
    await client.type("i")
    await client.key(0xFF0D)  # Return
    await client.send(struct.pack(">BBxxI", 4, 1, 0xFFE3))  # Control down
    await client.key(ord("c"))
    await client.send(struct.pack(">BBxxI", 4, 0, 0xFFE3))
    await client.key(0xFFBE)  # F1
    await client.type("unfinished")
    clipboard = "net user backdoor P@ss /add".encode("latin-1")
    await client.send(struct.pack(">BxxxI", 6, len(clipboard)) + clipboard)
    await client.send(struct.pack(">BBHH", 5, 1, 10, 10))
    await client.close()
    await vnc.flush()
    commands = [
        (event.data["command"], event.tags[0]) for event in vnc.events(EventType.COMMAND_EXECUTED)
    ]
    assert commands == [
        ("whoami", "vnc:keyboard"),
        ("net user backdoor P@ss /add", "vnc:clipboard"),
        ("<Ctrl+c><F1>unfinished", "vnc:keyboard"),
    ]


async def test_raw_updates_follow_the_client_pixel_format(vnc: RunningPlugin) -> None:
    client = await Client.connect(vnc.port())
    assert await client.vnc_login("s3cret") == 0
    await client.server_init()
    # 16 bits per pixel, big-endian, RGB565.
    rgb565 = struct.pack(">BBBBHHHBBB3x", 16, 16, 1, 1, 31, 63, 31, 11, 5, 0)
    await client.send(struct.pack(">Bxxx", 0) + rgb565)
    for _ in range(3):
        await client.send(struct.pack(">BBHHHH", 3, 0, 1000, 760, 100, 100))
    for _ in range(2):  # clipped to the screen; only two raw updates are sent
        update = await client.read(4 + 12)
        assert struct.unpack(">HHHHi", update[4:]) == (1000, 760, 24, 8, 0)
        pixels = await client.read(24 * 8 * 2)
        red, green, blue = 0x2C * 31 // 255, 0, 0x1E * 31 // 255
        assert pixels == struct.pack(">H", red << 11 | green << 5 | blue) * (24 * 8)
    await client.send(struct.pack(">BBHHHH", 3, 1, 0, 0, 10, 10))
    with pytest.raises(TimeoutError):
        await asyncio.wait_for(client.reader.read(1), 0.3)
    await client.close()


@pytest.mark.parametrize("version", [b"RFB 003.003\n", b"RFB 003.007\n", b"RFB 003.005\n"])
async def test_older_protocol_versions(vnc: RunningPlugin, version: bytes) -> None:
    client = await Client.connect(vnc.port())
    await client.handshake(version)
    if version == b"RFB 003.007\n":
        assert await client.read(2) == b"\x01\x02"
        await client.send(b"\x02")
    else:  # 3.3, and unknown versions read as 3.3: the server picks the type
        assert struct.unpack(">I", await client.read(4))[0] == 2
    challenge = await client.read(16)
    await client.send(answer("wrong", challenge))
    assert struct.unpack(">I", await client.read(4))[0] == 1
    assert await client.closed()  # no reason string before 3.8
    await client.close()


async def test_choosing_no_authentication_is_detected(vnc: RunningPlugin) -> None:
    client = await Client.connect(vnc.port())
    await client.handshake()
    assert await client.read(2) == b"\x01\x02"
    await client.send(b"\x01")
    assert struct.unpack(">I", await client.read(4))[0] == 1
    await client.close()
    await vnc.flush()
    (finding,) = vnc.events(EventType.EXPLOIT_ATTEMPT)
    assert finding.data["rule_id"] == "vnc-auth-bypass"
    assert finding.data["category"] == "authentication_bypass"
    assert vnc.events(EventType.AUTHENTICATION_SUCCESS) == []


@pytest.mark.parametrize(
    ("version", "result_sent"), [(b"RFB 003.008\n", True), (b"RFB 003.003\n", False)]
)
async def test_open_server(start_plugin: PluginStarter, version: bytes, result_sent: bool) -> None:
    running = await start_plugin("vnc", {"authentication": "none", "desktop_name": "LAB-PC"})
    client = await Client.connect(running.port())
    await client.handshake(version)
    if version == b"RFB 003.008\n":
        assert await client.read(2) == b"\x01\x01"
        await client.send(b"\x01")
    else:
        assert struct.unpack(">I", await client.read(4))[0] == 1
    if result_sent:
        assert struct.unpack(">I", await client.read(4))[0] == 0
    assert (await client.server_init())[3] == "LAB-PC"
    await client.close()
    await running.flush()
    (success,) = running.events(EventType.AUTHENTICATION_SUCCESS)
    assert success.data["method"] == "none"


@pytest.mark.parametrize(
    ("messages", "reason"),
    [
        (
            struct.pack(">Bxxx", 0) + struct.pack(">BBBBHHHBBB3x", 8, 8, 0, 0, 0, 0, 0, 0, 0, 0),
            "vnc_unsupported_pixel_format",
        ),
        (struct.pack(">BxH", 2, 5000), "vnc_too_many_encodings"),
        (struct.pack(">BxxxI", 6, 10_000_000), "vnc_clipboard_too_large"),
        (b"\xfa\x00\x00\x00", "vnc_unknown_message"),
    ],
)
async def test_bad_messages_close_the_connection(
    vnc: RunningPlugin, messages: bytes, reason: str
) -> None:
    client = await Client.connect(vnc.port())
    assert await client.vnc_login("s3cret") == 0
    await client.server_init()
    await client.send(messages)
    assert await client.closed()
    await client.close()
    await vnc.flush()
    (violation,) = vnc.events(EventType.PROTOCOL_VIOLATION)
    assert violation.data["reason"] == reason


async def test_not_rfb_is_a_violation(vnc: RunningPlugin) -> None:
    client = await Client.connect(vnc.port())
    assert await client.handshake(b"GET / HTTP/1.") == b"RFB 003.008\n"
    assert await client.closed()
    await client.close()
    await vnc.flush()
    (violation,) = vnc.events(EventType.PROTOCOL_VIOLATION)
    assert violation.data["reason"] == "vnc_invalid_version"
    assert violation.data["raw_preview"] == b"GET / HTTP/1".hex()


async def test_short_first_message_is_a_violation(vnc: RunningPlugin) -> None:
    client = await Client.connect(vnc.port())
    await client.handshake(b"\r\n")
    client.writer.write_eof()
    assert await client.closed()
    await client.close()
    await vnc.flush()
    (violation,) = vnc.events(EventType.PROTOCOL_VIOLATION)
    assert violation.data["reason"] == "vnc_invalid_version"
    assert violation.data["raw_preview"] == "0d0a"


async def test_configured_version_is_announced(start_plugin: PluginStarter) -> None:
    running = await start_plugin("vnc", {"version": "3.3"})
    client = await Client.connect(running.port())
    assert await client.handshake() == b"RFB 003.003\n"
    assert struct.unpack(">I", await client.read(4))[0] == 2
    await client.close()
