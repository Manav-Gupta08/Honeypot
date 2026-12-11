import asyncio
import contextlib
import ssl
import struct
from typing import Any

import pytest
import spnego

from honeypot.deception.ntlm import ntlmv2_proof
from honeypot.telemetry.events import EventType
from tests.integration.conftest import PluginStarter, RunningPlugin

KERBEROS_OID = bytes.fromhex("06092a864886f712010202")
NTLM_OID = bytes.fromhex("060a2b06010401823702020a")
SPNEGO_OID = bytes.fromhex("06062b0601050502")
NTLM_SIGNATURE = b"NTLMSSP\x00"
HYBRID = 0x02
SSL = 0x01


# DER, written independently of the honeypot's code


def der(tag: int, value: bytes) -> bytes:
    length = len(value)
    if length < 0x80:
        encoded = bytes([length])
    else:
        raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
        encoded = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + encoded + value


def read_der(data: bytes, offset: int = 0) -> tuple[int, bytes, int]:
    tag = data[offset]
    length = data[offset + 1]
    offset += 2
    if length & 0x80:
        count = length & 0x7F
        length = int.from_bytes(data[offset : offset + count], "big")
        offset += count
    return tag, data[offset : offset + length], offset + length


def der_fields(sequence: bytes) -> dict[int, bytes]:
    _, body, _ = read_der(sequence)
    fields = {}
    offset = 0
    while offset < len(body):
        tag, value, offset = read_der(body, offset)
        fields[tag] = value
    return fields


def ts_request(token: bytes, version: int = 6) -> bytes:
    nego_tokens = der(0xA1, der(0x30, der(0x30, der(0xA0, der(0x04, token)))))
    return der(0x30, der(0xA0, der(0x02, bytes([version]))) + nego_tokens)


def spnego_init(mechanisms: list[bytes], token: bytes) -> bytes:
    body = der(0xA0, der(0x30, b"".join(mechanisms))) + der(0xA2, der(0x04, token))
    return der(0x60, SPNEGO_OID + der(0xA0, der(0x30, body)))


def spnego_response(token: bytes) -> bytes:
    return der(0xA1, der(0x30, der(0xA2, der(0x04, token))))


# RDP packets


def tpkt(payload: bytes) -> bytes:
    return struct.pack(">BxH", 3, 4 + len(payload)) + payload


def connection_request(cookie: str | None = "mstshash=alice", protocols: int | None = 3) -> bytes:
    data = b""
    if cookie is not None:
        data += f"Cookie: {cookie}\r\n".encode()
    if protocols is not None:
        data += struct.pack("<BBHI", 1, 0, 8, protocols)
    return tpkt(struct.pack(">BBHHB", 6 + len(data), 0xE0, 0, 0, 0) + data)


def per_length(length: int) -> bytes:
    return bytes([length]) if length < 0x80 else struct.pack(">H", 0x8000 | length)


def ber_length(length: int) -> bytes:
    return bytes([0x82]) + struct.pack(">H", length)


def connect_initial(channels: list[str], name: str = "WIN-CLIENT", build: int = 19041) -> bytes:
    core = struct.pack("<IHHHHII", 0x00080004, 1280, 1024, 0xCA01, 0xAA03, 0x0409, build)
    core += name.encode("utf-16-le").ljust(32, b"\x00")
    net = struct.pack("<I", len(channels))
    for channel in channels:
        net += channel.encode().ljust(8, b"\x00") + struct.pack("<I", 0x80000000)
    blocks = struct.pack("<HH", 0xC001, 4 + len(core)) + core
    blocks += struct.pack("<HH", 0xC003, 4 + len(net)) + net
    gcc = bytes.fromhex("000500147c0001") + bytes.fromhex("000800100001c000") + b"Duca"
    gcc += per_length(len(blocks)) + blocks
    body = bytes.fromhex("040101040101010101ff") + b"\x04" + ber_length(len(gcc)) + gcc
    return tpkt(b"\x02\xf0\x80" + b"\x7f\x65" + ber_length(len(body)) + body)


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
        try:
            return await asyncio.wait_for(self.reader.read(), 5) == b""
        except (ConnectionResetError, ssl.SSLError):
            return True

    async def close(self) -> None:
        self.writer.close()
        with contextlib.suppress(ConnectionResetError, ssl.SSLError):
            await self.writer.wait_closed()

    async def confirm(self) -> bytes:
        """The X.224 Connection Confirm; returns the negotiation data after it."""
        header = await self.read(4)
        assert header[0] == 3
        body = await self.read(int.from_bytes(header[2:], "big") - 4)
        assert body[1] == 0xD0
        return body[7:]

    async def negotiate(self, protocols: int | None = 3, cookie: str | None = None) -> bytes:
        await self.send(connection_request(cookie or "mstshash=alice", protocols))
        return await self.confirm()

    async def start_tls(self) -> None:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        await asyncio.wait_for(self.writer.start_tls(context), 5)

    async def ts_request(self) -> dict[int, bytes]:
        head = await self.read(2)
        extra = b""
        if head[1] & 0x80:
            extra = await self.read(head[1] & 0x7F)
        size = int.from_bytes(extra, "big") if extra else head[1]
        return der_fields(head + extra + await self.read(size))


def nego_token(fields: dict[int, bytes]) -> bytes:
    _, tokens, _ = read_der(fields[0xA1])
    _, first, _ = read_der(tokens)
    _, wrapped, _ = read_der(first)
    return read_der(wrapped)[1]


def neg_token_resp(token: bytes) -> dict[int, bytes]:
    tag, sequence, _ = read_der(token)
    assert tag == 0xA1
    return der_fields(sequence)


def version(fields: dict[int, bytes]) -> int:
    return read_der(fields[0xA0])[1][0]


def ntlm_client(username: str, password: str) -> Any:
    return spnego.client(username, password, protocol="ntlm")


async def nla(port: int) -> Client:
    client = await Client.connect(port)
    negotiation = await client.negotiate(SSL | HYBRID)
    assert negotiation == struct.pack("<BBHI", 2, 0x1F, 8, HYBRID)
    await client.start_tls()
    return client


@pytest.fixture
async def rdp(start_plugin: PluginStarter) -> RunningPlugin:
    return await start_plugin("rdp")


async def test_nla_login_is_recorded_and_refused(rdp: RunningPlugin) -> None:
    client = await nla(rdp.port())
    context = ntlm_client("CORP\\administrator", "P@ssw0rd")
    await client.send(ts_request(context.step()))
    reply = await client.ts_request()
    assert version(reply) == 6
    challenge = nego_token(reply)
    assert challenge.startswith(NTLM_SIGNATURE)
    await client.send(ts_request(context.step(challenge)))
    refusal = await client.ts_request()
    assert read_der(refusal[0xA4])[1] == bytes.fromhex("c000006d")
    assert await client.closed()
    await client.close()
    await rdp.flush()
    (command,) = rdp.events(EventType.COMMAND_EXECUTED)
    assert command.data["command"] == 'CONNECT protocols=TLS,CredSSP cookie="mstshash=alice"'
    (attempt,) = rdp.events(EventType.AUTHENTICATION_ATTEMPT)
    assert attempt.data["method"] == "ntlmv2"
    assert attempt.data["username"] == "administrator"
    assert attempt.data["domain"] == "CORP"
    assert attempt.data["password"] == "P@ssw0rd"
    user, _, domain, server_challenge, proof, blob = attempt.data["credential_hash"].split(":")
    assert (user, domain) == ("administrator", "CORP")
    expected = ntlmv2_proof(
        "P@ssw0rd", "administrator", "CORP", bytes.fromhex(server_challenge), bytes.fromhex(blob)
    )
    assert proof == expected.hex()
    assert rdp.events(EventType.AUTHENTICATION_SUCCESS) == []
    (identified,) = rdp.events(EventType.CLIENT_IDENTIFIED)
    assert identified.data["software"].startswith("NTLM ")


async def test_unknown_password_keeps_only_the_hash(rdp: RunningPlugin) -> None:
    client = await nla(rdp.port())
    context = ntlm_client("alice", "Not-A-Common-Password-91")
    await client.send(ts_request(context.step()))
    await client.send(ts_request(context.step(nego_token(await client.ts_request()))))
    await client.ts_request()
    await client.close()
    await rdp.flush()
    (attempt,) = rdp.events(EventType.AUTHENTICATION_ATTEMPT)
    assert attempt.data["username"] == "alice"
    assert attempt.data["password"] is None
    assert attempt.data["credential_hash"].startswith("alice::")


async def test_old_credssp_versions_get_no_error_code(rdp: RunningPlugin) -> None:
    client = await nla(rdp.port())
    context = ntlm_client("alice", "password")
    await client.send(ts_request(context.step(), version=2))
    reply = await client.ts_request()
    assert version(reply) == 2
    await client.send(ts_request(context.step(nego_token(reply)), version=2))
    assert await client.closed()
    await client.close()
    await rdp.flush()
    (attempt,) = rdp.events(EventType.AUTHENTICATION_ATTEMPT)
    assert attempt.data["password"] == "password"


async def test_kerberos_first_client_is_asked_for_ntlm(rdp: RunningPlugin) -> None:
    client = await nla(rdp.port())
    kerberos_ticket = der(0x60, KERBEROS_OID + b"\x01\x00ticket")
    await client.send(ts_request(spnego_init([KERBEROS_OID, NTLM_OID], kerberos_ticket)))
    selection = neg_token_resp(nego_token(await client.ts_request()))
    assert read_der(selection[0xA0])[1] == b"\x01"  # accept-incomplete
    assert selection[0xA1] == NTLM_OID
    assert 0xA2 not in selection

    context = ntlm_client("bob", "123456")
    await client.send(ts_request(spnego_response(context.step())))
    reply = neg_token_resp(nego_token(await client.ts_request()))
    challenge = read_der(reply[0xA2])[1]
    assert challenge.startswith(NTLM_SIGNATURE)
    await client.send(ts_request(spnego_response(context.step(challenge))))
    await client.ts_request()
    await client.close()
    await rdp.flush()
    (attempt,) = rdp.events(EventType.AUTHENTICATION_ATTEMPT)
    assert (attempt.data["username"], attempt.data["password"]) == ("bob", "123456")


async def test_spnego_without_ntlm_is_a_violation(rdp: RunningPlugin) -> None:
    client = await nla(rdp.port())
    await client.send(ts_request(spnego_init([KERBEROS_OID], der(0x60, b"ticket"))))
    assert await client.closed()
    await client.close()
    await rdp.flush()
    (violation,) = rdp.events(EventType.PROTOCOL_VIOLATION)
    assert violation.data["reason"] == "credssp_unsupported_mechanism"


async def test_nla_can_be_required(start_plugin: PluginStarter) -> None:
    rdp = await start_plugin("rdp", {"require_nla": True})
    for protocols in (SSL, 0, None):
        client = await Client.connect(rdp.port())
        negotiation = await client.negotiate(protocols)
        assert negotiation == struct.pack("<BBHI", 3, 0, 8, 5)  # HYBRID_REQUIRED_BY_SERVER
        assert await client.closed()
        await client.close()
    await rdp.flush()
    commands = [event.data["command"] for event in rdp.events(EventType.COMMAND_EXECUTED)]
    assert commands == [
        'CONNECT protocols=TLS cookie="mstshash=alice"',
        'CONNECT protocols=RDP cookie="mstshash=alice"',
        'CONNECT protocols=RDP (no negotiation) cookie="mstshash=alice"',
    ]


async def test_tls_client_sends_its_settings(rdp: RunningPlugin) -> None:
    client = await Client.connect(rdp.port())
    assert await client.negotiate(SSL) == struct.pack("<BBHI", 2, 0x1F, 8, SSL)
    await client.start_tls()
    await client.send(connect_initial(["rdpsnd", "cliprdr"]))
    assert await client.closed()
    await client.close()
    await rdp.flush()
    (identified,) = rdp.events(EventType.CLIENT_IDENTIFIED)
    assert identified.data == {
        "software": "RDP client build 19041",
        "detail": "name WIN-CLIENT; version 0x00080004; desktop 1280x1024; "
        "keyboard layout 0x0409; channels rdpsnd, cliprdr",
    }
    commands = [event.data["command"] for event in rdp.events(EventType.COMMAND_EXECUTED)]
    assert commands == [
        'CONNECT protocols=TLS cookie="mstshash=alice"',
        "MCS CONNECT channels=rdpsnd,cliprdr",
    ]
    assert rdp.events(EventType.EXPLOIT_ATTEMPT) == []


@pytest.mark.parametrize(
    ("protocols", "negotiation"),
    [(None, b""), (0, struct.pack("<BBHI", 2, 0x1F, 8, 0))],
)
async def test_bluekeep_scan_is_detected(
    rdp: RunningPlugin, protocols: int | None, negotiation: bytes
) -> None:
    client = await Client.connect(rdp.port())
    assert await client.negotiate(protocols) == negotiation
    await client.send(connect_initial(["rdpsnd", "MS_T120"], name="", build=2600))
    assert await client.closed()
    await client.close()
    await rdp.flush()
    (exploit,) = rdp.events(EventType.EXPLOIT_ATTEMPT)
    assert exploit.data["rule_id"] == "rdp-ms-t120-channel"
    assert exploit.data["category"] == "remote_code_execution"
    assert exploit.data["evidence"] == "rdpsnd,MS_T120"
    (identified,) = rdp.events(EventType.CLIENT_IDENTIFIED)
    assert identified.data["software"] == "RDP client build 2600"
    assert "name" not in identified.data["detail"]


async def test_connection_without_a_cookie(rdp: RunningPlugin) -> None:
    client = await Client.connect(rdp.port())
    await client.send(tpkt(struct.pack(">BBHHB", 6, 0xE0, 0, 0, 0)))
    assert await client.confirm() == b""
    await client.close()
    await rdp.flush()
    (command,) = rdp.events(EventType.COMMAND_EXECUTED)
    assert command.data["command"] == "CONNECT protocols=RDP (no negotiation)"


@pytest.mark.parametrize(
    ("data", "reason"),
    [
        (b"GET / HTTP/1.1\r\n\r\n", "rdp_not_tpkt"),
        (b"\x03\x00\x00\x05\x00", "rdp_invalid_length"),
        (b"\x03\x00\x00\x08" + b"\x02\xf0\x80\x00", "rdp_invalid_connection_request"),
        (
            tpkt(b"\x00\xe0" + bytes(5) + b"Cookie: " + b"x" * 1100),
            "rdp_invalid_connection_request",
        ),
        (b"\x03\x00\x20\x00", "rdp_invalid_length"),
    ],
)
async def test_bad_connection_requests_are_violations(
    rdp: RunningPlugin, data: bytes, reason: str
) -> None:
    client = await Client.connect(rdp.port())
    await client.send(data)
    assert await client.closed()
    await client.close()
    await rdp.flush()
    (violation,) = rdp.events(EventType.PROTOCOL_VIOLATION)
    assert violation.data["reason"] == reason


async def test_other_protocols_are_recorded_without_waiting(rdp: RunningPlugin) -> None:
    client = await Client.connect(rdp.port())
    await client.send(b"GET / HTTP/1.1\r\n\r\n")
    assert await client.closed()
    await client.close()
    await rdp.flush()
    (violation,) = rdp.events(EventType.PROTOCOL_VIOLATION)
    assert violation.data["raw_preview"] == b"GET / HTTP/1.1\r\n\r\n".hex()


async def test_short_first_message_is_a_violation(rdp: RunningPlugin) -> None:
    client = await Client.connect(rdp.port())
    await client.send(b"\x03\x00")
    client.writer.write_eof()
    assert await client.closed()
    await client.close()
    await rdp.flush()
    (violation,) = rdp.events(EventType.PROTOCOL_VIOLATION)
    assert violation.data["reason"] == "rdp_not_tpkt"
    assert violation.data["raw_preview"] == "0300"


async def test_bad_connect_initial_is_a_violation(rdp: RunningPlugin) -> None:
    client = await Client.connect(rdp.port())
    await client.negotiate(None)
    await client.send(tpkt(b"\x02\xf0\x80" + b"\x7f\x66\x00"))
    assert await client.closed()
    await client.close()
    await rdp.flush()
    (violation,) = rdp.events(EventType.PROTOCOL_VIOLATION)
    assert violation.data["reason"] == "rdp_invalid_connect_initial"


async def test_failed_tls_handshake_is_a_violation(rdp: RunningPlugin) -> None:
    client = await Client.connect(rdp.port())
    await client.negotiate(SSL | HYBRID)
    await client.send(b"plain text, not a TLS client hello\r\n")
    assert await client.closed()
    await client.close()
    await rdp.flush()
    (violation,) = rdp.events(EventType.PROTOCOL_VIOLATION)
    assert violation.data["reason"] == "tls_handshake_failed"


@pytest.mark.parametrize(
    ("data", "reason"),
    [
        (b"\x04\x02ab", "credssp_invalid_message"),
        (b"\x30\x84\x00\x00\x00\x01", "credssp_invalid_message"),
        (b"\x30\x83\x10\x00\x00", "credssp_message_too_large"),
        (der(0x30, der(0xA1, b"")), "credssp_invalid_message"),
        (der(0x30, der(0xA0, der(0x02, b"\x06"))), "credssp_unexpected_message"),
        (ts_request(b"not a security token"), "credssp_invalid_token"),
        (
            ts_request(NTLM_SIGNATURE + struct.pack("<I", 3) + bytes(80)),
            "credssp_unexpected_message",
        ),
    ],
)
async def test_bad_credssp_messages_are_violations(
    rdp: RunningPlugin, data: bytes, reason: str
) -> None:
    client = await nla(rdp.port())
    await client.send(data)
    assert await client.closed()
    await client.close()
    await rdp.flush()
    (violation,) = rdp.events(EventType.PROTOCOL_VIOLATION)
    assert violation.data["reason"] == reason


async def test_endless_negotiation_is_cut_off(rdp: RunningPlugin) -> None:
    client = await nla(rdp.port())
    offer = ts_request(spnego_init([KERBEROS_OID, NTLM_OID], der(0x60, b"ticket")))
    for _ in range(4):
        await client.send(offer)
        await client.ts_request()
    assert await client.closed()
    await client.close()
    await rdp.flush()
    (violation,) = rdp.events(EventType.PROTOCOL_VIOLATION)
    assert violation.data["reason"] == "credssp_too_many_messages"
