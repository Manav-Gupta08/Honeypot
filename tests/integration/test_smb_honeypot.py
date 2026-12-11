import asyncio
import hashlib
import struct
import uuid
from collections.abc import Callable
from typing import Any

import pytest
from smbprotocol.connection import Connection
from smbprotocol.exceptions import SMBResponseException
from smbprotocol.open import (
    CreateDisposition,
    CreateOptions,
    FileAttributes,
    FileInformationClass,
    ImpersonationLevel,
    Open,
    ShareAccess,
)
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect

from honeypot.deception.files.smb.smb2 import HEADER
from honeypot.deception.ntlm import ntlmv2_proof
from honeypot.telemetry.events import EventType
from tests.integration.conftest import PluginStarter, RunningPlugin

ANY_LOGIN = [{"username": "*"}]
READ = 0x00120089
WRITE = 0x0012019F | 0x00010000


@pytest.fixture
async def smb(start_plugin: PluginStarter) -> RunningPlugin:
    return await start_plugin("smb", {"credentials": ANY_LOGIN})


async def in_thread(function: Callable[..., Any], *args: Any) -> Any:
    return await asyncio.to_thread(function, *args)


PASSWORD = "Summer2024"


def login(port: int, username: str = "alice", password: str = PASSWORD) -> Session:
    connection = Connection(uuid.uuid4(), "127.0.0.1", port, require_signing=False)
    connection.connect(timeout=5)
    session = Session(
        connection, username, password, require_encryption=False, auth_protocol="ntlm"
    )
    session.connect()
    return session


def open_file(
    tree: TreeConnect, path: str, disposition: int, *, directory: bool = False, access: int = READ
) -> Open:
    handle = Open(tree, path)
    handle.create(
        ImpersonationLevel.Impersonation,
        access,
        FileAttributes.FILE_ATTRIBUTE_DIRECTORY
        if directory
        else FileAttributes.FILE_ATTRIBUTE_NORMAL,
        ShareAccess.FILE_SHARE_READ | ShareAccess.FILE_SHARE_WRITE,
        disposition,
        CreateOptions.FILE_DIRECTORY_FILE if directory else CreateOptions.FILE_NON_DIRECTORY_FILE,
    )
    return handle


def names(tree: TreeConnect, path: str = "") -> list[str]:
    handle = open_file(tree, path, CreateDisposition.FILE_OPEN, directory=True)
    entries = handle.query_directory("*", FileInformationClass.FILE_ID_BOTH_DIRECTORY_INFORMATION)
    handle.close()
    return [entry["file_name"].get_value().decode("utf-16-le") for entry in entries]


async def test_login_records_a_crackable_hash(smb: RunningPlugin) -> None:
    def session() -> int:
        connected = login(smb.port())
        dialect = connected.connection.dialect
        connected.connection.disconnect()
        return int(dialect)

    assert await in_thread(session) == 0x0210
    await smb.flush()
    (attempt,) = smb.events(EventType.AUTHENTICATION_ATTEMPT)
    assert attempt.data["method"] == "ntlmv2"
    assert attempt.data["username"] == "alice"
    assert attempt.data["password"] is None
    user, _, domain, challenge, proof, blob = attempt.data["credential_hash"].split(":")
    assert user == "alice"
    expected = ntlmv2_proof(
        PASSWORD, "alice", domain, bytes.fromhex(challenge), bytes.fromhex(blob)
    )
    assert proof == expected.hex()
    assert len(smb.events(EventType.AUTHENTICATION_SUCCESS)) == 1


async def test_common_password_is_recovered(smb: RunningPlugin) -> None:
    def session() -> None:
        login(smb.port(), "administrator", "P@ssw0rd").connection.disconnect()

    await in_thread(session)
    await smb.flush()
    (attempt,) = smb.events(EventType.AUTHENTICATION_ATTEMPT)
    assert attempt.data["password"] == "P@ssw0rd"


async def test_logins_are_refused_without_an_allow_rule(start_plugin: PluginStarter) -> None:
    server = await start_plugin("smb")

    def session() -> str:
        try:
            login(server.port())
        except SMBResponseException as error:
            return hex(error.status)
        return "accepted"

    assert await in_thread(session) == hex(0xC000006D)
    await server.flush()
    assert len(server.events(EventType.AUTHENTICATION_ATTEMPT)) == 1
    assert server.events(EventType.AUTHENTICATION_SUCCESS) == []


async def test_browse_read_and_upload(smb: RunningPlugin) -> None:
    payload = b"MZ" + bytes(300) + b"evil"

    def session() -> dict[str, Any]:
        connected = login(smb.port())
        out: dict[str, Any] = {}
        finance = TreeConnect(connected, r"\\127.0.0.1\Finance")
        finance.connect(require_secure_negotiate=False)
        out["finance"] = names(finance)
        out["budget"] = names(finance, "Budget")
        handle = open_file(finance, r"Budget\budget-draft.csv", CreateDisposition.FILE_OPEN)
        out["csv"] = handle.read(0, handle.end_of_file)
        handle.close()
        try:
            open_file(finance, "new.txt", CreateDisposition.FILE_CREATE, access=WRITE)
        except SMBResponseException as error:
            out["readonly"] = hex(error.status)
        public = TreeConnect(connected, r"\\127.0.0.1\Public")
        public.connect(require_secure_negotiate=False)
        upload = open_file(public, "drop.exe", CreateDisposition.FILE_CREATE, access=WRITE)
        upload.write(payload[:100], 0)
        upload.write(payload[100:], 100)
        upload.close()
        out["public"] = names(public)
        again = open_file(public, "drop.exe", CreateDisposition.FILE_OPEN)
        out["roundtrip"] = again.read(0, again.end_of_file)
        again.close()
        connected.connection.disconnect()
        return out

    out = await in_thread(session)
    assert out["finance"] == [".", "..", "Budget", "Invoices"]
    assert out["budget"] == [".", "..", "budget-draft.csv"]
    assert out["csv"].startswith(b"Department,Quarter,Amount")
    assert out["readonly"] == hex(0xC0000022)
    assert "drop.exe" in out["public"]
    assert out["roundtrip"] == payload
    await smb.flush()
    (upload,) = smb.events(EventType.FILE_UPLOADED)
    assert upload.data["filename"] == r"\\FILESRV01\Public\drop.exe"
    assert upload.data["sha256"] == hashlib.sha256(payload).hexdigest()
    downloads = [event.data["filename"] for event in smb.events(EventType.FILE_DOWNLOADED)]
    assert downloads == [
        r"\\FILESRV01\Finance\Budget\budget-draft.csv",
        r"\\FILESRV01\Public\drop.exe",
    ]
    commands = [event.data["command"] for event in smb.events(EventType.COMMAND_EXECUTED)]
    assert r"CREATE \\FILESRV01\Public\drop.exe" in commands
    assert any(command.startswith("TREE_CONNECT ") for command in commands)


async def test_unknown_share_is_refused(smb: RunningPlugin) -> None:
    def session() -> str:
        connected = login(smb.port())
        try:
            TreeConnect(connected, r"\\127.0.0.1\Secret").connect(require_secure_negotiate=False)
        except SMBResponseException as error:
            return hex(error.status)
        return "connected"

    assert await in_thread(session) == hex(0xC00000CC)


def smb2(
    command: int, body: bytes, *, message_id: int, session_id: int = 0, tree_id: int = 0
) -> bytes:
    return (
        HEADER.pack(
            b"\xfeSMB", 64, 0, 0, command, 1, 0, 0, message_id, 0, tree_id, session_id, bytes(16)
        )
        + body
    )


def anonymous_authenticate() -> bytes:
    empty = struct.pack("<HHI", 0, 0, 72)
    return b"NTLMSSP\x00" + struct.pack("<I", 3) + empty * 6 + struct.pack("<I", 0x00000A01)


async def test_anonymous_login_reaches_only_ipc(smb: RunningPlugin) -> None:
    negotiate = struct.pack("<HHHHI16sQ", 36, 1, 1, 0, 0, bytes(16), 0) + struct.pack("<H", 0x0210)
    ntlm_negotiate = b"NTLMSSP\x00" + struct.pack("<II", 1, 0x00000201) + bytes(16)

    def setup(token: bytes) -> bytes:
        return struct.pack("<HBBIIHHQ", 25, 0, 1, 0, 0, 64 + 24, len(token), 0) + token

    def connect(share: str) -> bytes:
        path = share.encode("utf-16-le")
        return struct.pack("<HHHH", 9, 0, 64 + 8, len(path)) + path

    reader, writer = await asyncio.open_connection("127.0.0.1", smb.port())

    async def send(message: bytes) -> bytes:
        writer.write(len(message).to_bytes(4, "big") + message)
        await writer.drain()
        header = await asyncio.wait_for(reader.readexactly(4), 5)
        return await reader.readexactly(int.from_bytes(header[1:], "big"))

    await send(smb2(0, negotiate, message_id=0))
    challenge = await send(smb2(1, setup(ntlm_negotiate), message_id=1))
    session_id = struct.unpack_from("<Q", challenge, 40)[0]
    done = await send(smb2(1, setup(anonymous_authenticate()), message_id=2, session_id=session_id))
    assert struct.unpack_from("<I", done, 8)[0] == 0
    assert struct.unpack_from("<H", done, 66)[0] == 0x0002  # null session
    disk = await send(smb2(3, connect(r"\\h\Public"), message_id=3, session_id=session_id))
    assert struct.unpack_from("<I", disk, 8)[0] == 0xC0000022
    ipc = await send(smb2(3, connect(r"\\h\IPC$"), message_id=4, session_id=session_id))
    assert struct.unpack_from("<I", ipc, 8)[0] == 0
    writer.close()
    await smb.flush()
    (attempt,) = smb.events(EventType.AUTHENTICATION_ATTEMPT)
    assert (attempt.data["method"], attempt.data["username"]) == ("anonymous", "")


def der(tag: int, value: bytes) -> bytes:
    assert len(value) < 0x80
    return bytes([tag, len(value)]) + value


async def test_kerberos_first_client_is_asked_for_ntlm(smb: RunningPlugin) -> None:
    kerberos = bytes.fromhex("06092a864886f712010202")
    ntlm_oid = bytes.fromhex("060a2b06010401823702020a")
    spnego_oid = bytes.fromhex("06062b0601050502")
    ticket = der(0x60, kerberos + b"\x01\x00ticket")
    init = der(0x30, der(0xA0, der(0x30, kerberos + ntlm_oid)) + der(0xA2, der(0x04, ticket)))
    offer = der(0x60, spnego_oid + der(0xA0, init))

    def answer(token: bytes) -> bytes:
        return der(0xA1, der(0x30, der(0xA2, der(0x04, token))))

    def setup(token: bytes) -> bytes:
        return struct.pack("<HBBIIHHQ", 25, 0, 1, 0, 0, 64 + 24, len(token), 0) + token

    def security_buffer(reply: bytes) -> bytes:
        offset, length = struct.unpack_from("<HH", reply, 68)
        return reply[offset : offset + length]

    negotiate = struct.pack("<HHHHI16sQ", 36, 1, 1, 0, 0, bytes(16), 0) + struct.pack("<H", 0x0210)
    ntlm_negotiate = b"NTLMSSP\x00" + struct.pack("<II", 1, 0x00000201) + bytes(16)
    reader, writer = await asyncio.open_connection("127.0.0.1", smb.port())

    async def send(message: bytes) -> bytes:
        writer.write(len(message).to_bytes(4, "big") + message)
        await writer.drain()
        header = await asyncio.wait_for(reader.readexactly(4), 5)
        return await reader.readexactly(int.from_bytes(header[1:], "big"))

    await send(smb2(0, negotiate, message_id=0))
    selection = await send(smb2(1, setup(offer), message_id=1))
    assert struct.unpack_from("<I", selection, 8)[0] == 0xC0000016  # more processing required
    assert ntlm_oid in security_buffer(selection)
    assert b"NTLMSSP" not in security_buffer(selection)
    session_id = struct.unpack_from("<Q", selection, 40)[0]
    challenge = await send(
        smb2(1, setup(answer(ntlm_negotiate)), message_id=2, session_id=session_id)
    )
    assert struct.unpack_from("<I", challenge, 8)[0] == 0xC0000016
    assert security_buffer(challenge).startswith(b"\xa1")
    assert b"NTLMSSP\x00\x02\x00\x00\x00" in security_buffer(challenge)
    done = await send(
        smb2(1, setup(answer(anonymous_authenticate())), message_id=3, session_id=session_id)
    )
    assert struct.unpack_from("<I", done, 8)[0] == 0
    writer.close()
    await smb.flush()
    (attempt,) = smb.events(EventType.AUTHENTICATION_ATTEMPT)
    assert attempt.data["method"] == "anonymous"


async def test_anonymous_login_can_be_refused(start_plugin: PluginStarter) -> None:
    server = await start_plugin("smb", {"allow_anonymous": False})
    negotiate = struct.pack("<HHHHI16sQ", 36, 1, 1, 0, 0, bytes(16), 0) + struct.pack("<H", 0x0210)
    ntlm_negotiate = b"NTLMSSP\x00" + struct.pack("<II", 1, 0x00000201) + bytes(16)
    reader, writer = await asyncio.open_connection("127.0.0.1", server.port())
    replies = []
    for message_id, (command, body) in enumerate(
        [
            (0, negotiate),
            (
                1,
                struct.pack("<HBBIIHHQ", 25, 0, 1, 0, 0, 88, len(ntlm_negotiate), 0)
                + ntlm_negotiate,
            ),
        ]
    ):
        message = smb2(command, body, message_id=message_id)
        writer.write(len(message).to_bytes(4, "big") + message)
        header = await asyncio.wait_for(reader.readexactly(4), 5)
        replies.append(await reader.readexactly(int.from_bytes(header[1:], "big")))
    session_id = struct.unpack_from("<Q", replies[1], 40)[0]
    token = anonymous_authenticate()
    message = smb2(
        1,
        struct.pack("<HBBIIHHQ", 25, 0, 1, 0, 0, 88, len(token), 0) + token,
        message_id=2,
        session_id=session_id,
    )
    writer.write(len(message).to_bytes(4, "big") + message)
    header = await asyncio.wait_for(reader.readexactly(4), 5)
    reply = await reader.readexactly(int.from_bytes(header[1:], "big"))
    assert struct.unpack_from("<I", reply, 8)[0] == 0xC000006D
    writer.close()


async def test_delete_and_rename(smb: RunningPlugin) -> None:
    def session() -> list[str]:
        connected = login(smb.port())
        public = TreeConnect(connected, r"\\127.0.0.1\Public")
        public.connect(require_secure_negotiate=False)
        handle = open_file(public, "a.txt", CreateDisposition.FILE_CREATE, access=WRITE)
        handle.write(b"x", 0)
        handle.close()
        doomed = Open(public, "readme.txt")
        doomed.create(
            ImpersonationLevel.Impersonation,
            0x00010000,
            FileAttributes.FILE_ATTRIBUTE_NORMAL,
            ShareAccess.FILE_SHARE_DELETE,
            CreateDisposition.FILE_OPEN,
            CreateOptions.FILE_NON_DIRECTORY_FILE | CreateOptions.FILE_DELETE_ON_CLOSE,
        )
        doomed.close()
        return names(public)

    assert await in_thread(session) == [".", "..", "a.txt", "Scans"]
    await smb.flush()
    commands = [event.data["command"] for event in smb.events(EventType.COMMAND_EXECUTED)]
    assert r"DELETE \\FILESRV01\Public\readme.txt" in commands


async def test_quota_stops_uploads(start_plugin: PluginStarter) -> None:
    server = await start_plugin("smb", {"credentials": ANY_LOGIN, "max_upload_bytes": 1000})

    def session() -> str:
        connected = login(server.port())
        public = TreeConnect(connected, r"\\127.0.0.1\Public")
        public.connect(require_secure_negotiate=False)
        handle = open_file(public, "big.bin", CreateDisposition.FILE_CREATE, access=WRITE)
        try:
            handle.write(bytes(2000), 0)
        except SMBResponseException as error:
            return hex(error.status)
        return "written"

    assert await in_thread(session) == hex(0xC000007F)


async def raw(port: int, messages: list[bytes]) -> list[bytes]:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    replies = []
    try:
        for message in messages:
            writer.write(len(message).to_bytes(4, "big") + message)
            await writer.drain()
            header = await asyncio.wait_for(reader.read(4), 5)
            if len(header) < 4:
                break
            replies.append(await reader.readexactly(int.from_bytes(header[1:], "big")))
    finally:
        writer.close()
    return replies


def smb1_negotiate(*dialects: str) -> bytes:
    data = b"".join(b"\x02" + name.encode() + b"\x00" for name in dialects)
    header = b"\xffSMB" + bytes([0x72]) + bytes(4) + b"\x18" + struct.pack("<H", 0xC853)
    header += bytes(12) + struct.pack("<HHHH", 0, 0xFEFF, 0, 0)
    return header + b"\x00" + struct.pack("<H", len(data)) + data


async def test_smb1_negotiate_is_upgraded_or_refused(smb: RunningPlugin) -> None:
    (upgraded,) = await raw(smb.port(), [smb1_negotiate("NT LM 0.12", "SMB 2.002", "SMB 2.???")])
    assert upgraded.startswith(b"\xfeSMB")
    assert struct.unpack_from("<H", upgraded, 68)[0] == 0x02FF
    refused = await raw(smb.port(), [smb1_negotiate("NT LM 0.12")])
    assert refused == []
    await smb.flush()
    reasons = [event.data["reason"] for event in smb.events(EventType.PROTOCOL_VIOLATION)]
    assert reasons == ["smb1_not_supported"]


async def test_netbios_session_request_on_port_139(start_plugin: PluginStarter) -> None:
    server = await start_plugin(
        "smb",
        {"credentials": ANY_LOGIN},
        listen=[{"host": "127.0.0.1", "port": 0, "protocol": "netbios-ssn"}],
    )
    reader, writer = await asyncio.open_connection("127.0.0.1", server.port())
    writer.write(bytes([0x81, 0, 0, 68]) + bytes(68))
    await writer.drain()
    assert await asyncio.wait_for(reader.readexactly(4), 5) == bytes([0x82, 0, 0, 0])
    writer.close()


async def test_garbage_and_oversized_messages_close_the_connection(smb: RunningPlugin) -> None:
    assert await raw(smb.port(), [b"GET / HTTP/1.1\r\n"]) == []
    reader, writer = await asyncio.open_connection("127.0.0.1", smb.port())
    writer.write(b"\x00\xff\xff\xff")
    await writer.drain()
    assert await asyncio.wait_for(reader.read(), 5) == b""
    writer.close()
    await smb.flush()
    reasons = [event.data["reason"] for event in smb.events(EventType.PROTOCOL_VIOLATION)]
    assert reasons == ["smb_unknown_protocol", "smb_message_too_large"]


NDR = uuid.UUID("8a885d04-1ceb-11c9-9fe8-08002b104860")
SRVSVC = uuid.UUID("4b324fc8-1670-01d3-1278-5a47bf6ee188")
SVCCTL = uuid.UUID("367abb81-9844-35f1-ad32-98f038001003")


def rpc_bind(interface: uuid.UUID, version: int) -> bytes:
    context = struct.pack("<HBB", 0, 1, 0) + interface.bytes_le + struct.pack("<I", version)
    context += NDR.bytes_le + struct.pack("<I", 2)
    body = struct.pack("<HHIBBH", 4280, 4280, 0, 1, 0, 0) + context
    return struct.pack("<BBBBIHHI", 5, 0, 11, 3, 0x10, 16 + len(body), 0, 1) + body


def share_enum_request(level: int) -> bytes:
    server = "\\\\127.0.0.1\x00".encode("utf-16-le")
    count = len(server) // 2
    name = struct.pack("<IIII", 0x20000, count, 0, count) + server
    name += bytes(-len(name) % 4)
    stub = name + struct.pack("<IIIIII", level, level, 0x20004, 0, 0, 0xFFFFFFFF)
    stub += struct.pack("<I", 0)
    body = struct.pack("<IHH", len(stub), 0, 15) + stub
    return struct.pack("<BBBBIHHI", 5, 0, 0, 3, 0x10, 16 + len(body), 0, 2) + body


def parse_shares(response: bytes) -> list[tuple[str, int, str]]:
    stub = response[24:]
    level, _, _, count, _, _ = struct.unpack_from("<IIIIII", stub)
    offset = 24
    types = []
    for _ in range(count):
        types.append(struct.unpack_from("<III", stub, offset)[1])
        offset += 12
    strings = []
    for _ in range(count * 2):
        _, _, actual = struct.unpack_from("<III", stub, offset)
        raw = stub[offset + 12 : offset + 12 + actual * 2]
        strings.append(raw.decode("utf-16-le").rstrip("\x00"))
        offset += 12 + actual * 2
        offset += -offset % 4
    assert level == 1
    return [(strings[2 * i], types[i], strings[2 * i + 1]) for i in range(count)]


def pipe_session(port: int, pipe: str, messages: list[bytes]) -> list[bytes]:
    connected = login(port)
    ipc = TreeConnect(connected, r"\\127.0.0.1\IPC$")
    ipc.connect(require_secure_negotiate=False)
    handle = Open(ipc, pipe)
    handle.create(
        ImpersonationLevel.Impersonation,
        0x0012019F,
        FileAttributes.FILE_ATTRIBUTE_NORMAL,
        ShareAccess.FILE_SHARE_READ | ShareAccess.FILE_SHARE_WRITE,
        CreateDisposition.FILE_OPEN,
        CreateOptions.FILE_NON_DIRECTORY_FILE,
    )
    replies = []
    for message in messages:
        handle.write(message, 0)
        replies.append(handle.read(0, 4280))
    handle.close()
    connected.connection.disconnect()
    return replies


async def test_share_enumeration_over_srvsvc(smb: RunningPlugin) -> None:
    bind_ack, response = await in_thread(
        pipe_session, smb.port(), "srvsvc", [rpc_bind(SRVSVC, 3), share_enum_request(1)]
    )
    assert bind_ack[2] == 12
    assert b"\\PIPE\\srvsvc" in bind_ack
    assert response[2] == 2
    shares = parse_shares(response)
    assert [name for name, _, _ in shares] == ["ADMIN$", "C$", "Public", "Finance", "IPC$"]
    kinds = {name: kind for name, kind, _ in shares}
    assert kinds["IPC$"] == 0x80000003
    assert kinds["Public"] == 0
    assert ("Finance", 0, "Finance department") in shares
    await smb.flush()
    (enumerated,) = smb.events(EventType.SERVICE_ENUMERATED)
    assert enumerated.data["rule_id"] == "smb-share-enumeration"
    commands = [event.data["command"] for event in smb.events(EventType.COMMAND_EXECUTED)]
    assert "RPC srvsvc NetrShareEnum" in commands


async def test_share_enumeration_at_admin_levels_is_denied(smb: RunningPlugin) -> None:
    _, response = await in_thread(
        pipe_session, smb.port(), "srvsvc", [rpc_bind(SRVSVC, 3), share_enum_request(502)]
    )
    assert struct.unpack_from("<I", response, len(response) - 4)[0] == 5


async def test_service_manager_bind_is_an_exploit_attempt(smb: RunningPlugin) -> None:
    (bind_ack,) = await in_thread(pipe_session, smb.port(), "svcctl", [rpc_bind(SVCCTL, 2)])
    assert bind_ack[2] == 12
    result = struct.unpack_from("<H", bind_ack, len(bind_ack) - 24)[0]
    assert result == 2  # provider rejection: the interface is not served
    await smb.flush()
    (finding,) = smb.events(EventType.EXPLOIT_ATTEMPT)
    assert finding.data["rule_id"] == "smb-rpc-svcctl"
    assert finding.data["category"] == "remote_execution"


async def test_unknown_pipe_is_not_found(smb: RunningPlugin) -> None:
    def session() -> str:
        try:
            pipe_session(smb.port(), "nosuchpipe", [])
        except SMBResponseException as error:
            return hex(error.status)
        return "opened"

    assert await in_thread(session) == hex(0xC0000034)
