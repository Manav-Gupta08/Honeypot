import base64
import hashlib
import hmac
import struct

import pytest

from honeypot.deception.database.mysql.packets import (
    CLIENT_CONNECT_ATTRS,
    CLIENT_CONNECT_WITH_DB,
    CLIENT_PLUGIN_AUTH,
    CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA,
    CLIENT_PROTOCOL_41,
    PacketError,
    Reader,
    lenenc_int,
    lenenc_str,
    native_hash,
    native_token,
    parse_handshake_response,
)
from honeypot.deception.database.scram import (
    ScramError,
    ScramServer,
    mongodb_secret,
    parse_client_first,
    plain_secret,
)

# MySQL


@pytest.mark.parametrize("value", [0, 250, 251, 65535, 65536, 1 << 24, 1 << 40])
def test_length_encoded_integers_round_trip(value: int) -> None:
    assert Reader(lenenc_int(value)).lenenc_int() == value


def test_reader_refuses_short_packets() -> None:
    reader = Reader(lenenc_str(b"abc")[:-1])
    with pytest.raises(PacketError):
        reader.lenenc_str()
    with pytest.raises(PacketError):
        Reader(b"\xff").lenenc_int()


def test_native_password_hash() -> None:
    assert native_hash("password") == "*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19"
    assert native_hash("") == ""


def test_native_token_proves_the_stored_hash() -> None:
    scramble = bytes(range(1, 21))
    token = native_token("hunter2", scramble)
    stage2 = bytes.fromhex(native_hash("hunter2")[1:])
    mix = hashlib.sha1(scramble + stage2, usedforsecurity=False).digest()
    stage1 = bytes(a ^ b for a, b in zip(token, mix, strict=True))
    assert hashlib.sha1(stage1, usedforsecurity=False).digest() == stage2
    assert native_token("", scramble) == b""


def test_parse_handshake_response() -> None:
    capabilities = (
        CLIENT_PROTOCOL_41
        | CLIENT_CONNECT_WITH_DB
        | CLIENT_PLUGIN_AUTH
        | CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA
        | CLIENT_CONNECT_ATTRS
    )
    attributes = lenenc_str(b"_client_name") + lenenc_str(b"libmysql")
    payload = (
        struct.pack("<IIB", capabilities, 1 << 24, 33)
        + bytes(23)
        + b"root\x00"
        + lenenc_str(b"\x01" * 20)
        + b"shop\x00"
        + b"mysql_native_password\x00"
        + lenenc_str(attributes)
    )
    response = parse_handshake_response(payload)
    assert response.username == "root"
    assert response.auth_response == b"\x01" * 20
    assert response.database == "shop"
    assert response.plugin == "mysql_native_password"
    assert response.attributes == {"_client_name": "libmysql"}
    assert not response.ssl_request


def test_parse_handshake_response_detects_ssl_requests() -> None:
    payload = struct.pack("<IIB", CLIENT_PROTOCOL_41, 1 << 24, 33) + bytes(23)
    assert parse_handshake_response(payload).ssl_request
    with pytest.raises(PacketError):
        parse_handshake_response(struct.pack("<IIB", 0, 1 << 24, 33) + bytes(23))


# SCRAM


def client_final(
    server: ScramServer, mechanism: str, password: str, bare: str, server_first: str
) -> tuple[str, bytes]:
    """The client's final message and the server signature it expects."""
    algorithm = {"SCRAM-SHA-1": "sha1", "SCRAM-SHA-256": "sha256"}[mechanism]
    fields = dict(part.split("=", 1) for part in server_first.split(","))
    secret = server.secret(mechanism, "user", password)
    salted = hashlib.pbkdf2_hmac(
        algorithm, secret.encode(), base64.b64decode(fields["s"]), int(fields["i"])
    )
    client_key = hmac.digest(salted, b"Client Key", algorithm)
    stored_key = hashlib.new(algorithm, client_key).digest()
    without_proof = f"c=biws,r={fields['r']}"
    message = f"{bare},{server_first},{without_proof}".encode()
    signature = hmac.digest(stored_key, message, algorithm)
    proof = bytes(a ^ b for a, b in zip(client_key, signature, strict=True))
    server_key = hmac.digest(salted, b"Server Key", algorithm)
    expected = b"v=" + base64.b64encode(hmac.digest(server_key, message, algorithm))
    return f"{without_proof},p={base64.b64encode(proof).decode()}", expected


@pytest.mark.parametrize(
    ("server", "mechanism"),
    [
        (ScramServer(), "SCRAM-SHA-1"),
        (ScramServer(), "SCRAM-SHA-256"),
        (
            ScramServer(
                iterations={"SCRAM-SHA-256": 4096},
                salt_bytes={"SCRAM-SHA-256": 16},
                secret=plain_secret,
            ),
            "SCRAM-SHA-256",
        ),
    ],
)
def test_scram_conversation_finds_the_password(server: ScramServer, mechanism: str) -> None:
    first = parse_client_first(b"n,,n=user,r=clientnonce")
    assert (first.username, first.nonce) == ("user", "clientnonce")
    conversation = server.start(mechanism, first, "admin", ["wrong", "pencil"])
    assert conversation.nonce.startswith("clientnonce")
    final, expected = client_final(
        server, mechanism, "pencil", first.bare, conversation.server_first
    )
    assert server.finish(conversation, final.encode()) == ("pencil", expected)


def test_scram_unknown_password_and_bad_nonce() -> None:
    server = ScramServer()
    first = parse_client_first(b"n,,n=user,r=abc")
    conversation = server.start("SCRAM-SHA-256", first, "admin", ["candidate"])
    final, _ = client_final(server, "SCRAM-SHA-256", "other", first.bare, conversation.server_first)
    assert server.finish(conversation, final.encode()) is None
    assert server.finish(conversation, b"c=biws,r=wrong,p=AAAA") is None
    with pytest.raises(ScramError):
        server.finish(conversation, b"c=biws,r=abc")


def test_scram_salt_is_kept_per_user() -> None:
    server = ScramServer()
    assert server.salt("SCRAM-SHA-1", "user") == server.salt("SCRAM-SHA-1", "user")
    assert server.salt("SCRAM-SHA-1", "user") != server.salt("SCRAM-SHA-1", "other")


@pytest.mark.parametrize(
    "payload", [b"p=tls-server-end-point,,n=user,r=x", b"n,", b"n,,n=user", b"n,,n=user,r="]
)
def test_parse_client_first_refuses_bad_messages(payload: bytes) -> None:
    with pytest.raises(ScramError):
        parse_client_first(payload)


def test_mongodb_secret_hashes_the_legacy_digest() -> None:
    expected = hashlib.md5(b"user:mongo:pencil", usedforsecurity=False).hexdigest()
    assert mongodb_secret("SCRAM-SHA-1", "user", "pencil") == expected
    assert mongodb_secret("SCRAM-SHA-256", "user", "pencil") == "pencil"
