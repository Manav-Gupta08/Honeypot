import struct

import pytest
import spnego

from honeypot.deception.ntlm import (
    NTLMSSP_OID,
    Identity,
    NTLMError,
    OSVersion,
    build_challenge,
    md4,
    negotiate_token,
    nt_hash,
    ntlmv2_proof,
    parse_authenticate,
    parse_negotiate,
    read_der,
    spnego_response,
    unwrap,
)

IDENTITY = Identity(
    "CORP", "FILESRV01", "corp.example.com", "filesrv01.corp.example.com", OSVersion(6, 1, 7601)
)
CHALLENGE = bytes.fromhex("0123456789abcdef")


@pytest.mark.parametrize(
    ("message", "digest"),
    [
        (b"", "31d6cfe0d16ae931b73c59d7e0c089c0"),
        (b"a", "bde52cb31de33e46245e05fbdbd6fb24"),
        (b"abc", "a448017aaf21d8525fc10ae87aa6729d"),
        (b"message digest", "d9130a8164549fe818874806e1c7014b"),
        (b"abcdefghijklmnopqrstuvwxyz", "d79e1c308aa5bbcdeea8ed63df412da9"),
        (b"1234567890" * 8, "e33b4ddc9c38f2199c3e7b164fcc0536"),
    ],
)
def test_md4_matches_rfc_1320(message: bytes, digest: str) -> None:
    assert md4(message).hex() == digest


def test_ntlmv2_matches_the_ms_nlmp_example() -> None:
    assert nt_hash("Password").hex() == "a4f49c406510bdcab6824ee7c30fd852"
    server_info = (
        struct.pack("<HH", 2, 12)
        + "Domain".encode("utf-16-le")
        + struct.pack("<HH", 1, 12)
        + "Server".encode("utf-16-le")
        + bytes(4)
    )
    blob = bytes.fromhex("0101000000000000") + bytes(8) + b"\xaa" * 8 + bytes(4)
    blob += server_info + bytes(4)
    proof = ntlmv2_proof("Password", "User", "Domain", CHALLENGE, blob)
    assert proof.hex() == "68cd0ab851e51c96aabc927bebef6a1c"


def test_an_independent_client_answers_the_challenge() -> None:
    client = spnego.client("alice", "Summer2024", hostname="filesrv01", protocol="ntlm")
    negotiate = parse_negotiate(client.step() or b"")
    challenge = build_challenge(IDENTITY, negotiate.flags, CHALLENGE, 133_000_000_000_000_000)
    answer = parse_authenticate(client.step(challenge) or b"")
    assert answer.username == "alice"
    assert answer.kind == "ntlmv2"
    assert answer.check_password("Summer2024", CHALLENGE)
    assert not answer.check_password("summer2024", CHALLENGE)
    assert not answer.check_password("Summer2024", bytes(8))
    user, empty, domain, server_challenge, proof, blob = (answer.hashcat(CHALLENGE) or "").split(
        ":"
    )
    assert (user, empty, domain, server_challenge) == ("alice", "", "", CHALLENGE.hex())
    assert len(bytes.fromhex(proof)) == 16
    assert bytes.fromhex(proof) + bytes.fromhex(blob) == answer.nt_response


def test_ntlmv1_answers_are_written_for_hashcat_mode_5500() -> None:
    message = authenticate(b"L" * 24, b"N" * 24, "bob", "CORP")
    answer = parse_authenticate(message)
    assert answer.kind == "ntlmv1"
    assert not answer.check_password("anything", CHALLENGE)
    assert answer.hashcat(CHALLENGE) == (
        f"bob::CORP:{(b'L' * 24).hex()}:{(b'N' * 24).hex()}:{CHALLENGE.hex()}"
    )


def test_anonymous_answers_have_no_hash() -> None:
    answer = parse_authenticate(authenticate(b"\x00", b"", "", ""))
    assert answer.anonymous
    assert answer.kind == "anonymous"
    assert answer.hashcat(CHALLENGE) is None


def test_colons_cannot_forge_hash_fields() -> None:
    answer = parse_authenticate(authenticate(b"", b"N" * 40, "a:b", "c:d"))
    assert (answer.hashcat(CHALLENGE) or "").startswith("ab::cd:")


def authenticate(lm: bytes, nt: bytes, user: str, domain: str) -> bytes:
    fields = [lm, nt, domain.encode("utf-16-le"), user.encode("utf-16-le"), b"", b""]
    offset = 64
    header = b"NTLMSSP\x00" + struct.pack("<I", 3)
    payload = b""
    for value in fields:
        header += struct.pack("<HHI", len(value), len(value), offset + len(payload))
        payload += value
    return header + struct.pack("<I", 0x00000001) + payload


@pytest.mark.parametrize(
    "message",
    [
        b"",
        b"NTLMSSP\x00",
        b"NTLMSSP\x00\x03\x00\x00\x00" + bytes(20),
        b"NTLMSSP\x00\x02\x00\x00\x00" + bytes(60),
        b"NTLMSSP\x00\x03\x00\x00\x00" + struct.pack("<HHI", 10, 10, 0xFFFFFFF0) + bytes(60),
    ],
)
def test_malformed_authenticate_messages_are_refused(message: bytes) -> None:
    with pytest.raises((NTLMError, struct.error)):
        parse_authenticate(message)


def test_spnego_tokens_round_trip() -> None:
    hint = unwrap(negotiate_token())
    assert hint.spnego
    assert hint.mechanisms == (NTLMSSP_OID,)
    assert hint.ntlm is None
    response = unwrap(spnego_response(1, b"NTLMSSP\x00challenge"))
    assert response.ntlm == b"NTLMSSP\x00challenge"
    assert unwrap(b"NTLMSSP\x00raw") == unwrap(b"NTLMSSP\x00raw")
    assert not unwrap(b"NTLMSSP\x00raw").spnego


def test_spnego_initial_token_from_a_real_client_is_read() -> None:
    client = spnego.client("alice", "pw", hostname="filesrv01", protocol="negotiate")
    token = unwrap(client.step(negotiate_token()) or b"")
    assert token.spnego
    assert NTLMSSP_OID in token.mechanisms
    assert parse_negotiate(token.ntlm or b"").flags


@pytest.mark.parametrize(
    "token",
    [
        b"\x60",
        b"\x60\x84\xff\xff\xff\xff",
        b"\x60\x85\x01\x02\x03\x04\x05",
        b"\x60\x05\x06\x06\x2b\x06\x01",
        b"\x30\x00",
        b"\xa1\x02\x30\x10",
    ],
)
def test_malformed_spnego_tokens_are_refused(token: bytes) -> None:
    with pytest.raises(NTLMError):
        unwrap(token)


def test_der_lengths_are_bounded() -> None:
    with pytest.raises(NTLMError):
        read_der(b"\x04\x80")
    assert read_der(b"\x04\x81\x01x") == (4, b"x", 4)


KERBEROS_OID = bytes.fromhex("06092a864886f712010202")


def initial_token(mechanisms: bytes, token: bytes) -> bytes:
    """A NegTokenInit, encoded by hand."""
    mech_types = b"\xa0" + bytes([len(mechanisms) + 2]) + b"\x30" + bytes([len(mechanisms)])
    mech_types += mechanisms
    mech_token = b"\xa2" + bytes([len(token) + 2]) + b"\x04" + bytes([len(token)]) + token
    body = mech_types + mech_token
    init = b"\xa0" + bytes([len(body) + 2]) + b"\x30" + bytes([len(body)]) + body
    inner = bytes.fromhex("06062b0601050502") + init
    return b"\x60" + bytes([len(inner)]) + inner


def test_kerberos_first_token_offers_ntlm_later() -> None:
    token = unwrap(initial_token(KERBEROS_OID + NTLMSSP_OID, b"\x60\x02krb"))
    assert token.ntlm is None
    assert token.mechanisms == (KERBEROS_OID, NTLMSSP_OID)
    assert token.offers_ntlm_later


def test_kerberos_only_token_does_not_offer_ntlm() -> None:
    token = unwrap(initial_token(KERBEROS_OID, b"\x60\x02krb"))
    assert token.ntlm is None
    assert not token.offers_ntlm_later


def test_ntlm_first_token_is_read_at_once() -> None:
    token = unwrap(initial_token(NTLMSSP_OID + KERBEROS_OID, b"NTLMSSP\x00\x01\x00\x00\x00"))
    assert token.ntlm == b"NTLMSSP\x00\x01\x00\x00\x00"
    assert not token.offers_ntlm_later


def test_selecting_ntlm_names_it_without_a_token() -> None:
    selection = spnego_response(1, select_ntlm=True)
    _, sequence, _ = read_der(selection)
    _, fields, _ = read_der(sequence)
    state, _, offset = read_der(fields)
    assert (state, fields[offset:]) == (0xA0, b"\xa1" + bytes([len(NTLMSSP_OID)]) + NTLMSSP_OID)
    assert unwrap(selection).ntlm is None
    assert b"NTLMSSP\x00" not in selection
    assert spnego_response(2) == bytes.fromhex("a1073005a0030a0102")
