import struct

import pytest
from pydantic import ValidationError

from honeypot.deception.remote.rdp.credssp import (
    CredSSPError,
    challenge_request,
    error_request,
    negotiated_version,
    parse_ts_request,
)
from honeypot.deception.remote.rdp.settings import RDPSettings
from honeypot.deception.remote.rdp.x224 import (
    ClientSettings,
    ConnectionRequest,
    RDPError,
    connection_confirm,
    negotiation_failure,
    negotiation_response,
    parse_connect_initial,
    parse_connection_request,
    protocol_names,
)


def request(data: bytes) -> bytes:
    # The length indicator is one byte; the honeypot goes by the TPKT length instead.
    return struct.pack(">BBHHB", min(6 + len(data), 255), 0xE0, 0, 0, 0) + data


def negotiation(protocols: int, flags: int = 0, length: int = 8) -> bytes:
    return struct.pack("<BBHI", 1, flags, length, protocols)


def test_connection_requests_are_read() -> None:
    parsed = parse_connection_request(request(b"Cookie: mstshash=eve\r\n" + negotiation(0xB)))
    assert parsed == ConnectionRequest("mstshash=eve", 0xB)
    assert parsed.description == 'protocols=TLS,CredSSP,CredSSP-EX cookie="mstshash=eve"'
    bare = parse_connection_request(request(b""))
    assert bare == ConnectionRequest(None, None)
    assert bare.description == "protocols=RDP (no negotiation)"
    assert parse_connection_request(request(negotiation(0, flags=1))).flags == 1


def test_protocol_names() -> None:
    assert protocol_names(0) == "RDP"
    assert protocol_names(0x1F) == "TLS,CredSSP,RDSTLS,CredSSP-EX,RDSAAD"
    assert protocol_names(0x101) == "TLS,0x100"


@pytest.mark.parametrize(
    "tpdu",
    [
        b"",
        b"\x06\xe0\x00",
        b"\x02\xf0\x80\x7f\x65\x00\x00",
        request(b"Cookie: mstshash=" + b"x" * 2000),
        request(negotiation(3, length=12)),
    ],
)
def test_bad_connection_requests_are_refused(tpdu: bytes) -> None:
    with pytest.raises(RDPError):
        parse_connection_request(tpdu)


def test_confirmations() -> None:
    assert connection_confirm() == bytes.fromhex("0300000b06d00000123400")
    header = "030000130ed00000123400"
    assert negotiation_response(2) == bytes.fromhex(header + "021f080002000000")
    assert negotiation_failure(5) == bytes.fromhex(header + "0300080005000000")


def blocks(*items: tuple[int, bytes]) -> bytes:
    return b"".join(struct.pack("<HH", kind, 4 + len(body)) + body for kind, body in items)


def connect_initial(data: bytes, *, length: bytes | None = None) -> bytes:
    if length is None:
        length = bytes([len(data)]) if len(data) < 0x80 else struct.pack(">H", 0x8000 | len(data))
    return b"\x02\xf0\x80\x7f\x65\x82\x01\x00" + b"\x00" * 20 + b"Duca" + length + data


def core(build: int = 7601, name: str = "PC") -> bytes:
    body = struct.pack("<IHHHHII", 0x00080004, 800, 600, 0xCA01, 0xAA03, 0x0407, build)
    return body + name.encode("utf-16-le").ljust(32, b"\x00") + bytes(8)


def net(*names: bytes) -> bytes:
    return struct.pack("<I", len(names)) + b"".join(
        name.ljust(8, b"\x00") + bytes(4) for name in names
    )


def test_client_settings_are_read() -> None:
    data = blocks((0xC001, core()), (0xC002, bytes(8)), (0xC003, net(b"rdpdr", b"MS_T120")))
    settings = parse_connect_initial(connect_initial(data))
    assert settings == ClientSettings(
        0x00080004, 800, 600, 0x0407, 7601, "PC", ("rdpdr", "MS_T120")
    )
    assert settings.software == "RDP client build 7601"
    assert settings.detail == (
        "name PC; version 0x00080004; desktop 800x600; keyboard layout 0x0407; "
        "channels rdpdr, MS_T120"
    )


def test_long_client_data_uses_a_two_byte_length() -> None:
    data = blocks((0xC001, core()), (0xC003, net(*[b"ch%d" % i for i in range(20)])))
    assert len(data) >= 0x80
    settings = parse_connect_initial(connect_initial(data))
    assert len(settings.channels) == 20


def test_missing_blocks_leave_fields_empty() -> None:
    settings = parse_connect_initial(connect_initial(blocks((0xC003, net(b"cliprdr")))))
    assert settings == ClientSettings(channels=("cliprdr",))
    assert settings.software == "RDP client build unknown"
    assert settings.detail == "channels cliprdr"


def test_channel_counts_are_bounded() -> None:
    lying = struct.pack("<I", 1000) + b"a".ljust(12, b"\x00")
    settings = parse_connect_initial(connect_initial(blocks((0xC003, lying))))
    assert settings.channels == ("a",)
    many = net(*[b"c%d" % i for i in range(40)])
    assert len(parse_connect_initial(connect_initial(blocks((0xC003, many)))).channels) == 31


@pytest.mark.parametrize(
    "tpdu",
    [
        b"\x02\xf0",
        b"\x02\xe0\x80\x7f\x65",
        b"\x02\xf0\x80\x7f\x66\x00",
        b"\x02\xf0\x80\x7f\x65\x00",
        b"\x02\xf0\x80\x7f\x65Duca",
        connect_initial(b""),
        connect_initial(blocks((0xC001, core()))[:-4], length=b"\x7f"),
        connect_initial(struct.pack("<HH", 0xC001, 2)),
        connect_initial(struct.pack("<HH", 0xC001, 200) + bytes(10)),
    ],
)
def test_bad_connect_initials_are_refused(tpdu: bytes) -> None:
    with pytest.raises(RDPError):
        parse_connect_initial(tpdu)


def test_ts_requests_round_trip() -> None:
    token = b"NTLMSSP\x00" + bytes(200)
    parsed = parse_ts_request(challenge_request(6, token))
    assert (parsed.version, parsed.token) == (6, token)
    error = error_request(6, 0xC000006D)
    assert error == bytes.fromhex("300da003020106a4060204c000006d")
    assert parse_ts_request(error).token is None


@pytest.mark.parametrize(
    "message",
    [
        b"",
        b"\x31\x00",
        b"\x30\x00",
        b"\x30\x03\xa1\x01\x00",
        bytes.fromhex("3005a003040106"),
        bytes.fromhex("3007a005020301"),
        bytes.fromhex("3009a00702050102030405"),
        bytes.fromhex("300aa003020106a103300100"),
        bytes.fromhex("3005a003020106") + b"\x00",
    ],
)
def test_bad_ts_requests_are_refused(message: bytes) -> None:
    with pytest.raises(CredSSPError):
        parse_ts_request(message)


@pytest.mark.parametrize(("client", "expected"), [(2, 2), (6, 6), (7, 6), (0, 1), (-5, 1)])
def test_negotiated_version(client: int, expected: int) -> None:
    assert negotiated_version(client) == expected


def test_settings() -> None:
    settings = RDPSettings()
    assert settings.dns_computer == "appsrv01.corp.example.com"
    assert settings.version_numbers == (10, 0, 17763)
    assert not settings.require_nla
    with pytest.raises(ValidationError):
        RDPSettings(os_version="10.0.99999")
