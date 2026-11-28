import struct
from typing import Any

import pytest
from pydantic import ValidationError

from honeypot.deception.infrastructure.dns.message import (
    MAX_POINTERS,
    Edns,
    MessageError,
    Question,
    Rcode,
    Record,
    RecordClass,
    RecordType,
    Response,
    class_name,
    decode_query,
    name_from_text,
    name_to_text,
    type_name,
)
from honeypot.deception.infrastructure.dns.settings import DNSSettings
from honeypot.deception.infrastructure.dns.zone import Catalog, ZoneError, build_zone


def header(*, qd: int = 1, an: int = 0, ns: int = 0, ar: int = 0, flags: int = 0) -> bytes:
    return struct.pack("!HHHHHH", 7, flags, qd, an, ns, ar)


def wire(name: str) -> bytes:
    labels = [label for label in name.split(".") if label]
    return b"".join(bytes([len(label)]) + label.encode() for label in labels) + b"\x00"


# Messages


def test_decode_query_with_edns() -> None:
    opt = b"\x00" + struct.pack("!HHIH", 41, 4096, 0x8000, 0)
    query = decode_query(
        header(ar=1, flags=0x0100) + wire("www.example.com") + b"\x00\x01\x00\x01" + opt
    )
    assert query.header.id == 7
    assert query.header.recursion_desired
    assert query.question == Question((b"www", b"example", b"com"), 1, 1)
    assert query.edns == Edns(udp_size=4096, version=0, dnssec_ok=True)


def test_compression_pointers_are_followed_backwards_only() -> None:
    # The question name points back into itself: a loop.
    looping = header() + b"\xc0\x0c" + b"\x00\x01\x00\x01"
    with pytest.raises(MessageError, match="compression pointer"):
        decode_query(looping)
    forward = header() + b"\xc0\x20" + b"\x00\x01\x00\x01" + b"\x00" * 32
    with pytest.raises(MessageError, match="compression pointer"):
        decode_query(forward)


@pytest.mark.parametrize(
    ("message", "error"),
    [
        (b"\x00" * 11, "shorter than a DNS header"),
        (header(qd=0), "expected one question"),
        (header(qd=2) + wire("a") * 2 + b"\x00" * 8, "expected one question"),
        (header() + b"\x05ab", "runs past the end"),
        (header() + b"\x01a", "runs past the end"),
        (header() + wire("a") + b"\x00", "question runs past"),
        (header() + b"\x40a\x00" + b"\x00" * 4, "unsupported label type"),
        (header() + (b"\x3f" + b"a" * 63) * 4 + b"\x00" + b"\x00" * 4, "longer than 255"),
        (header(an=100) + wire("a") + b"\x00" * 4, "too many records"),
        (header(ar=1) + wire("a") + b"\x00" * 4 + b"\x00\x00\x29", "runs past the end"),
        (
            header(ar=2)
            + wire("a")
            + b"\x00" * 4
            + (b"\x00" + struct.pack("!HHIH", 41, 512, 0, 0)) * 2,
            "more than one OPT",
        ),
        (
            header(an=1) + wire("a") + b"\x00" * 4 + b"\x00" + struct.pack("!HHIH", 41, 512, 0, 0),
            "outside the additional section",
        ),
        (
            header(ar=1)
            + wire("a")
            + b"\x00" * 4
            + wire("x")
            + struct.pack("!HHIH", 41, 512, 0, 0),
            "non-root owner",
        ),
    ],
)
def test_malformed_queries(message: bytes, error: str) -> None:
    with pytest.raises(MessageError, match=error):
        decode_query(message)


def chained(links: int) -> bytes:
    """A query whose second record's owner is a chain of ``links`` pointers.

    The chain lives in the data of the first record: each link is a label followed
    by a pointer to the link before it.
    """
    question = wire("a") + b"\x00\x01\x00\x01"
    start = 12 + len(question) + 1 + 10  # first record: root owner, fixed fields
    chain = bytearray(b"\x01a\x00")
    previous = start
    for _ in range(links):
        position = start + len(chain)
        chain += b"\x01a" + struct.pack("!H", 0xC000 | previous)
        previous = position
    first = b"\x00" + struct.pack("!HHIH", 16, 1, 0, len(chain)) + bytes(chain)
    second = struct.pack("!H", 0xC000 | previous) + struct.pack("!HHIH", 1, 1, 0, 0)
    return header(ar=2) + question + first + second


def test_pointer_chains_are_bounded() -> None:
    assert decode_query(chained(MAX_POINTERS - 1)).question.name == (b"a",)
    with pytest.raises(MessageError, match="invalid compression pointer"):
        decode_query(chained(MAX_POINTERS + 1))


def test_names_as_text() -> None:
    assert name_to_text(()) == "."
    assert name_to_text((b"www", b"example", b"com")) == "www.example.com."
    assert name_to_text((b"a.b", b"c\\d", b"\x00\xff")) == "a\\.b.c\\\\d.\\000\\255."
    assert name_from_text("Example.COM.") == (b"Example", b"COM")
    with pytest.raises(ValueError, match="labels must be"):
        name_from_text("a..b")
    assert type_name(1) == "A"
    assert type_name(65280) == "TYPE65280"
    assert class_name(3) == "CH"
    assert class_name(9) == "CLASS9"


def test_response_encoding_compresses_and_truncates() -> None:
    name = (b"www", b"example", b"com")
    question = Question(name, RecordType.A, RecordClass.IN)
    answers = [
        Record(name, RecordType.CNAME, RecordClass.IN, 60, ((b"example", b"com"),)),
        Record((b"example", b"com"), RecordType.A, RecordClass.IN, 60, (b"\xc0\x00\x02\x01",)),
    ]
    response = Response(
        id=9,
        opcode=0,
        rcode=Rcode.NOERROR,
        question=question,
        answers=answers,
        authoritative=True,
        recursion_desired=True,
        edns=Edns(udp_size=1232),
    )
    data = response.encode()
    assert data[2:4] == b"\x85\x00"  # QR, AA, RD
    # The answer names point at the question instead of repeating it.
    assert data.count(b"\x07example") == 1
    assert data.endswith(b"\x00" + struct.pack("!HHIH", 41, 1232, 0, 0))
    short = response.encode(limit=40)
    assert short == response.truncated()
    assert short[2] & 0x02  # TC
    assert struct.unpack("!HHHH", short[4:12]) == (1, 0, 0, 1)


def test_extended_rcode_goes_in_the_opt_record() -> None:
    response = Response(id=1, opcode=0, rcode=Rcode.BADVERS, edns=Edns(udp_size=1232))
    data = response.encode()
    assert data[3] & 0x0F == 0
    assert data[-11:] == b"\x00" + struct.pack("!HHIH", 41, 1232, 1 << 24, 0)


# Zones


def zone(records: list[tuple[str, str, str]], origin: str = "example.com") -> Catalog:
    return Catalog(
        [
            build_zone(
                origin,
                ((owner, rtype, value, None) for owner, rtype, value in records),
                ttl=300,
                serial=5,
            )
        ]
    )


def test_answers() -> None:
    catalog = zone(
        [
            ("@", "A", "192.0.2.1"),
            ("www", "CNAME", "@"),
            ("*.dev", "A", "192.0.2.9"),
            ("deep.sub", "TXT", "x"),
            ("@", "MX", "10 mail"),
            ("_sip._udp", "SRV", "0 5 5060 sip"),
        ]
    )
    www = catalog.answer((b"www", b"example", b"com"), RecordType.A, minimal_any=True)
    assert www is not None
    assert [record.type for record in www.answers] == [RecordType.CNAME, RecordType.A]
    wild = catalog.answer((b"x", b"dev", b"example", b"com"), RecordType.A, minimal_any=True)
    assert wild is not None
    assert wild.answers[0].name == (b"x", b"dev", b"example", b"com")
    between = catalog.answer((b"sub", b"example", b"com"), RecordType.A, minimal_any=True)
    assert between is not None
    assert (between.rcode, between.answers) == (Rcode.NOERROR, [])
    missing = catalog.answer((b"nope", b"example", b"com"), RecordType.A, minimal_any=True)
    assert missing is not None
    assert missing.rcode == Rcode.NXDOMAIN
    (soa,) = missing.authority
    assert soa.ttl == 300
    timers = soa.data[2]
    assert isinstance(timers, bytes)
    assert struct.unpack("!IIIII", timers)[0] == 5
    assert catalog.answer((b"example", b"org"), RecordType.A, minimal_any=True) is None
    every = catalog.answer((b"example", b"com"), RecordType.ANY, minimal_any=False)
    one = catalog.answer((b"example", b"com"), RecordType.ANY, minimal_any=True)
    assert every is not None
    assert one is not None
    assert len({record.type for record in every.answers}) == 4  # SOA, NS, A, MX
    assert len({record.type for record in one.answers}) == 1


def test_cname_loops_are_bounded() -> None:
    catalog = zone([("a", "CNAME", "b"), ("b", "CNAME", "a")])
    answer = catalog.answer((b"a", b"example", b"com"), RecordType.A, minimal_any=True)
    assert answer is not None
    assert answer.rcode == Rcode.NOERROR
    assert len(answer.answers) == 8


def test_most_specific_zone_answers() -> None:
    parent = build_zone("example.com", [("x.sub", "A", "192.0.2.1", None)], ttl=60, serial=1)
    child = build_zone("sub.example.com", [("x", "A", "192.0.2.2", None)], ttl=60, serial=1)
    catalog = Catalog([parent, child])
    answer = catalog.answer((b"x", b"sub", b"example", b"com"), RecordType.A, minimal_any=True)
    assert answer is not None
    assert answer.answers[0].data == (b"\xc0\x00\x02\x02",)


@pytest.mark.parametrize(
    ("records", "message"),
    [
        ([("@", "A", "300.1.1.1")], "invalid A value"),
        ([("@", "AAAA", "192.0.2.1")], "invalid AAAA value"),
        ([("@", "MX", "mail")], "invalid MX value"),
        ([("@", "MX", "70000 mail")], "0 to 65535"),
        ([("@", "SRV", "1 2 sip")], "invalid SRV value"),
        ([("bad_label!", "A", "192.0.2.1")], "bad label"),
        ([("www.other.org.", "A", "192.0.2.1")], "outside the zone"),
        ([("sub", "NS", "ns1")], "only supported at the zone apex"),
        ([("www", "CNAME", "@"), ("www", "A", "192.0.2.1")], "cannot be combined"),
        ([("a.*", "A", "192.0.2.1")], "bad label"),
    ],
)
def test_invalid_zones(records: list[tuple[str, str, str]], message: str) -> None:
    with pytest.raises(ZoneError, match=message):
        zone(records)


def test_root_zone_is_refused() -> None:
    with pytest.raises(ZoneError):
        zone([], origin=".")


@pytest.mark.parametrize(
    ("settings", "message"),
    [
        ({"zones": [{"origin": "a.com"}, {"origin": "A.COM."}]}, "only once"),
        ({"zones": [{"origin": "a.com", "records": [{"type": "A", "value": "x"}]}]}, "invalid A"),
        ({"zones": [{"origin": "a.com", "records": [{"type": "LOC", "value": "x"}]}]}, "type"),
        ({"version": "x" * 300}, "version"),
        ({"zones": [{"origin": "a.com", "serial": 0}]}, "serial"),
    ],
)
def test_settings_validation(settings: dict[str, Any], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        DNSSettings.model_validate(settings)


def test_default_settings_build() -> None:
    catalog = DNSSettings().build_catalog(serial=42)
    answer = catalog.answer((b"mail", b"example", b"com"), RecordType.A, minimal_any=True)
    assert answer is not None
    assert answer.answers[0].data == (b"\xc0\x00\x02\x19",)
