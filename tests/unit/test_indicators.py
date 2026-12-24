import pytest

from honeypot.malware_analysis.indicators import (
    MAX_PER_TYPE,
    IndicatorSet,
    extract,
    is_base58check,
    is_bech32,
    public_address,
)

BITCOIN = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
SEGWIT = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
TAPROOT = "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"


def found(data: bytes, *, loose: bool = True) -> dict[str, list[str]]:
    result = IndicatorSet()
    extract(data, result, loose=loose)
    values: dict[str, list[str]] = {}
    for kind, value, _ in result:
        values.setdefault(kind, []).append(value)
    return values


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            b"wget http://203.0.113.9:8080/a.sh;",
            {"url": ["http://203.0.113.9:8080/a.sh"], "ip": ["203.0.113.9"]},
        ),
        (
            b"curl -s 'https://evil.example/x?a=1'.",
            {"url": ["https://evil.example/x?a=1"], "domain": ["evil.example"]},
        ),
        (
            b"-o stratum+tcp://pool.example:3333 -u",
            {"url": ["stratum+tcp://pool.example:3333"], "domain": ["pool.example"]},
        ),
        (b"http://$HOST/x", {"url": ["http://$HOST/x"]}),
        (b"connect 198.51.100.7 now", {"ip": ["198.51.100.7"]}),
        (b"abcdefghijklmnop.onion/", {"domain": ["abcdefghijklmnop.onion"]}),
        (b"write to me@evil.example!", {"email": ["me@evil.example"]}),
        (BITCOIN.encode(), {"bitcoin-address": [BITCOIN]}),
        (SEGWIT.encode() + b" " + TAPROOT.encode(), {"bitcoin-address": [SEGWIT, TAPROOT]}),
        (b"0x" + b"ab" * 20, {"ethereum-address": ["0x" + "ab" * 20]}),
        (b"4" + b"A" * 94, {"monero-address": ["4" + "A" * 94]}),
        (
            b"ssh-rsa AAAA" + b"B" * 60 + b" me@host",
            {"ssh-key": ["ssh-rsa AAAA" + "B" * 60 + " me@host"]},
        ),
    ],
)
def test_indicators(text: bytes, expected: dict[str, list[str]]) -> None:
    values = found(text)
    assert {kind: values[kind] for kind in expected} == expected
    assert set(values) == set(expected)


@pytest.mark.parametrize(
    "text",
    [
        b"127.0.0.1 0.0.0.0 255.255.255.0 224.0.0.1",
        b"version 1.2.3.4.5",
        b"999.1.1.1",
        b"xmlns='http://www.w3.org/1999/xhtml'",
        b"http://localhost/x",
        b"1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb",
        b"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5",
        b"bug-glibc@gnu.org",
    ],
)
def test_what_is_no_indicator(text: bytes) -> None:
    assert found(text) == {}


def test_wide_strings_are_searched() -> None:
    data = b"\x01\x02" + "http://203.0.113.9/a.exe".encode("utf-16-le") + b"\0\x01"
    assert found(data)["url"] == ["http://203.0.113.9/a.exe"]


def test_programs_are_searched_with_fewer_kinds() -> None:
    data = b"me@evil.example 0x" + b"ab" * 20 + b" 203.0.113.9"
    assert found(data, loose=False) == {"ip": ["203.0.113.9"]}


def test_numbers_are_limited() -> None:
    data = b"\n".join(b"http://h%d.example/" % number for number in range(500))
    values = found(data)
    assert len(values["url"]) == MAX_PER_TYPE
    assert len(values["domain"]) == MAX_PER_TYPE


def test_checksums() -> None:
    assert is_base58check(BITCOIN.encode())
    assert not is_base58check(b"0" + BITCOIN[1:].encode())
    assert not is_base58check(b"z" * 40)
    assert is_bech32(SEGWIT)
    assert not is_bech32("bc1b")


def test_public_address() -> None:
    assert public_address("10.0.0.5") == "10.0.0.5"  # may be another machine of the network
    assert public_address("2001:db8::1") == "2001:db8::1"
    assert public_address("::1") is None
    assert public_address("x") is None
