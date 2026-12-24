import random

import pytest

from honeypot.malware_analysis.binaries import elf_details, entropy, name_text, pe_details
from tests.samples import elf, pe


@pytest.mark.parametrize(
    ("options", "description", "machine"),
    [
        ({}, "ELF 64-bit LSB executable, x86-64, statically linked, stripped", "x86-64"),
        (
            {"machine": 8, "bits": 32, "big_endian": True},
            "ELF 32-bit MSB executable, MIPS, statically linked, stripped",
            "MIPS",
        ),
        (
            {"machine": 40, "bits": 32},
            "ELF 32-bit LSB executable, ARM, statically linked, stripped",
            "ARM",
        ),
        (
            {"machine": 9999},
            "ELF 64-bit LSB executable, machine 9999, statically linked, stripped",
            "machine 9999",
        ),
    ],
)
def test_elf_headers(options: dict[str, int], description: str, machine: str) -> None:
    text, details, findings = elf_details(elf(b"\x90" * 32, **options))  # type: ignore[arg-type]
    assert text == description
    assert details["machine"] == machine
    assert details["linking"] == "static"
    assert details["interpreter"] is None
    bits = details["bits"]
    assert details["entry_point"] == hex(0x400000 + (120 if bits == 64 else 84))
    assert findings == []


def test_elf_findings() -> None:
    assert [item[0] for item in elf_details(elf(flags=7))[2]] == ["elf-writable-code"]
    whole = elf(b"\x90" * 100)
    assert [item[0] for item in elf_details(whole[:-10])[2]] == ["elf-truncated"]
    assert [item[0] for item in elf_details(whole[:40])[2]] == ["elf-damaged"]
    assert elf_details(b"\x7fELF")[0] == "ELF file, cut off"


def test_pe_headers() -> None:
    text, details, findings = pe_details(pe())
    assert text == "PE32 executable, I386, windows gui"
    assert details["entry_point"] == "0x1000"
    assert details["sections"][0]["name"] == ".text"
    assert details["signed"] is False
    assert details["dotnet"] is False
    assert findings == []
    assert pe_details(pe(dll=True))[1]["object_type"] == "library"


def test_pe_findings() -> None:
    noise = random.Random(1).randbytes(8192)  # noqa: S311 - repeatable
    ids = [item[0] for item in pe_details(pe(noise, characteristics=0xE0000020))[2]]
    assert ids == ["pe-writable-code", "pe-packed"]
    damaged = b"MZ" + bytes(58) + b"\x40\0\0\0PE\0\0"
    assert [item[0] for item in pe_details(damaged)[2]] == ["pe-damaged"]


def test_entropy() -> None:
    assert entropy(b"") == 0
    assert str(entropy(b"aaaa")) == "0.0"
    assert entropy(bytes(range(256))) == 8


def test_names_from_a_parser_are_short_and_text() -> None:
    assert name_text("b'\\xff\\x00a'") == "\\xff\x00a"
    assert name_text("b'unfinished") == "b'unfinished"
    assert len(name_text("x" * 5000)) == 200
