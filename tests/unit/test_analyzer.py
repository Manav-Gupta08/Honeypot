import base64
import gzip
import random
from typing import Any

import pytest
from pydantic import ValidationError

from honeypot.malware_analysis.analyzer import analyze
from honeypot.malware_analysis.archives import Budget
from honeypot.malware_analysis.classify import classify
from honeypot.malware_analysis.report import AnalysisReport
from honeypot.malware_analysis.scanner import RuleScanner, compile_rules
from tests.samples import DROPPER, EICAR, elf, pe, tar, zip_


@pytest.fixture(scope="module")
def scanner() -> RuleScanner:
    return RuleScanner(compile_rules().data)


def report(data: bytes, filename: str = "", **options: Any) -> AnalysisReport:
    return AnalysisReport.model_validate(analyze(data, filename, **options))


def ids(result: AnalysisReport) -> set[str]:
    return {finding.id for finding in result.findings}


def test_hashes_and_type(scanner: RuleScanner) -> None:
    result = report(EICAR, "eicar.com", scanner=scanner)
    assert result.md5 == "44d88612fea8a8f36de82e1278abb02f"
    assert result.sha1 == "3395856ce81f2b7382dee72602f798b642f14140"
    assert result.sha256 == "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
    assert (result.verdict, result.score, result.families) == ("malicious", 80, ["eicar"])


def test_a_dropper(scanner: RuleScanner) -> None:
    result = report(DROPPER, "x.sh", scanner=scanner)
    assert (result.file_type, result.verdict) == ("shell", "suspicious")
    assert [(item.type, item.value) for item in result.indicators] == [
        ("url", "http://203.0.113.9/bins/bot"),
        ("ip", "203.0.113.9"),
    ]


def test_nested_archives_are_opened(scanner: RuleScanner) -> None:
    data = gzip.compress(tar({"run.sh": DROPPER, "in.zip": zip_({"e.com": EICAR})}))
    result = report(data, "pack.tar.gz", scanner=scanner)
    assert [item.path for item in result.members] == [
        "content",
        "content!/run.sh",
        "content!/in.zip",
        "content!/in.zip!/e.com",
    ]
    assert {(item.rule, item.member) for item in result.rules} == {
        ("download_and_run", "content!/run.sh"),
        ("eicar_test_file", "content!/in.zip!/e.com"),
    }
    assert result.verdict == "malicious"
    assert {item.member for item in result.indicators} == {"content!/run.sh"}


def test_nesting_has_a_limit() -> None:
    data = b"deep"
    for _ in range(8):
        data = gzip.compress(data)
    result = report(data)
    assert len(result.members) == 4
    assert any("nested too deeply" in note for note in result.notes)


def test_a_bomb_is_reported() -> None:
    result = report(gzip.compress(bytes(20_000_000)))
    assert "archive-bomb" in ids(result)
    assert result.members[0].size == Budget().member_bytes


def test_encoded_parts_of_scripts_are_decoded(scanner: RuleScanner) -> None:
    script = b"#!/bin/sh\necho " + base64.b64encode(DROPPER) + b" | base64 -d | sh\n"
    result = report(script, scanner=scanner)
    assert result.members[0].path == f"base64@{script.index(b'echo ') + 5}"
    assert {item.rule for item in result.rules} == {"encoded_command", "download_and_run"}

    program = elf(b"BB2FA36AAA9541F0")
    lines = [
        b"echo -ne '" + b"".join(b"\\x%02x" % byte for byte in program[i : i + 40]) + b"' >> /tmp/x"
        for i in range(0, len(program), 40)
    ]
    result = report(b"\n".join(lines), scanner=scanner)
    assert result.members[0].file_type == "elf"
    assert result.members[0].size == len(program)
    assert result.families == ["xorddos"]


def test_file_names_that_mislead() -> None:
    assert "disguised-file" in ids(report(elf(), "holiday.jpg"))
    assert "disguised-file" in ids(report(b"<?php ?>", "a.png"))
    assert "disguised-file" not in ids(report(elf(), "holiday"))
    assert "disguised-file" not in ids(report(b"apt-get install curl", "a.txt"))


def test_archive_findings() -> None:
    assert ids(report(tar({"../../x": b"a"}))) == {"archive-path-traversal"}
    result = report(b"7z\xbc\xaf\x27\x1c" + bytes(20))
    assert result.notes == ["the sample: 7z archives are not unpacked"]


def test_import_hashes_connect_samples(scanner: RuleScanner) -> None:
    result = report(elf(), scanner=scanner)
    assert result.details.get("import_hash") is None  # imports nothing


@pytest.mark.parametrize(
    ("severities", "expected"),
    [
        ([], ("unknown", 0)),
        (["info", "info"], ("unknown", 0)),
        (["low"], ("unknown", 10)),
        (["medium"], ("suspicious", 40)),
        (["medium", "medium"], ("suspicious", 64)),
        (["medium"] * 4, ("malicious", 87)),
        (["high"], ("malicious", 80)),
        (["high", "high", "high", "high"], ("malicious", 100)),
    ],
)
def test_verdicts(severities: list[str], expected: tuple[str, int]) -> None:
    assert classify(severities) == expected


def test_damaged_files_never_break_the_analysis(scanner: RuleScanner) -> None:
    generator = random.Random(7)  # noqa: S311 - repeatable on purpose
    originals = [
        elf(b"BB2FA36AAA9541F0" * 4),
        elf(b"x" * 90, bits=32, big_endian=True, machine=8),
        pe(b"x" * 600),
        tar({"a": DROPPER}),
        zip_({"a": DROPPER, "b": elf()}),
        gzip.compress(DROPPER),
        DROPPER,
    ]
    for original in originals:
        for _ in range(60):
            data = bytearray(original)
            for _ in range(generator.randint(1, 12)):
                data[generator.randrange(len(data))] = generator.randrange(256)
            report(bytes(data[: generator.randint(1, len(data))]), scanner=scanner)


def test_reports_are_checked_like_foreign_input() -> None:
    good = analyze(b"x")
    AnalysisReport.model_validate(good)
    changes: tuple[dict[str, Any], ...] = (
        {"extra": 1},
        {"sha256": "../../x"},
        {"verdict": "harmless"},
        {"score": 101},
        {"details": {"a": {"b": {"c": {"d": {"e": 1}}}}}},
        {"rules": [{}]},
    )
    for change in changes:
        with pytest.raises(ValidationError):
            AnalysisReport.model_validate({**good, **change})
    long = AnalysisReport.model_validate({**good, "description": "x" * 100_000})
    assert len(long.description) < 4200
