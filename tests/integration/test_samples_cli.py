import asyncio
import hashlib
import json
import stat
from collections.abc import Callable
from pathlib import Path

import pytest

from honeypot.cli import EXIT_FAILURE, EXIT_OK, EXIT_USAGE, _run_config, build_parser, main
from honeypot.plugins.registry import create_registry
from tests.integration.test_collector import Harness
from tests.samples import DROPPER, EICAR, tar

EICAR_HASH = hashlib.sha256(EICAR).hexdigest()
Run = Callable[..., tuple[int, str, str]]


@pytest.fixture(scope="module")
def collected(tmp_path_factory: pytest.TempPathFactory) -> Path:
    directory = tmp_path_factory.mktemp("samples") / "q"

    async def collect() -> None:
        harness = Harness(directory)
        await harness.collector.start()
        harness.submit(EICAR)
        harness.submit(DROPPER, source="198.51.100.1")
        harness.submit(tar({"run\x1b[31m.sh": DROPPER}), source="198.51.100.1")
        await harness.results(3)
        await harness.collector.stop()

    asyncio.run(collect())
    return directory


@pytest.fixture
def run(collected: Path, capsys: pytest.CaptureFixture[str]) -> Run:
    def call(command: str, *arguments: str) -> tuple[int, str, str]:
        status = main(["samples", command, "--directory", str(collected), *arguments])
        captured = capsys.readouterr()
        return status, captured.out, captured.err

    return call


def test_list(run: Run) -> None:
    status, output, _ = run("list")
    assert status == EXIT_OK
    lines = output.splitlines()
    assert lines[0].split() == [
        *("SHA256", "LAST", "SEEN", "SIZE", "TYPE", "VERDICT", "FAMILIES", "SEEN")
    ]
    assert len(lines) == 4
    assert lines[3].split()[0] == EICAR_HASH[:16]
    assert lines[3].split()[3:] == ["shell", "malicious", "eicar", "1"]
    assert len(run("list", "--verdict", "suspicious")[1].splitlines()) == 3
    assert len(run("list", "--type", "tar", "--source-ip", "198.51.100.1")[1].splitlines()) == 2
    records = [json.loads(line) for line in run("list", "--json", "--limit", "2")[1].splitlines()]
    assert len(records) == 2
    assert records[0]["report"]["file_type"] == "tar"


def test_show(run: Run) -> None:
    status, output, _ = run("show", hashlib.sha256(DROPPER).hexdigest()[:10])
    assert status == EXIT_OK
    assert "verdict:     suspicious (score 40)" in output
    assert "medium download_and_run (builtin): Fetches a file" in output
    assert "url              http://203.0.113.9/bins/bot" in output
    assert "198.51.100.1  test-01  x.sh" in output
    assert "contains it: run" in output
    assert "\x1b" not in output
    details = json.loads(run("show", EICAR_HASH, "--json")[1])
    assert details["report"]["verdict"] == "malicious"
    assert details["sightings"][0]["source_ip"] == "203.0.113.10"


def test_export(run: Run, tmp_path: Path) -> None:
    target = tmp_path / "eicar"
    status, output, _ = run("export", EICAR_HASH, str(target))
    assert status == EXIT_OK
    assert "may be malicious" in output
    assert target.read_bytes() == EICAR
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    status, _, errors = run("export", EICAR_HASH, str(target))
    assert (status, "exists already" in errors) == (EXIT_FAILURE, True)
    assert run("export", EICAR_HASH, str(tmp_path / "no" / "x"))[0] == EXIT_FAILURE


def test_rescan(run: Run) -> None:
    assert run("rescan") == (EXIT_OK, "analysed 0 sample(s), 0 failed\n", "")
    assert run("rescan", "--all") == (EXIT_OK, "analysed 3 sample(s), 0 failed\n", "")


def test_unknown_samples(run: Run, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    for command in ("show", "delete"):
        status, _, errors = run(command, "f" * 64)
        assert (status, "no sample" in errors) == (EXIT_FAILURE, True)
    assert main(["samples", "list", "--directory", str(tmp_path)]) == EXIT_FAILURE
    assert "no samples have been collected" in capsys.readouterr().err


def test_delete_needs_every_name_to_be_right(tmp_path: Path, run: Run) -> None:
    assert run("delete", EICAR_HASH, "f" * 64)[0] == EXIT_FAILURE
    assert run("show", EICAR_HASH)[0] == EXIT_OK


def test_rescan_after_rules_changed_and_delete(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    async def collect() -> None:
        harness = Harness(tmp_path / "q", analysis={"enabled": False})
        await harness.collector.start()
        harness.submit(b"a needle")
        await harness.collector.stop()

    asyncio.run(collect())
    (tmp_path / "mine.yar").write_text(
        'rule mine { meta: severity = "high" strings: $a = "needle" condition: $a }'
    )
    config = tmp_path / "c.yaml"
    config.write_text(
        "collection: {enabled: true, directory: q, analysis: {rules: [mine.yar]}}\n"
        "honeypots: [{plugin: http}]\n"
    )
    assert main(["config", "validate", str(config)]) == EXIT_OK
    assert main(["samples", "rescan", "-c", str(config)]) == EXIT_OK
    assert "analysed 1 sample(s), 0 failed" in capsys.readouterr().out
    name = hashlib.sha256(b"a needle").hexdigest()
    assert main(["samples", "show", "-c", str(config), name]) == EXIT_OK
    assert "high   mine (mine)" in capsys.readouterr().out
    path = next((tmp_path / "q").rglob("*.quarantined"))
    path.write_bytes(b"damaged")
    assert main(["samples", "rescan", "--all", "-c", str(config)]) == EXIT_FAILURE
    assert "is damaged" in capsys.readouterr().out
    assert main(["samples", "delete", "-c", str(config), name]) == EXIT_OK
    assert not path.exists()
    assert main(["samples", "show", "-c", str(config), name]) == EXIT_FAILURE
    (tmp_path / "mine.yar").write_text("rule broken {")
    assert main(["config", "validate", str(config)]) == EXIT_USAGE
    assert "invalid YARA rules" in capsys.readouterr().err


def test_analyze_local_files(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    sample, rule = tmp_path / "a.sh", tmp_path / "r.yar"
    sample.write_bytes(DROPPER)
    rule.write_text("rule always { condition: true }")
    assert main(["samples", "analyze", str(sample), str(sample), "--rules", str(rule)]) == EXIT_OK
    output = capsys.readouterr().out
    assert output.count("always (r)") == 2
    assert output.count("download_and_run") == 2
    assert main(["samples", "analyze", "--json", str(sample)]) == EXIT_OK
    assert json.loads(capsys.readouterr().out)["report"]["file_type"] == "shell"
    assert main(["samples", "analyze", str(tmp_path / "missing")]) == EXIT_FAILURE
    assert sorted(item.name for item in tmp_path.iterdir()) == ["a.sh", "r.yar"]


def test_run_can_collect(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    registry = create_registry(include_entry_points=False)
    parser = build_parser()
    config = _run_config(parser.parse_args(["run", "ssh", "--collect"]), registry)
    assert config.collection.enabled
    assert config.collection.directory == Path.cwd() / "var" / "quarantine"
    assert not _run_config(parser.parse_args(["run", "ssh"]), registry).collection.enabled
    with pytest.raises(SystemExit):
        main(["run", "--collect", "-c", str(tmp_path / "x.yaml")])
    assert "--collect cannot be combined" in capsys.readouterr().err
