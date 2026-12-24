"""The process that analyses samples: what it may do, and what happens when it fails."""

import asyncio
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from honeypot.malware_analysis.runner import AnalysisError, AnalysisLimits, SampleAnalyzer
from honeypot.malware_analysis.scanner import compile_rules
from tests.helpers import wait_for
from tests.samples import EICAR, elf, tar

ATTEMPTS = """
import json, os, socket, subprocess, sys, tempfile
from honeypot.malware_analysis.worker import lock_down
target = sys.argv[1]
written = os.open(target, os.O_WRONLY | os.O_CREAT)
os.dup2(written, 2)
os.close(written)
lock_down(memory_bytes=256 * 1024 * 1024, cpu_seconds=20)
def attempt(action):
    try:
        action()
    except BaseException as exc:
        return type(exc).__name__
    return "allowed"
def allocate():
    return len(bytearray(1024 * 1024 * 1024))
def raise_limit():
    import resource
    resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
print(json.dumps({
    "open": attempt(lambda: open("/etc/passwd")),
    "socket": attempt(lambda: socket.socket()),
    "pipe": attempt(os.pipe),
    "fork": attempt(os.fork),
    "run": attempt(lambda: subprocess.run(["/bin/true"])),
    "memory": attempt(allocate),
    "limit": attempt(raise_limit),
}), flush=True)
import signal
signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
print(attempt(lambda: os.write(2, b"x")))
"""


@pytest.mark.skipif(os.geteuid() == 0, reason="root is exempt from some limits")
def test_the_lock_down_takes_everything_away(tmp_path: Path) -> None:
    target = tmp_path / "out"
    result = subprocess.run(
        [sys.executable, "-c", ATTEMPTS, str(target)],
        stdout=subprocess.PIPE,
        timeout=30,
        check=True,
    )
    outcomes, write = result.stdout.splitlines()
    assert json.loads(outcomes) == {
        "open": "OSError",
        "socket": "OSError",
        "pipe": "OSError",
        "fork": "BlockingIOError",
        "run": "OSError",
        "memory": "MemoryError",
        "limit": "ValueError",
    }
    assert write == b"OSError"
    assert target.read_bytes() == b""


@pytest.fixture(scope="module")
def analyzer() -> SampleAnalyzer:
    return SampleAnalyzer(compile_rules(), AnalysisLimits(timeout_seconds=20))


async def analyze(analyzer: SampleAnalyzer, data: bytes, name: str = "") -> Any:
    return await analyzer.analyze(data, hashlib.sha256(data).hexdigest(), name)


async def test_a_sample_is_analysed(analyzer: SampleAnalyzer) -> None:
    report = await analyze(analyzer, tar({"a\udcff.com": EICAR, "b": elf()}), "x\udcff.tar")
    assert report.verdict == "malicious"
    assert [item.file_type for item in report.members] == ["text", "elf"]
    assert report.members[0].path.endswith(".com")


async def test_several_at_a_time(analyzer: SampleAnalyzer) -> None:
    reports = await asyncio.gather(*(analyze(analyzer, b"%d" % number) for number in range(4)))
    assert [report.size for report in reports] == [1] * 4


def replace_worker(monkeypatch: pytest.MonkeyPatch, code: str) -> None:
    """Let the runner start ``code`` instead of the real worker."""
    start = asyncio.create_subprocess_exec

    async def run(*_arguments: str, **options: Any) -> asyncio.subprocess.Process:
        return await start(sys.executable, "-I", "-c", code, **options)

    monkeypatch.setattr(asyncio, "create_subprocess_exec", run)


READ_ALL = "import os, sys, time\nsys.stdin.buffer.read()\n"


@pytest.mark.parametrize(
    ("code", "message"),
    [
        ("raise SystemExit(4)", "ended with status 4"),
        (READ_ALL + "raise SystemExit(3)", "more memory than it may use"),
        (READ_ALL + "os.abort()", "ended with status -6"),
        (READ_ALL + "raise ValueError('\\x1b[31m')", "ValueError"),
        (READ_ALL + "print('{}')", "invalid report"),
        (READ_ALL + "print('x' * 40_000_000)", "invalid report"),
        (READ_ALL + "time.sleep(60)", "longer than 1 seconds"),
        ("import time; time.sleep(60)", "longer than 1 seconds"),
    ],
)
async def test_a_failing_process(
    monkeypatch: pytest.MonkeyPatch, analyzer: SampleAnalyzer, code: str, message: str
) -> None:
    replace_worker(monkeypatch, code)
    limited = SampleAnalyzer(analyzer.rules, AnalysisLimits(timeout_seconds=1))
    if "sleep" not in code:
        limited = analyzer
    with pytest.raises(AnalysisError, match=message) as raised:
        await analyze(limited, b"x" * 2_000_000)
    assert "\x1b" not in str(raised.value)


async def test_a_report_on_another_file_is_refused(
    monkeypatch: pytest.MonkeyPatch, analyzer: SampleAnalyzer
) -> None:
    report = await analyze(analyzer, b"other")
    replace_worker(monkeypatch, READ_ALL + f"print({report.model_dump_json()!r})")
    with pytest.raises(AnalysisError, match="another file"):
        await analyze(analyzer, b"sample")


async def test_a_cancelled_analysis_leaves_no_process(
    monkeypatch: pytest.MonkeyPatch, analyzer: SampleAnalyzer
) -> None:
    started: list[asyncio.subprocess.Process] = []
    start = asyncio.create_subprocess_exec

    async def run(*_arguments: str, **options: Any) -> asyncio.subprocess.Process:
        started.append(await start(sys.executable, "-c", "import time; time.sleep(60)", **options))
        return started[-1]

    monkeypatch.setattr(asyncio, "create_subprocess_exec", run)
    task = asyncio.create_task(analyze(analyzer, b"x"))
    await wait_for(lambda: started)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert started[0].returncode == -9


async def test_a_slow_rule_does_not_cost_the_report(tmp_path: Path) -> None:
    rule = tmp_path / "slow.yar"
    rule.write_text(
        "rule slow { condition: for all i in (0..100000000000) : (uint8(i % 1000) != 1) }"
    )
    slow = SampleAnalyzer(compile_rules([rule]), AnalysisLimits(timeout_seconds=6))
    report = await analyze(slow, b"x" * 2000)
    assert report.notes == ["the sample: scanning with YARA took too long and was stopped"]


async def test_endless_escapes_fit_in_memory(analyzer: SampleAnalyzer) -> None:
    small = SampleAnalyzer(
        analyzer.rules, AnalysisLimits(timeout_seconds=20, memory_bytes=256 * 1024 * 1024)
    )
    report = await analyze(small, b"echo -ne '" + b"\\x7f" * 2_000_000 + b"'")
    assert [item.size for item in report.members] == [2_000_000]


async def test_a_sample_that_needs_too_much_memory(analyzer: SampleAnalyzer) -> None:
    small = SampleAnalyzer(
        analyzer.rules, AnalysisLimits(timeout_seconds=20, memory_bytes=4 * 1024 * 1024)
    )
    with pytest.raises(AnalysisError, match="more memory than it may use"):
        await analyze(small, "echo a\n".encode("utf-16") * 1_000_000)


def test_the_worker_is_part_of_the_package() -> None:
    result = subprocess.run(
        [sys.executable, "-I", "-m", "honeypot.malware_analysis.worker"],
        input=b"not json\n",
        capture_output=True,
        timeout=30,
        check=False,
    )
    assert result.returncode == 1
    assert b"JSONDecodeError" in result.stderr
