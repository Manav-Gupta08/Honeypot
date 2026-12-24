"""Run the program with malware collection, as an operator would."""

import asyncio
import hashlib
import json
import os
import signal
import subprocess
import sys
from pathlib import Path

from honeypot.deception.remote.ssh._compat import asyncssh
from tests.end_to_end.test_run import honeypot, wait_until_healthy
from tests.helpers import free_port, wait_for
from tests.samples import DROPPER, elf

RULE = 'rule campaign { meta: family = "example" strings: $a = "CAMPAIGN-17" condition: $a }'


async def attack(port: int, program: bytes, events: Path) -> None:
    async with asyncssh.connect(
        "127.0.0.1",
        port,
        known_hosts=None,
        client_keys=None,
        agent_path=None,
        config=None,
        username="root",
        password="toor",
    ) as connection:
        async with connection.start_sftp_client() as sftp, sftp.open("/tmp/bot", "wb") as file:
            await file.write(program)
        await connection.run("cat > /tmp/run.sh", input=DROPPER.decode(), check=False)
    await wait_for(lambda: events.read_text().count('"sample.collected"') == 2, 30)


def test_collected_files_can_be_examined(tmp_path: Path) -> None:
    port = free_port()
    (tmp_path / "campaign.yar").write_text(RULE)
    (tmp_path / "honeypot.yaml").write_text(
        "health:\n"
        "  status_file: data/status.json\n"
        "telemetry:\n"
        "  sinks:\n"
        "    - {type: jsonl, path: data/events.jsonl}\n"
        "collection:\n"
        "  enabled: true\n"
        "  directory: data/quarantine\n"
        "  min_free_bytes: 0\n"
        "  analysis: {rules: [campaign.yar]}\n"
        "honeypots:\n"
        "  - plugin: ssh\n"
        f"    listen: [{{host: 127.0.0.1, port: {port}}}]\n"
        "    settings: {host_key_types: [ed25519]}\n"
    )
    validated = honeypot("config", "validate", "honeypot.yaml", cwd=tmp_path)
    assert validated.returncode == 0, validated.stderr

    program = elf(b"CAMPAIGN-17 http://malware.example/next")
    process = subprocess.Popen(
        [sys.executable, "-m", "honeypot", "run", "--config", "honeypot.yaml"],
        cwd=tmp_path,
        env={**os.environ, "PYTHONUNBUFFERED": "1"},
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        wait_until_healthy(process, tmp_path)
        asyncio.run(attack(port, program, tmp_path / "data/events.jsonl"))
    finally:
        process.send_signal(signal.SIGTERM)
        _, stderr = process.communicate(timeout=30)
    assert process.returncode == 0, stderr

    listed = honeypot("samples", "list", "-c", "honeypot.yaml", "--json", cwd=tmp_path)
    assert listed.returncode == 0, listed.stderr
    samples = {item["sha256"]: item for item in map(json.loads, listed.stdout.splitlines())}
    names = {hashlib.sha256(program).hexdigest(), hashlib.sha256(DROPPER).hexdigest()}
    assert set(samples) == names

    name = hashlib.sha256(program).hexdigest()
    shown = honeypot("samples", "show", name[:12], "-c", "honeypot.yaml", cwd=tmp_path)
    assert "campaign" in shown.stdout
    assert "malware.example" in shown.stdout

    # Nothing below the quarantine is the program or can be run.
    for path in (tmp_path / "data/quarantine").rglob("*"):
        if path.is_file():
            assert program not in path.read_bytes()
            assert path.stat().st_mode & 0o777 == 0o600

    exported = honeypot("samples", "export", name, "copy.bin", "-c", "honeypot.yaml", cwd=tmp_path)
    assert exported.returncode == 0, exported.stderr
    assert (tmp_path / "copy.bin").read_bytes() == program
