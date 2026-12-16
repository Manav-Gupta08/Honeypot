"""Run the real command-line program and check what an operator would see."""

import asyncio
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

from tests.helpers import exchange, free_port

STARTUP_SECONDS = 20.0


def honeypot(*arguments: str, cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "honeypot", *arguments],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def wait_until_healthy(process: subprocess.Popen[str], cwd: Path) -> None:
    deadline = time.monotonic() + STARTUP_SECONDS
    while time.monotonic() < deadline:
        assert process.poll() is None, "honeypot exited during startup"
        if honeypot("health", "--status-file", "data/status.json", cwd=cwd).returncode == 0:
            return
        time.sleep(0.2)
    status = cwd / "data/status.json"
    detail = status.read_text() if status.exists() else "no status file"
    raise AssertionError(f"honeypot did not become healthy: {detail}")


def test_run_record_and_inspect(tmp_path: Path) -> None:
    port = free_port()
    (tmp_path / "honeypot.yaml").write_text(
        "sensor:\n"
        "  id: e2e-sensor\n"
        "logging:\n"
        "  format: json\n"
        "health:\n"
        "  status_file: data/status.json\n"
        "telemetry:\n"
        "  sinks:\n"
        "    - {type: jsonl, path: data/events.jsonl}\n"
        "    - {type: sqlite, path: data/honeypot.db}\n"
        "honeypots:\n"
        "  - plugin: http\n"
        "    name: blog\n"
        f"    listen: [{{host: 127.0.0.1, port: {port}}}]\n"
        "    settings: {profile: wordpress}\n"
    )
    assert honeypot("config", "validate", "honeypot.yaml", cwd=tmp_path).returncode == 0

    environment = {**os.environ, "PYTHONUNBUFFERED": "1"}
    process = subprocess.Popen(
        [sys.executable, "-m", "honeypot", "run", "--config", "honeypot.yaml"],
        cwd=tmp_path,
        env=environment,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        wait_until_healthy(process, tmp_path)
        login = (
            b"POST /wp-login.php HTTP/1.1\r\nHost: blog\r\nConnection: close\r\n"
            b"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 21\r\n\r\n"
            b"log=admin&pwd=hunter2"
        )
        response = asyncio.run(exchange(port, login))
        assert response.startswith(b"HTTP/1.1 200 OK")
        probe = b"GET /.env HTTP/1.1\r\nHost: blog\r\nConnection: close\r\n\r\n"
        assert asyncio.run(exchange(port, probe)).startswith(b"HTTP/1.1 404")
    finally:
        process.send_signal(signal.SIGTERM)
        _, stderr = process.communicate(timeout=30)
    assert process.returncode == 0, stderr
    log_lines = [json.loads(line) for line in stderr.splitlines()]
    assert any("serving profile 'wordpress'" in line["message"] for line in log_lines)

    records = [
        json.loads(line) for line in (tmp_path / "data/events.jsonl").read_text().splitlines()
    ]
    assert {record["sensor_id"] for record in records} == {"e2e-sensor"}
    attempts = [record for record in records if record["type"] == "authentication.attempt"]
    assert [(a["data"]["username"], a["data"]["password"]) for a in attempts] == [
        ("admin", "hunter2")
    ]
    assert any(record["type"] == "service.enumerated" for record in records)

    sessions = honeypot("sessions", "list", "--config", "honeypot.yaml", cwd=tmp_path)
    assert sessions.returncode == 0, sessions.stderr
    rows = sessions.stdout.splitlines()[1:]
    assert len(rows) == 2
    assert all("blog" in row and "completed" in row for row in rows)

    events = honeypot(
        "events",
        "list",
        "--config",
        "honeypot.yaml",
        "--type",
        "authentication.attempt",
        cwd=tmp_path,
    )
    assert events.returncode == 0, events.stderr
    assert "username='admin' password='hunter2'" in events.stdout

    stopped = honeypot("health", "--status-file", "data/status.json", cwd=tmp_path)
    assert stopped.returncode == 1
    assert "stopping" in stopped.stdout
