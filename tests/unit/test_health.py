import json
from datetime import timedelta
from pathlib import Path

from honeypot.common.timeutil import utc_now
from honeypot.core.health import EngineStatus, PluginStatus, check_status_file, write_status_file


def status(**overrides: object) -> EngineStatus:
    fields: dict[str, object] = {
        "state": "running",
        "healthy": True,
        "plugins": (PluginStatus("web-01", "http", "running", "healthy"),),
        "pipeline": {"accepted": 1},
        "active_sessions": 0,
    }
    fields.update(overrides)
    return EngineStatus(**fields)  # type: ignore[arg-type]


def test_status_file_round_trip(tmp_path: Path) -> None:
    path = tmp_path / "run" / "status.json"
    write_status_file(path, status())
    data = json.loads(path.read_text())
    assert data["state"] == "running"
    assert data["plugins"][0]["instance"] == "web-01"
    assert path.stat().st_mode & 0o777 == 0o640
    assert list(path.parent.iterdir()) == [path]
    assert check_status_file(path, max_age_seconds=60).ok


def test_stale_status_fails(tmp_path: Path) -> None:
    path = tmp_path / "status.json"
    write_status_file(path, status(updated_at=utc_now() - timedelta(minutes=10)))
    result = check_status_file(path, max_age_seconds=60)
    assert not result.ok
    assert "stale" in result.message


def test_unhealthy_or_stopping_status_fails(tmp_path: Path) -> None:
    path = tmp_path / "status.json"
    write_status_file(path, status(healthy=False))
    assert "unhealthy" in check_status_file(path, max_age_seconds=60).message
    write_status_file(path, status(state="stopping"))
    assert "stopping" in check_status_file(path, max_age_seconds=60).message


def test_missing_or_corrupt_status_fails(tmp_path: Path) -> None:
    path = tmp_path / "status.json"
    assert "not found" in check_status_file(path, max_age_seconds=60).message
    path.write_text("{not json")
    assert not check_status_file(path, max_age_seconds=60).ok
    path.write_text("[]")
    assert "unexpected format" in check_status_file(path, max_age_seconds=60).message
    path.write_text('{"state": "running"}')
    assert "unexpected format" in check_status_file(path, max_age_seconds=60).message
