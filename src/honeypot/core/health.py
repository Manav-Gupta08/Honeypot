"""Engine health snapshots and the status file used by external health checks."""

import json
import os
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from honeypot.common.timeutil import format_timestamp, utc_now


@dataclass(frozen=True)
class PluginStatus:
    instance: str
    plugin: str
    state: str
    health: str
    detail: str = ""
    metrics: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class EngineStatus:
    state: str
    healthy: bool
    plugins: tuple[PluginStatus, ...]
    pipeline: dict[str, Any]
    active_sessions: int
    collection: dict[str, Any] | None = None
    """State of the malware collection, if it is enabled."""
    updated_at: datetime = field(default_factory=utc_now)

    def to_dict(self) -> dict[str, Any]:
        record: dict[str, Any] = {
            "state": self.state,
            "healthy": self.healthy,
            "updated_at": format_timestamp(self.updated_at),
            "active_sessions": self.active_sessions,
            "pipeline": self.pipeline,
            "plugins": [
                {
                    "instance": plugin.instance,
                    "plugin": plugin.plugin,
                    "state": plugin.state,
                    "health": plugin.health,
                    "detail": plugin.detail,
                    "metrics": plugin.metrics,
                }
                for plugin in self.plugins
            ],
        }
        if self.collection is not None:
            record["collection"] = self.collection
        return record


def write_status_file(path: Path, status: EngineStatus) -> None:
    """Atomically replace the status file with the given snapshot."""
    path.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
    payload = json.dumps(status.to_dict(), indent=2, sort_keys=True) + "\n"
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
        os.chmod(temporary, 0o640)
        os.replace(temporary, path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


@dataclass(frozen=True)
class StatusCheck:
    ok: bool
    message: str


def check_status_file(path: Path, *, max_age_seconds: float) -> StatusCheck:
    """Decide whether a status file shows a running, healthy, recently updated engine."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return StatusCheck(False, f"status file not found: {path}")
    except (OSError, ValueError) as exc:
        return StatusCheck(False, f"cannot read status file {path}: {exc}")
    if not isinstance(data, dict):
        return StatusCheck(False, "status file has an unexpected format")
    try:
        updated_at = datetime.fromisoformat(str(data["updated_at"]).replace("Z", "+00:00"))
        state = str(data["state"])
        healthy = bool(data["healthy"])
    except (KeyError, ValueError):
        return StatusCheck(False, "status file has an unexpected format")
    age = utc_now() - updated_at
    if age > timedelta(seconds=max_age_seconds):
        return StatusCheck(False, f"status is stale ({age.total_seconds():.0f}s old)")
    if state != "running":
        return StatusCheck(False, f"engine state is {state}")
    if not healthy:
        return StatusCheck(False, "engine reports an unhealthy component")
    return StatusCheck(True, "healthy")
