import argparse
import json
import uuid
from pathlib import Path

import pytest

from honeypot.cli import EXIT_FAILURE, EXIT_OK, EXIT_USAGE, _run_config, main
from honeypot.common.timeutil import format_timestamp, utc_now
from honeypot.plugins.registry import create_registry
from honeypot.storage.sqlite import SqliteStore
from honeypot.telemetry.events import Endpoint, EventType
from tests.helpers import make_event

SESSION = uuid.UUID("0f8fad5b-d9cb-469f-a165-70867728950e")
OTHER = uuid.UUID("7c9e6679-7425-40de-944b-e07fc1f90ae7")
OTHER_SOURCE = Endpoint(ip="198.51.100.7", port=50000)


@pytest.fixture
def database(tmp_path: Path) -> Path:
    path = tmp_path / "honeypot.db"
    store = SqliteStore(path)
    store.open_for_writing()
    store.write_events(
        [
            make_event(EventType.SESSION_STARTED, session_id=SESSION),
            make_event(
                EventType.REQUEST_RECEIVED,
                session_id=SESSION,
                data={"method": "GET", "target": "/\x1b[31mred", "path": "/\x1b[31mred"},
            ),
            make_event(
                EventType.AUTHENTICATION_ATTEMPT,
                session_id=SESSION,
                data={"method": "form", "username": "admin", "password": "secret"},
            ),
            make_event(
                EventType.SESSION_ENDED,
                session_id=SESSION,
                data={"reason": "completed", "duration_seconds": 0.5, "event_count": 3},
            ),
            make_event(EventType.SESSION_STARTED, session_id=OTHER, source=OTHER_SOURCE),
            make_event(EventType.REQUEST_RECEIVED, session_id=OTHER, source=OTHER_SOURCE),
        ]
    )
    store.close()
    return path


def write_config(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "honeypot.yaml"
    path.write_text(text)
    return path


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exit_info:
        main(["--version"])
    assert exit_info.value.code == 0
    assert capsys.readouterr().out.startswith("honeypot ")


def test_plugins_list(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["plugins", "list"]) == EXIT_OK
    lines = capsys.readouterr().out.splitlines()
    assert lines[0].split() == ["ID", "VERSION", "CATEGORY", "PROTOCOLS", "LEVELS", "NAME"]
    rows = {line.split()[0]: line for line in lines[1:]}
    assert sorted(rows) == [
        "bacnet",
        "coap",
        "device-web",
        "dns",
        "elasticsearch",
        "ftp",
        "http",
        "imap",
        "modbus",
        "mongodb",
        "mqtt",
        "mysql",
        "pop3",
        "postgresql",
        "rdp",
        "redis",
        "s7comm",
        "smb",
        "smtp",
        "ssh",
        "telnet",
        "upnp",
        "vnc",
    ]
    assert "http/tcp:8080" in rows["http"]
    assert "postgresql/tcp:5432" in rows["postgresql"]
    assert "dns/udp:5053, dns/tcp:5053" in rows["dns"]
    assert "ssdp/udp:1900, upnp/tcp:5000" in rows["upnp"]
    assert "http/tcp:8088" in rows["device-web"]
    assert "modbus/tcp:5020" in rows["modbus"]
    assert "s7comm/tcp:10102" in rows["s7comm"]
    assert "bacnet/udp:47808" in rows["bacnet"]


def test_plugins_show(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["plugins", "show", "http"]) == EXIT_OK
    output = capsys.readouterr().out
    assert "interaction levels: 1, 2" in output
    schema = json.loads(output.split("settings schema:\n", 1)[1])
    assert "max_body_bytes" in schema["properties"]


def test_unknown_plugin_is_a_usage_error(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["plugins", "show", "gopher"]) == EXIT_USAGE
    assert "unknown plugin 'gopher'" in capsys.readouterr().err


def test_config_validate(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = write_config(
        tmp_path,
        "honeypots:\n"
        "  - plugin: http\n"
        "    settings: {profile: wordpress}\n"
        "  - plugin: http\n"
        "    name: spare\n"
        "    enabled: false\n",
    )
    assert main(["config", "validate", str(path)]) == EXIT_OK
    assert "valid (1 enabled honeypot instance(s), 1 disabled)" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("honeypots:\n  - plugin: gopher\n", "unknown plugin 'gopher'"),
        ("honeypots:\n  - plugin: http\n    settings: {profile: nope}\n", "nope"),
        ("honeypots:\n  - plugin: http\n    colour: red\n", "colour"),
        ("sensor:\n  id: a\nsensor:\n  id: b\n", "duplicate key"),
    ],
)
def test_config_validate_reports_errors(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], text: str, message: str
) -> None:
    path = write_config(tmp_path, text)
    assert main(["config", "validate", str(path)]) == EXIT_USAGE
    assert message in capsys.readouterr().err


def test_run_usage_errors(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exit_info:
        main(["run"])
    assert exit_info.value.code == EXIT_USAGE
    with pytest.raises(SystemExit) as exit_info:
        main(["run", "http", "--listen", "nonsense"])
    assert exit_info.value.code == EXIT_USAGE
    assert "expected HOST:PORT" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("plugin", "protocols"),
    [("smb", {"smb"}), ("dns", {"dns/udp", "dns/tcp"}), ("http", {"http"})],
)
def test_run_listen_sets_one_address(plugin: str, protocols: set[str]) -> None:
    registry = create_registry(include_entry_points=False)
    args = argparse.Namespace(config=None, names=[plugin], listen="127.0.0.1:4450")
    config = _run_config(args, registry)
    (planned,) = registry.plan(config.enabled_honeypots(), base_dir=config.base_dir)
    served = {
        f"{spec.name}/{spec.transport.value}" if plugin == "dns" else spec.name
        for spec in planned.plugin.metadata.protocols
        for entry in planned.config.listen
        if entry.protocol in (None, spec.name) and entry.port == 4450
    }
    assert served == protocols


def test_sessions_list_and_show(database: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["sessions", "list", "--database", str(database)]) == EXIT_OK
    listing = capsys.readouterr().out.splitlines()
    assert listing[0].split() == ["SESSION", "STARTED", "INSTANCE", "SOURCE", "EVENTS", "END"]
    assert len(listing) == 3

    assert main(["sessions", "show", str(SESSION)[:8], "--database", str(database)]) == EXIT_OK
    output = capsys.readouterr().out
    assert f"session:  {SESSION}" in output
    assert "ended:    " in output
    assert "(completed)" in output
    assert "username='admin' password='secret'" in output
    assert "\x1b" not in output
    assert "\\x1b[31mred" in output


def test_sessions_show_unknown(database: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["sessions", "show", "ffffffff", "--database", str(database)]) == EXIT_FAILURE
    assert "session not found" in capsys.readouterr().err


def test_events_list_filters(database: Path, capsys: pytest.CaptureFixture[str]) -> None:
    arguments = ["events", "list", "--database", str(database)]
    assert main([*arguments, "--type", "authentication.attempt"]) == EXIT_OK
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 1
    assert "authentication.attempt" in lines[0]

    assert main([*arguments, "--source-ip", "198.51.100.7", "--json"]) == EXIT_OK
    records = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert [record["type"] for record in records] == ["session.started", "request.received"]
    record = records[1]
    assert record["source"]["ip"] == "198.51.100.7"
    assert record["schema_version"] == "1.3"


def test_events_list_reads_database_from_config(
    tmp_path: Path, database: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = write_config(tmp_path, "telemetry:\n  sinks:\n    - {type: sqlite, path: honeypot.db}\n")
    assert main(["events", "list", "--config", str(path)]) == EXIT_OK
    assert len(capsys.readouterr().out.splitlines()) == 6


def test_missing_database(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    missing = tmp_path / "missing.db"
    assert main(["events", "list", "--database", str(missing)]) == EXIT_FAILURE
    assert "error:" in capsys.readouterr().err
    assert not missing.exists()


def test_health(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    status_file = tmp_path / "status.json"
    status = {"updated_at": format_timestamp(utc_now()), "state": "running", "healthy": True}
    status_file.write_text(json.dumps(status))
    assert main(["health", "--status-file", str(status_file)]) == EXIT_OK
    assert capsys.readouterr().out.strip() == "healthy"

    status_file.write_text(json.dumps({**status, "healthy": False}))
    assert main(["health", "--status-file", str(status_file)]) == EXIT_FAILURE
    assert "unhealthy" in capsys.readouterr().out

    assert main(["health", "--status-file", str(tmp_path / "none.json")]) == EXIT_FAILURE
    assert "not found" in capsys.readouterr().out
