from pathlib import Path

import pytest

from honeypot.common.errors import ConfigurationError
from honeypot.config import (
    AppConfig,
    JsonlSinkConfig,
    LimitsConfig,
    ListenConfig,
    load_config,
    parse_config,
)


def write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "honeypot.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def test_empty_file_gives_defaults(tmp_path: Path) -> None:
    config = load_config(write(tmp_path, ""))
    assert config.model_dump() == AppConfig().model_dump()
    assert config.sensor.id == "sensor-01"
    assert config.telemetry.sinks[0].type == "console"


def test_full_configuration(tmp_path: Path) -> None:
    config = load_config(
        write(
            tmp_path,
            """
sensor:
  id: edge-02
logging:
  level: DEBUG
  format: json
telemetry:
  queue_size: 500
  sinks:
    - type: jsonl
      path: data/events.jsonl
    - type: sqlite
      path: /srv/honeypot/events.db
honeypots:
  - plugin: http
    name: web-01
    listen:
      - host: 0.0.0.0
        port: 8080
    limits:
      max_connections: 100
      max_connections_per_source: 10
    settings:
      profile: wordpress
  - plugin: http
    name: web-02
    enabled: false
""",
        )
    )
    assert config.sensor.id == "edge-02"
    assert config.logging.format == "json"
    jsonl = config.telemetry.sinks[0]
    assert isinstance(jsonl, JsonlSinkConfig)
    assert jsonl.path == tmp_path / "data/events.jsonl"
    assert config.base_dir == tmp_path
    assert [item.instance_name for item in config.enabled_honeypots()] == ["web-01"]
    assert config.honeypots[0].settings == {"profile": "wordpress"}


def test_relative_paths_without_file_resolve_against_working_directory() -> None:
    config = parse_config(
        {"telemetry": {"sinks": [{"type": "jsonl", "path": "events.jsonl"}]}}, base_dir=Path("/srv")
    )
    sink = config.telemetry.sinks[0]
    assert isinstance(sink, JsonlSinkConfig)
    assert sink.path == Path("/srv/events.jsonl")


def test_unknown_keys_are_rejected(tmp_path: Path) -> None:
    path = write(tmp_path, "sensor:\n  name: x\n")
    with pytest.raises(ConfigurationError, match=r"sensor\.name") as error:
        load_config(path)
    assert str(error.value).startswith(f"{path} is invalid:")


def test_duplicate_yaml_keys_are_rejected(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError, match="duplicate key 'id'"):
        load_config(write(tmp_path, "sensor:\n  id: a\n  id: b\n"))


def test_unsafe_yaml_tags_are_rejected(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError, match="invalid YAML"):
        load_config(write(tmp_path, "sensor: !!python/object/apply:os.system ['true']\n"))


def test_top_level_must_be_mapping(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError, match="must be a mapping"):
        load_config(write(tmp_path, "- a\n- b\n"))


def test_missing_file(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError, match="cannot read"):
        load_config(tmp_path / "absent.yaml")


def test_oversized_file(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError, match="larger than"):
        load_config(write(tmp_path, "#" * (1024 * 1024 + 1)))


def test_duplicate_instance_names(tmp_path: Path) -> None:
    text = "honeypots:\n  - plugin: http\n  - plugin: http\n"
    with pytest.raises(ConfigurationError, match="duplicate honeypot instance names: http"):
        load_config(write(tmp_path, text))


def test_sink_paths_must_be_distinct(tmp_path: Path) -> None:
    text = "telemetry:\n  sinks:\n    - {type: jsonl, path: a}\n    - {type: sqlite, path: a}\n"
    with pytest.raises(ConfigurationError, match="distinct path"):
        load_config(write(tmp_path, text))


def test_only_one_console_sink(tmp_path: Path) -> None:
    text = "telemetry:\n  sinks:\n    - type: console\n    - type: console\n"
    with pytest.raises(ConfigurationError, match="one console sink"):
        load_config(write(tmp_path, text))


@pytest.mark.parametrize("host", ["example.com", "999.1.1.1", ""])
def test_listen_host_must_be_an_address(host: str) -> None:
    with pytest.raises(ValueError, match="IP address literal"):
        ListenConfig(host=host, port=80)


def test_listen_host_is_normalized() -> None:
    assert ListenConfig(host="::0", port=80).host == "::"
    assert ListenConfig(host="localhost", port=80).host == "localhost"


def test_tls_files_must_exist(tmp_path: Path) -> None:
    text = (
        "honeypots:\n  - plugin: http\n    listen:\n      - port: 8443\n"
        "        tls: {certificate: cert.pem, private_key: key.pem}\n"
    )
    with pytest.raises(ConfigurationError, match="file not found"):
        load_config(write(tmp_path, text))


def test_limits_must_be_consistent() -> None:
    with pytest.raises(ValueError, match="max_connections_per_source"):
        LimitsConfig(max_connections=5, max_connections_per_source=10)
    with pytest.raises(ValueError, match="idle_timeout_seconds"):
        LimitsConfig(idle_timeout_seconds=100, session_timeout_seconds=50)


def test_duplicate_listen_entries(tmp_path: Path) -> None:
    text = "honeypots:\n  - plugin: http\n    listen:\n      - port: 80\n      - port: 80\n"
    with pytest.raises(ConfigurationError, match="duplicate listen entries"):
        load_config(write(tmp_path, text))


def test_config_is_immutable() -> None:
    config = AppConfig()
    with pytest.raises(ValueError, match="frozen"):
        config.sensor.id = "other"  # type: ignore[misc]


def test_model_copy_keeps_base_dir(tmp_path: Path) -> None:
    config = load_config(write(tmp_path, ""))
    assert config.model_copy(update={"honeypots": ()}).base_dir == tmp_path
