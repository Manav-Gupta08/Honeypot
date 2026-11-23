from pathlib import Path

import pytest

from honeypot.config.loader import load_config
from honeypot.plugins.registry import create_registry

CONFIGS = Path(__file__).resolve().parents[2] / "configs"


@pytest.mark.parametrize("name", ["honeypot.example.yaml", "docker.yaml"])
def test_shipped_configuration_is_valid(name: str) -> None:
    config = load_config(CONFIGS / name)
    plan = create_registry(include_entry_points=False).plan(
        config.enabled_honeypots(), base_dir=config.base_dir
    )
    assert plan
