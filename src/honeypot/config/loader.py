"""Loading configuration files from disk."""

from collections.abc import Mapping
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError
from yaml.constructor import ConstructorError
from yaml.nodes import MappingNode

from honeypot.common.errors import ConfigurationError
from honeypot.config.models import AppConfig

MAX_CONFIG_BYTES = 1024 * 1024


class _StrictSafeLoader(yaml.SafeLoader):
    """Safe YAML loader that rejects duplicate mapping keys instead of keeping the last one."""


def _construct_mapping(
    loader: _StrictSafeLoader, node: MappingNode, deep: bool = False
) -> dict[Any, Any]:
    loader.flatten_mapping(node)
    mapping: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        try:
            hash(key)
        except TypeError:
            raise ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                "found an unhashable key",
                key_node.start_mark,
            ) from None
        if key in mapping:
            raise ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                f"found duplicate key {key!r}",
                key_node.start_mark,
            )
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_StrictSafeLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_mapping,
)


def format_validation_error(error: ValidationError, heading: str) -> str:
    """Render a pydantic validation error as one readable line per problem."""
    lines = [f"{heading}:"]
    for item in error.errors(include_url=False):
        location = ".".join(str(part) for part in item["loc"]) or "<root>"
        lines.append(f"  {location}: {item['msg']}")
    return "\n".join(lines)


def parse_config(
    data: Mapping[str, Any], *, base_dir: Path, source: str | None = None
) -> AppConfig:
    """Validate an already-parsed configuration mapping.

    ``source`` names where the data came from, such as a file path, in error messages.
    """
    try:
        return AppConfig.model_validate(dict(data), context={"base_dir": base_dir})
    except ValidationError as exc:
        heading = f"{source} is invalid" if source else "invalid configuration"
        raise ConfigurationError(format_validation_error(exc, heading)) from exc


def load_config(path: Path) -> AppConfig:
    """Read, parse and validate a YAML configuration file."""
    path = path.expanduser()
    try:
        with path.open("rb") as handle:
            raw = handle.read(MAX_CONFIG_BYTES + 1)
    except OSError as exc:
        reason = exc.strerror or str(exc)
        raise ConfigurationError(f"cannot read configuration file {path}: {reason}") from exc
    if len(raw) > MAX_CONFIG_BYTES:
        raise ConfigurationError(
            f"configuration file {path} is larger than {MAX_CONFIG_BYTES} bytes"
        )
    try:
        data = yaml.load(raw, Loader=_StrictSafeLoader)  # noqa: S506 - SafeLoader subclass
    except yaml.YAMLError as exc:
        raise ConfigurationError(f"invalid YAML in {path}: {exc}") from exc
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ConfigurationError(f"{path}: the top level of the configuration must be a mapping")
    return parse_config(data, base_dir=path.resolve().parent, source=str(path))
