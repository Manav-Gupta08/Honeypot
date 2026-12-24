"""Reads API keys, which are kept out of the configuration file."""

import os
from pathlib import Path

from honeypot.common.errors import ConfigurationError

MAX_SECRET_BYTES = 4096


def read_secret(variable: str | None, path: Path | None) -> str:
    """The secret in an environment variable or a file. It never appears in an error."""
    if path is not None:
        source = str(path)
        try:
            with path.open("rb") as handle:
                raw = handle.read(MAX_SECRET_BYTES + 1)
        except OSError as exc:
            raise ConfigurationError(f"cannot read {path}: {exc.strerror or exc}") from exc
        value = raw.decode("ascii", "replace").strip()
    else:
        source = f"environment variable {variable}"
        value = os.environ.get(variable or "", "").strip()
        if not value:
            raise ConfigurationError(f"{source} is not set")
    if not value or len(value) > MAX_SECRET_BYTES:
        raise ConfigurationError(f"{source} does not hold a usable secret")
    if not (value.isascii() and value.isprintable()):
        raise ConfigurationError(f"{source} holds characters that a secret cannot have")
    return value
