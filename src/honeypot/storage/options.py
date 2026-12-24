"""Command-line options that choose a database of events."""

import argparse
from pathlib import Path

from honeypot.common.errors import ConfigurationError
from honeypot.config.loader import load_config
from honeypot.config.models import AppConfig, SqliteSinkConfig
from honeypot.storage.sqlite import SqliteStore

DEFAULT_DATABASE = Path("var") / "honeypot.db"


def add_database_arguments(parser: argparse.ArgumentParser) -> None:
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--database", type=Path, help=f"SQLite database (default: {DEFAULT_DATABASE})"
    )
    group.add_argument(
        "-c", "--config", type=Path, help="use the SQLite sink of this configuration file"
    )


def open_store(args: argparse.Namespace, config: AppConfig | None = None) -> SqliteStore:
    """Open the database that the arguments name. ``config`` is their file, if it is
    loaded already."""
    if args.config is not None:
        if config is None:
            config = load_config(args.config)
        paths = [sink.path for sink in config.telemetry.sinks if isinstance(sink, SqliteSinkConfig)]
        if not paths:
            raise ConfigurationError(f"{args.config} does not configure a SQLite sink")
        path = paths[0]
    else:
        path = args.database or DEFAULT_DATABASE
    store = SqliteStore(path)
    store.open_for_reading()
    return store
