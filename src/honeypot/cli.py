"""Command-line interface.

Exit codes: 0 success, 1 runtime failure, 2 invalid usage or configuration.
"""

import argparse
import asyncio
import json
import logging
import signal
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from honeypot import __version__
from honeypot.collection.commands import DEFAULT_QUARANTINE
from honeypot.collection.commands import add_parser as add_samples_parser
from honeypot.common.errors import ConfigurationError, HoneypotError, StorageError
from honeypot.common.output import positive_int, print_table
from honeypot.common.text import escape_control
from honeypot.config.loader import load_config, parse_config
from honeypot.config.models import AppConfig, LoggingConfig, SqliteSinkConfig
from honeypot.core.engine import Engine
from honeypot.core.health import check_status_file
from honeypot.core.logsetup import configure_logging
from honeypot.malware_analysis.scanner import compile_rules
from honeypot.plugins.registry import PluginRegistry, create_registry
from honeypot.storage.sqlite import SqliteStore
from honeypot.telemetry.events import EventType
from honeypot.telemetry.sinks.console import summarize

logger = logging.getLogger("honeypot.cli")

EXIT_OK = 0
EXIT_FAILURE = 1
EXIT_USAGE = 2
DEFAULT_DATA_DIR = Path("var")
DEFAULT_DATABASE = DEFAULT_DATA_DIR / "honeypot.db"


class UsageError(Exception):
    """Invalid command-line usage detected after argument parsing."""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="honeypot", description="Modular multi-protocol honeypot and deception platform."
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    run = commands.add_parser("run", help="run honeypots in the foreground")
    run.add_argument(
        "names",
        nargs="*",
        metavar="NAME",
        help="plugin ids to run with defaults, or instance/plugin names to select from --config",
    )
    run.add_argument("-c", "--config", type=Path, help="YAML configuration file")
    run.add_argument(
        "--listen",
        metavar="HOST:PORT",
        help="listen address when running a single plugin without --config",
    )
    run.add_argument(
        "--collect",
        action="store_true",
        help=f"keep the files attackers send in {DEFAULT_QUARANTINE} and analyse them "
        "(with --config, set it there)",
    )
    run.add_argument(
        "--log-level", choices=("DEBUG", "INFO", "WARNING", "ERROR"), help="override the log level"
    )
    run.set_defaults(handler=command_run)

    plugins = commands.add_parser("plugins", help="inspect available plugins")
    plugin_commands = plugins.add_subparsers(dest="plugins_command", required=True)
    plugin_list = plugin_commands.add_parser("list", help="list installed plugins")
    plugin_list.set_defaults(handler=command_plugins_list)
    plugin_show = plugin_commands.add_parser("show", help="show a plugin and its settings schema")
    plugin_show.add_argument("plugin")
    plugin_show.set_defaults(handler=command_plugins_show)

    config = commands.add_parser("config", help="work with configuration files")
    config_commands = config.add_subparsers(dest="config_command", required=True)
    validate = config_commands.add_parser("validate", help="validate a configuration file")
    validate.add_argument("path", type=Path)
    validate.set_defaults(handler=command_config_validate)

    sessions = commands.add_parser("sessions", help="browse recorded sessions")
    session_commands = sessions.add_subparsers(dest="sessions_command", required=True)
    session_list = session_commands.add_parser("list", help="list recent sessions")
    _add_database_arguments(session_list)
    session_list.add_argument("--limit", type=positive_int, default=50)
    session_list.add_argument("--honeypot", help="filter by plugin id or instance name")
    session_list.add_argument("--source-ip", help="filter by source address")
    session_list.set_defaults(handler=command_sessions_list)
    session_show = session_commands.add_parser("show", help="show the timeline of a session")
    _add_database_arguments(session_show)
    session_show.add_argument("session_id", help="session id or a unique prefix of one")
    session_show.add_argument("--limit", type=positive_int, default=1000)
    session_show.set_defaults(handler=command_sessions_show)

    events = commands.add_parser("events", help="browse recorded events")
    event_commands = events.add_subparsers(dest="events_command", required=True)
    event_list = event_commands.add_parser("list", help="list recent events")
    _add_database_arguments(event_list)
    event_list.add_argument("--type", choices=[item.value for item in EventType])
    event_list.add_argument("--source-ip", help="filter by source address")
    event_list.add_argument("--limit", type=positive_int, default=100)
    event_list.add_argument("--json", action="store_true", help="print one JSON object per line")
    event_list.set_defaults(handler=command_events_list)

    add_samples_parser(commands)

    health = commands.add_parser("health", help="check a running engine through its status file")
    health.add_argument("--status-file", type=Path, required=True)
    health.add_argument("--max-age", type=float, default=120.0, help="maximum age in seconds")
    health.set_defaults(handler=command_health)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result: int = args.handler(args)
    except UsageError as exc:
        parser.error(str(exc))
    except ConfigurationError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except HoneypotError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_FAILURE
    return result


def command_run(args: argparse.Namespace) -> int:
    registry = create_registry()
    config = _run_config(args, registry)
    level = args.log_level or config.logging.level
    configure_logging(LoggingConfig(level=level, format=config.logging.format))
    for name, error in registry.load_errors.items():
        logger.warning("plugin %s is unavailable: %s", name, error)
    return asyncio.run(_run_engine(config, registry))


def _run_config(args: argparse.Namespace, registry: PluginRegistry) -> AppConfig:
    if args.config is not None:
        if args.listen is not None:
            raise UsageError("--listen cannot be combined with --config")
        if args.collect:
            raise UsageError("--collect cannot be combined with --config")
        config = load_config(args.config)
        if not args.names:
            return config
        wanted = set(args.names)
        selected = tuple(
            instance
            for instance in config.honeypots
            if instance.instance_name in wanted or instance.plugin in wanted
        )
        matched = {item.instance_name for item in selected} | {item.plugin for item in selected}
        unknown = sorted(wanted - matched)
        if unknown:
            raise ConfigurationError(f"no honeypot in {args.config} matches: {', '.join(unknown)}")
        return config.model_copy(
            update={
                "honeypots": tuple(item.model_copy(update={"enabled": True}) for item in selected)
            }
        )
    if not args.names:
        raise UsageError("name at least one plugin to run, or pass --config")
    if args.listen is not None and len(args.names) != 1:
        raise UsageError("--listen can only be used with a single plugin")
    for name in args.names:
        registry.get(name)
    listen: list[dict[str, Any]] = []
    if args.listen is not None:
        host, port = _parse_listen(args.listen)
        entry: dict[str, Any] = {"host": host, "port": port}
        protocols = registry.get(args.names[0]).metadata.protocols
        first = protocols[0]
        if sum(spec.transport is first.transport for spec in protocols) > 1:
            entry["protocol"] = first.name  # such as SMB without NetBIOS: one port each
        listen.append(entry)
    data = {
        "telemetry": {
            "sinks": [
                {"type": "console"},
                {"type": "jsonl", "path": str(DEFAULT_DATA_DIR / "events.jsonl")},
                {"type": "sqlite", "path": str(DEFAULT_DATABASE)},
            ]
        },
        "collection": {"enabled": args.collect, "directory": str(DEFAULT_QUARANTINE)},
        "honeypots": [{"plugin": name, "listen": listen} for name in dict.fromkeys(args.names)],
    }
    return parse_config(data, base_dir=Path.cwd())


def _parse_listen(value: str) -> tuple[str, int]:
    host, separator, port = value.rpartition(":")
    if not separator or not host:
        raise UsageError(f"invalid --listen value {value!r}; expected HOST:PORT")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    try:
        number = int(port)
    except ValueError:
        raise UsageError(f"invalid port in --listen value {value!r}") from None
    if not 0 <= number <= 65535:
        raise UsageError(f"invalid port in --listen value {value!r}")
    return host, number


async def _run_engine(config: AppConfig, registry: PluginRegistry) -> int:
    engine = Engine(config, registry)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop.set)
    try:
        try:
            await engine.start()
        except ConfigurationError as exc:
            logger.error("%s", exc)
            return EXIT_USAGE
        except HoneypotError as exc:
            logger.error("%s", exc)
            return EXIT_FAILURE
        logger.info("running; send SIGINT or SIGTERM to stop")
        await stop.wait()
        logger.info("shutting down")
        await engine.stop()
        return EXIT_OK
    finally:
        for sig in (signal.SIGINT, signal.SIGTERM):
            loop.remove_signal_handler(sig)


def command_plugins_list(args: argparse.Namespace) -> int:
    registry = create_registry()
    rows = []
    for plugin in registry.plugins():
        metadata = plugin.metadata
        rows.append(
            [
                metadata.id,
                metadata.version,
                metadata.category.value,
                ", ".join(
                    f"{spec.name}/{spec.transport.value}:{spec.default_port}"
                    for spec in metadata.protocols
                ),
                ",".join(str(int(level)) for level in sorted(metadata.interaction_levels)),
                metadata.name,
            ]
        )
    print_table(["ID", "VERSION", "CATEGORY", "PROTOCOLS", "LEVELS", "NAME"], rows)
    for name, error in sorted(registry.load_errors.items()):
        print(f"unavailable: {escape_control(name)}: {escape_control(error)}")
    return EXIT_OK


def command_plugins_show(args: argparse.Namespace) -> int:
    metadata = create_registry().get(args.plugin).metadata
    print(f"id:                 {metadata.id}")
    print(f"name:               {metadata.name}")
    print(f"version:            {metadata.version}")
    print(f"category:           {metadata.category.value}")
    print(f"description:        {metadata.description}")
    for spec in metadata.protocols:
        transport = spec.transport.value
        print(f"protocol:           {spec.name} ({transport}, default port {spec.default_port})")
    levels = ", ".join(str(int(level)) for level in sorted(metadata.interaction_levels))
    print(f"interaction levels: {levels}")
    print(f"dependencies:       {', '.join(metadata.dependencies) or 'none'}")
    print(f"outbound network:   {'yes' if metadata.security.outbound_network else 'no'}")
    print("settings schema:")
    print(json.dumps(metadata.settings_model.model_json_schema(), indent=2, sort_keys=True))
    return EXIT_OK


def command_config_validate(args: argparse.Namespace) -> int:
    config = load_config(args.path)
    registry = create_registry()
    plan = registry.plan(config.enabled_honeypots(), base_dir=config.base_dir)
    if config.collection.enabled and config.collection.analysis.enabled:
        compile_rules(config.collection.analysis.rules)
    disabled = len(config.honeypots) - len(plan)
    print(
        f"{args.path}: valid ({len(plan)} enabled honeypot instance(s)"
        f"{f', {disabled} disabled' if disabled else ''})"
    )
    return EXIT_OK


def command_sessions_list(args: argparse.Namespace) -> int:
    store = _open_store(args)
    try:
        sessions = store.list_sessions(
            limit=args.limit, honeypot=args.honeypot, source_ip=args.source_ip
        )
    finally:
        store.close()
    rows = [
        [
            session.session_id,
            session.started_at,
            session.instance,
            f"{session.source_ip}:{session.source_port}",
            str(session.event_count),
            session.end_reason or "open",
        ]
        for session in sessions
    ]
    print_table(["SESSION", "STARTED", "INSTANCE", "SOURCE", "EVENTS", "END"], rows)
    return EXIT_OK


def command_sessions_show(args: argparse.Namespace) -> int:
    store = _open_store(args)
    try:
        session = store.get_session(args.session_id)
        if session is None:
            raise StorageError(f"session not found: {args.session_id}")
        events = store.list_events(session_id=session.session_id, limit=args.limit)
    finally:
        store.close()
    print(f"session:  {session.session_id}")
    print(
        f"instance: {session.instance} ({session.honeypot}, {session.protocol}/{session.transport})"
    )
    print(f"source:   {session.source_ip}:{session.source_port}")
    print(f"target:   {session.destination_ip}:{session.destination_port}")
    print(f"started:  {session.started_at}")
    print(f"ended:    {session.ended_at or 'open'} ({session.end_reason or 'n/a'})")
    print(f"events:   {session.event_count}")
    print()
    for event in events:
        print(f"{event.timestamp.isoformat()}  {event.type.value:<24} {summarize(event)}".rstrip())
    return EXIT_OK


def command_events_list(args: argparse.Namespace) -> int:
    store = _open_store(args)
    try:
        events = store.list_events(
            event_type=EventType(args.type) if args.type else None,
            source_ip=args.source_ip,
            limit=args.limit,
        )
    finally:
        store.close()
    for event in events:
        if args.json:
            print(json.dumps(event.to_record(), ensure_ascii=True, separators=(",", ":")))
        else:
            source = f"{event.source.ip}:{event.source.port}" if event.source else "-"
            line = (
                f"{event.timestamp.isoformat()}  {event.type.value:<24} "
                f"{escape_control(event.instance)} {source}  {summarize(event)}"
            )
            print(line.rstrip())
    return EXIT_OK


def command_health(args: argparse.Namespace) -> int:
    result = check_status_file(args.status_file, max_age_seconds=args.max_age)
    print(result.message)
    return EXIT_OK if result.ok else EXIT_FAILURE


def _add_database_arguments(parser: argparse.ArgumentParser) -> None:
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--database", type=Path, help=f"SQLite database (default: {DEFAULT_DATABASE})"
    )
    group.add_argument(
        "-c", "--config", type=Path, help="use the SQLite sink of this configuration file"
    )


def _open_store(args: argparse.Namespace) -> SqliteStore:
    if args.config is not None:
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
