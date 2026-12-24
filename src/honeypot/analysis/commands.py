"""The ``honeypot investigations`` commands, which work on recorded events."""

import argparse
import json
import os
import re
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import Any

from honeypot.analysis import weights as w
from honeypot.analysis.activity import Activity
from honeypot.analysis.correlation import Limits
from honeypot.analysis.investigations import Investigation, Settings, investigate
from honeypot.common.errors import ConfigurationError, StorageError
from honeypot.common.output import positive_int, print_table
from honeypot.common.text import escape_control
from honeypot.common.timeutil import format_timestamp, utc_now
from honeypot.config.intelligence import InvestigationsConfig
from honeypot.config.loader import load_config
from honeypot.config.models import AppConfig
from honeypot.storage.options import add_database_arguments, open_store
from honeypot.threat_intelligence import stix
from honeypot.threat_intelligence.enrichment import (
    Report,
    enrich,
    indicators_of,
    own_addresses,
    sharing_policy,
)
from honeypot.threat_intelligence.store import IntelligenceStore

DEFAULT_SINCE = "24h"
MAX_LISTED = 20
"""Entries of each kind that ``show`` prints. ``--json`` gives all of them."""

_UNITS = {"m": "minutes", "h": "hours", "d": "days"}


def period(value: str) -> timedelta | None:
    """A period such as ``90m``, ``24h`` or ``7d``. None for ``all``."""
    if value == "all":
        return None
    match = re.fullmatch(r"([1-9][0-9]{0,5})([mhd])", value)
    if match is None:
        raise argparse.ArgumentTypeError("expected a period such as 90m, 24h or 7d, or all")
    return timedelta(**{_UNITS[match.group(2)]: int(match.group(1))})


def add_parser(commands: Any) -> None:
    """Add ``investigations`` and its subcommands to the parser of ``honeypot``."""
    investigations = commands.add_parser(
        "investigations", help="group recorded sessions and explain what they show"
    )
    actions = investigations.add_subparsers(dest="investigations_command", required=True)

    listing = actions.add_parser("list", help="list investigations, highest score first")
    _add_events(listing)
    listing.add_argument("--min-score", type=int, default=0, metavar="N")
    listing.add_argument("--source-ip", help="only those that involve this source address")
    listing.add_argument("--technique", help="only those that map to this ATT&CK technique")
    listing.add_argument("--limit", type=positive_int, default=50)
    listing.add_argument("--json", action="store_true", help="print one JSON object per line")
    listing.set_defaults(handler=command_list)

    show = actions.add_parser("show", help="show an investigation and the evidence for it")
    _add_events(show)
    _add_id(show)
    show.add_argument(
        "--enrich",
        action="store_true",
        help="ask the threat intelligence services of --config about its indicators",
    )
    show.add_argument("--json", action="store_true", help="print one JSON object")
    show.set_defaults(handler=command_show)

    export = actions.add_parser("export", help="write an investigation as a STIX 2.1 bundle")
    _add_events(export)
    _add_id(export)
    export.add_argument("output", type=Path, help="file to create; an existing one is kept")
    export.add_argument(
        "--tlp",
        choices=tuple(stix.MARKINGS),
        default="amber",
        help="who may see the bundle, by the Traffic Light Protocol (default: %(default)s)",
    )
    export.set_defaults(handler=command_export)


def _add_events(parser: argparse.ArgumentParser) -> None:
    add_database_arguments(parser)
    parser.add_argument(
        "--since",
        type=period,
        default=DEFAULT_SINCE,
        metavar="PERIOD",
        help="how far back to look, such as 90m, 24h or 7d, or all (default: %(default)s)",
    )


def _add_id(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "id", help="id of the investigation or of a session in it, or a unique prefix"
    )


@dataclass(frozen=True)
class _Loaded:
    config: AppConfig | None
    found: list[Investigation]


def analysis_settings(config: InvestigationsConfig) -> Settings:
    return Settings(
        limits=Limits(
            burst=timedelta(seconds=config.burst_seconds),
            window=timedelta(hours=config.window_hours),
            max_shared_sources=config.max_shared_sources,
        ),
        min_attempts=config.min_login_attempts,
        weights=config.weights,
    )


def _load(args: argparse.Namespace) -> _Loaded:
    config = load_config(args.config) if args.config is not None else None
    settings = config.investigations if config is not None else InvestigationsConfig()
    store = open_store(args, config)
    try:
        since = utc_now() - args.since if args.since is not None else None
        found = investigate(store.iter_events(since), analysis_settings(settings))
    finally:
        store.close()
    return _Loaded(config, found)


def _find(found: Iterable[Investigation], name: str) -> Investigation:
    wanted = name.lower()
    matches = [
        item
        for item in found
        if any(session.session_id.startswith(wanted) for session in item.sessions)
    ]
    if not matches:
        raise StorageError(f"no investigation {name} in this period; --since sets a longer one")
    if len(matches) > 1:
        raise StorageError(f"id prefix {name!r} is ambiguous")
    return matches[0]


def command_list(args: argparse.Namespace) -> int:
    found = [
        item
        for item in _load(args).found
        if item.score.value >= args.min_score
        and (args.source_ip is None or args.source_ip in item.sources)
        and (args.technique is None or args.technique.upper() in item.techniques)
    ][: args.limit]
    if args.json:
        for item in found:
            _print_json(item.to_record())
        return 0
    rows = [
        [
            item.id[:8],
            str(item.score.value),
            item.score.priority,
            _moment(item.last_seen),
            _some(item.sources, 1),
            str(len(item.sessions)),
            _some(item.instances, 3),
            ", ".join(factor.name for factor in item.score.factors[:3]),
        ]
        for item in found
    ]
    print_table(
        ["ID", "SCORE", "PRIORITY", "LAST SEEN", "SOURCE", "SESSIONS", "HONEYPOTS", "MAIN FACTORS"],
        rows,
    )
    return 0


def command_show(args: argparse.Namespace) -> int:
    if args.enrich and args.config is None:
        raise ConfigurationError("--enrich needs --config, which lists the services to ask")
    loaded = _load(args)
    item = _find(loaded.found, args.id)
    report = _intelligence(loaded.config, item, ask=args.enrich)
    if args.json:
        record = item.to_record()
        if report is not None:
            record["threat_intelligence"] = report.to_record()
        _print_json(record)
        return 0
    _print_investigation(item)
    if report is not None:
        _print_report(report)
    return 0


def command_export(args: argparse.Namespace) -> int:
    loaded = _load(args)
    item = _find(loaded.found, args.id)
    policy = sharing_policy(loaded.config or AppConfig(), own_addresses(item))
    bundle, withheld = stix.export(item, policy, args.tlp)
    for value, reason in withheld.items():
        print(escape_control(f"left out {value}: {reason}"))
    if bundle is None:
        raise StorageError("nothing in this investigation may be shared")
    try:
        descriptor = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(bundle, handle, ensure_ascii=True, indent=2)
            handle.write("\n")
    except FileExistsError:
        raise StorageError(f"{args.output} exists already") from None
    except OSError as exc:
        raise StorageError(f"cannot write {args.output}: {exc}") from exc
    print(f"wrote {len(bundle['objects'])} objects to {args.output}")
    return 0


@contextmanager
def _open_intelligence(config: AppConfig) -> Iterator[IntelligenceStore]:
    store = IntelligenceStore(config.threat_intelligence.database)
    store.open()
    try:
        yield store
    finally:
        store.close()


def _intelligence(config: AppConfig | None, item: Investigation, *, ask: bool) -> Report | None:
    if config is None or not config.threat_intelligence.providers:
        if ask:
            raise ConfigurationError("the configuration lists no threat intelligence providers")
        return None
    policy = sharing_policy(config, own_addresses(item))
    with _open_intelligence(config) as store:
        return enrich(indicators_of(item), config.threat_intelligence, policy, store, ask=ask)


# Output. Everything here may come from an attacker, so control characters are escaped.


def _print_json(data: dict[str, Any]) -> None:
    print(json.dumps(data, ensure_ascii=True, separators=(",", ":")))


def _moment(value: Any) -> str:
    return format_timestamp(value)[:19] + "Z"


def _some(values: tuple[str, ...], limit: int) -> str:
    text = ", ".join(values[:limit])
    return f"{text} +{len(values) - limit}" if len(values) > limit else text


def _line(name: str, value: str) -> None:
    print(f"{name + ':':<13}{escape_control(value)}")


def _activity(session: Activity) -> str:
    parts = []
    if session.attempts is not None:
        count = session.attempts.count
        accepted = ", accepted" if session.accepted else ""
        parts.append(f"{count} login attempt{'s' if count > 1 else ''}{accepted}")
    parts += [w.TITLES[name][0].lower() + w.TITLES[name][1:] for name in session.behaviours]
    return "; ".join(parts) or "connection"


def _section(title: str, lines: Iterable[str]) -> None:
    items = list(lines)
    if not items:
        return
    print(f"\n{title}:")
    for item in items[:MAX_LISTED]:
        print(f"  {escape_control(item).rstrip()}")
    if len(items) > MAX_LISTED:
        print(f"  and {len(items) - MAX_LISTED} more")


def _print_investigation(item: Investigation) -> None:
    score = item.score
    _line("id", item.id)
    _line("score", f"{score.value} of 100 ({score.priority}), confidence {score.confidence}")
    _line("sources", _some(item.sources, 5))
    _line("honeypots", _some(item.instances, 10))
    _line("first seen", _moment(item.first_seen))
    _line("last seen", _moment(item.last_seen))
    count = len(item.sessions)
    joined = f", linked with {item.confidence} confidence" if item.confidence is not None else ""
    _line("sessions", f"{count}{joined}")
    _line("events", str(item.event_count))

    _section(
        "why this score",
        (
            f"{factor.points:>3}  {factor.explanation} ({factor.confidence} confidence)"
            for factor in score.factors
        ),
    )
    _section(
        "ATT&CK techniques",
        (
            f"{technique.id:<10} {technique.tactic}: {technique.name} "
            f"({'observed' if evidence.observed else 'suspected'}, "
            f"{evidence.confidence} confidence)"
            for technique, evidence in item.technique_list()
        ),
    )
    _section(
        "timeline",
        (
            f"{_moment(session.started)}  {session.session_id[:8]}  {session.source_ip or '-'}  "
            f"{session.instance}: {_activity(session)}"
            for session in item.sessions
        ),
    )
    _section(
        "why these sessions belong together",
        (
            f"{link.first[:8]} and {link.second[:8]} ({link.confidence}): {'; '.join(link.reasons)}"
            for link in item.links
        ),
    )
    _section("too common to link sessions", item.common)
    _section("files", (f"{sha256}  {verdict}" for sha256, verdict in item.files.items()))
    _section("indicators", (f"{kind:<7} {value}" for kind, value in item.indicators))


def _print_report(report: Report) -> None:
    _section(
        "listed in feeds",
        (
            f"{match.indicator.value}  {match.feed}: {match.title}"
            f"{f' ({match.reference})' if match.reference else ''}"
            for match in report.matches
        ),
    )
    _section(
        "what services say",
        (
            f"{answer.value}  {answer.provider}: {answer.opinion}, {answer.summary} "
            f"(asked {_moment(answer.fetched_at)})"
            for answer in report.answers
        ),
    )
    _section("not looked up", report.notes)
