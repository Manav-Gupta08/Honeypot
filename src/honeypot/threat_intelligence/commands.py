"""The ``honeypot intelligence`` commands."""

import argparse
import json
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from honeypot.common.errors import ConfigurationError, StorageError
from honeypot.common.output import print_table
from honeypot.common.text import escape_control
from honeypot.common.timeutil import utc_now
from honeypot.config.loader import load_config
from honeypot.config.models import AppConfig
from honeypot.threat_intelligence.client import RateLimitedError, ServiceError
from honeypot.threat_intelligence.enrichment import (
    duration,
    enrich,
    feeds,
    lookup_services,
    sharing_policy,
)
from honeypot.threat_intelligence.feeds import Feed
from honeypot.threat_intelligence.model import recognize
from honeypot.threat_intelligence.store import IntelligenceStore

MAX_WAIT = timedelta(minutes=2)
"""A download waits this long for a limit per minute, and stops at any longer one."""


def add_parser(commands: Any) -> None:
    """Add ``intelligence`` and its subcommands to the parser of ``honeypot``."""
    intelligence = commands.add_parser(
        "intelligence", help="use the threat intelligence services of a configuration file"
    )
    actions = intelligence.add_subparsers(dest="intelligence_command", required=True)

    status = actions.add_parser("status", help="list the services and how much they were used")
    _add_config(status)
    status.set_defaults(handler=command_status)

    update = actions.add_parser("update", help="download new indicators from the feeds")
    _add_config(update)
    update.add_argument("feeds", nargs="*", metavar="FEED", help="only these feeds")
    update.set_defaults(handler=command_update)

    lookup = actions.add_parser("lookup", help="ask about an address, domain, URL or SHA-256 hash")
    _add_config(lookup)
    lookup.add_argument("indicator")
    lookup.add_argument(
        "--offline", action="store_true", help="only use feeds and answers that are here already"
    )
    lookup.add_argument("--json", action="store_true", help="print one JSON object")
    lookup.set_defaults(handler=command_lookup)


def _add_config(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("-c", "--config", type=Path, required=True, help="YAML configuration file")


@contextmanager
def _open(args: argparse.Namespace) -> Iterator[tuple[AppConfig, IntelligenceStore]]:
    config = load_config(args.config)
    if not config.threat_intelligence.providers:
        raise ConfigurationError(f"{args.config} lists no threat intelligence providers")
    store = IntelligenceStore(config.threat_intelligence.database)
    store.open()
    try:
        yield config, store
    finally:
        store.close()


def command_status(args: argparse.Namespace) -> int:
    now = utc_now()
    rows = []
    with _open(args) as (config, store):
        for provider in config.threat_intelligence.providers:
            name = provider.name or provider.type
            state = store.feed_state(name)
            shared = ", ".join(getattr(provider, "share", ())) or "nothing"
            rows.append(
                [
                    name,
                    provider.type,
                    "yes" if provider.enabled else "no",
                    shared,
                    str(store.requests_since(name, now - timedelta(days=1))),
                    str(state.indicators) if state is not None else "-",
                    state.updated_at[:19] + "Z" if state is not None else "-",
                ]
            )
    print_table(
        ["NAME", "TYPE", "ENABLED", "IS SENT", "REQUESTS IN 24H", "INDICATORS", "UPDATED"], rows
    )
    return 0


def command_update(args: argparse.Namespace) -> int:
    failed = False
    with _open(args) as (config, store):
        chosen = feeds(config.threat_intelligence)
        if args.feeds:
            unknown = sorted(set(args.feeds) - {feed.name for feed in chosen})
            if unknown:
                raise ConfigurationError(f"no enabled feed is named {', '.join(unknown)}")
            chosen = [feed for feed in chosen if feed.name in args.feeds]
        if not chosen:
            raise ConfigurationError(f"{args.config} has no enabled feed")
        for feed in chosen:
            try:
                print(f"{feed.name}: {_download(feed, store)}")
            except ServiceError as exc:
                failed = True
                print(f"{feed.name}: failed, {escape_control(str(exc))}")
    return 1 if failed else 0


def _download(feed: Feed, store: IntelligenceStore) -> str:
    """Fetch a feed page by page. A download that fails starts at the same point again."""
    config = feed.config
    max_age = timedelta(days=config.max_age_days)
    started = utc_now()
    state = store.feed_state(feed.name)
    cursor = state.cursor if state is not None else None
    added = skipped = 0
    pages = feed.pages(cursor, started)
    note = ""
    while True:
        _wait_for_turn(feed, store)
        try:
            page = next(pages, None)
        except RateLimitedError as exc:
            store.pause(feed.name, utc_now() + timedelta(seconds=exc.pause_seconds))
            raise
        if page is None:
            break
        added += store.save_indicators(feed.name, page.items, started, max_age)
        skipped += page.skipped
        cursor = page.cursor or cursor
        if page.last:
            break
        if added >= config.max_indicators:
            note = "; stopped at max_indicators, the rest is left out"
            break
    total = store.finish_feed(feed.name, cursor, started, config.max_indicators)
    return f"{added} indicators received, {skipped} entries not usable, {total} kept{note}"


def _wait_for_turn(feed: Feed, store: IntelligenceStore) -> None:
    while True:
        refusal = store.reserve(feed.name, feed.config.limits, utc_now())
        if refusal is None:
            return
        if refusal.wait > MAX_WAIT:
            wait = duration(refusal.wait.total_seconds())
            raise ServiceError(f"{refusal.reason}; try again in {wait}")
        time.sleep(max(refusal.wait.total_seconds(), 0.05))


def command_lookup(args: argparse.Namespace) -> int:
    indicator = recognize(args.indicator)
    if indicator is None:
        raise StorageError(f"{args.indicator!r} is no address, domain, URL or SHA-256 hash")
    with _open(args) as (config, store):
        intelligence = config.threat_intelligence
        report = enrich(
            [indicator], intelligence, sharing_policy(config), store, ask=not args.offline
        )
        asked = [item.name for item in lookup_services(intelligence) if item.accepts(indicator)]
    if args.json:
        record = {"type": indicator.type, "value": indicator.value, **report.to_record()}
        print(json.dumps(record, ensure_ascii=True, separators=(",", ":")))
        return 0
    print(f"{indicator.type}: {escape_control(indicator.value)}")
    for match in report.matches:
        print(escape_control(f"{match.feed}: listed as {match.title} {match.reference or ''}"))
    for answer in report.answers:
        print(
            escape_control(
                f"{answer.provider}: {answer.opinion}, {answer.summary} "
                f"(asked {_moment(answer.fetched_at)})"
            )
        )
        if answer.reference:
            print(f"  {escape_control(answer.reference)}")
    for note in report.notes:
        print(escape_control(note))
    if not (report.matches or report.answers or report.notes):
        reason = "" if asked else "; no service may be sent an indicator of this type"
        print(f"nothing known{reason}")
    return 0


def _moment(value: datetime) -> str:
    return value.isoformat()[:19] + "Z"
