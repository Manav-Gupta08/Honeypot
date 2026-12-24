"""Keeps answers, downloaded indicators and the number of requests made.

A SQLite database of its own. The number of requests is kept across runs, because the
limits of the services count for a day or a week and a command runs for seconds.
"""

import sqlite3
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

from pydantic import ValidationError

from honeypot.common.errors import StorageError
from honeypot.common.timeutil import format_timestamp
from honeypot.config.intelligence import RateLimitConfig
from honeypot.threat_intelligence.model import Answer, FeedIndicator, Indicator

MIGRATIONS: tuple[tuple[str, ...], ...] = (
    (
        """
        CREATE TABLE answers (
            provider TEXT NOT NULL,
            type TEXT NOT NULL,
            value TEXT NOT NULL,
            fetched_at TEXT NOT NULL,
            answer TEXT NOT NULL,
            PRIMARY KEY (type, value, provider)
        ) WITHOUT ROWID
        """,
        "CREATE TABLE requests (provider TEXT NOT NULL, sent_at TEXT NOT NULL)",
        "CREATE INDEX requests_idx ON requests (provider, sent_at)",
        "CREATE TABLE pauses (provider TEXT PRIMARY KEY, until TEXT NOT NULL)",
        """
        CREATE TABLE feed_indicators (
            feed TEXT NOT NULL,
            type TEXT NOT NULL,
            value TEXT NOT NULL,
            title TEXT NOT NULL,
            reference TEXT,
            added_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            PRIMARY KEY (type, value, feed)
        ) WITHOUT ROWID
        """,
        "CREATE INDEX feed_indicators_idx ON feed_indicators (feed, added_at)",
        "CREATE TABLE feeds (feed TEXT PRIMARY KEY, cursor TEXT, updated_at TEXT NOT NULL)",
    ),
)

SCHEMA_VERSION = len(MIGRATIONS)

_PERIODS = (
    ("per_minute", timedelta(minutes=1), "minute"),
    ("per_day", timedelta(days=1), "day"),
    ("per_week", timedelta(days=7), "week"),
)


@dataclass(frozen=True)
class Match:
    """An indicator that a downloaded feed lists."""

    feed: str
    indicator: Indicator
    title: str
    reference: str | None


@dataclass(frozen=True)
class FeedState:
    cursor: str | None
    updated_at: str
    indicators: int


@dataclass(frozen=True)
class Refusal:
    """Why no request may be sent now."""

    reason: str
    wait: timedelta


class IntelligenceStore:
    def __init__(self, path: Path) -> None:
        self.path = path
        self._connection: sqlite3.Connection | None = None

    def open(self) -> None:
        if self._connection is not None:
            raise StorageError("intelligence database is already open")
        try:
            self.path.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
            if not self.path.exists():
                self.path.touch(mode=0o640)
            connection = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        except (OSError, sqlite3.Error) as exc:
            raise StorageError(f"cannot open database {self.path}: {exc}") from exc
        try:
            connection.execute("PRAGMA journal_mode=WAL")
            self._migrate(connection)
        except sqlite3.Error as exc:
            connection.close()
            raise StorageError(f"cannot open database {self.path}: {exc}") from exc
        except BaseException:
            connection.close()
            raise
        self._connection = connection

    def close(self) -> None:
        if self._connection is not None:
            self._connection.close()
            self._connection = None

    def _migrate(self, connection: sqlite3.Connection) -> None:
        connection.execute("BEGIN IMMEDIATE")
        try:
            version = connection.execute("PRAGMA user_version").fetchone()[0]
            if version > SCHEMA_VERSION:
                raise StorageError(
                    f"database {self.path} has schema version {version}, which is newer than "
                    f"the supported version {SCHEMA_VERSION}"
                )
            for statements in MIGRATIONS[version:]:
                for statement in statements:
                    connection.execute(statement)
            connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            connection.execute("COMMIT")
        except BaseException:
            connection.execute("ROLLBACK")
            raise

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        if self._connection is None:
            raise StorageError("intelligence database is not open")
        connection = self._connection
        try:
            connection.execute("BEGIN IMMEDIATE")
            try:
                yield connection
            except BaseException:
                connection.execute("ROLLBACK")
                raise
            connection.execute("COMMIT")
        except sqlite3.Error as exc:
            raise StorageError(f"cannot use database {self.path}: {exc}") from exc

    # Answers

    def answer(self, provider: str, indicator: Indicator, newer_than: datetime) -> Answer | None:
        with self._transaction() as connection:
            row = connection.execute(
                "SELECT answer FROM answers WHERE provider = ? AND type = ? AND value = ? "
                "AND fetched_at > ?",
                (provider, indicator.type, indicator.value, format_timestamp(newer_than)),
            ).fetchone()
        if row is None:
            return None
        try:
            return Answer.model_validate_json(row[0])
        except ValidationError:
            return None  # Written by another version. The service is asked again.

    def save_answer(self, answer: Answer) -> None:
        with self._transaction() as connection:
            connection.execute(
                "INSERT OR REPLACE INTO answers VALUES (?, ?, ?, ?, ?)",
                (
                    answer.provider,
                    answer.type,
                    answer.value,
                    format_timestamp(answer.fetched_at),
                    answer.model_dump_json(),
                ),
            )

    # Limits

    def reserve(self, provider: str, limits: RateLimitConfig, now: datetime) -> Refusal | None:
        """Count a request that is about to be sent, or say why it may not be."""
        with self._transaction() as connection:
            row = connection.execute(
                "SELECT until FROM pauses WHERE provider = ?", (provider,)
            ).fetchone()
            if row is not None:
                until = datetime.fromisoformat(row[0])
                if until > now:
                    return Refusal("the service asked for a pause", until - now)
            connection.execute(
                "DELETE FROM requests WHERE provider = ? AND sent_at <= ?",
                (provider, format_timestamp(now - timedelta(days=7))),
            )
            for name, period, label in _PERIODS:
                limit = getattr(limits, name)
                if limit is None:
                    continue
                # The request that has to leave the period before another one may be sent.
                row = connection.execute(
                    "SELECT sent_at FROM requests WHERE provider = ? AND sent_at > ? "
                    "ORDER BY sent_at DESC LIMIT 1 OFFSET ?",
                    (provider, format_timestamp(now - period), limit - 1),
                ).fetchone()
                if row is not None:
                    wait = datetime.fromisoformat(row[0]) + period - now
                    return Refusal(f"the limit of {limit} requests per {label} is reached", wait)
            connection.execute(
                "INSERT INTO requests VALUES (?, ?)", (provider, format_timestamp(now))
            )
        return None

    def pause(self, provider: str, until: datetime) -> None:
        with self._transaction() as connection:
            connection.execute(
                "INSERT OR REPLACE INTO pauses VALUES (?, ?)", (provider, format_timestamp(until))
            )

    def requests_since(self, provider: str, since: datetime) -> int:
        with self._transaction() as connection:
            row = connection.execute(
                "SELECT COUNT(*) FROM requests WHERE provider = ? AND sent_at > ?",
                (provider, format_timestamp(since)),
            ).fetchone()
        return int(row[0])

    # Feeds

    def save_indicators(
        self, feed: str, items: Iterable[FeedIndicator], now: datetime, max_age: timedelta
    ) -> int:
        """Add indicators, or remove those that the feed took back. Returns how many."""
        count = 0
        with self._transaction() as connection:
            for item in items:
                key = (item.indicator.type, item.indicator.value, feed)
                if item.revoked:
                    connection.execute(
                        "DELETE FROM feed_indicators WHERE type = ? AND value = ? AND feed = ?",
                        key,
                    )
                    continue
                expires = now + max_age
                if item.expires is not None:
                    expires = min(expires, item.expires)
                if expires <= now:
                    continue
                connection.execute(
                    "INSERT OR REPLACE INTO feed_indicators "
                    "(type, value, feed, title, reference, added_at, expires_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (
                        *key,
                        item.title[:300],
                        item.reference,
                        format_timestamp(now),
                        format_timestamp(expires),
                    ),
                )
                count += 1
        return count

    def finish_feed(self, feed: str, cursor: str | None, now: datetime, keep: int) -> int:
        """Remember how far a feed was read and drop old indicators. Returns what is left."""
        with self._transaction() as connection:
            connection.execute(
                "INSERT OR REPLACE INTO feeds VALUES (?, ?, ?)",
                (feed, cursor, format_timestamp(now)),
            )
            connection.execute(
                "DELETE FROM feed_indicators WHERE feed = ? AND expires_at <= ?",
                (feed, format_timestamp(now)),
            )
            total = int(
                connection.execute(
                    "SELECT COUNT(*) FROM feed_indicators WHERE feed = ?", (feed,)
                ).fetchone()[0]
            )
            if total > keep:
                connection.execute(
                    "DELETE FROM feed_indicators WHERE feed = ? AND (type, value) IN "
                    "(SELECT type, value FROM feed_indicators WHERE feed = ? "
                    "ORDER BY added_at, type, value LIMIT ?)",
                    (feed, feed, total - keep),
                )
                total = keep
        return total

    def feed_state(self, feed: str) -> FeedState | None:
        with self._transaction() as connection:
            row = connection.execute(
                "SELECT cursor, updated_at, (SELECT COUNT(*) FROM feed_indicators i "
                "WHERE i.feed = f.feed) FROM feeds f WHERE feed = ?",
                (feed,),
            ).fetchone()
        return FeedState(*row) if row is not None else None

    def matches(self, feeds: Iterable[str], indicator: Indicator, now: datetime) -> list[Match]:
        """The feeds among ``feeds`` that list an indicator."""
        wanted = set(feeds)
        with self._transaction() as connection:
            rows = connection.execute(
                "SELECT feed, title, reference FROM feed_indicators "
                "WHERE type = ? AND value = ? AND expires_at > ? ORDER BY feed",
                (indicator.type, indicator.value, format_timestamp(now)),
            ).fetchall()
        return [
            Match(feed, indicator, title, reference)
            for feed, title, reference in rows
            if feed in wanted
        ]
