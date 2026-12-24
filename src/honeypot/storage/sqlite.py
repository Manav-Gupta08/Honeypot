"""SQLite storage for events and session summaries.

The schema is versioned with ``PRAGMA user_version`` and upgraded by applying the
migrations in :data:`MIGRATIONS` in order. A ``SqliteStore`` instance is not
thread-safe; callers must use it from one thread at a time.
"""

import json
import sqlite3
import uuid
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from honeypot.common.errors import StorageError
from honeypot.common.timeutil import format_timestamp
from honeypot.telemetry.events import Event, EventType

MIGRATIONS: tuple[tuple[str, ...], ...] = (
    (
        """
        CREATE TABLE events (
            event_id TEXT PRIMARY KEY,
            schema_version TEXT NOT NULL,
            type TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            sensor_id TEXT NOT NULL,
            honeypot TEXT NOT NULL,
            instance TEXT NOT NULL,
            session_id TEXT,
            transport TEXT,
            protocol TEXT,
            source_ip TEXT,
            source_port INTEGER,
            destination_ip TEXT,
            destination_port INTEGER,
            data TEXT NOT NULL,
            tags TEXT NOT NULL
        )
        """,
        "CREATE INDEX events_session_idx ON events (session_id, timestamp)",
        "CREATE INDEX events_type_idx ON events (type, timestamp)",
        "CREATE INDEX events_source_idx ON events (source_ip, timestamp)",
        "CREATE INDEX events_timestamp_idx ON events (timestamp)",
        """
        CREATE TABLE sessions (
            session_id TEXT PRIMARY KEY,
            sensor_id TEXT NOT NULL,
            honeypot TEXT NOT NULL,
            instance TEXT NOT NULL,
            transport TEXT,
            protocol TEXT,
            source_ip TEXT,
            source_port INTEGER,
            destination_ip TEXT,
            destination_port INTEGER,
            interaction_level INTEGER,
            started_at TEXT NOT NULL,
            ended_at TEXT,
            end_reason TEXT,
            duration_seconds REAL
        )
        """,
        "CREATE INDEX sessions_started_idx ON sessions (started_at)",
        "CREATE INDEX sessions_source_idx ON sessions (source_ip, started_at)",
    ),
)

SCHEMA_VERSION = len(MIGRATIONS)
MAX_SESSION_AGE = timedelta(days=1)
"""The highest value of ``session_timeout_seconds``."""

_EVENT_COLUMNS = (
    "event_id, schema_version, type, timestamp, sensor_id, honeypot, instance, session_id, "
    "transport, protocol, source_ip, source_port, destination_ip, destination_port, data, tags"
)

_SESSION_COLUMNS = (
    "s.session_id, s.sensor_id, s.honeypot, s.instance, s.transport, s.protocol, "
    "s.source_ip, s.source_port, s.destination_ip, s.destination_port, "
    "s.interaction_level, s.started_at, s.ended_at, s.end_reason, s.duration_seconds, "
    "(SELECT COUNT(*) FROM events e WHERE e.session_id = s.session_id) AS event_count"
)


@dataclass(frozen=True)
class SessionRecord:
    session_id: str
    sensor_id: str
    honeypot: str
    instance: str
    transport: str | None
    protocol: str | None
    source_ip: str | None
    source_port: int | None
    destination_ip: str | None
    destination_port: int | None
    interaction_level: int | None
    started_at: str
    ended_at: str | None
    end_reason: str | None
    duration_seconds: float | None
    event_count: int


class SqliteStore:
    def __init__(self, path: Path) -> None:
        self.path = path
        self._connection: sqlite3.Connection | None = None

    def open_for_writing(self) -> None:
        """Create the database if needed and apply pending migrations."""
        self._require_closed()
        try:
            self.path.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
            if not self.path.exists():
                self.path.touch(mode=0o640)
            connection = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        except (OSError, sqlite3.Error) as exc:
            raise StorageError(f"cannot open database {self.path}: {exc}") from exc
        try:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("PRAGMA synchronous=NORMAL")
            self._migrate(connection)
        except BaseException:
            connection.close()
            raise
        self._connection = connection

    def open_for_reading(self) -> None:
        """Open an existing database without modifying it."""
        self._require_closed()
        if not self.path.is_file():
            raise StorageError(f"database not found: {self.path}")
        uri = f"{self.path.resolve().as_uri()}?mode=ro"
        try:
            connection = sqlite3.connect(uri, uri=True, timeout=30)
        except sqlite3.Error as exc:
            raise StorageError(f"cannot open database {self.path}: {exc}") from exc
        try:
            version = connection.execute("PRAGMA user_version").fetchone()[0]
        except sqlite3.Error as exc:
            connection.close()
            raise StorageError(f"cannot read database {self.path}: {exc}") from exc
        if version != SCHEMA_VERSION:
            connection.close()
            raise StorageError(
                f"database {self.path} has schema version {version}; "
                f"this version of Honeypot reads schema version {SCHEMA_VERSION}"
            )
        self._connection = connection

    def close(self) -> None:
        if self._connection is not None:
            self._connection.close()
            self._connection = None

    def write_events(self, events: Sequence[Event]) -> None:
        """Insert events idempotently and update session summaries in one transaction."""
        connection = self._require_open()
        try:
            connection.execute("BEGIN IMMEDIATE")
            for event in events:
                cursor = connection.execute(
                    "INSERT OR IGNORE INTO events VALUES "
                    "(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    _event_row(event),
                )
                if cursor.rowcount == 1:
                    self._update_session(connection, event)
            connection.execute("COMMIT")
        except sqlite3.Error as exc:
            if connection.in_transaction:
                connection.execute("ROLLBACK")
            raise StorageError(f"failed to write events to {self.path}: {exc}") from exc

    def list_sessions(
        self,
        *,
        limit: int = 50,
        honeypot: str | None = None,
        source_ip: str | None = None,
    ) -> list[SessionRecord]:
        connection = self._require_open()
        clauses: list[str] = []
        params: list[Any] = []
        if honeypot is not None:
            clauses.append("(s.honeypot = ? OR s.instance = ?)")
            params.extend([honeypot, honeypot])
        if source_ip is not None:
            clauses.append("s.source_ip = ?")
            params.append(source_ip)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        rows = connection.execute(
            f"SELECT {_SESSION_COLUMNS} FROM sessions s {where} "  # noqa: S608 - fixed fragments
            "ORDER BY s.started_at DESC LIMIT ?",
            params,
        ).fetchall()
        return [SessionRecord(*row) for row in rows]

    def get_session(self, session_id: str) -> SessionRecord | None:
        connection = self._require_open()
        matches = connection.execute(
            f"SELECT {_SESSION_COLUMNS} FROM sessions s "  # noqa: S608 - fixed fragments
            "WHERE s.session_id LIKE ? ESCAPE '\\' LIMIT 2",
            (_escape_like(session_id) + "%",),
        ).fetchall()
        if len(matches) > 1:
            raise StorageError(f"session id prefix {session_id!r} is ambiguous")
        return SessionRecord(*matches[0]) if matches else None

    def list_events(
        self,
        *,
        session_id: str | None = None,
        event_type: EventType | None = None,
        source_ip: str | None = None,
        limit: int = 100,
    ) -> list[Event]:
        connection = self._require_open()
        clauses: list[str] = []
        params: list[Any] = []
        if session_id is not None:
            clauses.append("session_id = ?")
            params.append(session_id)
        if event_type is not None:
            clauses.append("type = ?")
            params.append(event_type.value)
        if source_ip is not None:
            clauses.append("source_ip = ?")
            params.append(source_ip)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        # The newest events are selected and then returned in chronological order.
        rows = connection.execute(
            f"SELECT {_EVENT_COLUMNS} FROM "  # noqa: S608 - fixed fragments
            f"(SELECT rowid AS seq, * FROM events {where} "
            "ORDER BY timestamp DESC, seq DESC LIMIT ?) "
            "ORDER BY timestamp ASC, seq ASC",
            params,
        ).fetchall()
        return [_row_to_event(row) for row in rows]

    def iter_events(self, since: datetime | None = None) -> Iterator[Event]:
        """Events in chronological order, without holding them all in memory.

        With ``since``, the events from then on, after the earlier events of the sessions
        that were open at that time.
        """
        connection = self._require_open()
        if since is None:
            yield from self._stream("SELECT {} FROM events ORDER BY timestamp, rowid", ())
            return
        start = format_timestamp(since)
        # No session lasts longer than a day, so an older one without an end was cut off.
        oldest = format_timestamp(since - MAX_SESSION_AGE)
        open_then = [
            row[0]
            for row in connection.execute(
                "SELECT session_id FROM sessions WHERE started_at >= ? AND started_at < ? "
                "AND (ended_at IS NULL OR ended_at >= ?) ORDER BY started_at",
                (oldest, start, start),
            )
        ]
        for session_id in open_then:
            yield from self._stream(
                "SELECT {} FROM events WHERE session_id = ? AND timestamp < ? "
                "ORDER BY timestamp, rowid",
                (session_id, start),
            )
        yield from self._stream(
            "SELECT {} FROM events WHERE timestamp >= ? ORDER BY timestamp, rowid", (start,)
        )

    def _stream(self, query: str, params: Sequence[Any]) -> Iterator[Event]:
        connection = self._require_open()
        try:
            for row in connection.execute(query.format(_EVENT_COLUMNS), params):
                yield _row_to_event(row)
        except sqlite3.Error as exc:
            raise StorageError(f"cannot read database {self.path}: {exc}") from exc

    def _migrate(self, connection: sqlite3.Connection) -> None:
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        if version > SCHEMA_VERSION:
            raise StorageError(
                f"database {self.path} has schema version {version}, which is newer than "
                f"the supported version {SCHEMA_VERSION}"
            )
        for index in range(version, SCHEMA_VERSION):
            connection.execute("BEGIN IMMEDIATE")
            try:
                for statement in MIGRATIONS[index]:
                    connection.execute(statement)
                connection.execute(f"PRAGMA user_version = {index + 1}")
                connection.execute("COMMIT")
            except BaseException:
                connection.execute("ROLLBACK")
                raise

    @staticmethod
    def _update_session(connection: sqlite3.Connection, event: Event) -> None:
        if event.session_id is None:
            return
        if event.type is EventType.SESSION_STARTED:
            connection.execute(
                "INSERT INTO sessions (session_id, sensor_id, honeypot, instance, transport, "
                "protocol, source_ip, source_port, destination_ip, destination_port, "
                "interaction_level, started_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT (session_id) DO UPDATE SET "
                "started_at = excluded.started_at, "
                "interaction_level = excluded.interaction_level",
                (
                    *_session_identity(event),
                    event.data["interaction_level"],
                    format_timestamp(event.timestamp),
                ),
            )
        elif event.type is EventType.SESSION_ENDED:
            duration = float(event.data["duration_seconds"])
            started = event.timestamp.timestamp() - duration
            started_at = format_timestamp(datetime.fromtimestamp(started, event.timestamp.tzinfo))
            connection.execute(
                "INSERT INTO sessions (session_id, sensor_id, honeypot, instance, transport, "
                "protocol, source_ip, source_port, destination_ip, destination_port, "
                "started_at, ended_at, end_reason, duration_seconds) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT (session_id) DO UPDATE SET "
                "ended_at = excluded.ended_at, "
                "end_reason = excluded.end_reason, "
                "duration_seconds = excluded.duration_seconds",
                (
                    *_session_identity(event),
                    started_at,
                    format_timestamp(event.timestamp),
                    event.data["reason"],
                    duration,
                ),
            )

    def _require_open(self) -> sqlite3.Connection:
        if self._connection is None:
            raise StorageError("database is not open")
        return self._connection

    def _require_closed(self) -> None:
        if self._connection is not None:
            raise StorageError("database is already open")


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _session_identity(event: Event) -> tuple[Any, ...]:
    return (
        str(event.session_id),
        event.sensor_id,
        event.honeypot,
        event.instance,
        event.transport.value if event.transport else None,
        event.protocol,
        event.source.ip if event.source else None,
        event.source.port if event.source else None,
        event.destination.ip if event.destination else None,
        event.destination.port if event.destination else None,
    )


def _event_row(event: Event) -> tuple[Any, ...]:
    record = event.to_record()
    return (
        str(event.event_id),
        event.schema_version,
        event.type.value,
        format_timestamp(event.timestamp),
        event.sensor_id,
        event.honeypot,
        event.instance,
        str(event.session_id) if event.session_id else None,
        event.transport.value if event.transport else None,
        event.protocol,
        event.source.ip if event.source else None,
        event.source.port if event.source else None,
        event.destination.ip if event.destination else None,
        event.destination.port if event.destination else None,
        json.dumps(record["data"], ensure_ascii=True, separators=(",", ":")),
        json.dumps(record["tags"], ensure_ascii=True, separators=(",", ":")),
    )


def _row_to_event(row: Sequence[Any]) -> Event:
    (
        event_id,
        schema_version,
        event_type,
        timestamp,
        sensor_id,
        honeypot,
        instance,
        session_id,
        transport,
        protocol,
        source_ip,
        source_port,
        destination_ip,
        destination_port,
        data,
        tags,
    ) = row
    return Event.model_validate(
        {
            "schema_version": schema_version,
            "event_id": uuid.UUID(event_id),
            "type": event_type,
            "timestamp": timestamp,
            "sensor_id": sensor_id,
            "honeypot": honeypot,
            "instance": instance,
            "session_id": uuid.UUID(session_id) if session_id else None,
            "transport": transport,
            "protocol": protocol,
            "source": {"ip": source_ip, "port": source_port} if source_ip is not None else None,
            "destination": (
                {"ip": destination_ip, "port": destination_port}
                if destination_ip is not None
                else None
            ),
            "data": json.loads(data),
            "tags": json.loads(tags),
        }
    )
