"""The index of collected samples: what they are and where they came from.

A SQLite database next to the quarantined files. It is separate from the database for
events, so that the quarantine can be moved, handed over or deleted as a whole. An instance
is not safe to use from several threads at a time.
"""

import sqlite3
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from honeypot.common.errors import StorageError
from honeypot.common.timeutil import format_timestamp
from honeypot.malware_analysis.report import AnalysisReport
from honeypot.telemetry.events import Event

FILENAME = "samples.db"
MAX_SIGHTINGS = 1_000
"""Deliveries of one sample that are kept in detail. Further ones are only counted."""

MIGRATIONS: tuple[tuple[str, ...], ...] = (
    (
        """
        CREATE TABLE samples (
            sha256 TEXT PRIMARY KEY,
            size INTEGER NOT NULL,
            stored INTEGER NOT NULL,
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            first_source TEXT,
            deliveries INTEGER NOT NULL,
            analysis TEXT NOT NULL,
            rules_id TEXT,
            file_type TEXT,
            verdict TEXT,
            score INTEGER,
            import_hash TEXT,
            report TEXT
        )
        """,
        "CREATE INDEX samples_seen_idx ON samples (last_seen)",
        "CREATE INDEX samples_source_idx ON samples (first_source)",
        "CREATE INDEX samples_import_idx ON samples (import_hash)",
        """
        CREATE TABLE sightings (
            event_id TEXT PRIMARY KEY,
            sha256 TEXT NOT NULL REFERENCES samples (sha256) ON DELETE CASCADE,
            seen_at TEXT NOT NULL,
            sensor_id TEXT NOT NULL,
            instance TEXT NOT NULL,
            protocol TEXT,
            session_id TEXT,
            source_ip TEXT,
            filename TEXT
        )
        """,
        "CREATE INDEX sightings_sample_idx ON sightings (sha256, seen_at)",
        "CREATE INDEX sightings_source_idx ON sightings (source_ip)",
        """
        CREATE TABLE members (
            parent TEXT NOT NULL REFERENCES samples (sha256) ON DELETE CASCADE,
            sha256 TEXT NOT NULL,
            path TEXT NOT NULL
        )
        """,
        "CREATE INDEX members_parent_idx ON members (parent)",
        "CREATE INDEX members_child_idx ON members (sha256)",
        """
        CREATE TABLE indicators (
            sha256 TEXT NOT NULL REFERENCES samples (sha256) ON DELETE CASCADE,
            type TEXT NOT NULL,
            value TEXT NOT NULL,
            PRIMARY KEY (type, value, sha256)
        ) WITHOUT ROWID
        """,
        "CREATE INDEX indicators_sample_idx ON indicators (sha256)",
    ),
)

SCHEMA_VERSION = len(MIGRATIONS)

_COLUMNS = (
    "s.sha256, s.size, s.stored, s.first_seen, s.last_seen, s.deliveries, s.analysis, "
    "s.rules_id, s.file_type, s.verdict, s.score, s.report"
)


@dataclass(frozen=True)
class SampleRecord:
    sha256: str
    size: int
    stored: bool
    first_seen: str
    last_seen: str
    deliveries: int
    analysis: str
    """``completed``, ``failed`` or ``skipped``."""
    rules_id: str | None
    file_type: str | None
    verdict: str | None
    score: int | None
    report: AnalysisReport | None


@dataclass(frozen=True)
class Sighting:
    seen_at: str
    sensor_id: str
    instance: str
    protocol: str | None
    session_id: str | None
    source_ip: str | None
    filename: str | None


@dataclass(frozen=True)
class Relation:
    """Another sample and what connects it to the first one."""

    sha256: str
    reason: str


class SampleIndex:
    def __init__(self, directory: Path) -> None:
        self.path = directory / FILENAME
        self._connection: sqlite3.Connection | None = None

    def open(self, *, create: bool) -> None:
        """Open the index for reading and writing, and bring its tables up to date."""
        if self._connection is not None:
            raise StorageError("sample index is already open")
        if not create and not self.path.is_file():
            raise StorageError(f"no samples have been collected in {self.path.parent}")
        try:
            if not self.path.exists():
                self.path.touch(mode=0o600)
            connection = sqlite3.connect(
                self.path, timeout=30, isolation_level=None, check_same_thread=False
            )
        except (OSError, sqlite3.Error) as exc:
            raise StorageError(f"cannot open sample index {self.path}: {exc}") from exc
        try:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("PRAGMA synchronous=NORMAL")
            connection.execute("PRAGMA foreign_keys=ON")
            self._migrate(connection)
        except sqlite3.Error as exc:
            connection.close()
            raise StorageError(f"cannot open sample index {self.path}: {exc}") from exc
        except BaseException:
            connection.close()
            raise
        self._connection = connection

    def close(self) -> None:
        if self._connection is not None:
            self._connection.close()
            self._connection = None

    # Writing

    def add_sighting(self, event: Event, sha256: str, size: int, filename: str | None) -> None:
        """Record that ``event`` delivered a sample, which may be known already."""
        seen_at = format_timestamp(event.timestamp)
        source = event.source.ip if event.source else None
        with self._transaction() as connection:
            connection.execute(
                "INSERT INTO samples (sha256, size, stored, first_seen, last_seen, "
                "first_source, deliveries, analysis) VALUES (?, ?, 0, ?, ?, ?, 1, 'skipped') "
                "ON CONFLICT (sha256) DO UPDATE SET deliveries = deliveries + 1, "
                "last_seen = MAX(last_seen, excluded.last_seen)",
                (sha256, size, seen_at, seen_at, source),
            )
            connection.execute(
                "INSERT OR IGNORE INTO sightings SELECT ?, ?, ?, ?, ?, ?, ?, ?, ? "
                "WHERE (SELECT COUNT(*) FROM sightings WHERE sha256 = ?) < ?",
                (
                    str(event.event_id),
                    sha256,
                    seen_at,
                    event.sensor_id,
                    event.instance,
                    event.protocol,
                    str(event.session_id) if event.session_id else None,
                    source,
                    _safe(filename) if filename is not None else None,
                    sha256,
                    MAX_SIGHTINGS,
                ),
            )

    def set_stored(self, sha256: str, stored: bool) -> None:
        with self._transaction() as connection:
            connection.execute(
                "UPDATE samples SET stored = ? WHERE sha256 = ?", (int(stored), sha256)
            )

    def set_analysis(
        self, sha256: str, state: str, rules_id: str | None, report: AnalysisReport | None
    ) -> None:
        """Replace the result of the analysis of a sample."""
        details = report.details if report is not None else {}
        import_hash = details.get("import_hash")
        with self._transaction() as connection:
            connection.execute(
                "UPDATE samples SET analysis = ?, rules_id = ?, file_type = ?, verdict = ?, "
                "score = ?, import_hash = ?, report = ? WHERE sha256 = ?",
                (
                    state,
                    rules_id,
                    report.file_type if report is not None else None,
                    report.verdict if report is not None else None,
                    report.score if report is not None else None,
                    import_hash if isinstance(import_hash, str) else None,
                    report.model_dump_json() if report is not None else None,
                    sha256,
                ),
            )
            connection.execute("DELETE FROM members WHERE parent = ?", (sha256,))
            connection.execute("DELETE FROM indicators WHERE sha256 = ?", (sha256,))
            if report is not None:
                connection.executemany(
                    "INSERT INTO members VALUES (?, ?, ?)",
                    [(sha256, _safe(item.sha256), _safe(item.path)) for item in report.members],
                )
                connection.executemany(
                    "INSERT OR IGNORE INTO indicators VALUES (?, ?, ?)",
                    [(sha256, _safe(item.type), _safe(item.value)) for item in report.indicators],
                )

    def delete(self, sha256: str) -> None:
        with self._transaction() as connection:
            connection.execute("DELETE FROM samples WHERE sha256 = ?", (sha256,))

    # Reading

    def get(self, sha256: str) -> SampleRecord | None:
        rows = self._query(
            f"SELECT {_COLUMNS} FROM samples s WHERE s.sha256 = ?",  # noqa: S608 - fixed
            (sha256,),
        )
        return _record(rows[0]) if rows else None

    def find(self, prefix: str) -> SampleRecord:
        """The one sample whose hash starts with ``prefix``."""
        prefix = prefix.lower()
        if not prefix or prefix.strip("0123456789abcdef"):
            raise StorageError("name a sample by its SHA-256 or the start of it")
        rows = self._query(
            f"SELECT {_COLUMNS} FROM samples s WHERE s.sha256 GLOB ? LIMIT 2",  # noqa: S608
            (prefix + "*",),
        )
        if not rows:
            raise StorageError(f"no sample with hash {prefix}")
        if len(rows) > 1:
            raise StorageError(f"more than one sample has a hash that starts with {prefix}")
        return _record(rows[0])

    def list_samples(
        self,
        *,
        limit: int,
        verdict: str | None = None,
        file_type: str | None = None,
        source_ip: str | None = None,
    ) -> list[SampleRecord]:
        """The samples seen last, newest first."""
        clauses: list[str] = []
        parameters: list[Any] = []
        if verdict is not None:
            clauses.append("s.verdict = ?")
            parameters.append(verdict)
        if file_type is not None:
            clauses.append("s.file_type = ?")
            parameters.append(file_type)
        if source_ip is not None:
            clauses.append("s.sha256 IN (SELECT sha256 FROM sightings WHERE source_ip = ?)")
            parameters.append(source_ip)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self._query(
            f"SELECT {_COLUMNS} FROM samples s {where} "  # noqa: S608 - fixed fragments
            "ORDER BY s.last_seen DESC, s.sha256 LIMIT ?",
            (*parameters, limit),
        )
        return [_record(row) for row in rows]

    def sightings(self, sha256: str, *, limit: int = 20) -> list[Sighting]:
        rows = self._query(
            "SELECT seen_at, sensor_id, instance, protocol, session_id, source_ip, filename "
            "FROM sightings WHERE sha256 = ? ORDER BY seen_at DESC LIMIT ?",
            (sha256, limit),
        )
        return [Sighting(*row) for row in rows]

    def related(self, sha256: str, *, limit: int = 20) -> list[Relation]:
        """Samples that contain this one, lie in it, or have something in common with it."""
        queries = (
            ("contains it", "SELECT DISTINCT parent, path FROM members WHERE sha256 = ?1"),
            (
                "lies in it",
                "SELECT DISTINCT m.sha256, m.path FROM members m "
                "JOIN samples s ON s.sha256 = m.sha256 WHERE m.parent = ?1",
            ),
            (
                "same imports",
                "SELECT o.sha256, o.import_hash FROM samples s JOIN samples o "
                "ON o.import_hash = s.import_hash WHERE s.sha256 = ?1",
            ),
            (
                "same indicators",
                "SELECT o.sha256, MIN(o.value) || CASE WHEN COUNT(*) > 1 "
                "THEN ' and ' || (COUNT(*) - 1) || ' more' ELSE '' END "
                "FROM indicators i JOIN indicators o ON o.type = i.type AND o.value = i.value "
                "WHERE i.sha256 = ?1 AND o.sha256 != ?1 GROUP BY o.sha256 "
                "ORDER BY COUNT(*) DESC",
            ),
            (
                "same source",
                "SELECT DISTINCT o.sha256, o.source_ip FROM sightings s JOIN sightings o "
                "ON o.source_ip = s.source_ip WHERE s.sha256 = ?1",
            ),
        )
        found: dict[str, Relation] = {}
        for reason, query in queries:
            for other, detail in self._query(f"{query} LIMIT ?2", (sha256, limit + 1)):
                if other != sha256 and len(found) < limit:
                    found.setdefault(other, Relation(other, f"{reason}: {detail}"))
        return list(found.values())

    def usage(self, source_ip: str | None = None) -> tuple[int, int]:
        """The number and total size of stored samples, all or those first sent by a source."""
        where = "AND first_source = ?" if source_ip is not None else ""
        parameters = (source_ip,) if source_ip is not None else ()
        rows = self._query(
            "SELECT COUNT(*), COALESCE(SUM(size), 0) "  # noqa: S608 - fixed fragments
            f"FROM samples WHERE stored = 1 {where}",
            parameters,
        )
        return int(rows[0][0]), int(rows[0][1])

    def stored_before(self, moment: datetime, *, limit: int = 1_000) -> list[str]:
        """Stored samples that nobody has sent since ``moment``."""
        rows = self._query(
            "SELECT sha256 FROM samples WHERE stored = 1 AND last_seen < ? LIMIT ?",
            (format_timestamp(moment), limit),
        )
        return [str(row[0]) for row in rows]

    def outdated(self, rules_id: str, *, everything: bool = False) -> list[str]:
        """Stored samples whose report was not made with the rules ``rules_id``."""
        condition = "" if everything else "AND (analysis != 'completed' OR rules_id IS NOT ?)"
        rows = self._query(
            f"SELECT sha256 FROM samples WHERE stored = 1 {condition} "  # noqa: S608
            "ORDER BY last_seen",
            () if everything else (rules_id,),
        )
        return [str(row[0]) for row in rows]

    # Connection

    def _query(self, query: str, parameters: Sequence[Any] = ()) -> list[tuple[Any, ...]]:
        try:
            return self._require_open().execute(query, parameters).fetchall()
        except sqlite3.Error as exc:
            raise StorageError(f"cannot read sample index {self.path}: {exc}") from exc

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        connection = self._require_open()
        try:
            connection.execute("BEGIN IMMEDIATE")
            yield connection
            connection.execute("COMMIT")
        except sqlite3.Error as exc:
            if connection.in_transaction:
                connection.execute("ROLLBACK")
            raise StorageError(f"cannot write sample index {self.path}: {exc}") from exc

    def _require_open(self) -> sqlite3.Connection:
        if self._connection is None:
            raise StorageError("sample index is not open")
        return self._connection

    def _migrate(self, connection: sqlite3.Connection) -> None:
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        if version > SCHEMA_VERSION:
            raise StorageError(
                f"sample index {self.path} has schema version {version}, which is newer than "
                f"the supported version {SCHEMA_VERSION}"
            )
        for number in range(version, SCHEMA_VERSION):
            connection.execute("BEGIN IMMEDIATE")
            try:
                for statement in MIGRATIONS[number]:
                    connection.execute(statement)
                connection.execute(f"PRAGMA user_version = {number + 1}")
                connection.execute("COMMIT")
            except BaseException:
                connection.execute("ROLLBACK")
                raise


def _safe(text: str) -> str:
    """Text without lone surrogates, which SQLite cannot store."""
    return text.encode("utf-8", "replace").decode()


def _record(row: tuple[Any, ...]) -> SampleRecord:
    return SampleRecord(
        sha256=row[0],
        size=row[1],
        stored=bool(row[2]),
        first_seen=row[3],
        last_seen=row[4],
        deliveries=row[5],
        analysis=row[6],
        rules_id=row[7],
        file_type=row[8],
        verdict=row[9],
        score=row[10],
        report=AnalysisReport.model_validate_json(row[11]) if row[11] is not None else None,
    )
