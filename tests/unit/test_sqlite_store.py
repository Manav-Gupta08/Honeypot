import sqlite3
import uuid
from contextlib import closing
from datetime import timedelta
from pathlib import Path

import pytest

from honeypot.common.errors import StorageError
from honeypot.common.timeutil import utc_now
from honeypot.storage.sqlite import SCHEMA_VERSION, SqliteStore
from honeypot.telemetry.events import Endpoint, Event, EventType
from tests.helpers import make_event


def open_store(path: Path) -> SqliteStore:
    store = SqliteStore(path)
    store.open_for_writing()
    return store


def session_events(session_id: uuid.UUID) -> list[Event]:
    return [
        make_event(EventType.SESSION_STARTED, session_id=session_id),
        make_event(EventType.REQUEST_RECEIVED, session_id=session_id),
        make_event(
            EventType.SESSION_ENDED,
            session_id=session_id,
            data={"reason": "completed", "duration_seconds": 1.5, "event_count": 2},
        ),
    ]


def test_schema_is_created_with_restrictive_permissions(tmp_path: Path) -> None:
    path = tmp_path / "nested" / "events.db"
    store = open_store(path)
    store.close()
    assert path.stat().st_mode & 0o777 == 0o640
    with closing(sqlite3.connect(path)) as connection:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION


def test_events_and_sessions_round_trip(tmp_path: Path) -> None:
    store = open_store(tmp_path / "events.db")
    session_id = uuid.uuid4()
    events = session_events(session_id)
    store.write_events(events)
    store.close()

    reader = SqliteStore(tmp_path / "events.db")
    reader.open_for_reading()
    assert reader.list_events(session_id=str(session_id)) == events
    session = reader.get_session(str(session_id)[:8])
    assert session is not None
    assert session.end_reason == "completed"
    assert session.duration_seconds == 1.5
    assert session.event_count == 3
    assert session.interaction_level == 1
    assert session.source_ip == "203.0.113.10"
    reader.close()


def test_writes_are_idempotent(tmp_path: Path) -> None:
    store = open_store(tmp_path / "events.db")
    events = session_events(uuid.uuid4())
    store.write_events(events)
    store.write_events(events)
    assert len(store.list_events()) == 3
    assert len(store.list_sessions()) == 1
    store.close()


def test_session_end_without_start_creates_row(tmp_path: Path) -> None:
    store = open_store(tmp_path / "events.db")
    session_id = uuid.uuid4()
    store.write_events(session_events(session_id)[2:])
    (session,) = store.list_sessions()
    assert session.session_id == str(session_id)
    assert session.started_at < session.ended_at  # type: ignore[operator]
    store.close()


def test_filters_and_limits(tmp_path: Path) -> None:
    store = open_store(tmp_path / "events.db")
    first, second = uuid.uuid4(), uuid.uuid4()
    store.write_events(session_events(first))
    store.write_events(
        [
            make_event(
                EventType.SESSION_STARTED,
                session_id=second,
                source=Endpoint(ip="198.51.100.9", port=1),
                instance="other",
            )
        ]
    )
    assert [s.session_id for s in store.list_sessions(source_ip="198.51.100.9")] == [str(second)]
    assert [s.session_id for s in store.list_sessions(honeypot="other")] == [str(second)]
    assert len(store.list_sessions(limit=1)) == 1
    assert len(store.list_events(event_type=EventType.SESSION_STARTED)) == 2
    latest = store.list_events(limit=2)
    assert len(latest) == 2
    assert latest[-1].type is EventType.SESSION_STARTED
    store.close()


def test_session_prefix_must_be_unambiguous(tmp_path: Path) -> None:
    store = open_store(tmp_path / "events.db")
    store.write_events(session_events(uuid.uuid4()) + session_events(uuid.uuid4()))
    with pytest.raises(StorageError, match="ambiguous"):
        store.get_session("")
    assert store.get_session("%") is None
    store.close()


def test_reading_missing_database(tmp_path: Path) -> None:
    with pytest.raises(StorageError, match="not found"):
        SqliteStore(tmp_path / "absent.db").open_for_reading()


def test_reading_a_file_that_is_not_a_database(tmp_path: Path) -> None:
    path = tmp_path / "events.db"
    path.write_bytes(b"this is not an sqlite database" * 100)
    with pytest.raises(StorageError, match="cannot read database"):
        SqliteStore(path).open_for_reading()


def test_newer_schema_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "events.db"
    with closing(sqlite3.connect(path)) as connection:
        connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION + 1}")
    with pytest.raises(StorageError, match="newer"):
        SqliteStore(path).open_for_writing()
    with pytest.raises(StorageError, match="schema version"):
        SqliteStore(path).open_for_reading()


def test_store_must_be_open(tmp_path: Path) -> None:
    store = SqliteStore(tmp_path / "events.db")
    with pytest.raises(StorageError, match="not open"):
        store.list_events()
    store.open_for_writing()
    with pytest.raises(StorageError, match="already open"):
        store.open_for_writing()
    store.close()


def test_events_can_be_read_from_a_time_on(tmp_path: Path) -> None:
    """Sessions that were open at that time are read from their start."""
    now = utc_now()
    ended, crossing, unfinished, old, recent = (uuid.uuid4() for _ in range(5))

    def at(session: uuid.UUID, kind: EventType, minutes: float, **data: object) -> Event:
        moment = now - timedelta(minutes=minutes)
        return make_event(kind, session_id=session, timestamp=moment, data=data)

    def started(session: uuid.UUID, minutes: float) -> Event:
        return at(session, EventType.SESSION_STARTED, minutes, interaction_level=1)

    def closed(session: uuid.UUID, minutes: float, lasted: float) -> Event:
        return at(
            session,
            EventType.SESSION_ENDED,
            minutes,
            reason="completed",
            duration_seconds=lasted * 60,
            event_count=1,
        )

    store = open_store(tmp_path / "events.db")
    try:
        store.write_events(
            [
                started(ended, 90),
                closed(ended, 80, 10),
                started(crossing, 70),
                closed(crossing, 30, 40),
                started(unfinished, 65),
                started(old, 3 * 24 * 60),
                started(recent, 10),
            ]
        )
        found = [
            (event.session_id, event.type) for event in store.iter_events(now - timedelta(hours=1))
        ]
        everything = list(store.iter_events())
    finally:
        store.close()
    assert found == [
        (crossing, EventType.SESSION_STARTED),
        (unfinished, EventType.SESSION_STARTED),
        (crossing, EventType.SESSION_ENDED),
        (recent, EventType.SESSION_STARTED),
    ]
    assert everything[0].session_id == old
    assert len(everything) == 7
