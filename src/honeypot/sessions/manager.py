"""Session tracking.

A session represents one interaction with a honeypot: a TCP connection, or a
sequence of datagrams from one source address and port. Every event emitted
through a :class:`Session` carries the session identifier and network context, so
plugins never construct envelope fields themselves.
"""

import logging
import time
import uuid
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from honeypot.common.timeutil import utc_now
from honeypot.telemetry.events import Endpoint, Event, EventType, Transport

logger = logging.getLogger(__name__)

Publisher = Callable[[Event], object]


@dataclass(frozen=True)
class ServiceIdentity:
    """Describes the honeypot service that owns a session."""

    honeypot: str
    instance: str
    protocol: str
    transport: Transport
    interaction_level: int


class SessionClosedError(RuntimeError):
    """Raised when an event is emitted on a session that has already ended."""


class Session:
    def __init__(
        self,
        manager: "SessionManager",
        service: ServiceIdentity,
        source: Endpoint,
        destination: Endpoint,
    ) -> None:
        self.session_id = uuid.uuid4()
        self.service = service
        self.source = source
        self.destination = destination
        self.started_at: datetime = utc_now()
        self.event_count = 0
        self._manager = manager
        self._started = time.monotonic()
        self._last_activity = self._started
        self._closed = False

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def duration(self) -> float:
        return time.monotonic() - self._started

    @property
    def idle_seconds(self) -> float:
        return time.monotonic() - self._last_activity

    def touch(self) -> None:
        """Record activity that does not itself produce an event."""
        self._last_activity = time.monotonic()

    def emit(
        self,
        event_type: EventType,
        data: Mapping[str, Any] | None = None,
        *,
        tags: Iterable[str] = (),
    ) -> Event:
        """Create, validate and publish an event belonging to this session."""
        if self._closed:
            raise SessionClosedError(f"session {self.session_id} has ended")
        event = Event(
            type=event_type,
            sensor_id=self._manager.sensor_id,
            honeypot=self.service.honeypot,
            instance=self.service.instance,
            session_id=self.session_id,
            transport=self.service.transport,
            protocol=self.service.protocol,
            source=self.source,
            destination=self.destination,
            data=dict(data or {}),
            tags=tuple(tags),
        )
        self.event_count += 1
        self.touch()
        self._manager.publish(event)
        return event

    def close(self, reason: str) -> None:
        """End the session, emitting ``session.ended``. Further calls do nothing."""
        if self._closed:
            return
        self.emit(
            EventType.SESSION_ENDED,
            {
                "reason": reason,
                "duration_seconds": round(self.duration, 6),
                "event_count": self.event_count,
            },
        )
        self._closed = True
        self._manager.forget(self)


class SessionManager:
    def __init__(self, sensor_id: str, publish: Publisher) -> None:
        self.sensor_id = sensor_id
        self._publish = publish
        self._sessions: dict[uuid.UUID, Session] = {}
        self.opened = 0
        self.closed = 0

    @property
    def active_count(self) -> int:
        return len(self._sessions)

    def get(self, session_id: uuid.UUID) -> Session | None:
        return self._sessions.get(session_id)

    def open(self, service: ServiceIdentity, source: Endpoint, destination: Endpoint) -> Session:
        """Start a session and emit ``session.started``."""
        session = Session(self, service, source, destination)
        self._sessions[session.session_id] = session
        self.opened += 1
        session.emit(EventType.SESSION_STARTED, {"interaction_level": service.interaction_level})
        return session

    def close_all(self, reason: str) -> int:
        """Close every open session. Returns the number of sessions closed."""
        sessions = list(self._sessions.values())
        for session in sessions:
            session.close(reason)
        return len(sessions)

    def publish(self, event: Event) -> None:
        self._publish(event)

    def forget(self, session: Session) -> None:
        if self._sessions.pop(session.session_id, None) is not None:
            self.closed += 1
