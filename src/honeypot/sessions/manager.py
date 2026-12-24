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
from honeypot.sessions.canary import CanaryRegistry
from honeypot.telemetry.events import (
    CanaryTriggeredData,
    Endpoint,
    Event,
    EventType,
    Transport,
)

logger = logging.getLogger(__name__)

Publisher = Callable[[Event], object]
Collect = Callable[[Event, bytes, str | None], object]
"""Takes the content of a file, the event that describes it, and the name of the file."""

MAX_CANARIES_PER_SESSION = 64
"""Different canary tokens reported for one session."""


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
        self._canaries: set[str] = set()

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
        content: bytes | bytearray | None = None,
    ) -> Event:
        """Create, validate and publish an event belonging to this session.

        ``content`` is what a client sent as a file. It is not part of the event, but
        kept as a sample if the platform collects files.
        """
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
        self._publish(event)
        self._report_canaries(event)
        if content:
            filename = event.data.get("filename")
            self.collect(event, content, filename if isinstance(filename, str) else None)
        return event

    def collect(self, event: Event, content: bytes | bytearray, filename: str | None) -> None:
        """Offer content that ``event`` describes, such as one attachment of a message."""
        if content and self._manager.collect is not None:
            self._manager.collect(event, bytes(content), filename)

    def _publish(self, event: Event) -> None:
        self.event_count += 1
        self.touch()
        self._manager.publish(event)

    def _report_canaries(self, event: Event) -> None:
        """Emit ``canary.triggered`` for the canary tokens that an event shows in use."""
        for field, canary in self._manager.canaries.find(event.data):
            if canary.value in self._canaries or len(self._canaries) >= MAX_CANARIES_PER_SESSION:
                continue
            self._canaries.add(canary.value)
            self._publish(
                event.model_copy(
                    update={
                        "event_id": uuid.uuid4(),
                        "type": EventType.CANARY_TRIGGERED,
                        "data": CanaryTriggeredData(
                            canary=canary.name,
                            kind=canary.kind,
                            field=field,
                            issued_by=canary.issued_by,
                            issued_to=canary.issued_to,
                            related_event_id=event.event_id,
                        ).model_dump(mode="json"),
                        "tags": (),
                    }
                )
            )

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
    def __init__(
        self,
        sensor_id: str,
        publish: Publisher,
        canaries: CanaryRegistry | None = None,
        collect: Collect | None = None,
    ) -> None:
        self.sensor_id = sensor_id
        self.collect = collect
        self.canaries = canaries if canaries is not None else CanaryRegistry()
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
