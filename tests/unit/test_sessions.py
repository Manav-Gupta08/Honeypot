import pytest
from pydantic import ValidationError

from honeypot.sessions.manager import ServiceIdentity, SessionClosedError, SessionManager
from honeypot.telemetry.events import Endpoint, EventType
from tests.helpers import EventRecorder

SOURCE = Endpoint(ip="203.0.113.20", port=50000)
DESTINATION = Endpoint(ip="192.0.2.1", port=8080)


def test_open_emits_session_started(
    sessions: SessionManager, recorder: EventRecorder, tcp_service: ServiceIdentity
) -> None:
    session = sessions.open(tcp_service, SOURCE, DESTINATION)
    (event,) = recorder.events
    assert event.type is EventType.SESSION_STARTED
    assert event.session_id == session.session_id
    assert event.data == {"interaction_level": 1}
    assert event.sensor_id == "sensor-test"
    assert event.instance == "test-01"
    assert event.source == SOURCE
    assert sessions.active_count == 1
    assert sessions.get(session.session_id) is session


def test_emit_carries_session_context(
    sessions: SessionManager, recorder: EventRecorder, tcp_service: ServiceIdentity
) -> None:
    session = sessions.open(tcp_service, SOURCE, DESTINATION)
    event = session.emit(EventType.COMMAND_EXECUTED, {"command": "uname -a"}, tags=["tool:test"])
    assert event.session_id == session.session_id
    assert event.protocol == "echo"
    assert event.transport == tcp_service.transport
    assert event.tags == ("tool:test",)
    assert recorder.events[-1] is event
    assert session.event_count == 2


def test_close_emits_session_ended_once(
    sessions: SessionManager, recorder: EventRecorder, tcp_service: ServiceIdentity
) -> None:
    session = sessions.open(tcp_service, SOURCE, DESTINATION)
    session.close("completed")
    session.close("completed")
    ended = recorder.of_type(EventType.SESSION_ENDED)
    assert len(ended) == 1
    assert ended[0].data["reason"] == "completed"
    assert ended[0].data["event_count"] == 1
    assert ended[0].data["duration_seconds"] >= 0
    assert session.closed
    assert sessions.active_count == 0
    assert sessions.closed == 1


def test_emit_after_close_is_an_error(
    sessions: SessionManager, tcp_service: ServiceIdentity
) -> None:
    session = sessions.open(tcp_service, SOURCE, DESTINATION)
    session.close("completed")
    with pytest.raises(SessionClosedError):
        session.emit(EventType.COMMAND_EXECUTED, {"command": "id"})


def test_invalid_payload_is_rejected_before_publishing(
    sessions: SessionManager, recorder: EventRecorder, tcp_service: ServiceIdentity
) -> None:
    session = sessions.open(tcp_service, SOURCE, DESTINATION)
    with pytest.raises(ValidationError):
        session.emit(EventType.COMMAND_EXECUTED, {"wrong": "field"})
    assert recorder.types() == [EventType.SESSION_STARTED]


def test_close_all(
    sessions: SessionManager, recorder: EventRecorder, tcp_service: ServiceIdentity
) -> None:
    for _ in range(3):
        sessions.open(tcp_service, SOURCE, DESTINATION)
    assert sessions.close_all("shutdown") == 3
    assert sessions.active_count == 0
    reasons = {event.data["reason"] for event in recorder.of_type(EventType.SESSION_ENDED)}
    assert reasons == {"shutdown"}


def test_each_session_gets_a_unique_id(
    sessions: SessionManager, tcp_service: ServiceIdentity
) -> None:
    ids = {sessions.open(tcp_service, SOURCE, DESTINATION).session_id for _ in range(50)}
    assert len(ids) == 50
