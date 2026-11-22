import pytest

from honeypot.sessions.manager import ServiceIdentity, SessionManager
from honeypot.telemetry.events import Transport
from tests.helpers import EventRecorder


@pytest.fixture
def recorder() -> EventRecorder:
    return EventRecorder()


@pytest.fixture
def sessions(recorder: EventRecorder) -> SessionManager:
    return SessionManager("sensor-test", recorder)


@pytest.fixture
def tcp_service() -> ServiceIdentity:
    return ServiceIdentity(
        honeypot="test",
        instance="test-01",
        protocol="echo",
        transport=Transport.TCP,
        interaction_level=1,
    )


@pytest.fixture
def udp_service() -> ServiceIdentity:
    return ServiceIdentity(
        honeypot="test",
        instance="test-01",
        protocol="echo",
        transport=Transport.UDP,
        interaction_level=1,
    )
