"""Builds the events of made-up sessions for the tests of the analysis."""

import uuid
from collections.abc import Iterable
from datetime import timedelta
from typing import Any

from honeypot.common.timeutil import utc_now
from honeypot.telemetry.events import Endpoint, Event, EventType, Transport

START = utc_now() - timedelta(hours=2)
ATTACKER = "203.0.113.10"
OTHER = "198.51.100.20"
SENSOR = "192.0.2.1"
PORTS = {"ssh": 22, "http": 80, "redis": 6379, "cloud-metadata": 81, "s3": 9000, "dns": 53}


class Recorded:
    """One session, whose events are added one second after another."""

    def __init__(
        self,
        honeypot: str = "ssh",
        source: str = ATTACKER,
        *,
        after: float = 0.0,
        instance: str | None = None,
        transport: Transport = Transport.TCP,
    ) -> None:
        self.session_id = uuid.uuid4()
        self.honeypot = honeypot
        self.instance = instance or honeypot
        self.source = source
        self.transport = transport
        self.time = START + timedelta(seconds=after)
        self.events: list[Event] = []
        self.add(EventType.SESSION_STARTED, {"interaction_level": 2})

    @property
    def id(self) -> str:
        return str(self.session_id)

    def add(
        self, event_type: EventType, data: dict[str, Any], tags: Iterable[str] = ()
    ) -> "Recorded":
        self.events.append(
            Event(
                type=event_type,
                timestamp=self.time,
                sensor_id="sensor-test",
                honeypot=self.honeypot,
                instance=self.instance,
                session_id=self.session_id,
                transport=self.transport,
                protocol=self.honeypot,
                source=Endpoint(ip=self.source, port=40_000),
                destination=Endpoint(ip=SENSOR, port=PORTS.get(self.honeypot, 1000)),
                data=data,
                tags=tuple(tags),
            )
        )
        self.time += timedelta(seconds=1)
        return self

    def login(
        self, username: str, password: str | None, *, accepted: bool = False, **more: Any
    ) -> "Recorded":
        method = more.pop("method", "password")
        data = {"method": method, "username": username, "password": password, **more}
        self.add(EventType.AUTHENTICATION_ATTEMPT, data)
        if accepted:
            self.add(EventType.AUTHENTICATION_SUCCESS, {"method": method, "username": username})
        return self

    def command(self, command: str, *kinds: str, prompt: str | None = None) -> "Recorded":
        return self.add(
            EventType.COMMAND_EXECUTED,
            {"command": command, "prompt": prompt},
            [f"command:{kind}" for kind in kinds],
        )

    def attack(
        self, rule: str, category: str, evidence: str = "evidence", confidence: str = "high"
    ) -> "Recorded":
        return self.add(
            EventType.EXPLOIT_ATTEMPT,
            {
                "category": category,
                "rule_id": rule,
                "description": f"Description of {rule}",
                "confidence": confidence,
                "location": "request",
                "evidence": evidence,
            },
        )

    def enumeration(self, rule: str, category: str, resource: str = "resource") -> "Recorded":
        return self.add(
            EventType.SERVICE_ENUMERATED,
            {
                "category": category,
                "rule_id": rule,
                "description": f"Description of {rule}",
                "resource": resource,
            },
        )

    def client(self, software: str) -> "Recorded":
        return self.add(EventType.CLIENT_IDENTIFIED, {"software": software})

    def upload(self, sha256: str, name: str = "bot", size: int = 5000) -> "Recorded":
        data = {"filename": name, "size": size, "sha256": sha256}
        return self.add(EventType.FILE_UPLOADED, data)

    def sample(self, sha256: str, verdict: str, *indicators: tuple[str, str]) -> "Recorded":
        return self.add(
            EventType.SAMPLE_COLLECTED,
            {
                "sha256": sha256,
                "size": 5000,
                "first_seen": True,
                "stored": True,
                "analysis": "completed",
                "verdict": verdict,
                "score": 90,
                "families": ["mirai"],
                "indicators": [{"type": kind, "value": value} for kind, value in indicators],
                "related_event_id": str(uuid.uuid4()),
            },
        )

    def canary(
        self,
        name: str,
        *,
        issued_by: str | None = None,
        issued_to: str | None = None,
        field: str = "username",
        kind: str = "credential",
    ) -> "Recorded":
        return self.add(
            EventType.CANARY_TRIGGERED,
            {
                "canary": name,
                "kind": kind,
                "field": field,
                "issued_by": issued_by,
                "issued_to": issued_to,
                "related_event_id": str(self.events[-1].event_id),
            },
        )

    def end(self) -> "Recorded":
        data = {"reason": "completed", "duration_seconds": 1.0, "event_count": 1}
        return self.add(EventType.SESSION_ENDED, data)


def events_of(*sessions: Recorded) -> list[Event]:
    return sorted((e for session in sessions for e in session.events), key=lambda e: e.timestamp)
