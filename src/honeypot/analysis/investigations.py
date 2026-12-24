"""Investigations: related sessions together with what they show, and why."""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from honeypot.analysis import weights as w
from honeypot.analysis.activity import Activity, summarize_sessions
from honeypot.analysis.attack import ATTACK_VERSION, TECHNIQUES, Technique
from honeypot.analysis.behaviours import recognise
from honeypot.analysis.correlation import Group, Limits, Link, correlate
from honeypot.analysis.evidence import Evidence
from honeypot.analysis.scoring import Score, score
from honeypot.common.timeutil import format_timestamp
from honeypot.telemetry.events import Confidence, Event


@dataclass(frozen=True)
class Settings:
    limits: Limits = field(default_factory=Limits)
    min_attempts: int = 5
    weights: Mapping[str, int] | None = None
    """Weights that differ from the usual ones."""


@dataclass(frozen=True)
class Investigation:
    id: str
    """The id of the first session, so that it stays the same while sessions are added."""
    sessions: tuple[Activity, ...]
    links: tuple[Link, ...]
    confidence: Confidence | None
    """How sure it is that the sessions belong together. None for a single session."""
    common: tuple[str, ...]
    behaviours: Mapping[str, Evidence]
    techniques: Mapping[str, Evidence]
    score: Score

    @property
    def first_seen(self) -> datetime:
        return self.sessions[0].started

    @property
    def last_seen(self) -> datetime:
        return max(session.ended for session in self.sessions)

    @property
    def sources(self) -> tuple[str, ...]:
        found = (item.source_ip for item in self.sessions if item.source_ip is not None)
        return tuple(dict.fromkeys(found))

    @property
    def instances(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(session.instance for session in self.sessions))

    @property
    def event_count(self) -> int:
        return sum(session.event_count for session in self.sessions)

    @property
    def files(self) -> dict[str, str]:
        """Hashes of the files delivered and the verdict on each."""
        files: dict[str, str] = {}
        for session in self.sessions:
            for sha256, verdict in session.files.items():
                if verdict != "unknown" or sha256 not in files:
                    files[sha256] = verdict
        return files

    @property
    def indicators(self) -> tuple[tuple[str, str], ...]:
        """URLs, domains and addresses that the clients named, except the honeypot's own."""
        own = {item.destination[0] for item in self.sessions if item.destination is not None}
        found = dict.fromkeys(item for session in self.sessions for item in session.indicators)
        return tuple(item for item in found if item[1] not in own)

    def technique_list(self) -> list[tuple[Technique, Evidence]]:
        """Observed techniques first, then in order of when they were first seen."""
        items = [(TECHNIQUES[name], evidence) for name, evidence in self.techniques.items()]
        return sorted(items, key=lambda i: (not i[1].observed, i[1].first, i[0].id))

    def to_record(self) -> dict[str, Any]:
        """The investigation as a JSON-compatible dictionary."""
        return {
            "id": self.id,
            "first_seen": format_timestamp(self.first_seen),
            "last_seen": format_timestamp(self.last_seen),
            "sources": list(self.sources),
            "instances": list(self.instances),
            "event_count": self.event_count,
            "confidence": self.confidence,
            "score": self.score.to_record(),
            "behaviours": [
                {"name": name, "title": w.TITLES[name], **evidence.to_record()}
                for name, evidence in self.behaviours.items()
            ],
            "attack_version": ATTACK_VERSION,
            "techniques": [
                {
                    "id": technique.id,
                    "name": technique.name,
                    "tactics": list(technique.tactics),
                    "matrix": technique.matrix,
                    "url": technique.url,
                    "status": "observed" if evidence.observed else "suspected",
                    **evidence.to_record(),
                }
                for technique, evidence in self.technique_list()
            ],
            "files": [{"sha256": k, "verdict": v} for k, v in self.files.items()],
            "indicators": [{"type": kind, "value": value} for kind, value in self.indicators],
            "sessions": [
                {
                    "session_id": session.session_id,
                    "sensor_id": session.sensor_id,
                    "instance": session.instance,
                    "honeypot": session.honeypot,
                    "protocol": session.protocol,
                    "source_ip": session.source_ip,
                    "started": format_timestamp(session.started),
                    "last_event": format_timestamp(session.ended),
                    "event_count": session.event_count,
                    "behaviours": list(session.behaviours),
                }
                for session in self.sessions
            ],
            "links": [link.to_record() for link in self.links],
            "common_values": list(self.common),
        }


def investigate(events: Iterable[Event], settings: Settings | None = None) -> list[Investigation]:
    """Group the sessions of ``events`` into investigations, highest score first."""
    settings = settings or Settings()
    weights = {**w.DEFAULT_WEIGHTS, **(settings.weights or {})}
    groups = correlate(summarize_sessions(events), settings.limits)
    found = [_describe(group, settings.min_attempts, weights) for group in groups]
    found.sort(key=lambda item: item.last_seen, reverse=True)
    found.sort(key=lambda item: item.score.value, reverse=True)
    return found


def _describe(group: Group, min_attempts: int, weights: Mapping[str, int]) -> Investigation:
    behaviours, techniques = recognise(group.sessions, min_attempts)
    return Investigation(
        id=group.sessions[0].session_id,
        sessions=group.sessions,
        links=group.links,
        confidence=group.confidence,
        common=group.common,
        behaviours=behaviours,
        techniques=techniques,
        score=score(group.sessions, behaviours, techniques, weights),
    )
