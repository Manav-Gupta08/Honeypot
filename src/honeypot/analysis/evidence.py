"""Evidence: how often something was seen, when, and which events show it."""

from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Final

from honeypot.common.text import truncate
from honeypot.common.timeutil import format_timestamp
from honeypot.telemetry.events import Confidence, Event

MAX_EVENTS = 5
"""Events named as evidence. Further ones are counted."""
MAX_EXAMPLES = 3
MAX_EXAMPLE = 200

CONFIDENCES: Final[tuple[Confidence, ...]] = ("low", "medium", "high")


def rank(confidence: Confidence) -> int:
    return CONFIDENCES.index(confidence)


def highest(values: Iterable[Confidence]) -> Confidence:
    return max(values, key=rank)


def lowest(values: Iterable[Confidence]) -> Confidence:
    return min(values, key=rank)


@dataclass
class Evidence:
    """What supports one statement. Grows while events are read."""

    confidence: Confidence
    first: datetime
    last: datetime
    observed: bool = True
    """For techniques: whether it was seen itself, rather than concluded."""
    count: int = 0
    events: list[str] = field(default_factory=list)
    examples: list[str] = field(default_factory=list)

    @classmethod
    def of(
        cls,
        event: Event,
        example: str = "",
        confidence: Confidence = "high",
        *,
        observed: bool = True,
    ) -> "Evidence":
        evidence = cls(confidence, event.timestamp, event.timestamp, observed)
        evidence.count = 1
        evidence.events.append(str(event.event_id))
        if example:
            evidence.examples.append(truncate(example, MAX_EXAMPLE))
        return evidence

    def copy(self) -> "Evidence":
        return Evidence(
            self.confidence,
            self.first,
            self.last,
            self.observed,
            self.count,
            list(self.events),
            list(self.examples),
        )

    def merge(self, other: "Evidence") -> None:
        if other.observed != self.observed:
            # What was seen itself says more than what was concluded.
            self.confidence = other.confidence if other.observed else self.confidence
            self.observed = True
        else:
            self.confidence = highest((self.confidence, other.confidence))
        self.first = min(self.first, other.first)
        self.last = max(self.last, other.last)
        self.count += other.count
        for mine, theirs, limit in (
            (self.events, other.events, MAX_EVENTS),
            (self.examples, other.examples, MAX_EXAMPLES),
        ):
            for item in theirs:
                if len(mine) >= limit:
                    break
                if item not in mine:
                    mine.append(item)

    def to_record(self) -> dict[str, Any]:
        return {
            "confidence": self.confidence,
            "count": self.count,
            "first_seen": format_timestamp(self.first),
            "last_seen": format_timestamp(self.last),
            "events": list(self.events),
            "examples": list(self.examples),
        }


def add_evidence(found: dict[str, Evidence], name: str, evidence: Evidence) -> None:
    known = found.get(name)
    if known is None:
        found[name] = evidence.copy()
    else:
        known.merge(evidence)
