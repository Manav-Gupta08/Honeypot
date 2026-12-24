"""Scores investigations so that the ones worth reading first come first.

A score is the sum of its factors, up to 100. Each behaviour counts once however often it
was seen: its weight, reduced if it is not certain. The score says how much there is to
look at. It is no probability and no measure of damage.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final, Literal

from honeypot.analysis import weights as w
from honeypot.analysis.activity import Activity
from honeypot.analysis.attack import TECHNIQUES
from honeypot.analysis.evidence import CONFIDENCES, Evidence, rank
from honeypot.telemetry.events import Confidence

MAX_SCORE: Final = 100
CERTAINTY: Final[dict[Confidence, float]] = {"low": 0.4, "medium": 0.7, "high": 1.0}
"""The share of a weight that counts at each confidence."""
MIN_TACTICS: Final = 4

Priority = Literal["low", "medium", "high", "critical"]


@dataclass(frozen=True)
class Factor:
    name: str
    weight: int
    confidence: Confidence
    points: int
    explanation: str
    events: tuple[str, ...] = ()

    def to_record(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "weight": self.weight,
            "confidence": self.confidence,
            "points": self.points,
            "explanation": self.explanation,
            "events": list(self.events),
        }


@dataclass(frozen=True)
class Score:
    value: int
    confidence: Confidence
    """At least half of the points come from factors that are this certain or more."""
    factors: tuple[Factor, ...]

    @property
    def priority(self) -> Priority:
        if self.value >= 75:
            return "critical"
        if self.value >= 50:
            return "high"
        return "medium" if self.value >= 25 else "low"

    def to_record(self) -> dict[str, Any]:
        return {
            "value": self.value,
            "priority": self.priority,
            "confidence": self.confidence,
            "factors": [factor.to_record() for factor in self.factors],
        }


def score(
    sessions: Sequence[Activity],
    behaviours: Mapping[str, Evidence],
    techniques: Mapping[str, Evidence],
    weights: Mapping[str, int] = w.DEFAULT_WEIGHTS,
) -> Score:
    factors = []
    for name, evidence in behaviours.items():
        times, such = "once", ": "
        if evidence.count > 1:
            times, such = f"{evidence.count} times", ", such as "
        example = f"{such}{evidence.examples[0]}" if evidence.examples else ""
        factors.append(
            _factor(
                name,
                weights,
                evidence.confidence,
                f"{w.TITLES[name]}, seen {times}{example}",
                tuple(evidence.events),
            )
        )
    factors += _context(sessions, techniques, weights)
    factors = [factor for factor in factors if factor.points]
    factors.sort(key=lambda factor: (-factor.points, factor.name))
    total = sum(factor.points for factor in factors)
    return Score(min(total, MAX_SCORE), _confidence(factors, total), tuple(factors))


def _context(
    sessions: Sequence[Activity],
    techniques: Mapping[str, Evidence],
    weights: Mapping[str, int],
) -> list[Factor]:
    """What the behaviours mean together."""
    factors = []
    passive = {w.SERVICE_DISCOVERY, w.RECONNAISSANCE}
    attacked = dict.fromkeys(
        session.instance
        for session in sessions
        if session.attempts is not None or any(name not in passive for name in session.behaviours)
    )
    if len(attacked) > 1:
        names = ", ".join(attacked)
        factors.append(
            _factor(
                w.SEVERAL_SERVICES,
                weights,
                "high",
                f"{w.TITLES[w.SEVERAL_SERVICES]}: {names}",
            )
        )
    tactics = dict.fromkeys(
        TECHNIQUES[name].tactic for name, evidence in techniques.items() if evidence.observed
    )
    if len(tactics) >= MIN_TACTICS:
        factors.append(
            _factor(
                w.SEVERAL_TACTICS,
                weights,
                "high",
                f"{w.TITLES[w.SEVERAL_TACTICS]}: {', '.join(tactics)}",
            )
        )
    return factors


def _factor(
    name: str,
    weights: Mapping[str, int],
    confidence: Confidence,
    explanation: str,
    events: tuple[str, ...] = (),
) -> Factor:
    weight = weights[name]
    # Halves are rounded up.
    points = int(weight * CERTAINTY[confidence] + 0.5)
    return Factor(name, weight, confidence, points, explanation, events)


def _confidence(factors: Sequence[Factor], total: int) -> Confidence:
    for level in reversed(CONFIDENCES):
        certain = sum(factor.points for factor in factors if rank(factor.confidence) >= rank(level))
        if certain * 2 >= total:
            return level
    return "low"
