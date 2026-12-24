"""Adds what services know to the indicators of an investigation."""

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from honeypot.analysis.investigations import Investigation
from honeypot.common.timeutil import utc_now
from honeypot.config.intelligence import FeedConfig, LookupConfig, ThreatIntelligenceConfig
from honeypot.config.models import AppConfig
from honeypot.threat_intelligence.client import RateLimitedError, ServiceError
from honeypot.threat_intelligence.feeds import Feed
from honeypot.threat_intelligence.lookups import LookupService
from honeypot.threat_intelligence.model import Answer, Indicator, normalize
from honeypot.threat_intelligence.policy import SharingPolicy
from honeypot.threat_intelligence.store import IntelligenceStore, Match

MAX_REQUESTS = 25
"""Most requests to one service for one investigation."""
MAX_FAILURES = 2


@dataclass
class Report:
    answers: list[Answer] = field(default_factory=list)
    matches: list[Match] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    """What was not looked up, and why."""

    def to_record(self) -> dict[str, Any]:
        return {
            "answers": [answer.model_dump(mode="json") for answer in self.answers],
            "feed_matches": [
                {
                    "feed": match.feed,
                    "type": match.indicator.type,
                    "value": match.indicator.value,
                    "title": match.title,
                    "reference": match.reference,
                }
                for match in self.matches
            ],
            "notes": list(self.notes),
        }


def lookup_services(config: ThreatIntelligenceConfig) -> list[LookupService]:
    return [
        LookupService(item)
        for item in config.providers
        if item.enabled and isinstance(item, LookupConfig)
    ]


def feeds(config: ThreatIntelligenceConfig) -> list[Feed]:
    return [
        Feed(item) for item in config.providers if item.enabled and isinstance(item, FeedConfig)
    ]


def sharing_policy(config: AppConfig, own_addresses: Iterable[str] = ()) -> SharingPolicy:
    return SharingPolicy(
        config.threat_intelligence.withhold,
        own_addresses,
        [token.value for token in config.canary_tokens],
    )


def own_addresses(investigation: Investigation) -> set[str]:
    return {item.destination[0] for item in investigation.sessions if item.destination is not None}


def indicators_of(investigation: Investigation) -> list[Indicator]:
    """What can be asked about an investigation, the most telling first."""
    known = {"malicious": 0, "suspicious": 1}
    files = sorted(investigation.files.items(), key=lambda item: known.get(item[1], 2))
    found: dict[Indicator, None] = {}
    for sha256, _ in files:
        found.setdefault(Indicator("sha256", sha256))
    for address in investigation.sources:
        found.setdefault(Indicator("ip", address))
    for kind in ("url", "domain", "ip"):
        for name, value in investigation.indicators:
            if name == kind:
                indicator = normalize(kind, value)
                if indicator is not None:
                    found.setdefault(indicator)
    return list(found)


def enrich(
    indicators: Sequence[Indicator],
    config: ThreatIntelligenceConfig,
    policy: SharingPolicy,
    store: IntelligenceStore,
    *,
    ask: bool,
) -> Report:
    """Compare ``indicators`` with the downloaded feeds and, with ``ask``, ask the
    services. Without it nothing is sent."""
    report = Report()
    names = [feed.name for feed in feeds(config)]
    if names:
        for indicator in indicators:
            report.matches += store.matches(names, indicator, utc_now())
    services = lookup_services(config)
    allowed = []
    for indicator in indicators:
        if not any(service.accepts(indicator) for service in services):
            continue
        objection = policy.objection(indicator)
        if objection is None:
            allowed.append(indicator)
        elif ask:
            report.notes.append(f"{indicator.value} was not sent to any service: {objection}")
    for service in services:
        _ask(service, allowed, config, store, report, ask=ask)
    return report


def _ask(
    service: LookupService,
    indicators: Sequence[Indicator],
    config: ThreatIntelligenceConfig,
    store: IntelligenceStore,
    report: Report,
    *,
    ask: bool,
) -> None:
    oldest = datetime.min.replace(tzinfo=UTC)
    if ask:
        oldest = utc_now() - timedelta(hours=config.cache_hours)
    requests = failures = 0
    wanted = [indicator for indicator in indicators if service.accepts(indicator)]
    for index, indicator in enumerate(wanted):
        cached = store.answer(service.name, indicator, oldest)
        if cached is not None:
            report.answers.append(cached)
            continue
        if not ask:
            continue
        rest = f"{len(wanted) - index} indicator(s) not looked up"
        if requests >= MAX_REQUESTS:
            report.notes.append(f"{service.name}: {rest}, more than {MAX_REQUESTS} at a time")
            return
        refusal = store.reserve(service.name, service.config.limits, utc_now())
        if refusal is not None:
            seconds = max(1, round(refusal.wait.total_seconds()))
            report.notes.append(
                f"{service.name}: {rest}, {refusal.reason}; try again in {duration(seconds)}"
            )
            return
        requests += 1
        try:
            answer = service.look_up(indicator, utc_now())
        except RateLimitedError as exc:
            store.pause(service.name, utc_now() + timedelta(seconds=exc.pause_seconds))
            report.notes.append(f"{service.name}: {rest}, {exc}")
            return
        except ServiceError as exc:
            failures += 1
            report.notes.append(f"{service.name}: {indicator.value} not looked up, {exc}")
            if failures >= MAX_FAILURES:
                return
            continue
        store.save_answer(answer)
        report.answers.append(answer)


def duration(seconds: float) -> str:
    for size, unit in ((86_400, "day"), (3_600, "hour"), (60, "minute")):
        if seconds >= size:
            count = round(seconds / size)
            return f"{count} {unit}{'s' if count != 1 else ''}"
    count = max(1, round(seconds))
    return f"{count} second{'s' if count != 1 else ''}"
