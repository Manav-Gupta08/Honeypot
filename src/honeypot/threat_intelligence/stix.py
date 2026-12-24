"""Writes an investigation as a STIX 2.1 bundle for other tools.

The bundle holds what an attacker used: addresses, files, servers and ATT&CK techniques.
It names neither the sensor nor its addresses, and has no passwords or commands. The ids
follow from the content, so exporting an investigation again updates it at the receiver.
"""

import json
import uuid
from collections.abc import Mapping
from datetime import datetime, timedelta
from typing import Any, Final, Literal

from honeypot.analysis.attack import TECHNIQUES
from honeypot.analysis.correlation import COMMON_HOSTS
from honeypot.analysis.investigations import Investigation
from honeypot.analysis.weights import TITLES
from honeypot.common.timeutil import format_timestamp
from honeypot.telemetry.events import Confidence
from honeypot.threat_intelligence.enrichment import indicators_of
from honeypot.threat_intelligence.model import Indicator
from honeypot.threat_intelligence.policy import SharingPolicy

ADDRESS_LIFETIME: Final = timedelta(days=7)
"""How long an address is worth looking out for. Addresses change hands."""

Marking = Literal["white", "green", "amber", "red"]
MARKINGS: Final[dict[Marking, str]] = {
    "white": "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
    "green": "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da",
    "amber": "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
    "red": "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed",
}
"""The ids that the STIX 2.1 specification gives to the markings of TLP 1.0."""

_OBSERVABLES: Final = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")
"""The namespace that STIX 2.1 prescribes for ids of observables."""
_OBJECTS: Final = uuid.UUID("5d0f0a4e-8a5e-4c43-9d25-0a1f8c1c7b52")
_CONFIDENCE: Final[dict[Confidence, int]] = {"low": 15, "medium": 50, "high": 85}
"""The values that STIX assigns to low, medium and high confidence."""


def _id(kind: str, *parts: str) -> str:
    return f"{kind}--{uuid.uuid5(_OBJECTS, json.dumps([kind, *parts]))}"


def _observable(indicator: Indicator) -> dict[str, Any]:
    kind = {"domain": "domain-name", "url": "url", "sha256": "file"}.get(indicator.type)
    if kind is None:
        kind = "ipv6-addr" if ":" in indicator.value else "ipv4-addr"
    content: dict[str, Any] = {"value": indicator.value}
    if kind == "file":
        content = {"hashes": {"SHA-256": indicator.value}}
    name = json.dumps(content, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return {
        "type": kind,
        "spec_version": "2.1",
        "id": f"{kind}--{uuid.uuid5(_OBSERVABLES, name)}",
        **content,
    }


def pattern(indicator: Indicator) -> str:
    """The STIX pattern that finds an indicator."""
    value = indicator.value.replace("\\", "\\\\").replace("'", "\\'")
    path = {
        "domain": "domain-name:value",
        "url": "url:value",
        "sha256": "file:hashes.'SHA-256'",
        "ip": "ipv6-addr:value" if ":" in value else "ipv4-addr:value",
    }[indicator.type]
    return f"[{path} = '{value}']"


class _Bundle:
    def __init__(self, investigation: Investigation, marking: Marking) -> None:
        self.investigation = investigation
        self.objects: dict[str, dict[str, Any]] = {}
        self.marking = MARKINGS[marking]
        self.created = _time(investigation.first_seen)
        self.modified = _time(investigation.last_seen)

    def add(self, kind: str, key: tuple[str, ...], content: Mapping[str, Any]) -> str:
        identifier = _id(kind, self.investigation.id, *key)
        self.objects[identifier] = {
            "type": kind,
            "spec_version": "2.1",
            "id": identifier,
            "created": self.created,
            "modified": self.modified,
            **content,
            "object_marking_refs": [self.marking],
        }
        return identifier


def export(
    investigation: Investigation, policy: SharingPolicy, marking: Marking = "amber"
) -> tuple[dict[str, Any] | None, dict[str, str]]:
    """The bundle, or None if nothing may be shared, and what was left out and why."""
    withheld: dict[str, str] = {}
    shared = []
    for indicator in indicators_of(investigation):
        objection = policy.objection(indicator)
        if objection is None:
            shared.append(indicator)
        else:
            withheld[indicator.value] = objection
    if not shared:
        return None, withheld
    bundle = _Bundle(investigation, marking)
    observables = [_observable(indicator) for indicator in shared]
    for item in observables:
        bundle.objects[item["id"]] = item
    observed = bundle.add(
        "observed-data",
        (),
        {
            "first_observed": bundle.created,
            "last_observed": bundle.modified,
            "number_observed": min(len(investigation.sessions), 999_999_999),
            "object_refs": [item["id"] for item in observables],
        },
    )
    techniques = {name: _technique(bundle, name) for name in investigation.techniques}
    for indicator in shared:
        _indicator(bundle, indicator, observed, techniques)
    score = investigation.score
    bundle.add(
        "grouping",
        (),
        {
            "name": f"Honeypot investigation {investigation.id}",
            "description": "\n".join(
                [
                    f"Score {score.value} of 100 ({score.priority}). The score orders "
                    "investigations and is no probability.",
                    *(f"{item.points}: {TITLES[item.name]}" for item in score.factors),
                ]
            ),
            "context": "suspicious-activity",
            "confidence": _CONFIDENCE[score.confidence],
            "object_refs": list(bundle.objects),
        },
    )
    objects = list(bundle.objects.values())
    return {
        "type": "bundle",
        "id": _id("bundle", investigation.id, bundle.modified),
        "objects": objects,
    }, withheld


def _technique(bundle: _Bundle, name: str) -> str:
    technique = TECHNIQUES[name]
    evidence = bundle.investigation.techniques[name]
    status = "Observed" if evidence.observed else "Suspected"
    return bundle.add(
        "attack-pattern",
        (name,),
        {
            "name": technique.name,
            "description": f"{status} {evidence.count} time(s) by a honeypot.",
            "confidence": _CONFIDENCE[evidence.confidence],
            "external_references": [
                {"source_name": "mitre-attack", "external_id": name, "url": technique.url}
            ],
        },
    )


def _indicator(
    bundle: _Bundle, indicator: Indicator, observed: str, techniques: Mapping[str, str]
) -> None:
    investigation = bundle.investigation
    verdict = investigation.files.get(indicator.value)
    used: list[str] = []
    content: dict[str, Any] = {}
    if indicator.type == "sha256":
        if verdict not in ("malicious", "suspicious"):
            return  # Not every file that was sent is worth looking out for.
        certain: Confidence = "high" if verdict == "malicious" else "medium"
        kind, name = "malicious-activity", f"File with a {verdict} verdict"
        if "T1105" in techniques:
            used = ["T1105"]
    elif indicator.type == "ip" and indicator.value in investigation.sources:
        certain, kind, name = "medium", "anomalous-activity", "Address that used a honeypot"
        sessions = [s for s in investigation.sessions if s.source_ip == indicator.value]
        content["valid_until"] = _time(max(s.ended for s in sessions) + ADDRESS_LIFETIME)
        used = list(
            dict.fromkeys(
                technique
                for session in sessions
                for technique, evidence in session.techniques.items()
                if evidence.observed
            )
        )
        if all(session.forgeable for session in sessions):
            certain = "low"
    elif indicator.value in COMMON_HOSTS:
        return
    else:
        certain, kind = "low", "anomalous-activity"
        name = "Named by a client of a honeypot"
    identifier = bundle.add(
        "indicator",
        (indicator.type, indicator.value),
        {
            "name": name,
            "description": f"Seen in honeypot investigation {investigation.id}.",
            "indicator_types": [kind],
            "pattern": pattern(indicator),
            "pattern_type": "stix",
            "valid_from": bundle.created,
            **content,
            "confidence": _CONFIDENCE[certain],
        },
    )
    links = [("based-on", observed)]
    links += [("indicates", techniques[technique]) for technique in used]
    for relation, target in links:
        bundle.add(
            "relationship",
            (relation, identifier, target),
            {"relationship_type": relation, "source_ref": identifier, "target_ref": target},
        )


def _time(value: datetime) -> str:
    return format_timestamp(value)
