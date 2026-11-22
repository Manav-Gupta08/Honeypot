import json
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from honeypot.common.text import TRUNCATION_MARKER
from honeypot.telemetry.enrichment import classify_source_network
from honeypot.telemetry.events import (
    PAYLOAD_MODELS,
    SCHEMA_VERSION,
    Endpoint,
    Event,
    EventType,
)
from tests.helpers import make_event


def test_every_event_type_has_a_payload_model() -> None:
    assert set(PAYLOAD_MODELS) == set(EventType)


def test_event_defaults() -> None:
    event = make_event()
    assert event.schema_version == SCHEMA_VERSION
    assert isinstance(event.event_id, uuid.UUID)
    assert event.timestamp.tzinfo is not None
    assert event.timestamp.utcoffset() == timedelta(0)


def test_timestamps_are_converted_to_utc() -> None:
    local = datetime.now(timezone(timedelta(hours=5)))
    event = make_event(timestamp=local)
    assert event.timestamp == local
    assert event.timestamp.utcoffset() == timedelta(0)
    assert event.timestamp.hour == (local - timedelta(hours=5)).hour


def test_naive_timestamps_are_rejected() -> None:
    with pytest.raises(ValidationError):
        make_event(timestamp=datetime.now().replace(tzinfo=None))


def test_payload_is_validated_against_type() -> None:
    with pytest.raises(ValidationError, match="method"):
        make_event(data={"target": "/", "path": "/"})
    with pytest.raises(ValidationError, match="unexpected"):
        make_event(data={"method": "GET", "target": "/", "path": "/", "unexpected": 1})


def test_payload_defaults_are_filled_in() -> None:
    event = make_event()
    assert event.data["headers"] == []
    assert event.data["body_truncated"] is False


def test_oversized_attacker_strings_are_truncated_not_rejected() -> None:
    event = make_event(
        EventType.AUTHENTICATION_ATTEMPT,
        data={"method": "form", "username": "u" * 10_000, "password": "p"},
    )
    assert event.data["username"].endswith(TRUNCATION_MARKER)
    assert len(event.data["username"]) == 4096 + len(TRUNCATION_MARKER)


def test_header_list_is_capped() -> None:
    headers = [(f"X-{index}", "v") for index in range(500)]
    event = make_event(data={"method": "GET", "target": "/", "path": "/", "headers": headers})
    assert len(event.data["headers"]) == 100


def test_endpoint_normalizes_ipv4_mapped_addresses() -> None:
    assert Endpoint(ip="::ffff:198.51.100.7", port=1).ip == "198.51.100.7"
    assert Endpoint(ip="2001:db8:0::1", port=1).ip == "2001:db8::1"


def test_endpoint_rejects_invalid_values() -> None:
    with pytest.raises(ValidationError):
        Endpoint(ip="not-an-ip", port=1)
    with pytest.raises(ValidationError):
        Endpoint(ip="192.0.2.1", port=70000)


@pytest.mark.parametrize("tag", ["UPPER", "has space", "", "x" * 65])
def test_invalid_tags_are_rejected(tag: str) -> None:
    with pytest.raises(ValidationError):
        make_event(tags=(tag,))


def test_round_trip_through_json() -> None:
    event = make_event(
        EventType.EXPLOIT_ATTEMPT,
        data={
            "category": "sql_injection",
            "rule_id": "sqli-union-select",
            "description": "d",
            "confidence": "high",
            "location": "query",
            "evidence": "union select",
            "related_event_id": str(uuid.uuid4()),
        },
        tags=("tool:sqlmap",),
    )
    restored = Event.model_validate(json.loads(json.dumps(event.to_record())))
    assert restored == event


def test_events_are_immutable() -> None:
    event = make_event()
    with pytest.raises(ValidationError):
        event.instance = "other"  # type: ignore[misc]


@pytest.mark.parametrize(
    ("address", "tag"),
    [
        ("127.0.0.1", "source:loopback"),
        ("10.1.2.3", "source:non-global"),
        ("192.0.2.5", "source:non-global"),
        ("8.8.8.8", None),
    ],
)
def test_source_network_classification(address: str, tag: str | None) -> None:
    event = classify_source_network(make_event(source=Endpoint(ip=address, port=1)))
    assert event.tags == ((tag,) if tag else ())


def test_source_network_classification_is_idempotent() -> None:
    event = make_event(source=Endpoint(ip="127.0.0.1", port=1))
    once = classify_source_network(event)
    assert classify_source_network(once).tags == ("source:loopback",)
