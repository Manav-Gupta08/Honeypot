from pathlib import Path

import pytest

from honeypot.common.errors import ConfigurationError
from honeypot.config.loader import parse_config
from honeypot.deception.cloud.common import (
    DecoySecrets,
    issue_access_key,
    new_access_key,
    new_json_web_token,
)
from honeypot.sessions.canary import Canary, CanaryRegistry
from honeypot.sessions.manager import MAX_CANARIES_PER_SESSION, ServiceIdentity, SessionManager
from honeypot.telemetry.events import Endpoint, EventType
from tests.helpers import EventRecorder

SOURCE = Endpoint(ip="203.0.113.10", port=40000)
DESTINATION = Endpoint(ip="192.0.2.1", port=22)


def issued(value: str, name: str = "key") -> Canary:
    return Canary(name=name, kind="credential", value=value, issued_by="a", issued_to="b")


def test_planted_tokens_are_found_in_any_text() -> None:
    planted = Canary(name="backup-url", kind="url", value="backup.Example.com/x7")
    registry = CanaryRegistry([planted])
    assert registry.find({"target": "http://BACKUP.example.com/x7?a=1"}) == [("target", planted)]
    assert registry.find({"target": "/?u=backup.example.com%2Fx7"}) == [("target", planted)]
    assert registry.find({"headers": [["Host", "backup.example.com/x7"]]}) == [("headers", planted)]
    assert registry.find({"target": "http://backup.example.com/x8", "size": 5}) == []
    assert CanaryRegistry().find({"target": "backup.example.com/x7"}) == []


def test_issued_tokens_are_found_as_whole_words() -> None:
    registry = CanaryRegistry()
    canary = issued("AKIAQYLPMN5HFIQR7XYA")
    registry.issue(canary)
    text = "Credential=AKIAQYLPMN5HFIQR7XYA/region/s3"
    assert registry.find({"a": {"b": [text]}}) == [("a", canary)]
    assert registry.find({"a": "It is AKIAQYLPMN5HFIQR7XYA."}) == [("a", canary)]
    assert registry.find({"a": "XAKIAQYLPMN5HFIQR7XYA"}) == []
    assert registry.issued("AKIAQYLPMN5HFIQR7XYA") is canary
    assert registry.issued("akiaqylpmn5hfiqr7xya") is None


def test_issued_tokens_are_bounded() -> None:
    registry = CanaryRegistry(max_issued=2)
    for name in ("first-token-1", "second-token-2", "first-token-1", "third-token-3"):
        registry.issue(issued(name))
    assert registry.issued("second-token-2") is None
    assert registry.issued("first-token-1") is not None
    for value in ("short", "has a space in it", "slash/slash/slash"):
        with pytest.raises(ValueError, match="at least 12"):
            registry.issue(issued(value))


def test_sessions_report_each_token_once(
    recorder: EventRecorder, tcp_service: ServiceIdentity
) -> None:
    registry = CanaryRegistry([Canary(name="vpn", kind="credential", value="vpn-password-1")])
    registry.issue(issued("0123456789abcdef", "stolen"))
    session = SessionManager("sensor", recorder, registry).open(tcp_service, SOURCE, DESTINATION)
    login = session.emit(
        EventType.AUTHENTICATION_ATTEMPT,
        {"method": "password", "username": "0123456789abcdef", "password": "VPN-password-1"},
    )
    session.emit(
        EventType.AUTHENTICATION_ATTEMPT,
        {"method": "password", "username": "x", "password": "vpn-password-1"},
    )
    found = {event.data["canary"]: event for event in recorder.of_type(EventType.CANARY_TRIGGERED)}
    assert set(found) == {"stolen", "vpn"}
    assert len(recorder.of_type(EventType.CANARY_TRIGGERED)) == 2
    assert found["vpn"].data == {
        "canary": "vpn",
        "kind": "credential",
        "field": "password",
        "issued_by": None,
        "issued_to": None,
        "related_event_id": str(login.event_id),
    }
    assert found["stolen"].data["issued_by"] == "a"
    assert found["stolen"].data["issued_to"] == "b"
    assert found["stolen"].session_id == session.session_id
    assert found["stolen"].event_id != login.event_id
    # The token itself stays in the event that shows it.
    assert "0123456789abcdef" not in str(found["stolen"].data)


def test_sessions_bound_the_reports(recorder: EventRecorder, tcp_service: ServiceIdentity) -> None:
    registry = CanaryRegistry()
    words = [f"canary-token-{number:04}" for number in range(MAX_CANARIES_PER_SESSION + 20)]
    for word in words:
        registry.issue(issued(word))
    session = SessionManager("sensor", recorder, registry).open(tcp_service, SOURCE, DESTINATION)
    session.emit(EventType.COMMAND_EXECUTED, {"command": " ".join(words)})
    assert len(recorder.of_type(EventType.CANARY_TRIGGERED)) == MAX_CANARIES_PER_SESSION


def test_configuration(tmp_path: Path) -> None:
    token = {"name": "vpn", "value": "vpn-password-1"}
    config = parse_config({"canary_tokens": [token]}, base_dir=tmp_path)
    assert config.canary_tokens[0].kind == "credential"
    for tokens in (
        [{"name": "a", "value": "short"}],
        [{"name": "a b", "value": "long enough"}],
        [{"name": "a", "value": "long enough", "kind": "file"}],
        [token, {**token, "value": "another-value"}],
        [token, {"name": "other", "value": "VPN-password-1"}],
    ):
        with pytest.raises(ConfigurationError):
            parse_config({"canary_tokens": tokens}, base_dir=tmp_path)


def test_made_up_credentials() -> None:
    registry = CanaryRegistry()
    key = new_access_key("123456789012")
    assert key.key_id.startswith("AKIA")
    assert len(key.key_id) == 20
    assert len(key.secret) == 40
    assert key.token is None
    temporary = new_access_key("123456789012", temporary=True)
    assert temporary.key_id.startswith("ASIA")
    assert temporary.token
    issue_access_key(registry, key, name="k", instance="i", source="192.0.2.5")
    known = registry.issued(key.key_id)
    assert known is not None
    assert known.secret == key.secret
    token = new_json_web_token({"sub": "x"}, key_id="k1")
    assert token.count(".") == 2
    registry.issue(issued(token))
    assert registry.find({"headers": [["Authorization", f"Bearer {token}"]]})


def test_decoy_secrets_repeat_the_same_values() -> None:
    registry = CanaryRegistry()
    secrets = DecoySecrets(registry, prefix="docker", instance="docker-01", source="192.0.2.5")
    first = secrets.fill("a={{ password }} b={{ access_key_id }}:{{ secret_access_key }}")
    assert first == secrets.fill("a={{ password }} b={{ access_key_id }}:{{ secret_access_key }}")
    password = first.split()[0][2:]
    canary = registry.issued(password)
    assert canary is not None
    assert (canary.name, canary.issued_to) == ("docker-password", "192.0.2.5")
    assert secrets.fill("{{ other }}") == "{{ other }}"
    another = DecoySecrets(registry, prefix="docker", instance="docker-01", source="192.0.2.6")
    assert another.fill("{{ password }}") != password
