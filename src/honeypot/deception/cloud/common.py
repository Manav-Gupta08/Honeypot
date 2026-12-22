"""What the cloud honeypots share: settings, events and made-up credentials.

The credentials are random and belong to no account. Each one is issued as a canary
token, so its later use is recognised by every honeypot of the platform.
"""

import base64
import json
import re
import secrets
import string
import time
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from pydantic import Field

from honeypot.config.models import StrictModel
from honeypot.deception.iot.common import EVIDENCE_LIMIT, Enumeration, Finding
from honeypot.sessions.canary import Canary, CanaryRegistry
from honeypot.sessions.manager import Session
from honeypot.telemetry.events import Event, EventType

JSON_TYPE = "application/json"
EXAMPLE_ACCOUNT = "123456789012"
"""The account number that AWS uses in its documentation."""

_ALPHANUMERIC = string.ascii_letters + string.digits


class HTTPServerSettings(StrictModel):
    """Limits on the requests that a cloud honeypot reads."""

    max_header_bytes: int = Field(default=32_768, ge=1024, le=262_144)
    max_body_bytes: int = Field(default=1024 * 1024, ge=1024, le=16 * 1024 * 1024)
    """Largest request body read. A larger request is refused."""
    body_preview_bytes: int = Field(default=4096, ge=0, le=16_384)
    max_requests_per_connection: int = Field(default=100, ge=1, le=10_000)
    keep_alive: bool = True
    max_tracked_sources: int = Field(default=128, ge=1, le=10_000)
    """Source addresses whose changes and credentials are remembered."""


# Events


def report(
    session: Session,
    received: Event,
    *,
    findings: Iterable[Finding] = (),
    enumerations: Iterable[Enumeration] = (),
    resource: str = "",
) -> None:
    """Emit what a request tried to do. ``resource`` is what it was about."""
    for finding in findings:
        session.emit(
            EventType.EXPLOIT_ATTEMPT,
            {
                "category": finding.category,
                "rule_id": finding.rule_id,
                "description": finding.description,
                "confidence": finding.confidence,
                "location": "request",
                "evidence": finding.evidence[:EVIDENCE_LIMIT],
                "related_event_id": str(received.event_id),
            },
        )
    for enumeration in enumerations:
        session.emit(
            EventType.SERVICE_ENUMERATED,
            {
                "category": enumeration.category,
                "rule_id": enumeration.rule_id,
                "description": enumeration.description,
                "resource": resource,
                "related_event_id": str(received.event_id),
            },
        )


def load_json(data: bytes) -> Any:
    """Read JSON that a client sent. Raises :class:`ValueError` or :class:`RecursionError`.

    Halves of characters written as ``\\ud800`` would make text that cannot be stored, so
    they are replaced, as the Go programs that this package imitates do.
    """
    value = json.loads(data)
    if b"\\ud" in data.lower():
        value = json.loads(json.dumps(value, ensure_ascii=False).encode("utf-8", "replace"))
    return value


def memory_size(value: object) -> int:
    """Roughly how many bytes a value read from JSON takes up in memory."""
    text = json.dumps(value)
    return len(text) + 64 * sum(text.count(mark) for mark in "{[,")


# Made-up credentials


def random_text(length: int, alphabet: str = _ALPHANUMERIC) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(length))


@dataclass(frozen=True)
class AccessKey:
    """An AWS access key. The session token goes with temporary keys only."""

    key_id: str
    secret: str
    token: str | None = None


def new_access_key(account: str, *, temporary: bool = False) -> AccessKey:
    """Make up an AWS access key.

    Tools read the account number from the key ID, so the ID encodes ``account``.
    """
    number = (1 << 47) | (int(account) << 7) | secrets.randbelow(1 << 7)
    encoded = base64.b32encode(number.to_bytes(6, "big") + secrets.token_bytes(4)).decode()
    key_id = ("ASIA" if temporary else "AKIA") + encoded
    token = None
    if temporary:
        token = "IQoJb3JpZ2luX2Vj" + base64.b64encode(secrets.token_bytes(480)).decode()
    return AccessKey(key_id, base64.b64encode(secrets.token_bytes(30)).decode(), token)


def issue_access_key(
    canaries: CanaryRegistry, key: AccessKey, *, name: str, instance: str, source: str | None
) -> None:
    canaries.issue(
        Canary(
            name=name,
            kind="credential",
            value=key.key_id,
            secret=key.secret,
            issued_by=instance,
            issued_to=source,
        )
    )


def issue_secret(
    canaries: CanaryRegistry, value: str, *, name: str, instance: str, source: str | None
) -> str:
    """Issue a password or token and return it."""
    canaries.issue(
        Canary(name=name, kind="credential", value=value, issued_by=instance, issued_to=source)
    )
    return value


_PLACEHOLDER = re.compile(r"\{\{ (password|access_key_id|secret_access_key) \}\}")


class DecoySecrets:
    """Fills the placeholders of decoy data with credentials made for one source.

    ``{{ password }}``, ``{{ access_key_id }}`` and ``{{ secret_access_key }}`` get the
    same values wherever they appear in the data of that source.
    """

    def __init__(
        self,
        canaries: CanaryRegistry,
        *,
        prefix: str,
        instance: str,
        source: str,
        account: str = EXAMPLE_ACCOUNT,
    ) -> None:
        self._canaries = canaries
        self._prefix = prefix
        self._instance = instance
        self._source = source
        self._account = account
        self._values: dict[str, str] = {}

    def fill(self, text: str) -> str:
        return _PLACEHOLDER.sub(lambda match: self._value(match.group(1)), text)

    def _value(self, name: str) -> str:
        if name not in self._values:
            if name == "password":
                self._values[name] = issue_secret(
                    self._canaries,
                    random_text(20),
                    name=f"{self._prefix}-password",
                    instance=self._instance,
                    source=self._source,
                )
            else:
                key = new_access_key(self._account)
                issue_access_key(
                    self._canaries,
                    key,
                    name=f"{self._prefix}-aws-key",
                    instance=self._instance,
                    source=self._source,
                )
                self._values["access_key_id"] = key.key_id
                self._values["secret_access_key"] = key.secret
        return self._values[name]


def _segment(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def new_json_web_token(claims: dict[str, Any], *, key_id: str) -> str:
    """A JSON Web Token with a random signature, which no service accepts."""
    header = {"alg": "RS256", "kid": key_id}
    return ".".join(
        (
            _segment(json.dumps(header, separators=(",", ":")).encode()),
            _segment(json.dumps(claims, separators=(",", ":")).encode()),
            _segment(secrets.token_bytes(256)),
        )
    )


def utc_time(timestamp: float) -> str:
    """A time the way cloud interfaces write it, in UTC and to the second."""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(timestamp))
