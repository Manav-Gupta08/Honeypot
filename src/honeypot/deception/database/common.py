"""Settings, state and event helpers shared by the database honeypots.

Each source address gets its own copy of the decoy data, kept between its
connections so that a client which writes on one connection and reads on the next
sees a consistent server. The copies are bounded: the least recently seen source is
forgotten when too many are tracked, and each copy has a storage quota.
"""

import hashlib
import json
import re
from collections import OrderedDict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any, Generic, TypeVar

from pydantic import Field

from honeypot.config.models import ResolvedPath, StrictModel
from honeypot.deception.auth import WILDCARD, CredentialRule
from honeypot.sessions.manager import Session
from honeypot.telemetry.events import Confidence, Event, EventType

MAX_FINDINGS = 10
MATCH_BUDGET = 100_000
EVIDENCE_LIMIT = 4096


class DatabaseSettings(StrictModel):
    """Settings common to every database honeypot."""

    credentials: tuple[CredentialRule, ...] = Field(default=(), max_length=256)
    """Which logins succeed. Without any allow rule, credentials are only recorded."""
    failure_delay_seconds: float = Field(default=0.0, ge=0, le=10)
    """Pause before a refused login is answered."""
    max_tracked_sources: int = Field(default=128, ge=1, le=10_000)
    """Source addresses whose changes to the decoy data are remembered."""
    storage_quota_bytes: int = Field(default=262_144, ge=0, le=64 * 1024 * 1024)
    """Most bytes of data one source address may add to its copy of the decoy data."""


class TLSSettings(StrictModel):
    """Settings of database honeypots that can switch a connection to TLS."""

    tls: bool = True
    """Offer TLS, as a server with a certificate does."""
    key_directory: ResolvedPath | None = None
    """Where the certificate and keys are kept. Without it, new ones are made at every start."""


class Quota:
    """Bytes one source may add to its data."""

    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.used = 0

    def charge(self, size: int) -> bool:
        """Reserve ``size`` bytes; return ``False`` if that would exceed the limit."""
        if size <= 0:
            return True
        if self.used + size > self.limit:
            return False
        self.used += size
        return True

    def release(self, size: int) -> None:
        self.used = max(0, self.used - max(0, size))


StateT = TypeVar("StateT")


class SourceStates(Generic[StateT]):
    """Per-source state, forgetting the least recently used source when full."""

    def __init__(self, factory: Callable[[], StateT], max_sources: int) -> None:
        self._factory = factory
        self._max_sources = max_sources
        self._states: OrderedDict[str, StateT] = OrderedDict()

    def __len__(self) -> int:
        return len(self._states)

    def get(self, source: str) -> StateT:
        state = self._states.get(source)
        if state is None:
            state = self._factory()
            self._states[source] = state
            while len(self._states) > self._max_sources:
                self._states.popitem(last=False)
        else:
            self._states.move_to_end(source)
        return state


@dataclass(frozen=True)
class Finding:
    """A recognised attack, reported as an ``exploit.attempt`` event."""

    rule_id: str
    category: str
    description: str
    confidence: Confidence
    evidence: str
    location: str = "statement"


@dataclass(frozen=True)
class Enumeration:
    """Recognised reconnaissance, reported as a ``service.enumerated`` event."""

    rule_id: str
    description: str
    resource: str
    category: str = "database_enumeration"


@dataclass
class Classification:
    """What a statement or command tried to do."""

    tags: set[str] = field(default_factory=set)
    findings: list[Finding] = field(default_factory=list)
    enumerations: list[Enumeration] = field(default_factory=list)
    files: list[tuple[str, bytes]] = field(default_factory=list)
    """Files that the statement wrote on the imitated server, or was refused to write."""

    def tag(self, *kinds: str) -> None:
        self.tags.update(f"database:{kind}" for kind in kinds)

    def merge(self, other: "Classification") -> None:
        self.tags |= other.tags
        self.findings.extend(other.findings)
        self.enumerations.extend(other.enumerations)
        self.files.extend(other.files)


# Passwords that hashed logins are checked against, so that a password the client
# never sends in clear text can still be recorded when it is a common one.
COMMON_PASSWORDS: tuple[str, ...] = (
    "",
    "root",
    "password",
    "123456",
    "12345678",
    "123456789",
    "1234567890",
    "12345",
    "1234",
    "123",
    "admin",
    "admin123",
    "administrator",
    "toor",
    "mysql",
    "postgres",
    "postgresql",
    "pgsql",
    "test",
    "test123",
    "guest",
    "qwerty",
    "qwerty123",
    "abc123",
    "111111",
    "000000",
    "654321",
    "1q2w3e4r",
    "1qaz2wsx",
    "passw0rd",
    "p@ssw0rd",
    "P@ssw0rd",
    "Password1",
    "password1",
    "password123",
    "changeme",
    "secret",
    "default",
    "letmein",
    "welcome",
    "master",
    "oracle",
    "server",
    "database",
    "db",
    "sa",
    "user",
    "pass",
    "root123",
    "rootroot",
    "mysql123",
    "postgres123",
    "admin@123",
    "Admin123",
    "dbadmin",
    "redhat",
    "ubuntu",
    "debian",
    "centos",
)


def candidate_passwords(rules: Iterable[CredentialRule], username: str) -> list[str]:
    """Passwords to check a hashed login against: the rules' exact passwords, then common ones."""
    candidates: list[str] = []
    for rule in rules:
        if rule.username in (WILDCARD, username) and rule.password != WILDCARD:
            candidates.append(rule.password)
    candidates.extend(COMMON_PASSWORDS)
    candidates.append(username)
    return list(dict.fromkeys(candidates))


def login_allowed(rules: Iterable[CredentialRule], username: str, password: str | None) -> bool:
    """Whether the first rule matching a login allows it.

    ``password`` is ``None`` when the client proved knowledge of a password that is not
    one of the candidates: only a rule accepting any password can match it.
    """
    for rule in rules:
        if rule.username not in (WILDCARD, username):
            continue
        if rule.password == WILDCARD or (password is not None and rule.password == password):
            return rule.allow
    return False


def record_query(
    session: Session,
    *,
    statement: str,
    operation: str,
    database: str | None,
    error: str | None = None,
    classification: Classification | None = None,
) -> Event:
    """Emit ``database.query`` and the findings and enumerations of its classification."""
    classification = classification or Classification()
    event = session.emit(
        EventType.DATABASE_QUERY,
        {"statement": statement, "operation": operation, "database": database, "error": error},
        tags=sorted(classification.tags),
    )
    related = str(event.event_id)
    seen: set[str] = set()
    for finding in classification.findings[:MAX_FINDINGS]:
        if finding.rule_id in seen:
            continue
        seen.add(finding.rule_id)
        session.emit(
            EventType.EXPLOIT_ATTEMPT,
            {
                "category": finding.category,
                "rule_id": finding.rule_id,
                "description": finding.description,
                "confidence": finding.confidence,
                "location": finding.location,
                "evidence": finding.evidence[:EVIDENCE_LIMIT],
                "related_event_id": related,
            },
        )
    for enumeration in classification.enumerations[:MAX_FINDINGS]:
        if enumeration.rule_id in seen:
            continue
        seen.add(enumeration.rule_id)
        session.emit(
            EventType.SERVICE_ENUMERATED,
            {
                "category": enumeration.category,
                "rule_id": enumeration.rule_id,
                "description": enumeration.description,
                "resource": enumeration.resource,
                "related_event_id": related,
            },
        )
    for name, data in classification.files[:MAX_FINDINGS]:
        if data:
            session.emit(
                EventType.FILE_UPLOADED,
                {"filename": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()},
                tags=["database:file-access"],
                content=data,
            )
    return event


def with_parameters(statement: str, parameters: list[Any]) -> str:
    """A prepared statement's text with the values bound to it, as it is recorded."""
    if not parameters:
        return statement
    return f"{statement}\n-- parameters: {json.dumps(parameters, default=str)}"


def record_client(session: Session, software: str, detail: str | None) -> None:
    """Emit ``client.identified`` for what a client said about itself."""
    if software:
        session.emit(EventType.CLIENT_IDENTIFIED, {"software": software, "detail": detail})


# Ransom notes left in place of deleted data name a payment address, or ask the
# owner to pay or write to recover the data.
_BITCOIN_ADDRESS = re.compile(r"\b(?:bc1[ac-hj-np-z02-9]{11,71}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")
_RANSOM_WORDS = re.compile(
    r"\b(?:bitcoins?|btc|ransom|decrypt|recover|restore|backed up|backup|been deleted|"
    r"been downloaded|pay|payment|send)\b",
    re.IGNORECASE,
)
RANSOM_SCAN_LIMIT = 65_536


def detect_ransom_note(texts: Iterable[str], location: str) -> Finding | None:
    """Return a finding if written data reads like a ransom note."""
    for text in texts:
        sample = text[:RANSOM_SCAN_LIMIT]
        address = _BITCOIN_ADDRESS.search(sample)
        words = {match.group(0).lower() for match in _RANSOM_WORDS.finditer(sample)}
        if (address is not None and words) or len(words) >= 3:
            return Finding(
                rule_id="database-ransom-note",
                category="ransom_note",
                description="Data that demands payment to return deleted data",
                confidence="high" if address is not None else "medium",
                evidence=sample,
                location=location,
            )
    return None


def glob_match(pattern: bytes, text: bytes, *, nocase: bool = False) -> bool:
    """Match ``text`` against a Redis glob pattern: ``*``, ``?``, ``[...]`` and ``\\``.

    Backtracking is limited to the last ``*`` and to a fixed number of steps, so no
    pattern can make matching slow.
    """
    if nocase:
        pattern = pattern.lower()
        text = text.lower()
    p = t = 0
    star = -1
    star_text = 0
    steps = 0
    while t < len(text):
        steps += 1
        if steps > MATCH_BUDGET:
            return False
        if p < len(pattern) and pattern[p] == ord("*"):
            while p < len(pattern) and pattern[p] == ord("*"):
                p += 1
            if p == len(pattern):
                return True
            star = p
            star_text = t
            continue
        if p < len(pattern):
            matched, following = _match_one(pattern, p, text[t])
            steps += following - p
            if matched:
                p = following
                t += 1
                continue
        if star < 0:
            return False
        star_text += 1
        t = star_text
        p = star
    while p < len(pattern) and pattern[p] == ord("*"):
        p += 1
    return p == len(pattern)


def _match_one(pattern: bytes, p: int, char: int) -> tuple[bool, int]:
    """Match one character at ``pattern[p]``; return whether it matched and the next index."""
    token = pattern[p]
    if token == ord("?"):
        return True, p + 1
    if token == ord("\\") and p + 1 < len(pattern):
        return pattern[p + 1] == char, p + 2
    if token == ord("["):
        p += 1
        negate = p < len(pattern) and pattern[p] == ord("^")
        if negate:
            p += 1
        matched = False
        while p < len(pattern) and pattern[p] != ord("]"):
            if pattern[p] == ord("\\") and p + 1 < len(pattern):
                p += 1
                matched |= pattern[p] == char
            elif p + 2 < len(pattern) and pattern[p + 1] == ord("-") and pattern[p + 2] != ord("]"):
                low, high = sorted((pattern[p], pattern[p + 2]))
                matched |= low <= char <= high
                p += 2
            else:
                matched |= pattern[p] == char
            p += 1
        if p < len(pattern):
            p += 1
        return matched != negate, p
    return token == char, p + 1


def regex_to_glob(pattern: str, options: str) -> tuple[bytes, bool] | None:
    """Translate a simple regular expression into a glob; ``None`` if it is not simple."""
    nocase = "i" in options
    anchored_start = pattern.startswith("^")
    body = pattern[1:] if anchored_start else pattern
    anchored_end = body.endswith("$") and not body.endswith("\\$")
    if anchored_end:
        body = body[:-1]
    out: list[str] = []
    i = 0
    while i < len(body):
        char = body[i]
        following = body[i + 1] if i + 1 < len(body) else ""
        if char == "\\":
            if not following or following.isalnum():
                return None
            out.append("\\" + following)
            i += 2
            continue
        if char == ".":
            if following == "*":
                out.append("*")
                i += 2
            elif following == "+":
                out.append("?*")
                i += 2
            else:
                out.append("?")
                i += 1
            continue
        if char == "[":
            end = body.find("]", i + 1)
            inner = body[i + 1 : end] if end > 0 else ""
            check = inner[1:] if inner.startswith("^") else inner
            if end < 0 or not check or not all(c.isalnum() or c in "-_ " for c in check):
                return None
            out.append(f"[{inner}]")
            i = end + 1
            if i < len(body) and body[i] in "*+?{":
                return None
            continue
        if char == "(":
            # A group without alternation or a quantifier only groups: drop the parentheses.
            end = body.find(")", i + 1)
            inner = body[i + 1 : end]
            if end < 0 or "(" in inner or "|" in inner or "\\" in inner:
                return None
            if end + 1 < len(body) and body[end + 1] in "*+?{":
                return None
            body = body[:i] + inner + body[end + 1 :]
            continue
        if char in "()|*+?{}^$":
            return None
        out.append("\\" + char if char in "*?[]\\" else char)
        i += 1
    glob = "".join(out)
    if not anchored_start:
        glob = "*" + glob
    if not anchored_end:
        glob += "*"
    return glob.encode("utf-8", "surrogateescape"), nocase
