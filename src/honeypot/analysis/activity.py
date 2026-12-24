"""Summarises the events of one session.

Sessions may hold thousands of events and a database many sessions, so the events
themselves are not kept: a summary has a fixed upper size, and names a few of the events
behind each thing it says.
"""

import hashlib
from collections.abc import Callable, Iterable
from datetime import datetime
from typing import Any

from honeypot.analysis import weights as w
from honeypot.analysis.classification import (
    TechniqueUse,
    attack,
    enumeration,
    persistence_places,
)
from honeypot.analysis.evidence import Evidence, add_evidence
from honeypot.analysis.shell import STAGES, interpret
from honeypot.malware_analysis.indicators import IndicatorSet, extract
from honeypot.telemetry.events import Confidence, Event, EventType, Transport

MAX_CREDENTIALS = 2_000
MAX_LOGIN = 128
"""Characters of a user name or password that are kept as they are."""
MAX_NAMES = 200
"""Most values of each other kind that are kept for one session."""
MIN_FILE = 16
"""Shorter content, such as an empty file, says nothing about who sent it."""
MAX_SCANNED = 16_384
"""Characters of one text that are searched for indicators."""

SHELLS = frozenset({"ssh", "telnet"})
MAILBOXES = frozenset({"pop3", "imap"})
MAIL = frozenset({"smtp", *MAILBOXES})

_TOKENS = frozenset({"aws-sigv4", "aws-sigv2", "docker-registry", "kubernetes-token"})
_INDICATOR_TYPES = frozenset({"url", "domain", "ip"})
_LOGIN_FIELDS = frozenset({"username", "password", "key_fingerprint", "headers"})


class Activity:
    """What happened in one session."""

    def __init__(self, event: Event) -> None:
        self.session_id = str(event.session_id)
        self.sensor_id = event.sensor_id
        self.honeypot = event.honeypot
        self.instance = event.instance
        self.protocol = event.protocol
        self.transport = event.transport
        self.source_ip = event.source.ip if event.source else None
        self.destination = (
            (event.destination.ip, event.destination.port) if event.destination else None
        )
        self.started: datetime = event.timestamp
        self.ended: datetime = event.timestamp
        self.first_event = str(event.event_id)
        self.event_count = 0

        self.attempts: Evidence | None = None
        """Logins that were tried, except anonymous ones."""
        self.credentials: dict[tuple[str, str | None], datetime] = {}
        """User name and password pairs, and when each was first tried. The password is
        None if the client did not show it."""
        self.accepted: dict[tuple[str, str | None], datetime] = {}
        self.stages: dict[str, datetime] = {}
        """Kinds of shell commands and when each was first used."""

        self.behaviours: dict[str, Evidence] = {}
        self.techniques: dict[str, Evidence] = {}
        self.rules: dict[str, Evidence] = {}
        """Attack rules that matched, by rule id."""

        self.clients: dict[str, None] = {}
        self.keys: dict[str, None] = {}
        self.files: dict[str, str] = {}
        """Hashes of the files that the client delivered, and the verdict on each."""
        self.indicators: dict[tuple[str, str], None] = {}
        """URLs, domains and addresses that the client named."""
        self.canaries: list[tuple[str, str | None, str | None, datetime]] = []
        """Name, issuing instance, address it was issued to and time of each token used."""
        self._last_attempt: tuple[str, str | None] | None = None

    def add(self, event: Event) -> None:
        self.started = min(self.started, event.timestamp)
        self.ended = max(self.ended, event.timestamp)
        self.event_count += 1
        handler = _HANDLERS.get(event.type)
        if handler is not None:
            handler(self, event, event.data)

    # What the events say

    def _attempt(self, event: Event, data: dict[str, Any]) -> None:
        key = data["key_fingerprint"]
        if key is not None:
            _keep(self.keys, key)
        if data["method"] in ("anonymous", "none"):
            return
        if key is not None or data["method"] in _TOKENS:
            # A program offers its keys by itself and signs every request with its token,
            # so several of them are not several guesses.
            self._last_attempt = (_short(data["username"]), None)
            return
        username, password = _short(data["username"]), data["password"]
        if password is not None:
            password = _short(password)
        evidence = Evidence.of(event, username)
        if self.attempts is None:
            self.attempts = evidence
        else:
            self.attempts.merge(evidence)
        if len(self.credentials) < MAX_CREDENTIALS:
            self.credentials.setdefault((username, password), event.timestamp)
        self._last_attempt = (username, password)

    def _success(self, event: Event, data: dict[str, Any]) -> None:
        if data["method"] in ("anonymous", "none"):
            return
        pair: tuple[str, str | None] = (_short(data["username"]), None)
        if self._last_attempt is not None and self._last_attempt[0] == pair[0]:
            pair = self._last_attempt
        if len(self.accepted) < MAX_NAMES:
            self.accepted.setdefault(pair, event.timestamp)
        self._technique(TechniqueUse("T1078", False), event, data["username"], "medium")

    def _command(self, event: Event, data: dict[str, Any]) -> None:
        command = data["command"]
        self._search(command)
        kinds = [tag.partition(":")[2] for tag in event.tags if tag.startswith("command:")]
        for kind in kinds:
            behaviour = STAGES.get(kind)
            if behaviour is not None:
                self.stages.setdefault(kind, event.timestamp)
                self._behaviour(behaviour, event, command, "medium")
        # A line typed at another prompt may be a password, and the commands of other
        # protocols are not shell commands.
        if data["prompt"] is not None or not (kinds or event.honeypot in SHELLS):
            return
        self._technique(TechniqueUse("T1059.004", True), event, command, "high")
        meaning = interpret(command)
        for use in meaning.techniques:
            self._technique(use, event, command, "high" if use.observed else "medium")
        for behaviour in meaning.behaviours:
            self._behaviour(behaviour, event, command, "medium")

    def _request(self, event: Event, data: dict[str, Any]) -> None:
        if data["user_agent"]:
            _keep(self.clients, data["user_agent"])
        for tag in event.tags:
            if tag.startswith("tool:"):
                example = f"{tag.partition(':')[2]}: {data['user_agent']}"
                self._behaviour(w.RECONNAISSANCE, event, example, "high")
                self._technique(TechniqueUse("T1595.002", True), event, example, "high")

    def _client(self, event: Event, data: dict[str, Any]) -> None:
        _keep(self.clients, data["software"])

    def _upload(self, event: Event, data: dict[str, Any]) -> None:
        name = data["filename"] or ""
        if data["size"] >= MIN_FILE:
            _keep_file(self.files, data["sha256"], "unknown")
        places = persistence_places(name)
        for use in places:
            self._behaviour(w.PERSISTENCE, event, name, "medium")
            self._technique(use, event, name, "medium")
        if "shell:written" in event.tags:
            return  # Written by a command, which is judged itself.
        self._behaviour(w.MALWARE_DELIVERY, event, name or data["sha256"], "low")
        self._technique(TechniqueUse("T1105", True), event, name or data["sha256"], "medium")

    def _download(self, event: Event, data: dict[str, Any]) -> None:
        name = data["filename"] or data["sha256"]
        self._behaviour(w.DATA_ACCESS, event, name, "high")
        technique = "T1005"
        if event.honeypot in MAILBOXES:
            technique = "T1114.002"
        elif event.honeypot == "s3":
            technique = "T1530"
        self._technique(TechniqueUse(technique, True), event, name, "high")

    def _attack(self, event: Event, data: dict[str, Any]) -> None:
        rule, confidence = data["rule_id"], data["confidence"]
        evidence = f"{rule}: {data['evidence']}"
        meaning = attack(rule, data["category"])
        if rule in self.rules or len(self.rules) < MAX_NAMES:
            add_evidence(self.rules, rule, Evidence.of(event, data["description"], confidence))
        self._behaviour(meaning.behaviour, event, evidence, confidence)
        for use in meaning.techniques:
            self._technique(use, event, evidence, confidence)
        if data["category"] == "file_write":
            for use in persistence_places(data["evidence"]):
                self._behaviour(w.PERSISTENCE, event, evidence, confidence)
                self._technique(use, event, evidence, confidence)
        self._search(data["evidence"])

    def _enumeration(self, event: Event, data: dict[str, Any]) -> None:
        meaning = enumeration(data["rule_id"], data["category"])
        evidence = f"{data['rule_id']}: {data['resource']}"
        # Asking for something is seen for certain. That it was meant to find credentials
        # or a way through is concluded from the name of what was asked for.
        certain = meaning.behaviour == w.RECONNAISSANCE
        self._behaviour(meaning.behaviour, event, evidence, "high" if certain else "medium")
        for use in meaning.techniques:
            self._technique(use, event, evidence, "high" if use.observed else "medium")

    def _query(self, event: Event, data: dict[str, Any]) -> None:
        self._search(data["statement"])
        if "database:destruction" in event.tags:
            self._behaviour(w.IMPACT, event, data["statement"], "medium")
            self._technique(TechniqueUse("T1485", True), event, data["statement"], "medium")

    def _email(self, event: Event, data: dict[str, Any]) -> None:
        example = f"{data['mail_from'] or '<>'}: {data['subject'] or ''}"
        for attachment in data["attachments"]:
            if attachment["size"] >= MIN_FILE:
                _keep_file(self.files, attachment["sha256"], "unknown")
        for url in data["urls"]:
            self._search(url)
        if data["attachments"]:
            self._technique(TechniqueUse("T1566.001", False), event, example, "low")
        if data["urls"]:
            self._technique(TechniqueUse("T1566.002", False), event, example, "low")

    def _sample(self, event: Event, data: dict[str, Any]) -> None:
        verdict = data["verdict"] or "unknown"
        _keep_file(self.files, data["sha256"], verdict)
        for item in data["indicators"]:
            if item["type"] in _INDICATOR_TYPES:
                _keep(self.indicators, (item["type"], item["value"]))
        if verdict == "unknown":
            return
        names = ", ".join([*data["families"], *data["rules"]][:5])
        example = f"{verdict}: {data['sha256']} {names}".rstrip()
        confidence: Confidence = "high" if verdict == "malicious" else "medium"
        self._behaviour(w.MALWARE_DELIVERY, event, example, confidence)
        self._technique(TechniqueUse("T1105", True), event, example, confidence)

    def _canary(self, event: Event, data: dict[str, Any]) -> None:
        name = data["canary"]
        if len(self.canaries) < MAX_NAMES:
            self.canaries.append((name, data["issued_by"], data["issued_to"], event.timestamp))
        self._behaviour(w.CANARY_USE, event, name, "high")
        if data["kind"] == "credential" and data["field"] in _LOGIN_FIELDS:
            self._technique(TechniqueUse("T1078", True), event, name, "high")
        if data["issued_by"] is not None and data["issued_by"] != event.instance:
            example = f"{name} from {data['issued_by']} used at {event.instance}"
            self._behaviour(w.LATERAL_MOVEMENT, event, example, "high")

    # How it is kept

    def _behaviour(self, name: str, event: Event, example: str, confidence: Confidence) -> None:
        add_evidence(self.behaviours, name, Evidence.of(event, example, confidence))

    def _technique(
        self, use: TechniqueUse, event: Event, example: str, confidence: Confidence
    ) -> None:
        evidence = Evidence.of(event, example, confidence, observed=use.observed)
        add_evidence(self.techniques, use.technique, evidence)

    def _search(self, text: str) -> None:
        if "." not in text and "://" not in text:
            return
        found = IndicatorSet()
        extract(text[:MAX_SCANNED].encode("utf-8", "replace"), found, loose=False)
        own = self.destination[0] if self.destination else None
        for kind, value, _ in found:
            if kind in _INDICATOR_TYPES and value != own:
                _keep(self.indicators, (kind, value))

    @property
    def forgeable(self) -> bool:
        """Whether the source address may be forged, as with UDP."""
        return self.transport is Transport.UDP


def _short(text: str) -> str:
    """The text, or if it is long something short that is the same for the same text."""
    if len(text) <= MAX_LOGIN:
        return text
    return f"{text[:32]}... {hashlib.sha256(text.encode('utf-8', 'replace')).hexdigest()[:32]}"


def _keep(found: dict[Any, None], value: Any) -> None:
    if len(found) < MAX_NAMES:
        found.setdefault(value)


def _keep_file(files: dict[str, str], sha256: str, verdict: str) -> None:
    if verdict != "unknown" or (sha256 not in files and len(files) < MAX_NAMES):
        files[sha256] = verdict


_HANDLERS: dict[EventType, Callable[[Activity, Event, dict[str, Any]], None]] = {
    EventType.AUTHENTICATION_ATTEMPT: Activity._attempt,
    EventType.AUTHENTICATION_SUCCESS: Activity._success,
    EventType.COMMAND_EXECUTED: Activity._command,
    EventType.REQUEST_RECEIVED: Activity._request,
    EventType.CLIENT_IDENTIFIED: Activity._client,
    EventType.FILE_UPLOADED: Activity._upload,
    EventType.FILE_DOWNLOADED: Activity._download,
    EventType.EXPLOIT_ATTEMPT: Activity._attack,
    EventType.SERVICE_ENUMERATED: Activity._enumeration,
    EventType.DATABASE_QUERY: Activity._query,
    EventType.EMAIL_RECEIVED: Activity._email,
    EventType.SAMPLE_COLLECTED: Activity._sample,
    EventType.CANARY_TRIGGERED: Activity._canary,
}


def summarize_sessions(events: Iterable[Event]) -> list[Activity]:
    """Summaries of the sessions that ``events`` belong to, in order of their start."""
    sessions: dict[str, Activity] = {}
    for event in events:
        if event.session_id is None:
            continue
        activity = sessions.get(str(event.session_id))
        if activity is None:
            activity = sessions[str(event.session_id)] = Activity(event)
        activity.add(event)
    return sorted(sessions.values(), key=lambda item: (item.started, item.session_id))
