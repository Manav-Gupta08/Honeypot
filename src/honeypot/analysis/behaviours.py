"""Behaviours that only show when several events or sessions are looked at together."""

from collections import defaultdict
from collections.abc import Iterable, Sequence
from datetime import datetime

from honeypot.analysis import weights as w
from honeypot.analysis.activity import Activity
from honeypot.analysis.evidence import Evidence, add_evidence
from honeypot.telemetry.events import Confidence

MIN_SERVICES = 3
MIN_STAGES = 3
MIN_SPRAYED_USERS = 5
MIN_REPEATS = 3
MANY_ATTEMPTS = 20


def recognise(
    sessions: Sequence[Activity], min_attempts: int = 5
) -> tuple[dict[str, Evidence], dict[str, Evidence]]:
    """The behaviours and the ATT&CK techniques that a group of sessions shows."""
    behaviours: dict[str, Evidence] = {}
    techniques: dict[str, Evidence] = {}
    for session in sessions:
        for name, evidence in session.behaviours.items():
            add_evidence(behaviours, name, evidence)
        for name, evidence in session.techniques.items():
            add_evidence(techniques, name, evidence)
    _service_discovery(sessions, behaviours, techniques)
    _logins(sessions, min_attempts, behaviours, techniques)
    _command_sequences(sessions, behaviours)
    _reused_logins(sessions, behaviours, techniques)
    _repeated_attacks(sessions, behaviours)
    return behaviours, techniques


def _service_discovery(
    sessions: Sequence[Activity],
    behaviours: dict[str, Evidence],
    techniques: dict[str, Evidence],
) -> None:
    services: dict[str, dict[tuple[object, ...], Activity]] = defaultdict(dict)
    for session in sessions:
        if session.source_ip is not None:
            key = (session.destination, session.transport)
            services[session.source_ip].setdefault(key, session)
    for source, found in services.items():
        if len(found) < MIN_SERVICES:
            continue
        names = ", ".join(dict.fromkeys(item.instance for item in found.values()))
        evidence = _from_sessions(
            found.values(),
            "high" if len(found) >= 5 else "medium",
            f"{source} connected to {len(found)} services: {names}",
        )
        add_evidence(behaviours, w.SERVICE_DISCOVERY, evidence)
        add_evidence(techniques, "T1595", evidence)


def _logins(
    sessions: Sequence[Activity],
    min_attempts: int,
    behaviours: dict[str, Evidence],
    techniques: dict[str, Evidence],
) -> None:
    attempts: Evidence | None = None
    pairs: set[tuple[str, str | None]] = set()
    for session in sessions:
        if session.attempts is None:
            continue
        pairs.update(session.credentials)
        if attempts is None:
            attempts = session.attempts.copy()
        else:
            attempts.merge(session.attempts)
    if attempts is None or attempts.count < min_attempts:
        return
    users = {user for user, _ in pairs}
    passwords = {password for _, password in pairs if password}
    hidden = any(password is None for _, password in pairs)
    attempts.confidence = "high" if len(pairs) >= MANY_ATTEMPTS else "medium"
    if len(users) >= MIN_SPRAYED_USERS and passwords and len(passwords) * 3 <= len(users):
        behaviour, technique = w.PASSWORD_SPRAYING, "T1110.003"
    elif len(pairs) >= min_attempts:
        behaviour, technique = w.PASSWORD_GUESSING, "T1110.001"
    elif hidden:
        # The protocol does not show the password, so it may have been the same each time.
        behaviour, technique = w.PASSWORD_GUESSING, "T1110"
        attempts.confidence = "low"
        attempts.observed = False
    else:
        behaviour, technique = w.REPEATED_LOGINS, "T1110"
        attempts.confidence = "low"
        attempts.observed = False
    attempts.examples = [
        f"{_count(attempts.count, 'login')} with {_count(len(users), 'user name')} "
        f"and {_count(len(passwords), 'password')}"
    ]
    add_evidence(behaviours, behaviour, attempts)
    add_evidence(techniques, technique, attempts)


def _count(number: int, noun: str) -> str:
    return f"{number} {noun}{'' if number == 1 else 's'}"


def _command_sequences(sessions: Sequence[Activity], behaviours: dict[str, Evidence]) -> None:
    for session in sessions:
        stages = sorted(session.stages.items(), key=lambda item: item[1])
        if len(stages) < MIN_STAGES:
            continue
        names = [name for name, _ in stages]
        ran_download = (
            "download" in names
            and "execution" in names
            and session.stages["download"] <= session.stages["execution"]
        )
        confidence: Confidence = "high" if ran_download or len(names) > MIN_STAGES else "medium"
        evidence = _from_sessions([session], confidence, " → ".join(names))
        evidence.first, evidence.last = stages[0][1], stages[-1][1]
        add_evidence(behaviours, w.COMMAND_SEQUENCE, evidence)


def _reused_logins(
    sessions: Sequence[Activity],
    behaviours: dict[str, Evidence],
    techniques: dict[str, Evidence],
) -> None:
    """A login that one service accepted and that was then tried at another."""
    accepted: dict[tuple[str, str], tuple[datetime, Activity]] = {}
    for session in sessions:
        for (user, password), moment in session.accepted.items():
            if password:
                known = accepted.get((user, password))
                if known is None or moment < known[0]:
                    accepted[user, password] = (moment, session)
    for session in sessions:
        for (user, password), moment in session.credentials.items():
            if not password or (user, password) not in accepted:
                continue
            since, first = accepted[user, password]
            if first.instance == session.instance or moment <= since:
                continue
            evidence = _from_sessions(
                [first, session],
                "low",
                f"the login {user!r} that {first.instance} accepted was tried at "
                f"{session.instance}",
            )
            evidence.observed = False
            add_evidence(behaviours, w.LATERAL_MOVEMENT, evidence)
            add_evidence(techniques, "T1021", evidence)


def _repeated_attacks(sessions: Sequence[Activity], behaviours: dict[str, Evidence]) -> None:
    rules: dict[str, list[Activity]] = defaultdict(list)
    for session in sessions:
        for rule in session.rules:
            rules[rule].append(session)
    for rule, found in rules.items():
        if len(found) >= MIN_REPEATS:
            evidence = _from_sessions(found, "medium", f"{rule} in {len(found)} sessions")
            add_evidence(behaviours, w.REPEATED_ATTACK, evidence)


def _from_sessions(sessions: Iterable[Activity], confidence: Confidence, example: str) -> Evidence:
    """Evidence that consists of whole sessions, each named by its first event."""
    combined: Evidence | None = None
    for session in sessions:
        evidence = Evidence(
            confidence, session.started, session.ended, True, 1, [session.first_event]
        )
        if combined is None:
            combined = evidence
        else:
            combined.merge(evidence)
    if combined is None:
        raise ValueError("evidence needs at least one session")
    combined.examples = [example]
    return combined
