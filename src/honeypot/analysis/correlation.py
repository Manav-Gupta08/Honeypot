"""Decides which sessions belong together.

Two sessions are only linked by something they share *besides* being recorded by the same
sensor: a key, a file, a canary token, the server a payload comes from, or the same source
address together with a second sign that it is the same activity. An address alone never
links sessions, because many users can be behind one and an address changes hands. Every
link says why it was made and how sure it is.

Links join sessions, not people. Two attackers who use the same malware end up in one
investigation; what they have in common is worth seeing, and is not proof of who they are.
"""

from collections import defaultdict
from collections.abc import Callable, Hashable, Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

from honeypot.analysis.activity import Activity
from honeypot.analysis.evidence import highest, lowest, rank
from honeypot.common.text import truncate
from honeypot.telemetry.events import Confidence


@dataclass(frozen=True)
class Limits:
    burst: timedelta = timedelta(minutes=5)
    """Pause after which sessions of one source no longer count as one visit."""
    window: timedelta = timedelta(hours=24)
    """Longest time between two sessions that anything else links."""
    max_shared_sources: int = 20
    """A value that more sources than this share is common, and links no two sources."""


@dataclass
class Link:
    first: str
    second: str
    confidence: Confidence
    reasons: list[str] = field(default_factory=list)

    def to_record(self) -> dict[str, Any]:
        return {
            "sessions": [self.first, self.second],
            "confidence": self.confidence,
            "reasons": list(self.reasons),
        }


@dataclass(frozen=True)
class Group:
    sessions: tuple[Activity, ...]
    links: tuple[Link, ...]
    """The strongest links that hold the sessions together, one fewer than sessions."""
    common: tuple[str, ...]
    """Shared values that were seen too widely to link anything."""

    @property
    def confidence(self) -> Confidence | None:
        """How sure it is that all sessions belong together. None for a single session."""
        return lowest(link.confidence for link in self.links) if self.links else None


COMMON_HOSTS = frozenset(
    {
        "1.1.1.1",
        "8.8.4.4",
        "8.8.8.8",
        "9.9.9.9",
        "api.ipify.org",
        "bit.ly",
        "checkip.amazonaws.com",
        "example.com",
        "github.com",
        "google.com",
        "icanhazip.com",
        "ident.me",
        "ifconfig.me",
        "ip-api.com",
        "ipinfo.io",
        "pastebin.com",
        "raw.githubusercontent.com",
        "transfer.sh",
        "www.example.com",
        "www.google.com",
    }
)
"""Hosts that unrelated clients use to test a connection, learn their address or keep
files. A full address of a file on them still links sessions."""


def _servers(session: Activity) -> Iterator[tuple[str, str]]:
    """The servers and files that a session named and that few others would."""
    for kind, value in session.indicators:
        if kind == "url":
            if len(value.split("/", 3)) == 4 and value.split("/", 3)[3]:
                yield kind, value
        elif value not in COMMON_HOSTS:
            yield kind, value


@dataclass(frozen=True)
class _Kind:
    """One sort of thing that sessions can share."""

    values: Callable[[Activity], Iterable[Hashable]]
    describe: Callable[[Any], str]
    same_source: Confidence
    other_source: Confidence | None = None
    """None if it links only sessions of the same source."""


_KINDS = (
    _Kind(lambda a: a.keys, lambda v: f"offered the SSH key {v}", "high", "high"),
    _Kind(lambda a: a.files, lambda v: f"delivered the file {v[:16]}", "high", "medium"),
    _Kind(_servers, lambda v: f"named the {v[0]} {v[1]}", "high", "medium"),
    _Kind(
        lambda a: {name for name, _, issued_to, _ in a.canaries if issued_to is None},
        lambda v: f"used the canary token {v}",
        "high",
        "medium",
    ),
    _Kind(
        lambda a: (pair for pair in a.credentials if pair[1]),
        lambda v: f"tried the login {v[0]!r} with the same password",
        "medium",
    ),
    _Kind(lambda a: a.clients, lambda v: f"used the client {v!r}", "medium"),
    _Kind(lambda a: a.rules, lambda v: f"matched the rule {v}", "medium"),
)


def correlate(sessions: Sequence[Activity], limits: Limits | None = None) -> list[Group]:
    """Group sessions, which must be in order of their start."""
    linker = _Linker(sessions, limits or Limits())
    linker.link_visits()
    for kind in _KINDS:
        linker.link_shared(kind)
    linker.link_issued_tokens()
    return linker.groups()


class _Linker:
    def __init__(self, sessions: Sequence[Activity], limits: Limits) -> None:
        self.sessions = sessions
        self.limits = limits
        self.links: dict[tuple[int, int], Link] = {}
        self.common: dict[int, dict[str, None]] = defaultdict(dict)
        self.by_source: dict[str, list[int]] = defaultdict(list)
        for index, session in enumerate(sessions):
            if session.source_ip is not None:
                self.by_source[session.source_ip].append(index)

    def link_visits(self) -> None:
        """Link sessions that one source opened within a short time."""
        for source, members in self.by_source.items():
            self._chain(
                members, self.limits.burst, "low", f"came from {source} within a short time"
            )

    def link_shared(self, kind: _Kind) -> None:
        sharing: dict[Hashable, list[int]] = defaultdict(list)
        for index, session in enumerate(self.sessions):
            for value in kind.values(session):
                sharing[value].append(index)
        for value, members in sharing.items():
            if len(members) < 2:
                continue
            reason = truncate(kind.describe(value), 200)
            sources: dict[str | None, list[int]] = defaultdict(list)
            for index in members:
                sources[self.sessions[index].source_ip].append(index)
            for source, own in sources.items():
                if source is not None:
                    self._chain(
                        own, self.limits.window, kind.same_source, f"both {reason} from {source}"
                    )
            if kind.other_source is None or len(sources) < 2:
                continue
            if len(sources) > self.limits.max_shared_sources:
                for index in members:
                    if len(self.common[index]) < 10:
                        self.common[index][f"{len(sources)} sources {reason}"] = None
                continue
            self._chain(members, self.limits.window, kind.other_source, f"both {reason}")

    def link_issued_tokens(self) -> None:
        """Link the use of a token to the visit in which a decoy handed it out."""
        for index, session in enumerate(self.sessions):
            for name, issued_by, issued_to, used_at in session.canaries:
                if issued_to is None:
                    continue
                for other in reversed(self.by_source.get(issued_to, ())):
                    visit = self.sessions[other]
                    if visit.instance == issued_by and visit.started <= used_at:
                        if other != index and used_at - visit.ended <= self.limits.window:
                            reason = f"used the token {name} that {issued_by} gave to {issued_to}"
                            self._add(other, index, "high", reason)
                        break

    def _chain(
        self, members: Sequence[int], window: timedelta, confidence: Confidence, reason: str
    ) -> None:
        """Link each session to the one that lasted longest so far, unless too much time
        lies between the two."""
        earlier = members[0]
        for later in members[1:]:
            previous = earlier
            first, second = self.sessions[previous], self.sessions[later]
            if second.ended > first.ended:
                earlier = later
            if second.started - first.ended > window:
                continue
            certain = confidence
            if first.source_ip == second.source_ip and (first.forgeable or second.forgeable):
                certain = "low"  # Anybody can send UDP packets in the name of an address.
            self._add(previous, later, certain, reason)

    def _add(self, first: int, second: int, confidence: Confidence, reason: str) -> None:
        key = (first, second) if first < second else (second, first)
        link = self.links.get(key)
        if link is None:
            names = self.sessions[key[0]].session_id, self.sessions[key[1]].session_id
            link = self.links[key] = Link(*names, confidence)
        link.confidence = highest((link.confidence, confidence))
        if reason not in link.reasons and len(link.reasons) < 10:
            link.reasons.append(reason)

    def groups(self) -> list[Group]:
        """Join sessions along the strongest links first, so that a group is described by
        the best reasons there are for it."""
        parents = list(range(len(self.sessions)))

        def root(index: int) -> int:
            while parents[index] != index:
                parents[index] = parents[parents[index]]
                index = parents[index]
            return index

        used: list[tuple[int, Link]] = []
        for (first, second), link in sorted(
            self.links.items(), key=lambda item: (-rank(item[1].confidence), item[0])
        ):
            left, right = root(first), root(second)
            if left != right:
                parents[max(left, right)] = min(left, right)
                used.append((first, link))
        members: dict[int, list[int]] = defaultdict(list)
        for index in range(len(self.sessions)):
            members[root(index)].append(index)
        links: dict[int, list[Link]] = defaultdict(list)
        for index, link in used:
            links[root(index)].append(link)
        return [
            Group(
                tuple(self.sessions[index] for index in indexes),
                tuple(links[key]),
                tuple(dict.fromkeys(note for i in indexes for note in self.common.get(i, ()))),
            )
            for key, indexes in members.items()
        ]
