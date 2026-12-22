"""Canary tokens: values that nobody uses unless they stole them from a decoy.

A canary token is a made-up credential, address or name. Some are written in the
configuration and planted by the operator, for example in the files of a simulated
system or in a real document. Others are issued by the honeypots themselves while
they run, such as the keys a cloud metadata decoy hands out. The registry knows all
of them, so a stolen value is recognised in whatever a client later sends to any
honeypot of the platform, together with the address it was first given to.
"""

import re
from collections import OrderedDict
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote

MAX_ISSUED = 20_000
"""Tokens issued while running that are remembered. The oldest are forgotten first."""
MIN_ISSUED_LENGTH = 12
MAX_TEXTS = 1_000
"""Most strings of one event that are searched."""

# Issued tokens consist of these characters, so that one lookup for each word of an
# event finds them however many there are.
_WORD = re.compile(r"[A-Za-z0-9._-]{12,4096}")


@dataclass(frozen=True)
class Canary:
    """A value whose appearance means that it was taken from a decoy."""

    name: str
    kind: str
    value: str
    secret: str | None = None
    """The secret that goes with an issued key ID, so that other decoys accept the pair."""
    issued_by: str | None = None
    """The honeypot instance that handed the token out."""
    issued_to: str | None = None
    """The address the token was handed to."""


def _texts(data: Mapping[str, Any]) -> Iterator[tuple[str, str]]:
    """The strings in the payload of an event and the field each one is in."""
    for field, value in data.items():
        todo = [value]
        while todo:
            item = todo.pop()
            if isinstance(item, str):
                yield field, item
            elif isinstance(item, Mapping):
                todo.extend(item.values())
            elif isinstance(item, list | tuple):
                todo.extend(item)


class CanaryRegistry:
    """The canary tokens of one platform."""

    def __init__(self, planted: Iterable[Canary] = (), *, max_issued: int = MAX_ISSUED) -> None:
        self._planted = tuple((canary.value.casefold(), canary) for canary in planted)
        self._issued: OrderedDict[str, Canary] = OrderedDict()
        self._max_issued = max_issued

    def issue(self, canary: Canary) -> None:
        """Remember a token that a honeypot is about to hand out."""
        if len(canary.value) < MIN_ISSUED_LENGTH or not _WORD.fullmatch(canary.value):
            raise ValueError("an issued token needs at least 12 letters, digits, '.', '_' or '-'")
        self._issued[canary.value] = canary
        self._issued.move_to_end(canary.value)
        while len(self._issued) > self._max_issued:
            self._issued.popitem(last=False)

    def issued(self, value: str) -> Canary | None:
        """The issued token with exactly this value."""
        return self._issued.get(value)

    def find(self, data: Mapping[str, Any]) -> list[tuple[str, Canary]]:
        """The tokens in the payload of an event and the field each one is in."""
        if not self._planted and not self._issued:
            return []
        found: dict[str, tuple[str, Canary]] = {}
        for count, (field, text) in enumerate(_texts(data)):
            if count >= MAX_TEXTS:
                break
            versions = [text]
            if "%" in text:
                versions.append(unquote(text, errors="replace"))
            for version in versions:
                for canary in self._search(version):
                    found.setdefault(canary.value, (field, canary))
        return list(found.values())

    def _search(self, text: str) -> Iterator[Canary]:
        if self._planted:
            folded = text.casefold()
            for value, canary in self._planted:
                if value in folded:
                    yield canary
        if self._issued:
            for match in _WORD.finditer(text):
                word = match.group(0)
                issued = self._issued.get(word) or self._issued.get(word.strip("."))
                if issued is not None:
                    yield issued
