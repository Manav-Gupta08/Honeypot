"""Reads the simple patterns that STIX indicators in feeds consist of.

Supported are comparisons for equality, joined by ``OR``, such as
``[ipv4-addr:value = '192.0.2.1' OR domain-name:value = 'host.example']``. A pattern that
needs several things at once cannot be compared with a single indicator and is skipped.
"""

import re
from collections.abc import Iterator

from honeypot.config.intelligence import IndicatorType
from honeypot.threat_intelligence.model import Indicator, normalize

MAX_PATTERN = 65_536

_TOKEN = re.compile(
    r"(?:(?P<space>\s++)|(?P<path>[a-z][a-z0-9-]{0,99}:[A-Za-z0-9_]{1,99}"
    r"(?:\.(?:[A-Za-z0-9_-]{1,99}|'[^']{1,99}')){0,8})"
    r"|(?P<text>'(?:[^'\\]|\\.)*+')"
    r"|(?P<word>[A-Za-z]{1,20})"
    r"|(?P<mark>[\[\]()=,]))"
)
_PATHS: dict[str, IndicatorType] = {
    "ipv4-addr:value": "ip",
    "ipv6-addr:value": "ip",
    "network-traffic:dst_ref.value": "ip",
    "network-traffic:src_ref.value": "ip",
    "domain-name:value": "domain",
    "url:value": "url",
    "file:hashes.'SHA-256'": "sha256",
    "file:hashes.SHA256": "sha256",
    "file:hashes.'SHA256'": "sha256",
}


class _UnsupportedError(Exception):
    pass


def indicators(pattern: str) -> list[Indicator] | None:
    """The indicators of which any one satisfies ``pattern``. None if it says more."""
    if len(pattern) > MAX_PATTERN:
        return None
    try:
        tokens = _tokens(pattern)
        found: dict[Indicator, None] = {}
        while True:
            _observation(tokens, found)
            kind, value = next(tokens)
            if kind == "end":
                return list(found)
            if (kind, value) != ("word", "OR"):
                return None
    except _UnsupportedError:
        return None


def _observation(tokens: Iterator[tuple[str, str]], found: dict[Indicator, None]) -> None:
    _expect(tokens, "mark", "[")
    while True:
        path = _expect(tokens, "path")
        kind, value = next(tokens)
        if (kind, value) == ("mark", "="):
            values = [_unquote(_expect(tokens, "text"))]
        elif (kind, value) == ("word", "IN"):
            values = _set(tokens)
        else:
            raise _UnsupportedError
        wanted = _PATHS.get(path)
        for text in values if wanted is not None else ():
            indicator = normalize(wanted, text) if wanted is not None else None
            if indicator is not None:
                found[indicator] = None
        kind, value = next(tokens)
        if (kind, value) == ("mark", "]"):
            return
        if (kind, value) != ("word", "OR"):
            raise _UnsupportedError


def _set(tokens: Iterator[tuple[str, str]]) -> list[str]:
    _expect(tokens, "mark", "(")
    values = []
    while True:
        values.append(_unquote(_expect(tokens, "text")))
        kind, value = next(tokens)
        if (kind, value) == ("mark", ")"):
            return values
        if (kind, value) != ("mark", ","):
            raise _UnsupportedError


def _tokens(pattern: str) -> Iterator[tuple[str, str]]:
    position = 0
    end = len(pattern.rstrip())
    while position < end:
        match = _TOKEN.match(pattern, position, end)
        if match is None or match.lastgroup is None:
            raise _UnsupportedError
        if match.lastgroup != "space":
            yield match.lastgroup, match.group(match.lastgroup)
        position = match.end()
    while True:
        yield "end", ""


def _expect(tokens: Iterator[tuple[str, str]], kind: str, value: str | None = None) -> str:
    found, text = next(tokens)
    if found != kind or (value is not None and text != value):
        raise _UnsupportedError
    return text


def _unquote(text: str) -> str:
    return re.sub(r"\\(.)", r"\1", text[1:-1], flags=re.DOTALL)
