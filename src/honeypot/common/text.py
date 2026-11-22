"""Helpers for handling attacker-controlled text safely."""

import re

TRUNCATION_MARKER = "...[truncated]"

# C0 and C1 control characters, plus Unicode line separators and bidirectional
# formatting characters that can be used to forge or hide log content.
_UNSAFE_CHARACTERS = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]"
)


def escape_control(text: str) -> str:
    """Replace control and formatting characters with visible escape sequences."""

    def _escape(match: re.Match[str]) -> str:
        code = ord(match.group())
        return f"\\x{code:02x}" if code <= 0xFF else f"\\u{code:04x}"

    return _UNSAFE_CHARACTERS.sub(_escape, text)


def truncate(text: str, limit: int) -> str:
    """Return ``text`` cut to ``limit`` characters, marking any truncation."""
    if limit < 0:
        raise ValueError("limit must not be negative")
    if len(text) <= limit:
        return text
    return text[:limit] + TRUNCATION_MARKER


def decode_bytes(data: bytes, limit: int | None = None) -> str:
    """Decode bytes as UTF-8 without failing, escaping invalid sequences.

    When ``limit`` is given only the first ``limit`` bytes are decoded.
    """
    if limit is not None:
        data = data[:limit]
    return data.decode("utf-8", errors="backslashreplace")
