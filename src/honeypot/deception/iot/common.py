"""What the IoT honeypots share: showing payloads and recognising download commands."""

import re
from dataclasses import dataclass

PREVIEW_CHARACTERS = 1024
BINARY_PREVIEW_BYTES = 64
DETECTION_CHARACTERS = 65_536
UPLOAD_THRESHOLD = 1024
"""Payloads of at least this many bytes are also recorded as uploaded files."""
EVIDENCE_LIMIT = 1024
RAW_PREVIEW_BYTES = 64

_DOWNLOADER = re.compile(r"\b(?:wget|curl|tftp|ftpget)\b", re.IGNORECASE)
_SOURCE = re.compile(r"(?:https?|t?ftp)://|\b\d{1,3}(?:\.\d{1,3}){3}\b", re.IGNORECASE)


@dataclass(frozen=True)
class Finding:
    """A recognised attack, reported as an ``exploit.attempt`` event."""

    rule_id: str
    category: str
    description: str
    confidence: str
    evidence: str


@dataclass(frozen=True)
class Enumeration:
    """Recognised reconnaissance, reported as a ``service.enumerated`` event."""

    rule_id: str
    category: str
    description: str


def payload_text(payload: bytes) -> str:
    """A payload as text for the record: shortened, binary shown as hex."""
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError:
        return f"<{len(payload)} bytes: {payload[:BINARY_PREVIEW_BYTES].hex()}>"
    if len(text) > PREVIEW_CHARACTERS:
        return f"{text[:PREVIEW_CHARACTERS]} ... ({len(payload)} bytes)"
    return text


def downloads_file(text: str) -> bool:
    """Whether text names a download tool and somewhere to download from."""
    return bool(_DOWNLOADER.search(text) and _SOURCE.search(text))
