"""Reading the messages that mail honeypots receive.

Messages come from attackers and are untrusted. They are parsed once, within the size
limit the honeypot enforces, and only bounded summaries leave this module: header
fields, a text preview, links and a hash of each attachment. Nothing is decoded
beyond the transfer encoding, and nothing is ever opened, rendered or forwarded.
"""

import hashlib
import re
from dataclasses import dataclass, field
from email import policy
from email.message import Message
from email.parser import BytesParser

from honeypot.common.text import decode_bytes
from honeypot.telemetry.events import MAX_ATTACHMENTS, MAX_HEADERS, MAX_URLS

MAX_PARTS = 200
PREVIEW_BYTES = 4096
_URL = re.compile(r"https?://[^\s<>\"'\\)\]]{1,500}", re.IGNORECASE)
_URL_SCAN_BYTES = 262_144


@dataclass
class Attachment:
    filename: str | None
    content_type: str
    size: int
    sha256: str
    data: bytes = field(repr=False)


@dataclass
class ParsedMessage:
    headers: list[tuple[str, str]] = field(default_factory=list)
    subject: str | None = None
    message_id: str | None = None
    body_preview: str | None = None
    attachments: list[Attachment] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)


def _text(value: object) -> str:
    try:
        return str(value)
    except Exception:
        return ""


def _decoded_payload(part: Message) -> bytes:
    payload = part.get_payload(decode=True)
    return payload if isinstance(payload, bytes) else b""


def _charset_text(part: Message, payload: bytes) -> str:
    charset = part.get_content_charset() or "utf-8"
    try:
        return payload.decode(charset, errors="replace")
    except LookupError:
        return decode_bytes(payload)


def parse_message(raw: bytes) -> ParsedMessage:
    """Summarise a message. A message that cannot be parsed yields an empty summary."""
    result = ParsedMessage()
    try:
        message = BytesParser(policy=policy.default).parsebytes(raw)
    except Exception:  # Malformed input of every kind must still be recorded.
        return result
    try:
        for name, value in message.items():
            if len(result.headers) >= MAX_HEADERS:
                break
            result.headers.append((_text(name), _text(value)))
        result.subject = _text(message["subject"]) if message["subject"] is not None else None
        result.message_id = (
            _text(message["message-id"]) if message["message-id"] is not None else None
        )
        plain: str | None = None
        html: str | None = None
        scanned = 0
        for count, part in enumerate(message.walk()):
            if count >= MAX_PARTS:
                break
            if part.is_multipart():
                continue
            payload = _decoded_payload(part)
            content_type = part.get_content_type()
            filename = part.get_filename()
            is_text = content_type in ("text/plain", "text/html")
            if filename is not None or not is_text:
                if len(result.attachments) < MAX_ATTACHMENTS:
                    result.attachments.append(
                        Attachment(
                            _text(filename) if filename is not None else None,
                            content_type,
                            len(payload),
                            hashlib.sha256(payload).hexdigest(),
                            payload,
                        )
                    )
                continue
            text = _charset_text(part, payload[:_URL_SCAN_BYTES])
            if content_type == "text/plain" and plain is None:
                plain = text
            elif content_type == "text/html" and html is None:
                html = text
            if scanned < _URL_SCAN_BYTES and len(result.urls) < MAX_URLS:
                scanned += len(text)
                for match in _URL.finditer(text):
                    if match.group(0) not in result.urls:
                        result.urls.append(match.group(0))
                    if len(result.urls) >= MAX_URLS:
                        break
        body = plain if plain is not None else html
        if body is not None:
            result.body_preview = body[:PREVIEW_BYTES]
    except Exception:  # noqa: S110 - a summary built so far is better than none
        pass
    return result
