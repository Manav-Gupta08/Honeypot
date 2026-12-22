"""AWS Signature Version 4, and the chunked bodies that go with it.

The honeypot knows the secrets of the keys it accepts, so it can tell whether a
client really holds one. The signature is computed over the request as it arrived.
"""

import hashlib
import hmac
import re
from collections.abc import Iterable
from dataclasses import dataclass
from urllib.parse import unquote

from honeypot.deception.web.http.server import HTTPRequest

ALGORITHM = "AWS4-HMAC-SHA256"
MAX_SIGNED_HEADERS = 64
_UNSIGNED = "UNSIGNED-PAYLOAD"
_FIELD = re.compile(r"(Credential|SignedHeaders|Signature)=([^,\s]{1,2048})")
_CHUNK = re.compile(rb"([0-9a-fA-F]{1,8})(?:;[^\r\n]{0,256})?\r\n")


@dataclass(frozen=True)
class SignedRequest:
    """The parts of a version 4 signature."""

    key_id: str
    date: str
    region: str
    service: str
    signed_headers: tuple[str, ...]
    signature: str
    timestamp: str
    payload_hash: str
    presigned: bool = False


def _query_pairs(query: str) -> list[tuple[str, str]]:
    pairs = (part.partition("=") for part in query.split("&") if part)
    return [(name, value) for name, _, value in pairs]


def read_signature(request: HTTPRequest) -> SignedRequest | None:
    """The version 4 signature in the headers or the query of a request."""
    authorization = request.header("authorization") or ""
    if authorization.startswith(ALGORITHM):
        fields = dict(_FIELD.findall(authorization))
        timestamp = request.header("x-amz-date") or ""
        payload = request.header("x-amz-content-sha256")
        payload = payload or hashlib.sha256(request.body).hexdigest()
        presigned = False
    else:
        query = {name: unquote(value) for name, value in _query_pairs(request.query)}
        if query.get("X-Amz-Algorithm") != ALGORITHM:
            return None
        fields = {
            name: query.get(f"X-Amz-{name}", "")
            for name in ("Credential", "SignedHeaders", "Signature")
        }
        timestamp = query.get("X-Amz-Date", "")
        payload = _UNSIGNED
        presigned = True
    # A key ID never holds a slash, so what precedes the last four parts is the key ID.
    scope = fields.get("Credential", "").rsplit("/", 4)
    if len(scope) != 5:
        return None
    headers = fields.get("SignedHeaders", "").lower().split(";")
    return SignedRequest(
        key_id=scope[0],
        date=scope[1],
        region=scope[2],
        service=scope[3],
        signed_headers=tuple(headers[:MAX_SIGNED_HEADERS]),
        signature=fields.get("Signature", ""),
        timestamp=timestamp,
        payload_hash=payload,
        presigned=presigned,
    )


def old_key_id(request: HTTPRequest) -> str | None:
    """The access key ID of a version 2 signature, which newer regions refuse."""
    authorization = request.header("authorization") or ""
    if authorization.startswith("AWS "):
        return authorization[4:].partition(":")[0]
    query = dict(_query_pairs(request.query))
    return unquote(query["AWSAccessKeyId"]) if "AWSAccessKeyId" in query else None


def _canonical_headers(request: HTTPRequest, names: Iterable[str]) -> str:
    lines = []
    for name in names:
        values = [value for key, value in request.headers if key.lower() == name]
        lines.append(f"{name}:{','.join(' '.join(value.split()) for value in values)}\n")
    return "".join(lines)


def _mac(key: bytes, text: str) -> bytes:
    return hmac.new(key, text.encode(), hashlib.sha256).digest()


def expected_signature(request: HTTPRequest, signed: SignedRequest, secret: str) -> str:
    """The signature that a client holding ``secret`` gives the request."""
    pairs = sorted(
        (name, value)
        for name, value in _query_pairs(request.query)
        if name != "X-Amz-Signature" or not signed.presigned
    )
    canonical = "\n".join(
        (
            request.method,
            request.path,
            "&".join(f"{name}={value}" for name, value in pairs),
            _canonical_headers(request, signed.signed_headers),
            ";".join(signed.signed_headers),
            signed.payload_hash,
        )
    )
    scope = f"{signed.date}/{signed.region}/{signed.service}/aws4_request"
    digest = hashlib.sha256(canonical.encode()).hexdigest()
    text = f"{ALGORITHM}\n{signed.timestamp}\n{scope}\n{digest}"
    key = f"AWS4{secret}".encode()
    for part in (signed.date, signed.region, signed.service, "aws4_request"):
        key = _mac(key, part)
    return _mac(key, text).hex()


def is_valid(request: HTTPRequest, signed: SignedRequest, secret: str) -> bool:
    expected = expected_signature(request, signed, secret)
    return hmac.compare_digest(expected.encode(), signed.signature.encode(errors="replace"))


def read_payload(request: HTTPRequest) -> bytes:
    """The body of a request without the chunk framing that uploads may use."""
    encoding = (request.header("content-encoding") or "").lower()
    payload = request.header("x-amz-content-sha256") or ""
    if "aws-chunked" not in encoding and not payload.startswith("STREAMING-"):
        return request.body
    data = bytearray()
    position = 0
    while match := _CHUNK.match(request.body, position):
        size = int(match.group(1), 16)
        if size == 0:
            break
        data += request.body[match.end() : match.end() + size]
        position = match.end() + size + 2
    return bytes(data)
