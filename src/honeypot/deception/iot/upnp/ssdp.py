"""SSDP messages: HTTP requests and responses that fit one datagram."""

from honeypot.common.text import decode_bytes
from honeypot.deception.web.http.server import HTTPRequest

MAX_DATAGRAM_BYTES = 8192
MAX_HEADERS = 100
SEARCH_ALL = "ssdp:all"


class SSDPError(Exception):
    """A datagram that is not an SSDP request."""


class SSDPResponseError(SSDPError):
    """A datagram that is a response, which nobody should send to a device."""


def parse_request(data: bytes) -> HTTPRequest:
    if len(data) > MAX_DATAGRAM_BYTES:
        raise SSDPError(f"longer than {MAX_DATAGRAM_BYTES} bytes")
    head, _, body = data.partition(b"\r\n\r\n")
    lines = [line.rstrip("\r") for line in decode_bytes(head).split("\n")]
    if lines[0].startswith("HTTP/"):
        raise SSDPResponseError("message is a response")
    parts = lines[0].split(" ")
    if len(parts) != 3 or not parts[0] or not parts[1] or not parts[2].startswith("HTTP/"):
        raise SSDPError("not a request line")
    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        name, colon, value = line.partition(":")
        if not colon:
            if line.strip():
                raise SSDPError("header without a colon")
            continue
        if len(headers) == MAX_HEADERS:
            raise SSDPError(f"more than {MAX_HEADERS} headers")
        headers.append((name.strip(), value.strip()))
    return HTTPRequest(
        method=parts[0],
        target=parts[1],
        path=parts[1],
        query="",
        http_version=parts[2].removeprefix("HTTP/"),
        headers=tuple(headers),
        body=body,
        body_size=len(body),
        body_truncated=False,
        absolute_form=False,
    )


def search_response(target: str, unique_name: str, server: str, location: str) -> bytes:
    return (
        "HTTP/1.1 200 OK\r\n"
        "CACHE-CONTROL: max-age=120\r\n"
        f"ST: {target}\r\n"
        f"USN: {unique_name}\r\n"
        "EXT:\r\n"
        f"SERVER: {server}\r\n"
        f"LOCATION: {location}\r\n"
        "\r\n"
    ).encode("ascii")
