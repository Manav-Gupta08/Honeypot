import h11
import pytest

from honeypot.deception.web.http.server import (
    HTTPRequest,
    normalize_path,
    request_head_size,
    split_target,
    wants_keep_alive,
)


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("/a/b?x=1", ("/a/b", "x=1", False)),
        ("/a#frag", ("/a", "", False)),
        ("/a?x=1#frag", ("/a", "x=1", False)),
        ("http://example.org/p?q=1", ("/p", "q=1", True)),
        ("http://example.org", ("/", "", True)),
        ("HTTPS://[::1/x", ("/", "", True)),
        ("*", ("*", "", False)),
    ],
)
def test_split_target(target: str, expected: tuple[str, str, bool]) -> None:
    assert split_target(target) == expected


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("/", "/"),
        ("/a//b", "/a/b"),
        ("/a/./b/", "/a/b/"),
        ("/a/b/../c", "/a/c"),
        ("/a/b/..", "/a/"),
        ("/wp-login%2Ephp", "/wp-login.php"),
        ("/..", None),
        ("/a/../../etc/passwd", None),
        ("/%2e%2e/x", None),
        ("relative", None),
        ("/a%00b", None),
    ],
)
def test_normalize_path(raw: str, expected: str | None) -> None:
    assert normalize_path(raw) == expected


def request(version: str, connection: str | None = None) -> HTTPRequest:
    headers = (("Connection", connection),) if connection is not None else ()
    return HTTPRequest(
        method="GET",
        target="/",
        path="/",
        query="",
        http_version=version,
        headers=headers,
        body=b"",
        body_size=0,
        body_truncated=False,
        absolute_form=False,
    )


def test_keep_alive_negotiation() -> None:
    assert wants_keep_alive(request("1.1"))
    assert wants_keep_alive(request("1.1", "keep-alive"))
    assert not wants_keep_alive(request("1.1", "Keep-Alive, Close"))
    assert not wants_keep_alive(request("1.0"))
    assert not wants_keep_alive(request("1.0", "keep-alive"))


def test_header_lookup_is_case_insensitive() -> None:
    assert request("1.1", "close").header("CONNECTION") == "close"
    assert request("1.1").header("connection") is None


def test_request_head_size_matches_the_wire_format() -> None:
    wire = b"GET /index.html HTTP/1.1\r\nHost: example.org\r\nAccept: */*\r\n\r\n"
    conn = h11.Connection(h11.SERVER)
    conn.receive_data(wire)
    event = conn.next_event()
    assert isinstance(event, h11.Request)
    assert request_head_size(event) == len(wire)
