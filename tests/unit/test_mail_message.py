import hashlib
import time

from honeypot.deception.mail.message import parse_message


def test_headers_subject_and_links() -> None:
    raw = (
        b"From: a@b.test\r\nSubject: =?utf-8?q?Caf=C3=A9?=\r\nMessage-ID: <1@b.test>\r\n"
        b"Content-Type: text/plain\r\n\r\nSee https://evil.test/a?b=1 and http://evil.test/c.\r\n"
    )
    parsed = parse_message(raw)
    assert parsed.subject == "Café"
    assert parsed.message_id == "<1@b.test>"
    assert ("From", "a@b.test") in parsed.headers
    assert parsed.urls == ["https://evil.test/a?b=1", "http://evil.test/c."]
    assert parsed.body_preview is not None
    assert parsed.body_preview.startswith("See https")


def test_attachments_are_hashed_not_kept() -> None:
    raw = (
        b"Content-Type: multipart/mixed; boundary=XX\r\n\r\n--XX\r\n"
        b"Content-Type: text/plain\r\n\r\n"
        b"hello\r\n--XX\r\nContent-Type: application/zip\r\nContent-Transfer-Encoding: base64\r\n"
        b'Content-Disposition: attachment; filename="a.zip"\r\n\r\nUEsDBA==\r\n--XX--\r\n'
    )
    parsed = parse_message(raw)
    (attachment,) = parsed.attachments
    assert attachment.filename == "a.zip"
    assert attachment.content_type == "application/zip"
    assert attachment.size == 4
    assert attachment.sha256 == hashlib.sha256(b"PK\x03\x04").hexdigest()
    assert parsed.body_preview == "hello"


def test_html_only_message_uses_html_for_the_preview() -> None:
    parsed = parse_message(b'Content-Type: text/html\r\n\r\n<a href="http://x.test/p">x</a>\r\n')
    assert parsed.urls == ["http://x.test/p"]
    assert parsed.body_preview is not None


def test_garbage_does_not_raise() -> None:
    for raw in (b"", b"\x00\xff" * 500, b"Subject\r\n\r\n", b"Content-Type: multipart/x\r\n\r\n"):
        parse_message(raw)


def test_deeply_nested_parts_are_bounded() -> None:
    raw = b"".join(
        b"Content-Type: multipart/mixed; boundary=b%d\r\n\r\n--b%d\r\n" % (n, n)
        for n in range(2000)
    )
    started = time.monotonic()
    parse_message(raw)
    assert time.monotonic() - started < 5


def test_many_urls_and_headers_are_capped() -> None:
    raw = b"".join(b"X-%d: v\r\n" % n for n in range(500)) + b"\r\n" + b"http://a.test/x " * 5000
    parsed = parse_message(raw)
    assert len(parsed.headers) == 100
    assert len(parsed.urls) <= 50
