import pytest

from honeypot.common.text import TRUNCATION_MARKER, decode_bytes, escape_control, truncate
from honeypot.common.timeutil import format_timestamp, utc_now


def test_escape_control_makes_line_breaks_visible() -> None:
    assert escape_control("a\r\nb\x00c\x1b[31m") == "a\\x0d\\x0ab\\x00c\\x1b[31m"


def test_escape_control_handles_unicode_separators_and_bidi() -> None:
    assert escape_control("x\u2028y\u202ez") == "x\\u2028y\\u202ez"


def test_escape_control_leaves_ordinary_text() -> None:
    assert escape_control("GET /index.php?q=café") == "GET /index.php?q=café"


def test_truncate_marks_cut_text() -> None:
    assert truncate("abcdef", 3) == "abc" + TRUNCATION_MARKER
    assert truncate("abc", 3) == "abc"


def test_truncate_rejects_negative_limit() -> None:
    with pytest.raises(ValueError, match="negative"):
        truncate("abc", -1)


def test_decode_bytes_never_fails_and_respects_limit() -> None:
    assert decode_bytes(b"ok\xff") == "ok\\xff"
    assert decode_bytes(b"abcdef", 3) == "abc"


def test_format_timestamp_is_fixed_width_utc() -> None:
    text = format_timestamp(utc_now())
    assert text.endswith("Z")
    assert len(text) == len("0000-00-00T00:00:00.000000Z")


def test_format_timestamp_requires_timezone() -> None:
    with pytest.raises(ValueError, match="timezone"):
        format_timestamp(utc_now().replace(tzinfo=None))
