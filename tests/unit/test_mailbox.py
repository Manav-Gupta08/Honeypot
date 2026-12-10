from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from honeypot.deception.mail.imap.parser import ParseError, parse_set, tokenize
from honeypot.deception.mail.mailbox import DecoyMessage, MailboxSettings, build_mailbox

NOW = datetime(2030, 1, 15, 12, 0, tzinfo=UTC)


def test_mailbox_is_built_oldest_first_for_the_user() -> None:
    messages = build_mailbox(MailboxSettings(), "Alice Smith!", NOW)
    assert [m.number for m in messages] == [1, 2, 3]
    assert messages[0].received < messages[1].received < messages[2].received
    assert b"To: AliceSmith@example.com\r\n" in messages[0].raw
    assert messages[0].raw.count(b"\r\n\r\n") >= 1
    assert all(b"\n" not in m.header.replace(b"\r\n", b"") for m in messages)
    assert len({m.sha256 for m in messages}) == 3


def test_line_breaks_in_headers_are_refused() -> None:
    for bad in ("a\r\nBcc: x@y.test", "tab\there", "café"):
        with pytest.raises(ValidationError):
            DecoyMessage(sender="a@b.test", subject=bad, body="x")
        with pytest.raises(ValidationError):
            DecoyMessage(sender=bad, subject="s", body="x")


def test_body_line_endings_are_normalised() -> None:
    settings = MailboxSettings(
        messages=(DecoyMessage(sender="a@b.test", subject="s", body="one\ntwo\r\nthree\rfour"),)
    )
    (message,) = build_mailbox(settings, "u", NOW)
    assert message.text == b"one\r\ntwo\r\nthree\r\nfour"


def test_tokenizer_handles_atoms_strings_lists_and_sections() -> None:
    tokens = tokenize('INBOX "a \\"quoted\\" name" (FLAGS (\\Seen)) BODY[HEADER.FIELDS (A B)]<0.5>')
    assert tokens == [
        "INBOX",
        'a "quoted" name',
        ["FLAGS", ["\\Seen"]],
        "BODY[HEADER.FIELDS (A B)]<0.5>",
    ]


@pytest.mark.parametrize("text", ["(", ")", '"open', "BODY[x", "(" * 20 + ")" * 20])
def test_tokenizer_rejects_malformed_input(text: str) -> None:
    with pytest.raises(ParseError):
        tokenize(text)


def test_tokenizer_limits_the_number_of_arguments() -> None:
    with pytest.raises(ParseError):
        tokenize("a " * 2000)


def test_sequence_sets() -> None:
    assert parse_set("1:3,5", 10) == [1, 2, 3, 5]
    assert parse_set("*", 4) == [4]
    assert parse_set("3:1", 5) == [1, 2, 3]
    assert parse_set("2:*", 4) == [2, 3, 4]
    assert parse_set("8:20", 10) == [8, 9, 10]
    assert parse_set("1,,2", 10) is None
    assert parse_set("a", 10) is None
    assert parse_set("1:2:3", 10) is None
    assert parse_set(",".join(["1"] * 2000), 10) is None
