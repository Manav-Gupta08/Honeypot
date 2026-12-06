import json
import re

import pytest

from honeypot.deception.auth import CredentialRule
from honeypot.deception.database.common import (
    COMMON_PASSWORDS,
    Quota,
    SourceStates,
    candidate_passwords,
    detect_ransom_note,
    glob_match,
    login_allowed,
    regex_to_glob,
    with_parameters,
)
from honeypot.deception.database.redis.keyspace import Entry, Keyspace, entry_size
from honeypot.deception.database.redis.resp import (
    NULL_ARRAY,
    OK,
    Error,
    ProtocolError,
    RequestReader,
    Simple,
    encode,
    render_command,
    split_arguments,
)
from honeypot.network.stream import IncompleteMessageError, MessageTooLargeError, StreamBuffer


class ChunkStream:
    """A byte stream that returns fixed chunks, then end of stream."""

    def __init__(self, *chunks: bytes) -> None:
        self._chunks = list(chunks)
        self.written = bytearray()

    async def read(self, max_bytes: int = 65536) -> bytes:
        return self._chunks.pop(0) if self._chunks else b""

    async def write(self, data: bytes) -> None:
        self.written += data


# Quotas and per-source state


def test_quota_charges_up_to_its_limit() -> None:
    quota = Quota(10)
    assert quota.charge(6)
    assert not quota.charge(5)
    assert quota.charge(4)
    quota.release(20)
    assert quota.used == 0


def test_source_states_forget_the_least_recently_used_source() -> None:
    created: list[int] = []

    def factory() -> list[int]:
        created.append(1)
        return []

    states: SourceStates[list[int]] = SourceStates(factory, 2)
    first = states.get("a")
    states.get("b")
    assert states.get("a") is first
    states.get("c")
    assert len(states) == 2
    assert states.get("a") is first
    states.get("b")
    assert len(created) == 4


# Credentials


def test_candidate_passwords_put_rule_passwords_first() -> None:
    rules = [
        CredentialRule(username="deployer", password="hunter2"),
        CredentialRule(username="other", password="nope"),
        CredentialRule(username="*", password="*"),
    ]
    candidates = candidate_passwords(rules, "deployer")
    assert candidates[0] == "hunter2"
    assert "nope" not in candidates
    assert "*" not in candidates
    assert candidates[-1] == "deployer"
    assert len(candidates) == len(set(candidates))
    assert set(COMMON_PASSWORDS) <= set(candidates)


def test_login_allowed_uses_the_first_matching_rule() -> None:
    rules = [
        CredentialRule(username="root", password="toor", allow=False),
        CredentialRule(username="root", password="*"),
    ]
    assert not login_allowed(rules, "root", "toor")
    assert login_allowed(rules, "root", "anything")
    assert login_allowed(rules, "root", None)
    assert not login_allowed(rules, "admin", "anything")


def test_unknown_password_only_matches_a_wildcard_rule() -> None:
    rules = [CredentialRule(username="admin", password="secret")]
    assert login_allowed(rules, "admin", "secret")
    assert not login_allowed(rules, "admin", None)


def test_with_parameters_appends_json() -> None:
    text = with_parameters("SELECT $1, $2", ["a", 3])
    assert text == 'SELECT $1, $2\n-- parameters: ["a", 3]'
    assert json.loads(text.split("-- parameters: ", 1)[1]) == ["a", 3]


def test_ransom_note_detection() -> None:
    note = "All your data is backed up. Pay 0.01 BTC to 1BoatSLRHtKNngkdXEeobR76b53LETtpyT"
    finding = detect_ransom_note(["plain row", note], "row")
    assert finding is not None
    assert finding.confidence == "high"
    assert finding.location == "row"
    assert detect_ransom_note(["hello", "world"], "row") is None


# Glob patterns


@pytest.mark.parametrize(
    ("pattern", "text", "expected"),
    [
        (b"*", b"", True),
        (b"user:*", b"user:42", True),
        (b"user:*", b"session:42", False),
        (b"h?llo", b"hello", True),
        (b"h?llo", b"hllo", False),
        (b"h[ae]llo", b"hallo", True),
        (b"h[^e]llo", b"hello", False),
        (b"h[a-c]llo", b"hbllo", True),
        (b"h\\*llo", b"h*llo", True),
        (b"h\\*llo", b"hello", False),
        (b"*a*b*c", b"xxaxxbxxc", True),
        (b"*a*b*c", b"xxaxxcxxb", False),
    ],
)
def test_glob_match(pattern: bytes, text: bytes, expected: bool) -> None:
    assert glob_match(pattern, text) is expected


def test_glob_match_without_case() -> None:
    assert glob_match(b"USER:*", b"user:1", nocase=True)
    assert not glob_match(b"USER:*", b"user:1")


def test_glob_match_gives_up_on_costly_patterns() -> None:
    assert not glob_match(b"*a*a*a*a*a*a*b", b"a" * 5000)


@pytest.mark.parametrize(
    ("regex", "options", "expected"),
    [
        ("^admin$", "", (b"admin", False)),
        ("adm", "i", (b"*adm*", True)),
        ("^a.b", "", (b"a?b*", False)),
        ("^a.*b$", "", (b"a*b", False)),
        ("^a.+b$", "", (b"a?*b", False)),
        ("^[ab]c$", "", (b"[ab]c", False)),
        ("^a\\.b$", "", (b"a\\.b", False)),
        ("^(ad)min$", "", (b"admin", False)),
        ("^a\\*", "", (b"a\\**", False)),
    ],
)
def test_regex_to_glob(regex: str, options: str, expected: tuple[bytes, bool]) -> None:
    assert regex_to_glob(regex, options) == expected


@pytest.mark.parametrize("regex", ["a|b", "^(a|b)$", "^(ab)+$", "a+", "\\d", "[a-z]+", "a{2}"])
def test_regex_to_glob_refuses_complex_patterns(regex: str) -> None:
    assert regex_to_glob(regex, "") is None


# RESP


def test_encode_replies() -> None:
    assert encode(OK) == b"+OK\r\n"
    assert encode(Simple("a\r\nb")) == b"+a  b\r\n"
    assert encode(Error("ERR bad")) == b"-ERR bad\r\n"
    assert encode(7) == b":7\r\n"
    assert encode(True) == b":1\r\n"
    assert encode(b"hi") == b"$2\r\nhi\r\n"
    assert encode(None) == b"$-1\r\n"
    assert encode(NULL_ARRAY) == b"*-1\r\n"
    assert encode([b"a", 1, [None]]) == b"*3\r\n$1\r\na\r\n:1\r\n*1\r\n$-1\r\n"


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        (b"SET key value", [b"SET", b"key", b"value"]),
        (b"  GET   key  ", [b"GET", b"key"]),
        (b'SET k "a b\\n\\x41"', [b"SET", b"k", b"a b\nA"]),
        (b"SET k 'it\\'s'", [b"SET", b"k", b"it's"]),
        (b'SET k ""', [b"SET", b"k", b""]),
        (b"", []),
    ],
)
def test_split_arguments(line: bytes, expected: list[bytes]) -> None:
    assert split_arguments(line) == expected


@pytest.mark.parametrize("line", [b'SET k "open', b'SET k "a"b', b"SET k 'a'b"])
def test_split_arguments_refuses_unbalanced_quotes(line: bytes) -> None:
    with pytest.raises(ProtocolError, match="unbalanced quotes"):
        split_arguments(line)


def test_render_command_round_trips() -> None:
    arguments = [b"SET", b"key", b'a "b"\n\x00']
    rendered = render_command(arguments)
    assert rendered == 'SET key "a \\"b\\"\\n\\x00"'
    assert split_arguments(rendered.encode()) == arguments


async def test_request_reader_reads_multibulk_and_inline_requests() -> None:
    stream = ChunkStream(b"*2\r\n$3\r\nGET\r\n$1", b"\r\nk\r\n\r\nPING\r\n")
    reader = RequestReader(StreamBuffer(stream), max_arguments=8, max_bulk_bytes=64)
    assert await reader.read() == [b"GET", b"k"]
    assert await reader.read() == [b"PING"]
    assert await reader.read() is None


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"*9\r\n", "invalid multibulk length"),
        (b"*1\r\n$65\r\n", "invalid bulk length"),
        (b"*1\r\n:1\r\n", "expected '$', got ':'"),
        (b"*01\r\n", "invalid multibulk length"),
    ],
)
async def test_request_reader_refuses_bad_requests(data: bytes, message: str) -> None:
    reader = RequestReader(StreamBuffer(ChunkStream(data)), max_arguments=8, max_bulk_bytes=64)
    with pytest.raises(ProtocolError, match=re.escape(message)):
        await reader.read()


# Keyspace


def test_keyspace_expires_keys_and_releases_quota() -> None:
    now = [100.0]
    keyspace = Keyspace(Quota(1000), clock=lambda: now[0])
    entry = Entry(b"value", expires_at=110.0)
    assert keyspace.store(0, b"key", entry)
    assert keyspace.quota.used == entry_size(b"key", entry)
    assert keyspace.lookup(0, b"key") is entry
    now[0] = 110.0
    assert keyspace.lookup(0, b"key") is None
    assert keyspace.quota.used == 0


def test_keyspace_refuses_entries_over_quota() -> None:
    keyspace = Keyspace(Quota(64))
    assert not keyspace.store(0, b"key", Entry(b"x" * 100))
    assert keyspace.keys(0) == []
    assert keyspace.store(0, b"key", Entry(b"small"))
    keyspace.flush()
    assert keyspace.quota.used == 0


def test_keyspace_clone_is_independent() -> None:
    keyspace = Keyspace(Quota(1000))
    keyspace.store(1, b"list", Entry([b"a"]))
    other = keyspace.clone(Quota(1000))
    entry = other.lookup(1, b"list")
    assert entry is not None
    assert isinstance(entry.value, list)
    entry.value.append(b"b")
    original = keyspace.lookup(1, b"list")
    assert original is not None
    assert original.value == [b"a"]
    assert entry.type_name == "list"


# Stream buffer


async def test_stream_buffer_frames_lines_and_exact_reads() -> None:
    buffer = StreamBuffer(ChunkStream(b"ab", b"c\nde", b"f"))
    assert await buffer.peek(1) == b"a"
    assert await buffer.read_line(10) == b"abc"
    assert await buffer.read_exactly(3) == b"def"
    assert await buffer.read_exactly(1) is None


async def test_stream_buffer_reports_truncated_messages() -> None:
    buffer = StreamBuffer(ChunkStream(b"abc"))
    with pytest.raises(IncompleteMessageError):
        await buffer.read_exactly(5)
    with pytest.raises(MessageTooLargeError):
        await StreamBuffer(ChunkStream(b"x" * 20)).read_line(10)


async def test_stream_buffer_switch_hands_over_pending_bytes() -> None:
    buffer = StreamBuffer(ChunkStream(b"\x16rest"))
    assert await buffer.read_exactly(1) == b"\x16"
    assert buffer.pending == 4
    replacement = ChunkStream(b"next")
    assert buffer.switch(replacement) == b"rest"
    assert buffer.stream is replacement
    assert await buffer.read_exactly(4) == b"next"
