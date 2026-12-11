import struct
import uuid

import pytest
from pydantic import ValidationError

from honeypot.deception.files.smb.files import (
    Budget,
    PathError,
    QuotaError,
    ShareTree,
    split_path,
    wildcard_match,
)
from honeypot.deception.files.smb.rpc import (
    FAULT,
    NCA_S_UNKNOWN_IF,
    NDR,
    SRVSVC,
    RPCError,
    RPCPipe,
    Server,
    Share,
    share_enum_response,
)
from honeypot.deception.files.smb.settings import ShareSettings, SMBSettings, check_path
from honeypot.deception.files.smb.status import (
    STATUS_ACCESS_DENIED,
    STATUS_INVALID_PARAMETER,
    STATUS_OBJECT_NAME_COLLISION,
    STATUS_OBJECT_NAME_INVALID,
)

# DCE/RPC


SERVER = Server(
    "FILESRV01",
    "",
    (6, 1),
    (Share("ADMIN$", "Remote Admin"), Share("Public", "Shared"), Share("IPC$", "", ipc=True)),
)


def bind(interface: uuid.UUID, call_id: int = 1, max_recv: int = 4280) -> bytes:
    context = struct.pack("<HBB", 0, 1, 0) + interface.bytes_le + struct.pack("<I", 3)
    context += NDR.bytes_le + struct.pack("<I", 2)
    body = struct.pack("<HHIBBH", 4280, max_recv, 0, 1, 0, 0) + context
    return struct.pack("<BBBBIHHI", 5, 0, 11, 3, 0x10, 16 + len(body), 0, call_id) + body


def request(opnum: int, stub: bytes, *, flags: int = 3, call_id: int = 2) -> bytes:
    body = struct.pack("<IHH", len(stub), 0, opnum) + stub
    return struct.pack("<BBBBIHHI", 5, 0, 0, flags, 0x10, 16 + len(body), 0, call_id) + body


def enum_stub(level: int) -> bytes:
    return struct.pack("<I", 0) + struct.pack("<IIIIII", level, level, 0x20004, 0, 0, 0xFFFFFFFF)


def new_pipe() -> tuple[RPCPipe, list[str], list[str]]:
    binds: list[str] = []
    calls: list[str] = []
    pipe = RPCPipe(
        "srvsvc",
        SERVER,
        on_bind=lambda name, _: binds.append(name),
        on_call=lambda call: calls.append(f"{call.interface}:{call.operation}"),
    )
    return pipe, binds, calls


def test_share_enumeration_lists_every_share() -> None:
    pipe, binds, calls = new_pipe()
    pipe.write(bind(SRVSVC))
    ack, more = pipe.read(4280)
    assert not more
    assert ack[2] == 12
    pipe.write(request(15, enum_stub(1)))
    response, _ = pipe.read(4280)
    assert response[2] == 2
    stub = response[24:]
    for name in ("ADMIN$", "Public", "IPC$"):
        assert name.encode("utf-16-le") in stub
    assert struct.unpack_from("<I", stub, len(stub) - 4)[0] == 0
    assert binds == ["srvsvc"]
    assert calls == ["srvsvc:NetrShareEnum"]


def test_share_types_mark_administrative_shares() -> None:
    assert Share("ADMIN$", "").share_type == 0x80000000
    assert Share("C$", "").share_type == 0x80000000
    assert Share("IPC$", "", ipc=True).share_type == 0x80000003
    assert Share("Backup$", "").share_type == 0
    assert Share("Public", "").share_type == 0


def test_share_enumeration_at_other_levels_is_refused() -> None:
    assert struct.unpack("<IIIIII", share_enum_response(SERVER, 502))[-1] == 5
    assert struct.unpack("<IIIIII", share_enum_response(SERVER, 7))[-1] == 124


def test_responses_are_fragmented_to_the_clients_size() -> None:
    shares = tuple(Share(f"Share{index:03}", "x" * 40) for index in range(60))
    pipe = RPCPipe("srvsvc", Server("S", "", (6, 1), shares), lambda *_: None, lambda _: None)
    pipe.write(bind(SRVSVC, max_recv=1024))
    pipe.read(4280)
    pipe.write(request(15, enum_stub(1)))
    fragments = []
    while pipe.output:
        length = struct.unpack_from("<H", pipe.output, 8)[0]
        fragments.append(pipe.read(length)[0])
    assert len(fragments) > 1
    assert all(len(fragment) <= 1024 for fragment in fragments)
    assert fragments[0][3] & 1
    assert fragments[-1][3] & 2
    stub = b"".join(fragment[24:] for fragment in fragments)
    assert struct.unpack_from("<I", fragments[0], 16)[0] == len(stub)


def test_requests_in_fragments_are_reassembled() -> None:
    pipe, _, calls = new_pipe()
    pipe.write(bind(SRVSVC))
    pipe.read(4280)
    stub = enum_stub(1)
    pipe.write(request(15, stub[:8], flags=1) + request(15, stub[8:], flags=2))
    response, _ = pipe.read(4280)
    assert response[2] == 2
    assert calls == ["srvsvc:NetrShareEnum"]


def test_other_interfaces_are_recorded_and_refused() -> None:
    pipe, binds, calls = new_pipe()
    samr = uuid.UUID("12345778-1234-abcd-ef00-0123456789ac")
    pipe.write(bind(samr))
    ack, _ = pipe.read(4280)
    assert struct.unpack_from("<H", ack, len(ack) - 24)[0] == 2
    pipe.write(request(1, b""))
    fault, _ = pipe.read(4280)
    assert fault[2] == FAULT
    assert struct.unpack_from("<I", fault, 24)[0] == NCA_S_UNKNOWN_IF
    assert binds == ["samr"]
    assert calls == []


@pytest.mark.parametrize(
    "pdu",
    [
        b"\x04\x00\x0b\x03\x10\x00\x00\x00\x10\x00\x00\x00\x01\x00\x00\x00",
        b"\x05\x00\x0b\x03\x00\x00\x00\x00\x10\x00\x00\x00\x01\x00\x00\x00",
        b"\x05\x00\x0b\x03\x10\x00\x00\x00\x08\x00\x00\x00\x01\x00\x00\x00",
        b"\x05\x00\x0b\x03\x10\x00\x00\x00\x20\x00\x00\x00\x01\x00\x00\x00"
        + bytes(8)
        + b"\x01"
        + bytes(7),
    ],
)
def test_malformed_pdus_are_refused(pdu: bytes) -> None:
    pipe, _, _ = new_pipe()
    with pytest.raises(RPCError):
        pipe.write(pdu)


def test_oversized_requests_are_refused() -> None:
    pipe, _, _ = new_pipe()
    pipe.write(bind(SRVSVC))
    pipe.write(request(15, bytes(4000), flags=1))
    for _ in range(15):
        pipe.write(request(15, bytes(4000), flags=0))
    with pytest.raises(RPCError):
        pipe.write(request(15, bytes(4000), flags=0))


def test_truncated_calls_fault_instead_of_failing() -> None:
    pipe, _, _ = new_pipe()
    pipe.write(bind(SRVSVC))
    pipe.read(4280)
    pipe.write(request(15, struct.pack("<II", 0x20000, 5000)))
    fault, _ = pipe.read(4280)
    assert fault[2] == FAULT


# Files


def tree(**settings: object) -> ShareTree:
    share = ShareSettings.model_validate({"name": "Public", "writable": True, **settings})
    return ShareTree(share, 133_000_000_000_000_000, Budget(bytes_left=100, files_left=3))


def test_seeded_files_are_found_ignoring_case() -> None:
    files = tree(files={"Reports/q1.txt": "hello"}, directories=["Scans"])
    node = files.lookup(["REPORTS", "Q1.TXT"])
    assert node is not None
    assert bytes(node.data) == b"hello"
    assert node.name == "q1.txt"
    assert files.lookup(["scans"]) is not None
    assert files.lookup(["reports", "q1.txt", "x"]) is None


def test_writes_stay_within_the_budget() -> None:
    files = tree()
    node = files.create(["a.bin"], is_dir=False, now=1)
    files.write(node, 0, b"x" * 60, 2)
    with pytest.raises(QuotaError):
        files.write(node, 60, b"y" * 41, 3)
    files.write(node, 10, b"z" * 50, 3)
    assert files.budget.bytes_left == 40
    with pytest.raises(QuotaError):
        files.write(node, 200, b"!", 4)
    files.truncate(node, 0, 5)
    assert files.budget.bytes_left == 100
    files.create(["b"], is_dir=True, now=6)
    files.create(["b", "c"], is_dir=False, now=6)
    with pytest.raises(QuotaError):
        files.create(["d"], is_dir=False, now=6)


def test_renames_behave_as_on_windows() -> None:
    files = tree(files={"a.txt": "a", "b.txt": "b"}, directories=["dir\\sub"])
    files.rename(["a.txt"], ["A.TXT"], replace=True)
    node = files.lookup(["a.txt"])
    assert node is not None
    assert node.name == "A.TXT"
    with pytest.raises(PathError) as collision:
        files.rename(["a.txt"], ["b.txt"], replace=False)
    assert collision.value.status == STATUS_OBJECT_NAME_COLLISION
    files.rename(["a.txt"], ["b.txt"], replace=True)
    assert files.lookup(["a.txt"]) is None
    assert bytes(files.lookup(["b.txt"]).data) == b"a"  # type: ignore[union-attr]
    with pytest.raises(PathError) as into_itself:
        files.rename(["dir"], ["dir", "sub", "dir"], replace=False)
    assert into_itself.value.status == STATUS_INVALID_PARAMETER
    with pytest.raises(PathError) as over_directory:
        files.rename(["b.txt"], ["dir"], replace=True)
    assert over_directory.value.status == STATUS_ACCESS_DENIED
    files.rename(["dir", "sub"], ["moved"], replace=False)
    assert files.lookup(["moved"]) is not None


@pytest.mark.parametrize("path", ["..", "a\\..\\b", "a:b", "a*", "a?", 'a"', "a\x01", "x" * 256])
def test_invalid_paths_are_refused(path: str) -> None:
    with pytest.raises(PathError) as error:
        split_path(path)
    assert error.value.status == STATUS_OBJECT_NAME_INVALID


def test_paths_are_split_on_backslashes() -> None:
    assert split_path("\\a\\\\b\\") == ["a", "b"]
    assert split_path("") == []


@pytest.mark.parametrize(
    ("pattern", "name", "expected"),
    [
        ("*", "anything", True),
        ("*.*", "noextension", True),
        ("*.txt", "README.TXT", True),
        ("*.txt", "readme.txt.bak", False),
        ("re?dme.*", "readme.md", True),
        ("a*b*c", "aXXbYYc", True),
        ("a*b*c", "aXXbYY", False),
        ("exact", "exact", True),
        ("exact", "exactly", False),
    ],
)
def test_wildcards(pattern: str, name: str, expected: bool) -> None:
    assert wildcard_match(pattern, name) is expected


def test_wildcards_are_linear_on_hostile_patterns() -> None:
    assert not wildcard_match("*a" * 100 + "b", "a" * 255)


# Settings


@pytest.mark.parametrize("path", ["..", "a/../b", "", "a:b", "trailing.", "trailing "])
def test_configured_paths_are_checked(path: str) -> None:
    with pytest.raises(ValueError, match="not a valid path"):
        check_path(path)


def test_configured_paths_use_backslashes() -> None:
    assert check_path("/Budget/2024/plan.csv") == "Budget\\2024\\plan.csv"


def test_settings_are_validated() -> None:
    assert SMBSettings().version_numbers == (6, 1, 7601)
    with pytest.raises(ValidationError):
        SMBSettings(os_version="6.1.70000")
    with pytest.raises(ValidationError):
        SMBSettings(os_version="300.1.1")
    with pytest.raises(ValidationError):
        SMBSettings(shares=(ShareSettings(name="Data"), ShareSettings(name="DATA")))
    with pytest.raises(ValidationError):
        ShareSettings(name="IPC$")
    with pytest.raises(ValidationError):
        ShareSettings(name="bad/name")
    with pytest.raises(ValidationError):
        SMBSettings(netbios_name="NAME-LONGER-THAN-15")
