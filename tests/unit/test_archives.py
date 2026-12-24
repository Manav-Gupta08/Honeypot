import bz2
import gzip
import io
import lzma
import struct
import tarfile
import zipfile

import pytest

from honeypot.malware_analysis.archives import MAX_LISTED, Budget, Member, Unpacked, members
from honeypot.malware_analysis.identify import identify
from tests.samples import ar, tar, zip_


def unpack(data: bytes, budget: Budget | None = None) -> tuple[list[Member], Unpacked]:
    info = Unpacked()
    return list(members(data, identify(data), budget or Budget(), info)), info


@pytest.mark.parametrize("make", [tar, zip_, ar])
def test_files_are_listed_with_their_content(make: object) -> None:
    files = {"a.sh": b"echo 1\n", "b": b"\0\x01"}
    found, info = unpack(make(files))  # type: ignore[operator]
    assert {item.name: item.data for item in found} == files
    assert (info.listed, info.incomplete, info.encrypted) == (2, "", False)


@pytest.mark.parametrize("compress", [gzip.compress, bz2.compress, lzma.compress])
def test_compressed_streams_are_joined(compress: object) -> None:
    data = compress(b"one ") + compress(b"two")  # type: ignore[operator]
    found, info = unpack(data)
    assert [item.data for item in found] == [b"one two"]
    assert info.incomplete == ""
    cut, info = unpack(data[:-3])
    assert info.incomplete in ("cut off", "damaged archive")
    assert cut[0].data.startswith(b"one ")


def test_gzip_names_its_content() -> None:
    output = io.BytesIO()
    with gzip.GzipFile("evil.sh", "wb", fileobj=output) as stream:
        stream.write(b"id\n")
    assert unpack(output.getvalue())[0][0].name == "evil.sh"


@pytest.mark.parametrize("compress", [gzip.compress, bz2.compress, lzma.compress])
def test_bombs_stop_at_the_limit(compress: object) -> None:
    bomb = compress(bytes(8 * 1024 * 1024))  # type: ignore[operator]
    budget = Budget(member_bytes=100_000)
    found, info = unpack(bomb, budget)
    assert len(found[0].data) == 100_000
    assert found[0].truncated
    assert info.incomplete == "unpacks to too much data"
    assert budget.total_bytes == Budget().total_bytes - 100_000


def test_members_share_one_budget() -> None:
    data = zip_({f"f{number}": bytes(1000) for number in range(20)})
    found, info = unpack(data, Budget(members=5))
    assert len(found) == 5
    assert info.incomplete == "too many files"
    found, info = unpack(data, Budget(total_bytes=2500))
    assert sum(len(item.data) for item in found) == 2500
    assert info.incomplete == "unpacks to too much data"


def test_entries_are_counted_up_to_a_limit() -> None:
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        for number in range(MAX_LISTED + 5):
            archive.writestr(f"d{number}/", b"")
    found, info = unpack(output.getvalue())
    assert found == []
    assert info.incomplete == "too many files"


def test_a_zip_that_understates_its_size_is_harmless() -> None:
    data = bytearray(zip_({"a": bytes(1_000_000)}))
    position = data.index(b"PK\x01\x02") + 24
    data[position : position + 4] = struct.pack("<I", 10)
    found, _ = unpack(bytes(data))
    assert sum(len(item.data) for item in found) <= 10


def test_paths_that_leave_the_directory_are_reported() -> None:
    names = {"../../etc/cron.d/x": b"a", "/etc/passwd": b"b", "ok/..x/y": b"c"}
    for make in (tar, zip_):
        _, info = unpack(make(names))
        assert info.unsafe_paths == ["../../etc/cron.d/x", "/etc/passwd"]
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w") as archive:
        link = tarfile.TarInfo("etc")
        link.type = tarfile.SYMTYPE
        link.linkname = "/etc"
        archive.addfile(link)
    assert unpack(output.getvalue())[1].unsafe_paths == ["etc -> /etc"]


def test_encrypted_members_are_reported() -> None:
    data = bytearray(zip_({"secret": b"x"}))
    data[data.index(b"PK\x01\x02") + 8] |= 1
    data[6] |= 1
    found, info = unpack(bytes(data))
    assert found == []
    assert info.encrypted


def test_symbol_tables_of_static_libraries_are_no_files() -> None:
    found, info = unpack(ar({"/": b"\0\0\0\0", "a.o/": b"x"}))
    assert [item.name for item in found] == ["a.o"]
    assert info.unsafe_paths == []


@pytest.mark.parametrize("make", [tar, zip_, ar])
def test_damaged_archives_raise_nothing(make: object) -> None:
    data = make({"a": b"hello" * 100, "b": b"x" * 700})  # type: ignore[operator]
    for size in range(8, len(data), 7):
        unpack(data[:size])
    for position in range(8, len(data), 5):
        unpack(data[:position] + b"\xff" + data[position + 1 :])
