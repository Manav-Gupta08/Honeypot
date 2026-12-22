"""Tar archives that clients send to a Docker engine and get from it."""

import io
import posixpath
import tarfile
import zlib
from collections.abc import Iterator
from dataclasses import dataclass

from honeypot.deception.system.filesystem import Node

MAX_ARCHIVE_BYTES = 8 * 1024 * 1024
"""Most bytes a compressed archive may unpack to."""
MAX_MEMBERS = 1000
MAX_PACKED_BYTES = 4 * 1024 * 1024


@dataclass(frozen=True)
class ArchiveFile:
    path: str
    data: bytes
    mode: int


def _unpack(data: bytes) -> bytes:
    """Undo gzip compression, giving up on archives that unpack to too much."""
    if not data.startswith(b"\x1f\x8b"):
        return data
    try:
        return zlib.decompressobj(wbits=31).decompress(data, MAX_ARCHIVE_BYTES)
    except zlib.error:
        return b""


def read_archive(data: bytes) -> list[ArchiveFile]:
    """The regular files of a plain or gzip compressed archive, as far as it can be read."""
    files: list[ArchiveFile] = []
    total = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(_unpack(data)), mode="r:") as archive:
            for count, member in enumerate(archive):
                if count >= MAX_MEMBERS:
                    break
                if not member.isreg() or member.size > MAX_ARCHIVE_BYTES - total:
                    continue
                handle = archive.extractfile(member)
                content = handle.read(MAX_ARCHIVE_BYTES - total) if handle is not None else b""
                total += len(content)
                # Joining to the root first keeps ".." from leading above it.
                path = posixpath.normpath("/" + member.name.lstrip("/"))
                files.append(ArchiveFile(path, content, member.mode & 0o777))
    except (tarfile.TarError, EOFError, ValueError, OverflowError, OSError):
        pass
    return files


def _members(node: Node, name: str) -> Iterator[tuple[tarfile.TarInfo, bytes]]:
    todo = [(node, name)]
    while todo:
        item, path = todo.pop()
        info = tarfile.TarInfo(path)
        info.mode, info.uid, info.gid, info.mtime = item.mode, item.uid, item.gid, int(item.mtime)
        data = b""
        if item.is_dir:
            info.type = tarfile.DIRTYPE
            todo.extend((child, f"{path}/{child.name}") for child in item.children.values())
        elif item.kind == "link":
            info.type, info.linkname = tarfile.SYMTYPE, item.target
        elif item.is_file:
            data = item.data
            info.size = len(data)
        else:
            continue
        yield info, data


def write_archive(node: Node, name: str) -> bytes:
    """An archive of a file or directory of a simulated system."""
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w") as archive:
        for count, (info, data) in enumerate(_members(node, name)):
            if count >= MAX_MEMBERS or output.tell() + len(data) > MAX_PACKED_BYTES:
                break
            archive.addfile(info, io.BytesIO(data))
    return output.getvalue()
