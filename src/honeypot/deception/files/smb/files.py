"""In-memory file trees of the decoy shares.

Each connection gets its own copy of every share, built from the settings. Writes go
to memory only, within the connection's byte and file budget, and vanish when the
connection ends.
"""

import itertools
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime

from honeypot.deception.files.smb.settings import ShareSettings
from honeypot.deception.files.smb.status import (
    STATUS_ACCESS_DENIED,
    STATUS_INVALID_PARAMETER,
    STATUS_OBJECT_NAME_COLLISION,
    STATUS_OBJECT_NAME_INVALID,
    STATUS_OBJECT_NAME_NOT_FOUND,
    STATUS_OBJECT_PATH_NOT_FOUND,
    STATUS_OBJECT_PATH_SYNTAX_BAD,
)

FILE_ATTRIBUTE_READONLY = 0x01
FILE_ATTRIBUTE_HIDDEN = 0x02
FILE_ATTRIBUTE_DIRECTORY = 0x10
FILE_ATTRIBUTE_ARCHIVE = 0x20
_EPOCH_DIFFERENCE = 11_644_473_600
_INVALID_PART = re.compile(r"[\x00-\x1f\"*/:<>?\\|]")
MAX_NAME = 255
MAX_DEPTH = 32


def filetime(moment: datetime) -> int:
    """A Windows FILETIME: 100-nanosecond intervals since 1601."""
    return int((moment.timestamp() + _EPOCH_DIFFERENCE) * 10_000_000)


def now_filetime() -> int:
    return filetime(datetime.now(UTC))


class PathError(Exception):
    """A path that names nothing, or that is not a valid Windows path."""

    def __init__(self, status: int) -> None:
        super().__init__(hex(status))
        self.status = status


class QuotaError(Exception):
    """The connection has written or created as much as it may."""


@dataclass
class Budget:
    bytes_left: int
    files_left: int


_ids = itertools.count(0x1000)


@dataclass
class Node:
    name: str
    is_dir: bool
    created: int
    modified: int
    data: bytearray = field(default_factory=bytearray)
    children: dict[str, "Node"] = field(default_factory=dict)
    file_id: int = field(default_factory=lambda: next(_ids))
    written: bool = False
    """Changed by this connection: recorded as an upload when closed."""
    delete_pending: bool = False

    @property
    def size(self) -> int:
        return 0 if self.is_dir else len(self.data)

    @property
    def allocation(self) -> int:
        return (self.size + 4095) // 4096 * 4096

    @property
    def attributes(self) -> int:
        return FILE_ATTRIBUTE_DIRECTORY if self.is_dir else FILE_ATTRIBUTE_ARCHIVE


def split_path(path: str) -> list[str]:
    """Split a path as an SMB client sends it, refusing names Windows would refuse."""
    parts = [part for part in path.split("\\") if part]
    if len(parts) > MAX_DEPTH:
        raise PathError(STATUS_OBJECT_PATH_SYNTAX_BAD)
    for part in parts:
        if part in (".", "..") or len(part) > MAX_NAME or _INVALID_PART.search(part):
            raise PathError(STATUS_OBJECT_NAME_INVALID)
    return parts


def _folded(parts: list[str]) -> list[str]:
    return [part.lower() for part in parts]


class ShareTree:
    """The files of one share, as one connection sees them."""

    def __init__(self, settings: ShareSettings, now: int, budget: Budget) -> None:
        self.settings = settings
        self.budget = budget
        day = 864_000_000_000
        self.root = Node("", True, now - 400 * day, now - 9 * day)
        for index, path in enumerate(settings.directories):
            self._seed(path, None, now - (200 - index % 150) * day)
        for index, (path, content) in enumerate(settings.files.items()):
            self._seed(path, content.encode("utf-8"), now - (60 - index % 50) * day)

    def _seed(self, path: str, content: bytes | None, moment: int) -> None:
        node = self.root
        parts = path.split("\\")
        for position, part in enumerate(parts):
            last = position == len(parts) - 1
            child = node.children.get(part.lower())
            if child is None:
                is_dir = not last or content is None
                child = Node(part, is_dir, moment, moment)
                node.children[part.lower()] = child
            node = child
        if content is not None and not node.is_dir:
            node.data = bytearray(content)

    @property
    def writable(self) -> bool:
        return self.settings.writable

    def lookup(self, parts: list[str]) -> Node | None:
        node = self.root
        for part in parts:
            if not node.is_dir:
                return None
            child = node.children.get(part.lower())
            if child is None:
                return None
            node = child
        return node

    def parent(self, parts: list[str]) -> Node | None:
        """The directory that holds ``parts``, if it exists."""
        directory = self.lookup(parts[:-1])
        return directory if directory is not None and directory.is_dir else None

    def create(self, parts: list[str], *, is_dir: bool, now: int) -> Node:
        if self.budget.files_left <= 0:
            raise QuotaError
        directory = self.parent(parts)
        if directory is None or not parts:
            raise QuotaError
        self.budget.files_left -= 1
        node = Node(parts[-1], is_dir, now, now, written=not is_dir)
        directory.children[parts[-1].lower()] = node
        directory.modified = now
        return node

    def remove(self, parts: list[str]) -> None:
        directory = self.parent(parts)
        if directory is not None and parts:
            node = directory.children.pop(parts[-1].lower(), None)
            if node is not None and not node.is_dir:
                self.budget.bytes_left += len(node.data)

    def rename(self, source: list[str], target: list[str], *, replace: bool) -> None:
        """Move ``source`` to ``target``. Raises :class:`PathError` as Windows would."""
        node = self.lookup(source)
        old_parent = self.parent(source)
        new_parent = self.parent(target)
        if node is None or old_parent is None or not source:
            raise PathError(STATUS_OBJECT_NAME_NOT_FOUND)
        if new_parent is None or not target:
            raise PathError(STATUS_OBJECT_PATH_NOT_FOUND)
        if node.is_dir and _folded(target[: len(source)]) == _folded(source):
            raise PathError(STATUS_INVALID_PARAMETER)  # into itself
        existing = self.lookup(target)
        if existing is not None and existing is not node:  # the same node: a change of case
            if not replace:
                raise PathError(STATUS_OBJECT_NAME_COLLISION)
            if existing.is_dir:
                raise PathError(STATUS_ACCESS_DENIED)
            self.remove(target)
        del old_parent.children[source[-1].lower()]
        node.name = target[-1]
        new_parent.children[target[-1].lower()] = node

    def write(self, node: Node, offset: int, data: bytes, now: int) -> None:
        """Write ``data`` at ``offset``, growing the file. Raises :class:`QuotaError`."""
        end = offset + len(data)
        growth = max(0, end - len(node.data))
        if growth > self.budget.bytes_left:
            raise QuotaError
        self.budget.bytes_left -= growth
        if offset > len(node.data):
            node.data.extend(bytes(offset - len(node.data)))
        node.data[offset:end] = data
        node.modified = now
        node.written = True

    def truncate(self, node: Node, size: int, now: int) -> None:
        growth = max(0, size - len(node.data))
        if growth > self.budget.bytes_left:
            raise QuotaError
        self.budget.bytes_left -= growth
        self.budget.bytes_left += max(0, len(node.data) - size)
        if size < len(node.data):
            del node.data[size:]
        else:
            node.data.extend(bytes(size - len(node.data)))
        node.modified = now
        node.written = True


def wildcard_match(pattern: str, name: str) -> bool:
    """Match a Windows search pattern with ``*`` and ``?``, ignoring case.

    Backtracking is limited to the last ``*``, so matching takes at most
    ``len(pattern) * len(name)`` steps.
    """
    pattern, name = pattern.lower(), name.lower()
    if pattern in ("*", "*.*", "<"):
        return True
    p = n = 0
    star = -1
    mark = 0
    while n < len(name):
        if p < len(pattern) and (pattern[p] == "?" or pattern[p] == name[n]):
            p += 1
            n += 1
        elif p < len(pattern) and pattern[p] == "*":
            star = p
            mark = n
            p += 1
        elif star >= 0:
            p = star + 1
            mark += 1
            n = mark
        else:
            return False
    while p < len(pattern) and pattern[p] == "*":
        p += 1
    return p == len(pattern)
