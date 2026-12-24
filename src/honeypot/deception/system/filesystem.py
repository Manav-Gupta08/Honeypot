"""In-memory filesystem for simulated systems.

Nothing here touches the real filesystem. Each session works on its own copy of a
profile's tree, so changes made by one attacker are invisible to others and
disappear when the session ends. Quotas bound how much a session can write.
"""

import contextlib
import posixpath
import time
from collections import deque
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Literal

NodeKind = Literal["file", "dir", "link", "char"]

MAX_LINK_HOPS = 16
MAX_NAME_LENGTH = 255
MAX_PATH_LENGTH = 4096
DIRECTORY_SIZE = 4096
FULL_DEVICE = (1, 7)

_MESSAGES = {
    "ENOENT": "No such file or directory",
    "ENOTDIR": "Not a directory",
    "EISDIR": "Is a directory",
    "EEXIST": "File exists",
    "ENOTEMPTY": "Directory not empty",
    "EACCES": "Permission denied",
    "ENOSPC": "No space left on device",
    "ELOOP": "Too many levels of symbolic links",
    "EINVAL": "Invalid argument",
    "ENAMETOOLONG": "File name too long",
    "EBUSY": "Device or resource busy",
}


class FilesystemError(Exception):
    """A failed filesystem operation, with the errno name and the path involved."""

    def __init__(self, code: str, path: str) -> None:
        super().__init__(f"{path}: {_MESSAGES[code]}")
        self.code = code
        self.path = path

    @property
    def message(self) -> str:
        return _MESSAGES[self.code]


@dataclass(eq=False)
class Node:
    name: str
    kind: NodeKind
    mode: int
    uid: int = 0
    gid: int = 0
    mtime: float = 0.0
    data: bytes = b""
    reported_size: int | None = None
    target: str = ""
    device: tuple[int, int] | None = None
    """Major and minor number of a character device."""
    children: dict[str, "Node"] = field(default_factory=dict)

    @property
    def size(self) -> int:
        if self.kind == "dir":
            return DIRECTORY_SIZE
        if self.kind == "char":
            return 0
        if self.kind == "link":
            return len(self.target)
        return self.reported_size if self.reported_size is not None else len(self.data)

    @property
    def is_dir(self) -> bool:
        return self.kind == "dir"

    @property
    def is_file(self) -> bool:
        return self.kind == "file"

    @property
    def executable(self) -> bool:
        return bool(self.mode & 0o111)

    def clone(self) -> "Node":
        copy = Node(
            name=self.name,
            kind=self.kind,
            mode=self.mode,
            uid=self.uid,
            gid=self.gid,
            mtime=self.mtime,
            data=self.data,
            reported_size=self.reported_size,
            target=self.target,
            device=self.device,
        )
        copy.children = {name: child.clone() for name, child in self.children.items()}
        return copy

    def count(self) -> int:
        return 1 + sum(child.count() for child in self.children.values())


def directory(name: str, mode: int = 0o755, *, uid: int = 0, gid: int = 0) -> Node:
    return Node(name=name, kind="dir", mode=mode, uid=uid, gid=gid)


def holds(node: Node, other: Node) -> bool:
    """Whether the directory ``other`` is ``node`` or lies below it.

    Mounted directories share their content, not the node, so content is compared.
    """
    todo = [node]
    while todo:
        item = todo.pop()
        if item.is_dir:
            if item.children is other.children:
                return True
            todo.extend(item.children.values())
    return False


@dataclass
class SharedQuota:
    """What several filesystems may take up together."""

    max_bytes: int
    max_new_nodes: int
    bytes_written: int = 0
    nodes_created: int = 0

    def charge(self, nodes: int, data: int) -> bool:
        """Reserve room; return ``False`` if there is too little."""
        if (
            self.nodes_created + nodes > self.max_new_nodes
            or self.bytes_written + data > self.max_bytes
        ):
            return False
        self.nodes_created += nodes
        self.bytes_written += data
        return True


@dataclass
class _WrittenFile:
    path: str
    node: Node
    replaced: list[bytes] = field(default_factory=list)
    """Earlier content that a later write did away with."""


class VirtualFilesystem:
    """A tree of nodes with POSIX-like path semantics.

    Operations take paths relative to ``cwd``. Permission checks are simplified: root
    may do anything, other users are checked against the owner and "other" bits.
    """

    def __init__(
        self,
        root: Node,
        *,
        uid: int = 0,
        max_bytes: int = 8 * 1024 * 1024,
        max_new_nodes: int = 2000,
        shared: SharedQuota | None = None,
    ) -> None:
        if not root.is_dir:
            raise ValueError("the root node must be a directory")
        self.root = root
        self.uid = uid
        self.max_bytes = max_bytes
        self.max_new_nodes = max_new_nodes
        self.shared = shared
        """A quota that this filesystem has in common with others, besides its own."""
        self.bytes_written = 0
        self.nodes_created = 0
        # Files are kept by their node, so that deleting or moving one does not hide it. The
        # quotas count what was ever written, which bounds the memory this can take.
        self._written: dict[int, _WrittenFile] = {}
        self._overwritten: list[tuple[str, bytes]] = []

    def clone(self, *, uid: int = 0) -> "VirtualFilesystem":
        """Return an independent copy with fresh quotas for a new session."""
        return VirtualFilesystem(
            self.root.clone(),
            uid=uid,
            max_bytes=self.max_bytes,
            max_new_nodes=self.max_new_nodes,
        )

    # Paths

    @staticmethod
    def absolute(path: str, cwd: str = "/") -> str:
        """Join ``path`` to ``cwd`` and normalise it lexically."""
        if len(path) > MAX_PATH_LENGTH:
            raise FilesystemError("ENAMETOOLONG", path[:64])
        joined = posixpath.join(cwd, path) if path else cwd
        normalized = posixpath.normpath(joined)
        if normalized.startswith("//"):
            normalized = "/" + normalized.lstrip("/")
        return normalized

    def lookup(self, path: str, cwd: str = "/", *, follow: bool = True) -> Node:
        return self._resolve(self.absolute(path, cwd), path, follow=follow)[0]

    def realpath(self, path: str, cwd: str = "/") -> str:
        return self._resolve(self.absolute(path, cwd), path, follow=True)[1]

    def exists(self, path: str, cwd: str = "/") -> bool:
        try:
            self.lookup(path, cwd)
        except FilesystemError:
            return False
        return True

    def is_dir(self, path: str, cwd: str = "/") -> bool:
        try:
            return self.lookup(path, cwd).is_dir
        except FilesystemError:
            return False

    def _resolve(self, absolute: str, shown: str, *, follow: bool) -> tuple[Node, str]:
        pending = deque(part for part in absolute.split("/") if part)
        stack = [self.root]
        names: list[str] = []
        hops = 0
        while pending:
            part = pending.popleft()
            if part == ".":
                continue
            if part == "..":
                if len(stack) > 1:
                    stack.pop()
                    names.pop()
                continue
            current = stack[-1]
            if not current.is_dir:
                raise FilesystemError("ENOTDIR", shown)
            if not self._may(current, 0o1):
                raise FilesystemError("EACCES", shown)
            child = current.children.get(part)
            if child is None:
                raise FilesystemError("ENOENT", shown)
            if child.kind == "link" and (pending or follow):
                hops += 1
                if hops > MAX_LINK_HOPS:
                    raise FilesystemError("ELOOP", shown)
                if child.target.startswith("/"):
                    stack = [self.root]
                    names = []
                pending.extendleft(reversed([p for p in child.target.split("/") if p]))
                continue
            stack.append(child)
            names.append(part)
        return stack[-1], "/" + "/".join(names)

    def _parent(self, path: str, cwd: str) -> tuple[Node, str]:
        absolute = self.absolute(path, cwd)
        if absolute == "/":
            raise FilesystemError("EBUSY", path)
        head, name = posixpath.split(absolute)
        if len(name) > MAX_NAME_LENGTH:
            raise FilesystemError("ENAMETOOLONG", path)
        parent = self._resolve(head, path, follow=True)[0]
        if not parent.is_dir:
            raise FilesystemError("ENOTDIR", path)
        return parent, name

    # Permissions

    def _may(self, node: Node, bits: int) -> bool:
        """Check read (4), write (2) or execute (1) permission for the session user."""
        if self.uid == 0:
            return True
        if node.uid == self.uid:
            return (node.mode >> 6) & bits == bits
        return node.mode & bits == bits

    def _check(self, node: Node, bits: int, path: str) -> None:
        if not self._may(node, bits):
            raise FilesystemError("EACCES", path)

    # Quotas

    def _charge(self, nodes: int, data: int, path: str) -> None:
        if self.nodes_created + nodes > self.max_new_nodes:
            raise FilesystemError("ENOSPC", path)
        if self.bytes_written + data > self.max_bytes:
            raise FilesystemError("ENOSPC", path)
        if self.shared is not None and not self.shared.charge(nodes, data):
            raise FilesystemError("ENOSPC", path)
        self.nodes_created += nodes
        self.bytes_written += data

    # Reading

    def read(self, path: str, cwd: str = "/") -> bytes:
        node = self.lookup(path, cwd)
        if node.is_dir:
            raise FilesystemError("EISDIR", path)
        self._check(node, 0o4, path)
        return node.data

    def listdir(self, path: str, cwd: str = "/") -> list[Node]:
        node = self.lookup(path, cwd)
        if not node.is_dir:
            raise FilesystemError("ENOTDIR", path)
        self._check(node, 0o4, path)
        return sorted(node.children.values(), key=lambda child: child.name)

    def walk(self, path: str, cwd: str = "/") -> Iterator[tuple[str, Node]]:
        """Yield ``(absolute_path, node)`` for a node and, for directories, its subtree."""
        start = self.lookup(path, cwd)
        base = self.realpath(path, cwd)
        todo = [(base, start)]
        while todo:
            current, node = todo.pop()
            yield current, node
            if node.is_dir and self._may(node, 0o5):
                for name in sorted(node.children, reverse=True):
                    todo.append((posixpath.join(current, name), node.children[name]))

    # Writing

    def write(
        self,
        path: str,
        data: bytes,
        cwd: str = "/",
        *,
        append: bool = False,
        mode: int = 0o644,
        _hops: int = 0,
    ) -> Node:
        parent, name = self._parent(path, cwd)
        existing = parent.children.get(name)
        if existing is not None and existing.kind == "link":
            if _hops >= MAX_LINK_HOPS:
                raise FilesystemError("ELOOP", path)
            link_directory = posixpath.dirname(self.absolute(path, cwd))
            return self.write(
                existing.target,
                data,
                link_directory,
                append=append,
                mode=mode,
                _hops=_hops + 1,
            )
        if existing is not None:
            if existing.is_dir:
                raise FilesystemError("EISDIR", path)
            self._check(existing, 0o2, path)
            if existing.kind == "char":
                # Devices take writes without keeping them; /dev/full is always full.
                if existing.device == FULL_DEVICE and data:
                    raise FilesystemError("ENOSPC", path)
                return existing
            self._charge(0, len(data), path)
            self._note_write(path, cwd, existing, replaces=not append)
            existing.data = existing.data + data if append else data
            existing.reported_size = None
            existing.mtime = time.time()
            return existing
        self._check(parent, 0o3, path)
        self._charge(1, len(data), path)
        node = Node(name=name, kind="file", mode=mode, uid=self.uid, gid=self.uid)
        node.data = data
        node.mtime = time.time()
        parent.children[name] = node
        parent.mtime = node.mtime
        self._note_write(path, cwd, node, replaces=False)
        return node

    def _note_write(self, path: str, cwd: str, node: Node, *, replaces: bool) -> None:
        item = self._written.get(id(node))
        if item is None:
            self._written[id(node)] = _WrittenFile(self.absolute(path, cwd), node)
        elif replaces and node.data:
            item.replaced.append(node.data)

    def take_written(self) -> list[tuple[str, bytes]]:
        """The files written since the last call and what was in them, deleted or not."""
        files = list(self._overwritten)
        for item in self._written.values():
            files += [(item.path, data) for data in (*item.replaced, item.node.data)]
        self._written.clear()
        self._overwritten.clear()
        return list(dict.fromkeys(files))

    def wrote(self, data: bytes) -> bool:
        """Whether :meth:`take_written` would return a file with exactly this content."""
        return any(content == data for _, content in self._overwritten) or any(
            data in (*item.replaced, item.node.data) for item in self._written.values()
        )

    def forget_written(self, path: str) -> None:
        """Leave what is now in the file at ``path`` out of :meth:`take_written`."""
        with contextlib.suppress(FilesystemError):
            item = self._written.pop(id(self.lookup(path)), None)
            if item is not None:
                self._overwritten += [(item.path, data) for data in item.replaced]

    def mkdir(self, path: str, cwd: str = "/", *, parents: bool = False) -> None:
        if parents:
            absolute = self.absolute(path, cwd)
            current = "/"
            for part in [p for p in absolute.split("/") if p]:
                current = posixpath.join(current, part)
                if self.exists(current):
                    if not self.is_dir(current):
                        raise FilesystemError("ENOTDIR", path)
                    continue
                self.mkdir(current)
            return
        parent, name = self._parent(path, cwd)
        if name in parent.children:
            raise FilesystemError("EEXIST", path)
        self._check(parent, 0o3, path)
        self._charge(1, 0, path)
        node = directory(name, uid=self.uid, gid=self.uid)
        node.mtime = time.time()
        parent.children[name] = node
        parent.mtime = node.mtime

    def symlink(self, target: str, path: str, cwd: str = "/") -> None:
        parent, name = self._parent(path, cwd)
        if name in parent.children:
            raise FilesystemError("EEXIST", path)
        self._check(parent, 0o3, path)
        self._charge(1, len(target), path)
        parent.children[name] = Node(
            name=name,
            kind="link",
            mode=0o777,
            uid=self.uid,
            gid=self.uid,
            mtime=time.time(),
            target=target,
        )

    def mknod(self, path: str, device: tuple[int, int], *, mode: int = 0o666, gid: int = 0) -> None:
        """Create a character device node, which reads as empty and discards writes."""
        parent, name = self._parent(path, "/")
        if name in parent.children:
            raise FilesystemError("EEXIST", path)
        self._check(parent, 0o3, path)
        self._charge(1, 0, path)
        parent.children[name] = Node(
            name=name,
            kind="char",
            mode=mode,
            uid=self.uid,
            gid=gid,
            mtime=time.time(),
            device=device,
        )

    def mount(self, source: Node, path: str, cwd: str = "/") -> None:
        """Show ``source``, a node of another tree, at ``path``, replacing what is there.

        Both trees share the content from then on, as with a bind mount.
        """
        parent, name = self._parent(path, cwd)
        if holds(source, parent):
            raise FilesystemError("EBUSY", path)
        parent.children[name] = Node(
            name=name,
            kind=source.kind,
            mode=source.mode,
            uid=source.uid,
            gid=source.gid,
            mtime=source.mtime,
            data=source.data,
            reported_size=source.reported_size,
            target=source.target,
            device=source.device,
            children=source.children,
        )

    def rooted(self, path: str, cwd: str = "/") -> "VirtualFilesystem":
        """The filesystem as seen with the directory ``path`` as its root.

        It shares the content with this one and may write what is left of the quotas.
        """
        node = self.lookup(path, cwd)
        if not node.is_dir:
            raise FilesystemError("ENOTDIR", path)
        inside = VirtualFilesystem(
            node,
            uid=self.uid,
            max_bytes=max(0, self.max_bytes - self.bytes_written),
            max_new_nodes=max(0, self.max_new_nodes - self.nodes_created),
            shared=self.shared,
        )
        inside._written = self._written
        inside._overwritten = self._overwritten
        return inside

    def remove(self, path: str, cwd: str = "/", *, recursive: bool = False) -> None:
        parent, name = self._parent(path, cwd)
        node = parent.children.get(name)
        if node is None:
            raise FilesystemError("ENOENT", path)
        if node.is_dir and not recursive:
            raise FilesystemError("EISDIR", path)
        self._check(parent, 0o3, path)
        del parent.children[name]
        parent.mtime = time.time()

    def rmdir(self, path: str, cwd: str = "/") -> None:
        parent, name = self._parent(path, cwd)
        node = parent.children.get(name)
        if node is None:
            raise FilesystemError("ENOENT", path)
        if not node.is_dir:
            raise FilesystemError("ENOTDIR", path)
        if node.children:
            raise FilesystemError("ENOTEMPTY", path)
        self._check(parent, 0o3, path)
        del parent.children[name]

    def rename(self, source: str, destination: str, cwd: str = "/") -> None:
        source_parent, source_name = self._parent(source, cwd)
        node = source_parent.children.get(source_name)
        if node is None:
            raise FilesystemError("ENOENT", source)
        if self.is_dir(destination, cwd):
            destination = posixpath.join(self.absolute(destination, cwd), source_name)
        target_parent, target_name = self._parent(destination, cwd)
        if target_parent is source_parent and target_name == source_name:
            return
        if node.is_dir:
            moved = posixpath.join(
                self.realpath(posixpath.dirname(self.absolute(source, cwd))), source_name
            )
            into = self.realpath(posixpath.dirname(self.absolute(destination, cwd)))
            if into == moved or into.startswith(moved.rstrip("/") + "/"):
                raise FilesystemError("EINVAL", destination)
            # With mounts, a directory can lead into itself under another path.
            if holds(node, target_parent):
                raise FilesystemError("EINVAL", destination)
        self._check(source_parent, 0o3, source)
        self._check(target_parent, 0o3, destination)
        existing = target_parent.children.get(target_name)
        if existing is not None and existing.is_dir:
            raise FilesystemError("EISDIR", destination)
        del source_parent.children[source_name]
        node.name = target_name
        target_parent.children[target_name] = node
        written = self._written.get(id(node))
        if written is not None:
            written.path = self.absolute(destination, cwd)

    def copy(self, source: str, destination: str, cwd: str = "/") -> None:
        node = self.lookup(source, cwd)
        if node.is_dir:
            raise FilesystemError("EISDIR", source)
        if self.is_dir(destination, cwd):
            destination = posixpath.join(
                self.absolute(destination, cwd), posixpath.basename(self.absolute(source, cwd))
            )
        self.write(destination, self.read(source, cwd), cwd, mode=node.mode)

    def chmod(self, path: str, mode: int, cwd: str = "/") -> None:
        node = self.lookup(path, cwd)
        if self.uid not in (0, node.uid):
            raise FilesystemError("EACCES", path)
        node.mode = mode & 0o7777
        node.mtime = time.time()

    def touch(self, path: str, cwd: str = "/") -> None:
        try:
            node = self.lookup(path, cwd)
        except FilesystemError as error:
            if error.code != "ENOENT":
                raise
            self.write(path, b"", cwd)
            return
        node.mtime = time.time()
