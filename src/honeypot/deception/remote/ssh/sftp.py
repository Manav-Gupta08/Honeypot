"""SFTP on the simulated filesystem.

Current versions of ``scp`` use SFTP as well, so this is how most files arrive over SSH.
asyncssh handles the protocol and by default serves the files of the machine it runs on.
Every method that would do so is replaced here. As a second barrier, :meth:`map_path`,
through which the originals turn a path into a real one, always refuses.
"""

import contextlib
import errno
import hashlib
import posixpath
import stat
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass, field
from typing import NoReturn

from honeypot.common.text import decode_bytes
from honeypot.deception.remote.ssh._compat import SFTPServerHandler, asyncssh
from honeypot.deception.system import FilesystemError, SystemProfile, VirtualFilesystem
from honeypot.deception.system.filesystem import Node
from honeypot.sessions.manager import Session
from honeypot.telemetry.events import EventType

MAX_OPEN_FILES = 100
MAX_READ = 262_144
_BLOCK = 4096
_SEEK_DATA = 3
_SEEK_HOLE = 4

# asyncssh would announce its own name and extensions that only it has. These are the ones
# of an OpenSSH server.
SFTPServerHandler._extensions = [
    (b"posix-rename@openssh.com", b"1"),
    (b"statvfs@openssh.com", b"2"),
    (b"fstatvfs@openssh.com", b"2"),
    (b"hardlink@openssh.com", b"1"),
    (b"fsync@openssh.com", b"1"),
    (b"lsetstat@openssh.com", b"1"),
    (b"limits@openssh.com", b"1"),
]
# OpenSSH reads the arguments of a symlink in the wrong order from every client, not only
# from those known to send them so. An empty name is part of the version of all clients.
SFTPServerHandler._nonstandard_symlink_impls = [""]

_KINDS = {"file": stat.S_IFREG, "dir": stat.S_IFDIR, "link": stat.S_IFLNK, "char": stat.S_IFCHR}


@dataclass(eq=False)
class _OpenFile:
    path: str
    node: Node
    writable: bool
    append: bool
    data: bytearray = field(default_factory=bytearray)
    """The content while it is written. Files opened for reading use the node."""
    written: bool = False
    received: int = 0
    truncated: bool = False
    downloaded: bool = False

    @property
    def content(self) -> bytes:
        return bytes(self.data) if self.writable else self.node.data

    def seek(self, offset: int, whence: int) -> int:
        """Find data or a hole. asyncssh calls this for its extension for sparse files."""
        size = len(self.content)
        if whence == _SEEK_DATA and offset >= size:
            raise OSError(errno.ENXIO, "No such device or address")
        return offset if whence == _SEEK_DATA else size


def _fail(error: FilesystemError) -> NoReturn:
    # An OpenSSH server has only these two for a specific reason.
    if error.code in ("ENOENT", "ENOTDIR", "ELOOP"):
        raise asyncssh.SFTPNoSuchFile("No such file") from None
    if error.code == "EACCES":
        raise asyncssh.SFTPPermissionDenied("Permission denied") from None
    raise asyncssh.SFTPFailure("Failure") from None


class VirtualSFTPServer(asyncssh.SFTPServer):
    """Serves the files of a simulated system and records what clients do with them."""

    def __init__(
        self,
        channel: "asyncssh.SSHServerChannel[bytes]",
        *,
        profile: SystemProfile,
        filesystem: Callable[[], tuple[VirtualFilesystem, str]],
        session: Session,
        max_upload_bytes: int,
    ) -> None:
        super().__init__(channel)
        self._channel = channel
        self._profile = profile
        self._fs, self._home = filesystem()
        self._session = session
        self._limit = max_upload_bytes
        self._open: set[_OpenFile] = set()

    # Recording

    def _command(self, *words: str) -> None:
        if not self._session.closed:
            self._session.emit(
                EventType.COMMAND_EXECUTED,
                {"command": " ".join(words), "working_directory": self._home},
                tags=["ssh:sftp"],
            )

    def _path(self, path: bytes) -> str:
        text = path.decode("utf-8", "surrogateescape")
        try:
            return self._fs.absolute(text, self._home)
        except FilesystemError as error:
            _fail(error)

    def _node(self, path: bytes, *, follow: bool = True) -> Node:
        try:
            return self._fs.lookup(self._path(path), follow=follow)
        except FilesystemError as error:
            _fail(error)

    @staticmethod
    def _handle(file_obj: object) -> _OpenFile:
        if not isinstance(file_obj, _OpenFile):
            raise asyncssh.SFTPInvalidHandle("Invalid file handle")
        return file_obj

    # Never the files of this machine

    def map_path(self, path: bytes) -> bytes:
        raise asyncssh.SFTPPermissionDenied("Permission denied")

    def reverse_map_path(self, path: bytes) -> bytes:
        return path

    # Files

    def open(self, path: bytes, pflags: int, attrs: asyncssh.SFTPAttrs) -> object:
        name = self._path(path)
        if len(self._open) >= MAX_OPEN_FILES:
            raise asyncssh.SFTPFailure("Too many open files")
        writable = bool(pflags & (asyncssh.FXF_WRITE | asyncssh.FXF_APPEND))
        try:
            exists = self._fs.exists(name)
            if exists and pflags & asyncssh.FXF_EXCL and pflags & asyncssh.FXF_CREAT:
                raise FilesystemError("EEXIST", name)
            if not writable:
                self._fs.read(name)
                node = self._fs.lookup(name)
            elif not exists and not pflags & asyncssh.FXF_CREAT:
                raise FilesystemError("ENOENT", name)
            else:
                mode = 0o644 if attrs.permissions is None else attrs.permissions & 0o777
                truncate = bool(pflags & asyncssh.FXF_TRUNC) or not exists
                # Writing nothing creates the file and checks the permissions.
                node = self._fs.write(name, b"", append=not truncate, mode=mode)
        except FilesystemError as error:
            _fail(error)
        item = _OpenFile(name, node, writable, bool(pflags & asyncssh.FXF_APPEND))
        if writable:
            item.data += node.data
        self._open.add(item)
        return item

    def open56(
        self, path: bytes, desired_access: int, flags: int, attrs: asyncssh.SFTPAttrs
    ) -> object:
        raise asyncssh.SFTPOpUnsupported("Operation unsupported")

    def read(self, file_obj: object, offset: int, size: int) -> bytes:
        item = self._handle(file_obj)
        content = item.content
        if not item.writable and not item.downloaded:
            item.downloaded = True
            if not self._session.closed:
                self._session.emit(
                    EventType.FILE_DOWNLOADED,
                    {
                        "filename": item.path,
                        "size": len(content),
                        "sha256": hashlib.sha256(content).hexdigest(),
                    },
                    tags=["ssh:sftp"],
                )
        return content[offset : offset + min(size, MAX_READ)]

    def write(self, file_obj: object, offset: int, data: bytes) -> int:
        item = self._handle(file_obj)
        if not item.writable:
            raise asyncssh.SFTPPermissionDenied("Permission denied")
        item.written = True
        item.received += len(data)
        if item.append:
            offset = len(item.data)
        end = offset + len(data)
        # Writing far into a file would make the space before it, so the limit is on the
        # size of all open files and not on what was sent.
        others = sum(len(other.data) for other in self._open if other is not item)
        if others + max(end, len(item.data)) > self._limit:
            item.truncated = True
            return len(data)
        if offset > len(item.data):
            item.data += bytes(offset - len(item.data))
        item.data[offset:end] = data
        return len(data)

    def close(self, file_obj: object) -> None:
        item = self._handle(file_obj)
        self._open.discard(item)
        if not item.written:
            return
        content = item.content
        if not self._session.closed:
            self._session.emit(
                EventType.FILE_UPLOADED,
                {
                    "filename": item.path,
                    "size": max(item.received, len(content)) if item.truncated else len(content),
                    "sha256": hashlib.sha256(content).hexdigest(),
                    "truncated": item.truncated,
                },
                tags=["ssh:sftp"],
                content=content,
            )
        try:
            if self._fs.lookup(item.path) is item.node:
                self._fs.write(item.path, content)
        except FilesystemError as error:
            _fail(error)
        finally:
            self._fs.forget_written(item.path)

    def finish(self) -> None:
        """Record the files that a client was still sending when it left."""
        for item in list(self._open):
            item.truncated = True
            try:
                self.close(item)
            except asyncssh.SFTPError:
                continue

    def exit(self) -> None:
        self.finish()
        # Without a status, scp tells its user that the transfer failed.
        with contextlib.suppress(asyncssh.Error, OSError):
            self._channel.exit(0)

    def fsync(self, file_obj: object) -> None:
        self._handle(file_obj)

    def lock(self, file_obj: object, offset: int, length: int, flags: int) -> None:
        raise asyncssh.SFTPOpUnsupported("Operation unsupported")

    def unlock(self, file_obj: object, offset: int, length: int) -> None:
        raise asyncssh.SFTPOpUnsupported("Operation unsupported")

    # Attributes

    def _attributes(self, node: Node, size: int | None = None) -> asyncssh.SFTPAttrs:
        return asyncssh.SFTPAttrs(
            size=node.size if size is None else size,
            uid=node.uid,
            gid=node.gid,
            permissions=_KINDS[node.kind] | node.mode,
            atime=int(node.mtime),
            mtime=int(node.mtime),
            nlink=2 if node.is_dir else 1,
        )

    def stat(self, path: bytes) -> asyncssh.SFTPAttrs:
        return self._attributes(self._node(path))

    def lstat(self, path: bytes) -> asyncssh.SFTPAttrs:
        return self._attributes(self._node(path, follow=False))

    def fstat(self, file_obj: object) -> asyncssh.SFTPAttrs:
        item = self._handle(file_obj)
        return self._attributes(item.node, len(item.data) if item.writable else None)

    def setstat(self, path: bytes, attrs: asyncssh.SFTPAttrs) -> None:
        name = self._path(path)
        node = self._node(path)
        if attrs.size is not None:
            try:
                self._fs.write(name, node.data[: attrs.size])
            except FilesystemError as error:
                _fail(error)
        if attrs.permissions is not None:
            mode = attrs.permissions & 0o7777
            self._command("chmod", f"{mode:03o}", name)
            try:
                self._fs.chmod(name, mode)
            except FilesystemError as error:
                _fail(error)
        if attrs.uid is not None and attrs.gid is not None:
            if self._fs.uid != 0 and (attrs.uid, attrs.gid) != (node.uid, node.gid):
                raise asyncssh.SFTPPermissionDenied("Permission denied")
            node.uid, node.gid = attrs.uid, attrs.gid
        if attrs.mtime is not None:
            node.mtime = float(attrs.mtime)

    def lsetstat(self, path: bytes, attrs: asyncssh.SFTPAttrs) -> None:
        self.setstat(path, attrs)

    def fsetstat(self, file_obj: object, attrs: asyncssh.SFTPAttrs) -> None:
        item = self._handle(file_obj)
        if attrs.permissions is not None:
            item.node.mode = attrs.permissions & 0o7777
        if attrs.size is not None and item.writable:
            del item.data[attrs.size :]

    def _disk(self) -> asyncssh.SFTPVFSAttrs:
        storage = self._profile.definition.storage
        blocks = storage.size_kb * 1024 // _BLOCK
        free = (storage.size_kb - storage.used_kb) * 1024 // _BLOCK
        inodes = storage.size_kb // 16  # one for 16 KiB, as mke2fs makes them
        return asyncssh.SFTPVFSAttrs(
            bsize=_BLOCK,
            frsize=_BLOCK,
            blocks=blocks,
            bfree=free,
            bavail=free,
            files=inodes,
            ffree=inodes * 9 // 10,
            favail=inodes * 9 // 10,
            namemax=255,
        )

    def statvfs(self, path: bytes) -> asyncssh.SFTPVFSAttrs:
        self._node(path)
        return self._disk()

    def fstatvfs(self, file_obj: object) -> asyncssh.SFTPVFSAttrs:
        self._handle(file_obj)
        return self._disk()

    def format_user(self, uid: int | None) -> str:
        account = self._profile.account_by_uid(uid) if uid is not None else None
        return account.name if account is not None else str(uid if uid is not None else "")

    def format_group(self, gid: int | None) -> str:
        return self._profile.group_name(gid) if gid is not None else ""

    # Directories and names

    def scandir(self, path: bytes) -> AsyncIterator[asyncssh.SFTPName]:
        name = self._path(path)
        self._command("ls", name)
        try:
            nodes = self._fs.listdir(name)
            folder = self._fs.lookup(name)
        except FilesystemError as error:
            _fail(error)
        return self._entries(folder, nodes)

    async def _entries(self, folder: Node, nodes: list[Node]) -> AsyncIterator[asyncssh.SFTPName]:
        for entry in (b".", b".."):
            yield asyncssh.SFTPName(entry, attrs=self._attributes(folder))
        for node in nodes:
            encoded = node.name.encode("utf-8", "surrogateescape")
            yield asyncssh.SFTPName(encoded, attrs=self._attributes(node))

    def realpath(self, path: bytes) -> bytes:
        name = self._path(path)
        folder, last = posixpath.split(name)
        try:
            resolved = self._fs.realpath(name)
        except FilesystemError:
            # The last part may be a file that is about to be created.
            try:
                resolved = posixpath.join(self._fs.realpath(folder), last)
            except FilesystemError as error:
                _fail(error)
        return resolved.encode("utf-8", "surrogateescape")

    def readlink(self, path: bytes) -> bytes:
        node = self._node(path, follow=False)
        if node.kind != "link":
            raise asyncssh.SFTPBadMessage("Bad message")
        return node.target.encode("utf-8", "surrogateescape")

    def _change(self, action: Callable[[], object], *words: str) -> None:
        self._command(*words)
        try:
            action()
        except FilesystemError as error:
            _fail(error)

    def mkdir(self, path: bytes, attrs: asyncssh.SFTPAttrs) -> None:
        name = self._path(path)
        self._change(lambda: self._fs.mkdir(name), "mkdir", name)

    def rmdir(self, path: bytes) -> None:
        name = self._path(path)
        self._change(lambda: self._fs.rmdir(name), "rmdir", name)

    def remove(self, path: bytes) -> None:
        name = self._path(path)
        self._change(lambda: self._fs.remove(name), "rm", name)

    def rename(self, oldpath: bytes, newpath: bytes) -> None:
        old, new = self._path(oldpath), self._path(newpath)
        if self._fs.exists(new):
            self._command("mv", old, new)
            raise asyncssh.SFTPFailure("Failure")
        self._change(lambda: self._fs.rename(old, new), "mv", old, new)

    def posix_rename(self, oldpath: bytes, newpath: bytes) -> None:
        old, new = self._path(oldpath), self._path(newpath)
        self._change(lambda: self._fs.rename(old, new), "mv", old, new)

    def symlink(self, oldpath: bytes, newpath: bytes) -> None:
        target = decode_bytes(oldpath)
        new = self._path(newpath)
        self._change(lambda: self._fs.symlink(target, new), "ln", "-s", target, new)

    def link(self, oldpath: bytes, newpath: bytes) -> None:
        old, new = self._path(oldpath), self._path(newpath)
        self._change(lambda: self._fs.copy(old, new), "ln", old, new)
        self._fs.forget_written(new)
