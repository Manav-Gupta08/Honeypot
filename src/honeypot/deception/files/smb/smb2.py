"""SMB 2.0.2 and 2.1, as Windows Server 2008 R2 speaks them.

Accepted logins are guest sessions, so the server never signs and never needs the
password. Files live in the connection's copy of each share; named pipes on ``IPC$``
carry DCE/RPC.
"""

import struct
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

from honeypot.deception import ntlm
from honeypot.deception.files.smb.common import Authenticator, Context, random_id
from honeypot.deception.files.smb.files import (
    Node,
    PathError,
    QuotaError,
    ShareTree,
    split_path,
    wildcard_match,
)
from honeypot.deception.files.smb.rpc import PIPES, Call, RPCError, RPCPipe
from honeypot.deception.files.smb.status import (
    STATUS_ACCESS_DENIED,
    STATUS_BAD_NETWORK_NAME,
    STATUS_BUFFER_OVERFLOW,
    STATUS_DIRECTORY_NOT_EMPTY,
    STATUS_DISK_FULL,
    STATUS_END_OF_FILE,
    STATUS_FILE_CLOSED,
    STATUS_FILE_IS_A_DIRECTORY,
    STATUS_INFO_LENGTH_MISMATCH,
    STATUS_INVALID_DEVICE_REQUEST,
    STATUS_INVALID_INFO_CLASS,
    STATUS_INVALID_PARAMETER,
    STATUS_LOGON_FAILURE,
    STATUS_MORE_PROCESSING_REQUIRED,
    STATUS_NETWORK_NAME_DELETED,
    STATUS_NO_MORE_FILES,
    STATUS_NO_SUCH_FILE,
    STATUS_NOT_A_DIRECTORY,
    STATUS_NOT_FOUND,
    STATUS_NOT_SUPPORTED,
    STATUS_OBJECT_NAME_COLLISION,
    STATUS_OBJECT_NAME_NOT_FOUND,
    STATUS_OBJECT_PATH_NOT_FOUND,
    STATUS_PIPE_EMPTY,
    STATUS_SUCCESS,
    STATUS_USER_SESSION_DELETED,
)
from honeypot.deception.windows import now_filetime
from honeypot.telemetry.events import EventType

PROTOCOL = b"\xfeSMB"
HEADER = struct.Struct("<4sHHIHHIIQIIQ16s")
HEADER_SIZE = 64
DIALECT_202 = 0x0202
DIALECT_210 = 0x0210
DIALECT_WILDCARD = 0x02FF
DIALECT_NAMES = {
    0x0202: "2.0.2",
    0x0210: "2.1",
    0x0222: "2.2.2",
    0x0224: "2.2.4",
    0x02FF: "2.x",
    0x0300: "3.0",
    0x0302: "3.0.2",
    0x0310: "3.1",
    0x0311: "3.1.1",
}
FLAG_RESPONSE = 0x00000001
FLAG_ASYNC = 0x00000002
FLAG_RELATED = 0x00000004
MAX_SIZE = 1_048_576
SMALL_SIZE = 65_536
MAX_COMPOUND = 32
MAX_CREDITS = 512
CAP_DFS = 0x00000001
CAP_LEASING = 0x00000002
CAP_LARGE_MTU = 0x00000004
SESSION_FLAG_IS_GUEST = 0x0001
SESSION_FLAG_IS_NULL = 0x0002
ANY_ID = b"\xff" * 16

NEGOTIATE, SESSION_SETUP, LOGOFF, TREE_CONNECT, TREE_DISCONNECT = 0, 1, 2, 3, 4
CREATE, CLOSE, FLUSH, READ, WRITE, LOCK, IOCTL, CANCEL, ECHO = 5, 6, 7, 8, 9, 10, 11, 12, 13
QUERY_DIRECTORY, CHANGE_NOTIFY, QUERY_INFO, SET_INFO, OPLOCK_BREAK = 14, 15, 16, 17, 18

(FILE_SUPERSEDE, FILE_OPEN, FILE_CREATE, FILE_OPEN_IF, FILE_OVERWRITE, FILE_OVERWRITE_IF) = range(6)
FILE_DIRECTORY_FILE = 0x00000001
FILE_NON_DIRECTORY_FILE = 0x00000040
FILE_DELETE_ON_CLOSE = 0x00001000
WRITE_ACCESS = 0x00000002 | 0x00000004 | 0x00000010 | 0x00000100 | 0x00010000 | 0x00040000
WRITE_ACCESS |= 0x00080000 | 0x10000000 | 0x40000000
FULL_ACCESS = 0x001F01FF
READ_ACCESS = 0x001200A9
FSCTL_PIPE_TRANSCEIVE = 0x0011C017
FSCTL_PIPE_WAIT = 0x00110018
FSCTL_DFS_GET_REFERRALS = 0x00060194
FSCTL_DFS_GET_REFERRALS_EX = 0x000601B0
INFO_FILE, INFO_FILESYSTEM, INFO_SECURITY = 1, 2, 3


class Malformed(Exception):
    """A request too short for the fields it claims to have."""


def unpack(fmt: str, data: bytes, offset: int = 0) -> tuple[int, ...]:
    try:
        return struct.unpack_from(fmt, data, offset)
    except struct.error:
        raise Malformed(fmt) from None


def buffer(message: bytes, offset: int, length: int) -> bytes:
    """A variable-length field; offsets count from the start of the SMB2 header."""
    if length == 0:
        return b""
    if offset < HEADER_SIZE or offset + length > len(message):
        raise Malformed("buffer outside the message")
    return message[offset : offset + length]


@dataclass
class Tree:
    tree_id: int
    name: str
    files: ShareTree | None
    """``None`` for ``IPC$``."""


@dataclass
class Open:
    file_id: bytes
    tree: Tree
    parts: list[str]
    node: Node | None = None
    pipe: RPCPipe | None = None
    writable: bool = False
    delete_on_close: bool = False
    listing: list[tuple[str, Node]] | None = None
    downloaded: bool = False


@dataclass
class SMB2Session:
    session_id: int
    auth: Authenticator
    authenticated: bool = False
    anonymous: bool = False
    username: str | None = None
    trees: dict[int, Tree] = field(default_factory=dict)


@dataclass
class Request:
    command: int
    status: int
    flags: int
    next_command: int
    message_id: int
    tree_id: int
    session_id: int
    credits: int
    message: bytes
    """The request, starting at its SMB2 header."""

    @property
    def body(self) -> bytes:
        return self.message[HEADER_SIZE:]


@dataclass
class Reply:
    status: int
    body: bytes
    session_id: int | None = None
    tree_id: int | None = None
    file_id: bytes | None = None


def error_body() -> bytes:
    return struct.pack("<HBBI", 9, 0, 0, 0) + b"\x00"


def _filetimes(node: Node | None) -> bytes:
    if node is None:
        return bytes(32)
    return struct.pack("<QQQQ", node.created, node.modified, node.modified, node.modified)


class SMB2Handler:
    """Answers the SMB2 messages of one connection."""

    def __init__(self, context: Context) -> None:
        self.context = context
        self.recorder = context.recorder
        self.dialect: int | None = None
        self.sessions: dict[int, SMB2Session] = {}
        self.opens: dict[bytes, Open] = {}
        self._next_tree = 1
        self.close_connection = False
        self._related_file: bytes | None = None
        self._handlers: dict[int, Callable[[Request, SMB2Session], Awaitable[Reply]]] = {
            LOGOFF: self._logoff,
            TREE_CONNECT: self._tree_connect,
            TREE_DISCONNECT: self._tree_disconnect,
            CREATE: self._create,
            CLOSE: self._close,
            FLUSH: self._simple,
            READ: self._read,
            WRITE: self._write,
            LOCK: self._simple,
            IOCTL: self._ioctl,
            QUERY_DIRECTORY: self._query_directory,
            QUERY_INFO: self._query_info,
            SET_INFO: self._set_info,
        }

    # Framing

    def negotiate_from_smb1(self, dialects: list[str]) -> bytes | None:
        """Answer an SMB1 negotiate that offers SMB2 with an SMB2 negotiate response."""
        if "SMB 2.???" in dialects:
            dialect = DIALECT_WILDCARD
        elif "SMB 2.002" in dialects:
            dialect = DIALECT_202
            self.dialect = DIALECT_202
        else:
            return None
        body = self._negotiate_body(dialect)
        return self._header(NEGOTIATE, STATUS_SUCCESS, 0, 0, 0, 0, 1, 0) + body

    async def handle(self, message: bytes) -> bytes | None:
        """Answer one transport message, which may hold several compounded requests."""
        replies: list[bytes] = []
        offset = 0
        previous: Reply | None = None
        for _ in range(MAX_COMPOUND):
            try:
                request = self._parse(message, offset)
            except Malformed as exc:
                self.recorder.violation("smb2_malformed_header", str(exc)[:200])
                self.close_connection = True
                return None
            related = bool(request.flags & FLAG_RELATED) and previous is not None
            if related and previous is not None:
                if previous.status not in (STATUS_SUCCESS, STATUS_BUFFER_OVERFLOW):
                    reply = Reply(previous.status, error_body())
                else:
                    reply = await self._dispatch(request, previous)
            else:
                reply = await self._dispatch(request, None)
            if request.command != CANCEL:
                replies.append(self._response(request, reply, related))
            previous = reply
            if not request.next_command:
                break
            offset += request.next_command
        else:
            self.recorder.violation("smb2_compound_too_long")
        if not replies:
            return None
        return self._chain(replies)

    def _parse(self, message: bytes, offset: int) -> Request:
        if offset + HEADER_SIZE > len(message):
            raise Malformed("truncated header")
        fields = HEADER.unpack_from(message, offset)
        (
            protocol,
            size,
            _,
            status,
            command,
            credits,
            flags,
            next_command,
            message_id,
            _,
            tree_id,
            session_id,
            _,
        ) = fields
        if protocol != PROTOCOL or size != HEADER_SIZE:
            raise Malformed("not an SMB2 header")
        if next_command and (
            next_command < HEADER_SIZE or next_command % 8 or offset + next_command > len(message)
        ):
            raise Malformed("invalid next command offset")
        end = offset + next_command if next_command else len(message)
        if flags & FLAG_ASYNC:
            tree_id = 0
        return Request(
            command,
            status,
            flags,
            next_command,
            message_id,
            tree_id,
            session_id,
            credits,
            message[offset:end],
        )

    def _header(
        self,
        command: int,
        status: int,
        flags: int,
        message_id: int,
        tree_id: int,
        session_id: int,
        credits: int,
        next_command: int,
    ) -> bytes:
        return HEADER.pack(
            PROTOCOL,
            HEADER_SIZE,
            0,
            status,
            command,
            credits,
            FLAG_RESPONSE | flags,
            next_command,
            message_id,
            0xFEFF,
            tree_id,
            session_id,
            bytes(16),
        )

    def _response(self, request: Request, reply: Reply, related: bool) -> bytes:
        credits = max(1, min(request.credits, MAX_CREDITS))
        session_id = request.session_id if reply.session_id is None else reply.session_id
        tree_id = request.tree_id if reply.tree_id is None else reply.tree_id
        header = self._header(
            request.command,
            reply.status,
            FLAG_RELATED if related else 0,
            request.message_id,
            tree_id,
            session_id,
            credits,
            0,
        )
        return header + reply.body

    @staticmethod
    def _chain(replies: list[bytes]) -> bytes:
        out = bytearray()
        for index, reply in enumerate(replies):
            if index < len(replies) - 1:
                padded = reply + bytes(-len(reply) % 8)
                padded = padded[:20] + struct.pack("<I", len(padded)) + padded[24:]
                out += padded
            else:
                out += reply
        return bytes(out)

    async def _dispatch(self, request: Request, previous: Reply | None) -> Reply:
        try:
            if request.command == NEGOTIATE:
                return self._negotiate(request)
            if self.dialect is None or self.dialect == DIALECT_WILDCARD:
                self.close_connection = True
                return Reply(STATUS_INVALID_PARAMETER, error_body())
            if request.command == SESSION_SETUP:
                return await self._session_setup(request)
            if request.command == ECHO:
                return Reply(STATUS_SUCCESS, struct.pack("<HH", 4, 0))
            if request.command == CANCEL:
                return Reply(STATUS_SUCCESS, b"")
            session_id = request.session_id
            if previous is not None and session_id == 0xFFFFFFFFFFFFFFFF:
                session_id = previous.session_id or 0
            session = self.sessions.get(session_id)
            if session is None or not session.authenticated:
                return Reply(STATUS_USER_SESSION_DELETED, error_body())
            if previous is not None:
                if request.tree_id == 0xFFFFFFFF and previous.tree_id is not None:
                    request.tree_id = previous.tree_id
                if previous.file_id is not None:
                    self._related_file = previous.file_id
                else:
                    self._related_file = None
            else:
                self._related_file = None
            handler = self._handlers.get(request.command)
            if handler is None:
                return Reply(STATUS_NOT_SUPPORTED, error_body())
            reply = await handler(request, session)
            if reply.tree_id is None:
                reply.tree_id = request.tree_id
            if reply.session_id is None:
                reply.session_id = session_id
            return reply
        except Malformed as exc:
            self.recorder.violation("smb2_malformed_request", f"command {request.command}: {exc}")
            return Reply(STATUS_INVALID_PARAMETER, error_body())

    # Negotiate and session setup

    def _negotiate_body(self, dialect: int) -> bytes:
        token = ntlm.negotiate_token()
        now = now_filetime()
        # As Windows Server 2008 R2: SMB 2.0.2 has no multi-credit requests, so 64 KiB.
        if dialect == DIALECT_202:
            capabilities, size = CAP_DFS, SMALL_SIZE
        else:
            capabilities, size = CAP_DFS | CAP_LEASING | CAP_LARGE_MTU, MAX_SIZE
        return (
            struct.pack(
                "<HHHH16sIIIIQQHHI",
                65,
                0x0001,
                dialect,
                0,
                self.context.server_guid,
                capabilities,
                size,
                size,
                size,
                now,
                self.context.started,
                HEADER_SIZE + 64,
                len(token),
                0,
            )
            + token
        )

    def _negotiate(self, request: Request) -> Reply:
        body = request.body
        (_, count) = unpack("<HH", body)
        dialects = set(unpack(f"<{min(count, 64)}H", body, 36)) if count else set()
        names = ", ".join(DIALECT_NAMES.get(d, f"{d:#06x}") for d in sorted(dialects)[:16])
        self.recorder.command(f"NEGOTIATE {names}")
        if DIALECT_210 in dialects:
            self.dialect = DIALECT_210
        elif DIALECT_202 in dialects:
            self.dialect = DIALECT_202
        else:
            self.close_connection = True
            return Reply(STATUS_NOT_SUPPORTED, error_body())
        return Reply(STATUS_SUCCESS, self._negotiate_body(self.dialect))

    async def _session_setup(self, request: Request) -> Reply:
        body = request.body
        (_, _, _, _, _, offset, length, _) = unpack("<HBBIIHHQ", body)
        token = buffer(request.message, offset, length)
        session = self.sessions.get(request.session_id)
        if session is None:
            session_id = int.from_bytes(random_id(8), "little") | 1
            session = SMB2Session(session_id, Authenticator(self.context))
            self.sessions[session_id] = session
        elif session.authenticated:
            session.auth = Authenticator(self.context)
            session.authenticated = False
        result = await session.auth.step(token)
        flags = 0
        if result.status == STATUS_SUCCESS:
            session.authenticated = True
            session.anonymous = result.anonymous
            session.username = result.username
            flags = SESSION_FLAG_IS_NULL if result.anonymous else SESSION_FLAG_IS_GUEST
        elif result.status != STATUS_MORE_PROCESSING_REQUIRED:
            self.sessions.pop(session.session_id, None)
            if result.close:
                self.close_connection = True
        if result.status == STATUS_LOGON_FAILURE or result.status == STATUS_INVALID_PARAMETER:
            return Reply(result.status, error_body(), session_id=session.session_id)
        reply_body = struct.pack("<HHHH", 9, flags, HEADER_SIZE + 8, len(result.token))
        return Reply(result.status, reply_body + result.token, session_id=session.session_id)

    async def _logoff(self, request: Request, session: SMB2Session) -> Reply:
        for tree in list(session.trees.values()):
            self._drop_tree(tree)
        self.sessions.pop(session.session_id, None)
        return Reply(STATUS_SUCCESS, struct.pack("<HH", 4, 0))

    # Trees

    async def _tree_connect(self, request: Request, session: SMB2Session) -> Reply:
        (_, _, offset, length) = unpack("<HHHH", request.body)
        path = buffer(request.message, offset, length).decode("utf-16-le", "replace")
        name = path.rstrip("\\").rsplit("\\", 1)[-1]
        self.recorder.command(f"TREE_CONNECT {path}")
        if name.upper() == "IPC$":
            files = None
        else:
            files = self.context.share(name)
            if files is None:
                return Reply(STATUS_BAD_NETWORK_NAME, error_body())
            if session.anonymous:
                return Reply(STATUS_ACCESS_DENIED, error_body())
        tree_id = self._next_tree
        self._next_tree += 1
        tree = Tree(tree_id, "IPC$" if files is None else files.settings.name, files)
        session.trees[tree_id] = tree
        if files is None:
            share_type, share_flags, access = 2, 0x30, FULL_ACCESS
        else:
            share_type, share_flags = 1, 0
            access = FULL_ACCESS if files.writable else READ_ACCESS
        body = struct.pack("<HBBIII", 16, share_type, 0, share_flags, 0, access)
        return Reply(STATUS_SUCCESS, body, tree_id=tree_id)

    def _tree(self, request: Request, session: SMB2Session) -> Tree | None:
        return session.trees.get(request.tree_id)

    async def _tree_disconnect(self, request: Request, session: SMB2Session) -> Reply:
        tree = session.trees.pop(request.tree_id, None)
        if tree is None:
            return Reply(STATUS_NETWORK_NAME_DELETED, error_body())
        self._drop_tree(tree)
        return Reply(STATUS_SUCCESS, struct.pack("<HH", 4, 0))

    def _drop_tree(self, tree: Tree) -> None:
        for file_id, handle in list(self.opens.items()):
            if handle.tree is tree:
                self._finish(handle)
                del self.opens[file_id]

    def finish(self) -> None:
        """Record what open files were changed when the connection ends."""
        for handle in self.opens.values():
            self._finish(handle)
        self.opens.clear()

    # Create and close

    async def _create(self, request: Request, session: SMB2Session) -> Reply:
        tree = self._tree(request, session)
        if tree is None:
            return Reply(STATUS_NETWORK_NAME_DELETED, error_body())
        fields = unpack("<HBBIQQIIIIIHHII", request.body)
        access, disposition, options = fields[6], fields[9], fields[10]
        name = buffer(request.message, fields[11], fields[12]).decode("utf-16-le", "replace")
        if tree.files is None:
            return self._open_pipe(tree, name)
        try:
            parts = split_path(name)
        except PathError as error:
            return Reply(error.status, error_body())
        files = tree.files
        node = files.lookup(parts)
        if disposition > FILE_OVERWRITE_IF:
            return Reply(STATUS_INVALID_PARAMETER, error_body())
        if not files.writable or session.anonymous:
            creates = disposition not in (FILE_OPEN, FILE_OPEN_IF) or node is None
            if access & WRITE_ACCESS or (creates and disposition != FILE_OPEN):
                return Reply(STATUS_ACCESS_DENIED, error_body())
        now = now_filetime()
        unc = self.context.unc(tree.name, parts)
        if node is not None:
            if disposition == FILE_CREATE:
                return Reply(STATUS_OBJECT_NAME_COLLISION, error_body())
            if options & FILE_DIRECTORY_FILE and not node.is_dir:
                return Reply(STATUS_NOT_A_DIRECTORY, error_body())
            if options & FILE_NON_DIRECTORY_FILE and node.is_dir:
                return Reply(STATUS_FILE_IS_A_DIRECTORY, error_body())
            action = 1
            if disposition in (FILE_SUPERSEDE, FILE_OVERWRITE, FILE_OVERWRITE_IF):
                if node.is_dir:
                    return Reply(STATUS_INVALID_PARAMETER, error_body())
                files.truncate(node, 0, now)
                action = 0 if disposition == FILE_SUPERSEDE else 3
                self.recorder.command(f"OVERWRITE {unc}", tree.name)
            else:
                self.recorder.command(f"OPEN {unc}", tree.name)
        else:
            if files.parent(parts) is None:
                return Reply(STATUS_OBJECT_PATH_NOT_FOUND, error_body())
            if disposition in (FILE_OPEN, FILE_OVERWRITE):
                return Reply(STATUS_OBJECT_NAME_NOT_FOUND, error_body())
            try:
                node = files.create(parts, is_dir=bool(options & FILE_DIRECTORY_FILE), now=now)
            except QuotaError:
                return Reply(STATUS_DISK_FULL, error_body())
            action = 2
            self.recorder.command(f"CREATE {unc}", tree.name)
        file_id = random_id(16)
        writable = files.writable and not session.anonymous
        handle = Open(file_id, tree, parts, node=node, writable=writable)
        if options & FILE_DELETE_ON_CLOSE:
            if not writable:
                return Reply(STATUS_ACCESS_DENIED, error_body())
            handle.delete_on_close = True
        self.opens[file_id] = handle
        body = struct.pack("<HBBI", 89, 0, 0, action) + _filetimes(node)
        body += struct.pack("<QQII", node.allocation, node.size, node.attributes, 0)
        body += file_id + struct.pack("<II", 0, 0)
        return Reply(STATUS_SUCCESS, body, file_id=file_id)

    def _open_pipe(self, tree: Tree, name: str) -> Reply:
        pipe_name = name.strip("\\").lower()
        if pipe_name.startswith("pipe\\"):
            pipe_name = pipe_name[5:]
        self.recorder.command(f"OPEN \\PIPE\\{pipe_name}", tree.name)
        if pipe_name not in PIPES:
            return Reply(STATUS_OBJECT_NAME_NOT_FOUND, error_body())
        file_id = random_id(16)
        pipe = RPCPipe(pipe_name, self.context.server, self._on_bind, self._on_call)
        self.opens[file_id] = Open(file_id, tree, [pipe_name], pipe=pipe)
        body = struct.pack("<HBBI", 89, 0, 0, 1) + bytes(32)
        body += struct.pack("<QQII", 4096, 0, 0x80, 0) + file_id + struct.pack("<II", 0, 0)
        return Reply(STATUS_SUCCESS, body, file_id=file_id)

    def _on_bind(self, name: str, interface: object) -> None:
        record_bind(self.context, name)

    def _on_call(self, call: Call) -> None:
        record_call(self.context, call)

    def _handle(self, request: Request, offset: int) -> Open | None:
        file_id = request.message[offset : offset + 16]
        if file_id == ANY_ID and self._related_file is not None:
            file_id = self._related_file
        return self.opens.get(file_id)

    async def _close(self, request: Request, session: SMB2Session) -> Reply:
        (_, flags, _) = unpack("<HHI", request.body)
        handle = self._handle(request, HEADER_SIZE + 8)
        if handle is None:
            return Reply(STATUS_FILE_CLOSED, error_body())
        self.opens.pop(handle.file_id, None)
        self._finish(handle)
        body = struct.pack("<HHI", 60, flags & 1, 0)
        if flags & 1 and handle.node is not None:
            node = handle.node
            body += _filetimes(node) + struct.pack(
                "<QQI", node.allocation, node.size, node.attributes
            )
        else:
            body += bytes(52)
        return Reply(STATUS_SUCCESS, body)

    def _finish(self, handle: Open) -> None:
        node = handle.node
        if node is None or handle.tree.files is None:
            return
        unc = self.context.unc(handle.tree.name, handle.parts)
        if handle.delete_on_close or node.delete_pending:
            if node.is_dir and node.children:
                return
            handle.tree.files.remove(handle.parts)
            self.recorder.command(f"DELETE {unc}", handle.tree.name)
            node.written = False
            return
        if node.written and not node.is_dir:
            node.written = False
            self.recorder.transfer(EventType.FILE_UPLOADED, unc, bytes(node.data))

    # Data

    async def _simple(self, request: Request, session: SMB2Session) -> Reply:
        return Reply(STATUS_SUCCESS, struct.pack("<HH", 4, 0))

    async def _read(self, request: Request, session: SMB2Session) -> Reply:
        (_, _, _, length, offset) = unpack("<HBBIQ", request.body)
        handle = self._handle(request, HEADER_SIZE + 16)
        if handle is None:
            return Reply(STATUS_FILE_CLOSED, error_body())
        length = min(length, MAX_SIZE)
        if handle.pipe is not None:
            data, more = handle.pipe.read(length)
            if not data:
                return Reply(STATUS_PIPE_EMPTY, error_body())
            status = STATUS_BUFFER_OVERFLOW if more else STATUS_SUCCESS
            return Reply(status, self._read_body(data))
        node = handle.node
        if node is None or node.is_dir:
            return Reply(STATUS_INVALID_DEVICE_REQUEST, error_body())
        if offset >= len(node.data) and length:
            return Reply(STATUS_END_OF_FILE, error_body())
        if not handle.downloaded:
            handle.downloaded = True
            unc = self.context.unc(handle.tree.name, handle.parts)
            self.recorder.transfer(EventType.FILE_DOWNLOADED, unc, bytes(node.data))
        return Reply(STATUS_SUCCESS, self._read_body(bytes(node.data[offset : offset + length])))

    @staticmethod
    def _read_body(data: bytes) -> bytes:
        return struct.pack("<HBBIII", 17, HEADER_SIZE + 16, 0, len(data), 0, 0) + data

    async def _write(self, request: Request, session: SMB2Session) -> Reply:
        (_, data_offset, length, offset) = unpack("<HHIQ", request.body)
        handle = self._handle(request, HEADER_SIZE + 16)
        if handle is None:
            return Reply(STATUS_FILE_CLOSED, error_body())
        data = buffer(request.message, data_offset, length)
        if handle.pipe is not None:
            try:
                handle.pipe.write(data)
            except RPCError as exc:
                self.recorder.violation("dcerpc_invalid", str(exc)[:200])
                return Reply(STATUS_INVALID_PARAMETER, error_body())
            return Reply(STATUS_SUCCESS, struct.pack("<HHIIHH", 17, 0, len(data), 0, 0, 0))
        node = handle.node
        if node is None or node.is_dir:
            return Reply(STATUS_INVALID_DEVICE_REQUEST, error_body())
        if not handle.writable or handle.tree.files is None:
            return Reply(STATUS_ACCESS_DENIED, error_body())
        if offset > MAX_SIZE * 1024:
            return Reply(STATUS_DISK_FULL, error_body())
        try:
            handle.tree.files.write(node, offset, data, now_filetime())
        except QuotaError:
            return Reply(STATUS_DISK_FULL, error_body())
        return Reply(STATUS_SUCCESS, struct.pack("<HHIIHH", 17, 0, len(data), 0, 0, 0))

    async def _ioctl(self, request: Request, session: SMB2Session) -> Reply:
        fields = unpack("<HHI16sIIIIII", request.body)
        code, input_offset, input_count, max_output = fields[2], fields[4], fields[5], fields[9]
        data = buffer(request.message, input_offset, input_count)
        if code in (FSCTL_DFS_GET_REFERRALS, FSCTL_DFS_GET_REFERRALS_EX):
            return Reply(STATUS_NOT_FOUND, error_body())
        if code == FSCTL_PIPE_WAIT:
            file_id = request.message[HEADER_SIZE + 8 : HEADER_SIZE + 24]
            return Reply(STATUS_SUCCESS, self._ioctl_body(code, file_id, b""))
        if code != FSCTL_PIPE_TRANSCEIVE:
            return Reply(STATUS_NOT_SUPPORTED, error_body())
        handle = self._handle(request, HEADER_SIZE + 8)
        if handle is None:
            return Reply(STATUS_FILE_CLOSED, error_body())
        if handle.pipe is None:
            return Reply(STATUS_INVALID_DEVICE_REQUEST, error_body())
        try:
            output, more = handle.pipe.transact(data, min(max_output, MAX_SIZE))
        except RPCError as exc:
            self.recorder.violation("dcerpc_invalid", str(exc)[:200])
            return Reply(STATUS_INVALID_PARAMETER, error_body())
        status = STATUS_BUFFER_OVERFLOW if more else STATUS_SUCCESS
        return Reply(status, self._ioctl_body(code, handle.file_id, output))

    @staticmethod
    def _ioctl_body(code: int, file_id: bytes, output: bytes) -> bytes:
        offset = HEADER_SIZE + 48
        return (
            struct.pack("<HHI16sIIIIII", 49, 0, code, file_id, offset, 0, offset, len(output), 0, 0)
            + output
        )

    # Directories and information

    async def _query_directory(self, request: Request, session: SMB2Session) -> Reply:
        fields = unpack("<HBBI16sHHI", request.body)
        info_class, flags, name_offset, name_length, out_length = (
            fields[1],
            fields[2],
            fields[5],
            fields[6],
            fields[7],
        )
        handle = self._handle(request, HEADER_SIZE + 8)
        if handle is None:
            return Reply(STATUS_FILE_CLOSED, error_body())
        node = handle.node
        if node is None or not node.is_dir or handle.tree.files is None:
            return Reply(STATUS_INVALID_PARAMETER, error_body())
        if info_class not in DIRECTORY_CLASSES:
            return Reply(STATUS_INVALID_INFO_CLASS, error_body())
        pattern = buffer(request.message, name_offset, name_length).decode("utf-16-le", "replace")
        pattern = pattern or "*"
        if flags & 0x11 or handle.listing is None:
            parent = handle.tree.files.lookup(handle.parts[:-1]) or node
            entries = [(".", node), ("..", parent)] + [
                (child.name, child)
                for child in sorted(node.children.values(), key=lambda item: item.name.lower())
            ]
            handle.listing = [entry for entry in entries if wildcard_match(pattern, entry[0])]
            path = "\\".join([*handle.parts, pattern])
            self.recorder.command(
                f"LIST {self.context.unc(handle.tree.name)}\\{path}", handle.tree.name
            )
            if not handle.listing:
                handle.listing = []
                return Reply(STATUS_NO_SUCH_FILE, error_body())
        if not handle.listing:
            return Reply(STATUS_NO_MORE_FILES, error_body())
        out = bytearray()
        last = 0
        last_length = 0
        while handle.listing:
            name, entry = handle.listing[0]
            record = directory_entry(info_class, name, entry)
            start = len(out) + (-len(out) % 8)
            if start + len(record) > min(out_length, MAX_SIZE):
                break
            out += bytes(start - len(out))
            if last_length:
                out[last : last + 4] = struct.pack("<I", start - last)
            last, last_length = start, len(record)
            out += record
            handle.listing.pop(0)
            if flags & 0x02:
                break
        if not last_length:
            return Reply(STATUS_INFO_LENGTH_MISMATCH, error_body())
        body = struct.pack("<HHI", 9, HEADER_SIZE + 8, len(out)) + bytes(out)
        return Reply(STATUS_SUCCESS, body)

    async def _query_info(self, request: Request, session: SMB2Session) -> Reply:
        fields = unpack("<HBBIHHIII16s", request.body)
        info_type, info_class, out_length = fields[1], fields[2], fields[3]
        handle = self._handle(request, HEADER_SIZE + 24)
        if handle is None:
            return Reply(STATUS_FILE_CLOSED, error_body())
        if info_type == INFO_SECURITY:
            return Reply(STATUS_ACCESS_DENIED, error_body())
        if info_type == INFO_FILE:
            data = file_information(info_class, handle, self.context)
        elif info_type == INFO_FILESYSTEM:
            data = filesystem_information(info_class, self.context)
        else:
            return Reply(STATUS_NOT_SUPPORTED, error_body())
        if data is None:
            return Reply(STATUS_INVALID_INFO_CLASS, error_body())
        status = STATUS_SUCCESS
        if len(data) > out_length:
            if info_class in VARIABLE_CLASSES.get(info_type, ()):
                data, status = data[:out_length], STATUS_BUFFER_OVERFLOW
            else:
                return Reply(STATUS_INFO_LENGTH_MISMATCH, error_body())
        body = struct.pack("<HHI", 9, HEADER_SIZE + 8, len(data)) + data
        return Reply(status, body)

    async def _set_info(self, request: Request, session: SMB2Session) -> Reply:
        fields = unpack("<HBBIHHI16s", request.body)
        info_type, info_class, length, offset = fields[1], fields[2], fields[3], fields[4]
        handle = self._handle(request, HEADER_SIZE + 16)
        if handle is None:
            return Reply(STATUS_FILE_CLOSED, error_body())
        data = buffer(request.message, offset, length)
        node, files = handle.node, handle.tree.files
        if node is None or files is None or info_type != INFO_FILE:
            return Reply(STATUS_NOT_SUPPORTED, error_body())
        done = Reply(STATUS_SUCCESS, struct.pack("<H", 2))
        if info_class in (4, 19):  # basic and allocation information: accepted, unchanged
            return done if handle.writable else Reply(STATUS_ACCESS_DENIED, error_body())
        if not handle.writable:
            return Reply(STATUS_ACCESS_DENIED, error_body())
        if info_class == 13:  # FileDispositionInformation
            if data[:1] not in (b"", b"\x00") and node.is_dir and node.children:
                return Reply(STATUS_DIRECTORY_NOT_EMPTY, error_body())
            node.delete_pending = data[:1] not in (b"", b"\x00")
            return done
        if info_class == 20:  # FileEndOfFileInformation
            (size,) = unpack("<Q", data)
            if node.is_dir or size > files.budget.bytes_left + len(node.data):
                return Reply(STATUS_DISK_FULL, error_body())
            files.truncate(node, size, now_filetime())
            return done
        if info_class == 10:  # FileRenameInformation
            (replace, _, name_length) = unpack("<B7xQI", data)
            target_name = data[20 : 20 + name_length].decode("utf-16-le", "replace")
            try:
                target = split_path(target_name)
            except PathError as error:
                return Reply(error.status, error_body())
            try:
                files.rename(handle.parts, target, replace=bool(replace))
            except PathError as error:
                return Reply(error.status, error_body())
            self.recorder.command(
                f"RENAME {self.context.unc(handle.tree.name, handle.parts)} -> "
                f"{self.context.unc(handle.tree.name, target)}",
                handle.tree.name,
            )
            handle.parts = target
            return done
        return Reply(STATUS_NOT_SUPPORTED, error_body())


# Information classes

DIRECTORY_CLASSES = frozenset({1, 2, 3, 12, 37, 38})
VARIABLE_CLASSES: dict[int, frozenset[int]] = {
    INFO_FILE: frozenset({18, 22}),
    INFO_FILESYSTEM: frozenset({1, 5}),
}


def directory_entry(info_class: int, name: str, node: Node) -> bytes:
    encoded = name.encode("utf-16-le")
    times = _filetimes(node)
    sizes = struct.pack("<QQI", node.size, node.allocation, node.attributes)
    if info_class == 12:
        return struct.pack("<III", 0, 0, len(encoded)) + encoded
    head = struct.pack("<II", 0, 0) + times + sizes + struct.pack("<I", len(encoded))
    if info_class == 1:
        return head + encoded
    if info_class == 2:
        return head + struct.pack("<I", 0) + encoded
    if info_class == 38:
        return head + struct.pack("<IIQ", 0, 0, node.file_id) + encoded
    both = head + struct.pack("<IBB", 0, 0, 0) + bytes(24)
    if info_class == 3:
        return both + encoded
    return both + struct.pack("<HQ", 0, node.file_id) + encoded


def file_information(info_class: int, handle: Open, context: Context) -> bytes | None:
    node = handle.node
    size = node.size if node else 0
    allocation = node.allocation if node else 0
    attributes = node.attributes if node else 0x80
    is_dir = bool(node and node.is_dir)
    basic = _filetimes(node) + struct.pack("<II", attributes, 0)
    standard = struct.pack(
        "<QQIBBH", allocation, size, 1, int(handle.delete_on_close), int(is_dir), 0
    )
    internal = struct.pack("<Q", node.file_id if node else 0)
    if info_class == 4:
        return basic
    if info_class == 5:
        return standard
    if info_class == 6:
        return internal
    if info_class == 7:
        return struct.pack("<I", 0)
    if info_class == 8:
        return struct.pack("<I", FULL_ACCESS if handle.writable else READ_ACCESS)
    if info_class == 14:
        return struct.pack("<Q", 0)
    if info_class in (16, 17):
        return struct.pack("<I", 0)
    if info_class == 18:
        name = ("\\" + "\\".join(handle.parts)).encode("utf-16-le")
        return (
            basic
            + standard
            + internal
            + struct.pack("<I", 0)
            + struct.pack("<I", FULL_ACCESS if handle.writable else READ_ACCESS)
            + struct.pack("<QII", 0, 0, 0)
            + struct.pack("<I", len(name))
            + name
        )
    if info_class == 22:
        if node is None or node.is_dir:
            return b""
        stream = "::$DATA".encode("utf-16-le")
        return struct.pack("<IIQQ", 0, len(stream), size, allocation) + stream
    if info_class == 34:
        return _filetimes(node) + struct.pack("<QQII", allocation, size, attributes, 0)
    if info_class == 35:
        return struct.pack("<II", attributes, 0)
    return None


def filesystem_information(info_class: int, context: Context) -> bytes | None:
    if info_class == 1:
        label = "".encode("utf-16-le")
        serial = int.from_bytes(context.server_guid[:4], "little")
        return struct.pack("<QIIBB", context.started, serial, len(label), 0, 0) + label
    if info_class == 3:
        return struct.pack("<QQII", 26_214_144, 9_437_184, 8, 512)
    if info_class == 4:
        return struct.pack("<II", 0x00000007, 0x00000020)
    if info_class == 5:
        name = "NTFS".encode("utf-16-le")
        return struct.pack("<III", 0x00C700FF, 255, len(name)) + name
    if info_class == 7:
        return struct.pack("<QQQII", 26_214_144, 9_437_184, 9_437_184, 8, 512)
    return None


def record_bind(context: Context, name: str) -> None:
    recorder = context.recorder
    recorder.command(f"RPC BIND {name}")
    if name in ("svcctl", "atsvc", "taskschd"):
        recorder.finding(
            f"smb-rpc-{name}",
            "remote_execution",
            {
                "svcctl": "Bind to the service control manager, as PsExec and similar tools "
                "do to run a program",
                "atsvc": "Bind to the AT scheduler service to run a program",
                "taskschd": "Bind to the task scheduler service to run a program",
            }[name],
            name,
            confidence="medium",
            location="rpc",
        )
    elif name in ("samr", "lsarpc"):
        recorder.enumerated(
            f"smb-rpc-{name}",
            "user_enumeration",
            "Bind to an interface used to list users, groups and domain policy",
            name,
        )
    elif name == "winreg":
        recorder.enumerated(
            "smb-rpc-winreg", "registry_access", "Bind to the remote registry", name
        )


def record_call(context: Context, call: Call) -> None:
    operation = call.operation or f"opnum {call.opnum}"
    context.recorder.command(f"RPC {call.interface} {operation}")
    if call.operation == "NetrShareEnum":
        context.recorder.enumerated(
            "smb-share-enumeration",
            "share_enumeration",
            "The list of shares was requested (NetrShareEnum)",
            context.unc("IPC$"),
        )
