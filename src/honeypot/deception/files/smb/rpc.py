"""DCE/RPC over SMB named pipes: binds, and the server service calls that list shares.

Only the parts of the server service (``srvsvc``) that clients use to list shares and
identify the server are answered. Binds to other interfaces are refused after they are
recorded, because which interface a client asks for shows what it is trying to do.
"""

import re
import struct
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field

BIND = 11
BIND_ACK = 12
BIND_NAK = 13
ALTER_CONTEXT = 14
ALTER_CONTEXT_RESP = 15
REQUEST = 0
RESPONSE = 2
FAULT = 3
PFC_FIRST_FRAG = 0x01
PFC_LAST_FRAG = 0x02
PFC_OBJECT_UUID = 0x80
NCA_S_OP_RNG_ERROR = 0x1C010002
NCA_S_UNKNOWN_IF = 0x1C010003
NCA_S_PROTO_ERROR = 0x1C01000B
MAX_REQUEST = 65_536
MAX_FRAGMENT = 4280
NDR = uuid.UUID("8a885d04-1ceb-11c9-9fe8-08002b104860")
SRVSVC = uuid.UUID("4b324fc8-1670-01d3-1278-5a47bf6ee188")

INTERFACES: dict[uuid.UUID, str] = {
    SRVSVC: "srvsvc",
    uuid.UUID("6bffd098-a112-3610-9833-46c3f87e345a"): "wkssvc",
    uuid.UUID("12345778-1234-abcd-ef00-0123456789ac"): "samr",
    uuid.UUID("12345778-1234-abcd-ef00-0123456789ab"): "lsarpc",
    uuid.UUID("367abb81-9844-35f1-ad32-98f038001003"): "svcctl",
    uuid.UUID("1ff70682-0a51-30e8-076d-740be8cee98b"): "atsvc",
    uuid.UUID("86d35949-83c9-4044-b424-db363231fd0c"): "taskschd",
    uuid.UUID("338cd001-2244-31f1-aaaa-900038001003"): "winreg",
    uuid.UUID("12345678-1234-abcd-ef00-01234567cffb"): "netlogon",
    uuid.UUID("12345678-1234-abcd-ef00-0123456789ab"): "spoolss",
    uuid.UUID("e1af8308-5d1f-11c9-91a4-08002b14a0fa"): "epmapper",
    uuid.UUID("4fc742e0-4a10-11cf-8273-00aa004ae673"): "netdfs",
    uuid.UUID("82273fdc-e32a-18c3-3f78-827929dc23ea"): "eventlog",
}
PIPES = frozenset(
    {
        "srvsvc",
        "wkssvc",
        "samr",
        "lsarpc",
        "svcctl",
        "atsvc",
        "winreg",
        "netlogon",
        "spoolss",
        "epmapper",
        "browser",
        "netdfs",
        "eventlog",
    }
)
SRVSVC_OPERATIONS = {15: "NetrShareEnum", 16: "NetrShareGetInfo", 21: "NetrServerGetInfo"}

STYPE_DISKTREE = 0x00000000
STYPE_IPC = 0x00000003
STYPE_SPECIAL = 0x80000000
_ADMINISTRATIVE = re.compile(r"^(?:ADMIN\$|IPC\$|[A-Za-z]\$)$")
ERROR_ACCESS_DENIED = 5
ERROR_INVALID_LEVEL = 124
NERR_NET_NAME_NOT_FOUND = 2310


@dataclass(frozen=True)
class Share:
    name: str
    remark: str
    ipc: bool = False

    @property
    def share_type(self) -> int:
        base = STYPE_IPC if self.ipc else STYPE_DISKTREE
        return base | (STYPE_SPECIAL if _ADMINISTRATIVE.match(self.name) else 0)


@dataclass(frozen=True)
class Server:
    name: str
    comment: str
    version: tuple[int, int]
    shares: tuple[Share, ...]


class RPCError(Exception):
    """A PDU that is not valid DCE/RPC."""


def _wstring(text: str) -> bytes:
    """An NDR conformant varying string, padded to four bytes."""
    encoded = (text + "\x00").encode("utf-16-le")
    count = len(encoded) // 2
    data = struct.pack("<III", count, 0, count) + encoded
    return data + bytes(-len(data) % 4)


def _read_wstring(stub: bytes, offset: int) -> int:
    """Skip an NDR conformant varying string; return the offset after it."""
    if offset + 12 > len(stub):
        raise RPCError("truncated string")
    _, _, actual = struct.unpack_from("<III", stub, offset)
    end = offset + 12 + actual * 2
    if actual > 4096 or end > len(stub):
        raise RPCError("string too long")
    return int(end + (-end % 4))


def _referents() -> Callable[[], int]:
    counter = iter(range(0x00020000, 0x7FFFFFFF, 4))
    return lambda: next(counter)


def share_enum_response(server: Server, level: int) -> bytes:
    """The stub of a NetrShareEnum response at information level 0 or 1."""
    if level not in (0, 1):
        error = ERROR_ACCESS_DENIED if level in (2, 502, 503) else ERROR_INVALID_LEVEL
        return struct.pack("<IIIIII", level, level, 0, 0, 0, error)
    referent = _referents()
    shares = server.shares
    out = bytearray(struct.pack("<II", level, level))
    out += struct.pack("<I", referent())
    out += struct.pack("<II", len(shares), referent())
    out += struct.pack("<I", len(shares))
    for share in shares:
        if level == 0:
            out += struct.pack("<I", referent())
        else:
            out += struct.pack("<III", referent(), share.share_type, referent())
    for share in shares:
        out += _wstring(share.name)
        if level == 1:
            out += _wstring(share.remark)
    out += struct.pack("<I", len(shares))
    out += struct.pack("<II", referent(), 0)
    out += struct.pack("<I", 0)
    return bytes(out)


def server_info_response(server: Server, level: int) -> bytes:
    """The stub of a NetrServerGetInfo response at level 100 or 101."""
    referent = _referents()
    if level not in (100, 101):
        return struct.pack("<III", level, 0, ERROR_ACCESS_DENIED)
    out = bytearray(struct.pack("<II", level, referent()))
    if level == 100:
        out += struct.pack("<II", 500, referent())
        out += _wstring(server.name)
    else:
        major, minor = server.version
        out += struct.pack("<II", 500, referent())
        out += struct.pack("<III", major, minor, 0x00009003)
        out += struct.pack("<I", referent())
        out += _wstring(server.name)
        out += _wstring(server.comment)
    out += struct.pack("<I", 0)
    return bytes(out)


def share_info_response(server: Server, stub: bytes) -> bytes:
    """The stub of a NetrShareGetInfo response at level 0 or 1."""
    offset = 4
    if len(stub) < 4:
        raise RPCError("truncated request")
    if struct.unpack_from("<I", stub)[0]:
        offset = _read_wstring(stub, 4)
    start = offset
    offset = _read_wstring(stub, offset)
    count = struct.unpack_from("<I", stub, start + 8)[0]
    name = stub[start + 12 : start + 12 + count * 2].decode("utf-16-le", "replace").rstrip("\x00")
    if offset + 4 > len(stub):
        raise RPCError("truncated request")
    level = struct.unpack_from("<I", stub, offset)[0]
    share = next((s for s in server.shares if s.name.lower() == name.lower()), None)
    if share is None:
        return struct.pack("<III", level, 0, NERR_NET_NAME_NOT_FOUND)
    if level not in (0, 1):
        return struct.pack("<III", level, 0, ERROR_ACCESS_DENIED)
    referent = _referents()
    out = bytearray(struct.pack("<II", level, referent()))
    if level == 0:
        out += struct.pack("<I", referent()) + _wstring(share.name)
    else:
        out += struct.pack("<III", referent(), share.share_type, referent())
        out += _wstring(share.name) + _wstring(share.remark)
    out += struct.pack("<I", 0)
    return bytes(out)


def _level_after_server_name(stub: bytes) -> int:
    if len(stub) < 4:
        raise RPCError("truncated request")
    offset = 4
    if struct.unpack_from("<I", stub)[0]:
        offset = _read_wstring(stub, 4)
    if offset + 4 > len(stub):
        raise RPCError("truncated request")
    return int(struct.unpack_from("<I", stub, offset)[0])


@dataclass
class Binding:
    interface: uuid.UUID
    name: str
    supported: bool


@dataclass
class Call:
    interface: str
    opnum: int
    operation: str | None


@dataclass
class RPCPipe:
    """One open named pipe: DCE/RPC requests in, responses out."""

    pipe: str
    server: Server
    on_bind: Callable[[str, uuid.UUID], None]
    on_call: Callable[[Call], None]
    output: bytearray = field(default_factory=bytearray)
    max_fragment: int = MAX_FRAGMENT
    contexts: dict[int, Binding] = field(default_factory=dict)
    _input: bytearray = field(default_factory=bytearray)
    _request: bytearray = field(default_factory=bytearray)

    def write(self, data: bytes) -> None:
        """Take bytes written to the pipe and queue the answers to complete PDUs."""
        self._input += data
        if len(self._input) > MAX_REQUEST + MAX_FRAGMENT:
            self._input.clear()
            raise RPCError("request too large")
        while len(self._input) >= 16:
            frag_length = struct.unpack_from("<H", self._input, 8)[0]
            if frag_length < 16:
                self._input.clear()
                raise RPCError("invalid fragment length")
            if len(self._input) < frag_length:
                return
            pdu = bytes(self._input[:frag_length])
            del self._input[:frag_length]
            self._handle(pdu)

    def read(self, size: int) -> tuple[bytes, bool]:
        """Return up to ``size`` bytes of output and whether more remain."""
        chunk = bytes(self.output[:size])
        del self.output[:size]
        return chunk, bool(self.output)

    def transact(self, data: bytes, size: int) -> tuple[bytes, bool]:
        self.write(data)
        return self.read(size)

    def _handle(self, pdu: bytes) -> None:
        version, minor, ptype, flags = pdu[0], pdu[1], pdu[2], pdu[3]
        if version != 5 or minor not in (0, 1):
            raise RPCError("not DCE/RPC version 5")
        if pdu[4] & 0xF0 != 0x10:
            raise RPCError("only little-endian NDR is supported")
        call_id = struct.unpack_from("<I", pdu, 12)[0]
        if ptype in (BIND, ALTER_CONTEXT):
            self._bind(pdu, call_id, ptype)
        elif ptype == REQUEST:
            self._call(pdu, flags, call_id)
        else:
            self._fault(call_id, 0, NCA_S_PROTO_ERROR)

    @staticmethod
    def _header(ptype: int, flags: int, call_id: int, body: bytes) -> bytes:
        return struct.pack("<BBBBIHHI", 5, 0, ptype, flags, 0x10, 16 + len(body), 0, call_id) + body

    def _bind(self, pdu: bytes, call_id: int, ptype: int) -> None:
        if len(pdu) < 28:
            raise RPCError("truncated bind")
        _, max_recv, group = struct.unpack_from("<HHI", pdu, 16)
        if max_recv >= 1024:
            self.max_fragment = min(MAX_FRAGMENT, max_recv)
        count = pdu[24]
        offset = 28
        results = bytearray()
        accepted = 0
        for _ in range(count):
            if offset + 24 > len(pdu):
                raise RPCError("truncated presentation context")
            context_id, syntaxes = struct.unpack_from("<HB", pdu, offset)
            interface = uuid.UUID(bytes_le=pdu[offset + 4 : offset + 20])
            offset += 24
            transfer: list[uuid.UUID] = []
            for _ in range(syntaxes):
                if offset + 20 > len(pdu):
                    raise RPCError("truncated transfer syntax")
                transfer.append(uuid.UUID(bytes_le=pdu[offset : offset + 16]))
                offset += 20
            name = INTERFACES.get(interface, str(interface))
            supported = interface == SRVSVC and NDR in transfer and not accepted
            self.on_bind(name, interface)
            self.contexts[context_id] = Binding(interface, name, supported)
            if supported:
                accepted += 1
                results += struct.pack("<HH", 0, 0) + NDR.bytes_le + struct.pack("<I", 2)
            else:
                reason = 2 if interface == SRVSVC else 1
                results += struct.pack("<HH", 2, reason) + bytes(20)
        secondary = b"\\PIPE\\" + self.pipe.encode("ascii", "replace") + b"\x00"
        body = struct.pack("<HHI", MAX_FRAGMENT, self.max_fragment, group or 0x12345)
        if ptype == BIND:
            body += struct.pack("<H", len(secondary)) + secondary
        else:
            body += struct.pack("<H", 0)
        body += bytes(-(16 + len(body)) % 4)
        body += struct.pack("<BBH", count, 0, 0) + results
        reply = BIND_ACK if ptype == BIND else ALTER_CONTEXT_RESP
        self.output += self._header(reply, PFC_FIRST_FRAG | PFC_LAST_FRAG, call_id, bytes(body))

    def _call(self, pdu: bytes, flags: int, call_id: int) -> None:
        if len(pdu) < 24:
            raise RPCError("truncated request")
        context_id, opnum = struct.unpack_from("<HH", pdu, 20)
        offset = 24 + (16 if flags & PFC_OBJECT_UUID else 0)
        auth_length = struct.unpack_from("<H", pdu, 10)[0]
        end = len(pdu) - (auth_length + 8 if auth_length else 0)
        if flags & PFC_FIRST_FRAG:
            self._request.clear()
        self._request += pdu[offset : max(offset, end)]
        if len(self._request) > MAX_REQUEST:
            self._request.clear()
            raise RPCError("request too large")
        if not flags & PFC_LAST_FRAG:
            return
        stub = bytes(self._request)
        self._request.clear()
        binding = self.contexts.get(context_id)
        if binding is None or not binding.supported:
            self._fault(call_id, context_id, NCA_S_UNKNOWN_IF)
            return
        operation = SRVSVC_OPERATIONS.get(opnum)
        self.on_call(Call(binding.name, opnum, operation))
        try:
            if opnum == 15:
                answer = share_enum_response(self.server, _level_after_server_name(stub))
            elif opnum == 21:
                answer = server_info_response(self.server, _level_after_server_name(stub))
            elif opnum == 16:
                answer = share_info_response(self.server, stub)
            else:
                self._fault(call_id, context_id, NCA_S_OP_RNG_ERROR)
                return
        except (RPCError, struct.error):
            self._fault(call_id, context_id, NCA_S_PROTO_ERROR)
            return
        self._respond(call_id, context_id, answer)

    def _respond(self, call_id: int, context_id: int, stub: bytes) -> None:
        room = self.max_fragment - 24
        chunks = [stub[start : start + room] for start in range(0, len(stub), room)] or [b""]
        for index, chunk in enumerate(chunks):
            flags = (PFC_FIRST_FRAG if index == 0 else 0) | (
                PFC_LAST_FRAG if index == len(chunks) - 1 else 0
            )
            body = struct.pack("<IHBB", len(stub) - index * room, context_id, 0, 0) + chunk
            self.output += self._header(RESPONSE, flags, call_id, body)

    def _fault(self, call_id: int, context_id: int, status: int) -> None:
        body = struct.pack("<IHBBII", 32, context_id, 0, 0, status, 0)
        self.output += self._header(FAULT, PFC_FIRST_FRAG | PFC_LAST_FRAG, call_id, body)
