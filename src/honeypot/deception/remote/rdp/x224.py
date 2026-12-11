"""The start of an RDP connection: TPKT, X.224 and security negotiation, and MCS.

The honeypot reads the client's connection request and, for clients that do not use
Network Level Authentication, the settings it sends in the MCS Connect Initial.
Every length is checked before it is used.
"""

import struct
from dataclasses import dataclass

TPKT_VERSION = 3
X224_CONNECTION_REQUEST = 0xE0
X224_CONNECTION_CONFIRM = 0xD0
X224_DATA = 0xF0
NEG_REQUEST = 0x01
NEG_RESPONSE = 0x02
NEG_FAILURE = 0x03
PROTOCOL_RDP = 0x00
PROTOCOL_SSL = 0x01
PROTOCOL_HYBRID = 0x02
PROTOCOL_RDSTLS = 0x04
PROTOCOL_HYBRID_EX = 0x08
PROTOCOL_RDSAAD = 0x10
PROTOCOL_NAMES = {
    PROTOCOL_SSL: "TLS",
    PROTOCOL_HYBRID: "CredSSP",
    PROTOCOL_RDSTLS: "RDSTLS",
    PROTOCOL_HYBRID_EX: "CredSSP-EX",
    PROTOCOL_RDSAAD: "RDSAAD",
}
HYBRID_REQUIRED_BY_SERVER = 0x05
# As Windows Server 2019: extended client data, the graphics pipeline, restricted
# admin mode and redirected authentication.
RESPONSE_FLAGS = 0x1F
MAX_COOKIE = 1024
CS_CORE = 0xC001
CS_NET = 0xC003
MAX_BLOCKS = 32
MAX_CHANNELS = 31


class RDPError(Exception):
    """A message that is not valid at this point of an RDP connection."""


def tpkt(payload: bytes) -> bytes:
    return struct.pack(">BxH", TPKT_VERSION, 4 + len(payload)) + payload


def protocol_names(protocols: int) -> str:
    names = [name for flag, name in PROTOCOL_NAMES.items() if protocols & flag]
    unknown = protocols & ~sum(PROTOCOL_NAMES)
    if unknown:
        names.append(f"{unknown:#x}")
    return ",".join(names) or "RDP"


@dataclass(frozen=True)
class ConnectionRequest:
    cookie: str | None
    """The ``Cookie:`` line without its prefix, such as ``mstshash=Administrator``."""
    protocols: int | None
    """Requested security protocols; ``None`` when the client sent no negotiation."""
    flags: int = 0

    @property
    def description(self) -> str:
        parts = []
        if self.protocols is None:
            parts.append("protocols=RDP (no negotiation)")
        else:
            parts.append(f"protocols={protocol_names(self.protocols)}")
        if self.cookie is not None:
            parts.append(f'cookie="{self.cookie}"')
        return " ".join(parts)


def parse_connection_request(tpdu: bytes) -> ConnectionRequest:
    """Read an X.224 Connection Request TPDU, the bytes after the TPKT header."""
    if len(tpdu) < 7 or tpdu[1] & 0xF0 != X224_CONNECTION_REQUEST:
        raise RDPError("not an X.224 connection request")
    data = tpdu[7:]
    cookie = None
    if data.startswith(b"Cookie: "):
        end = data.find(b"\r\n")
        if end < 0 or end > MAX_COOKIE:
            raise RDPError("cookie without an end")
        cookie = data[8:end].decode("latin-1")
        data = data[end + 2 :]
    if len(data) >= 8 and data[0] == NEG_REQUEST:
        flags, length, protocols = struct.unpack_from("<BHI", data, 1)
        if length != 8:
            raise RDPError("negotiation request of the wrong length")
        return ConnectionRequest(cookie, protocols, flags)
    return ConnectionRequest(cookie, None)


def connection_confirm(negotiation: bytes = b"") -> bytes:
    header = struct.pack(">BBHHB", 6 + len(negotiation), X224_CONNECTION_CONFIRM, 0, 0x1234, 0)
    return tpkt(header + negotiation)


def negotiation_response(protocol: int) -> bytes:
    return connection_confirm(struct.pack("<BBHI", NEG_RESPONSE, RESPONSE_FLAGS, 8, protocol))


def negotiation_failure(code: int) -> bytes:
    return connection_confirm(struct.pack("<BBHI", NEG_FAILURE, 0, 8, code))


# MCS Connect Initial


@dataclass(frozen=True)
class ClientSettings:
    """What a client says about itself in the GCC conference request."""

    version: int | None = None
    width: int | None = None
    height: int | None = None
    keyboard_layout: int | None = None
    build: int | None = None
    name: str | None = None
    channels: tuple[str, ...] = ()

    @property
    def software(self) -> str:
        build = "unknown" if self.build is None else str(self.build)
        return f"RDP client build {build}"

    @property
    def detail(self) -> str:
        parts = []
        if self.name:
            parts.append(f"name {self.name}")
        if self.version is not None:
            parts.append(f"version {self.version:#010x}")
        if self.width is not None and self.height is not None:
            parts.append(f"desktop {self.width}x{self.height}")
        if self.keyboard_layout is not None:
            parts.append(f"keyboard layout {self.keyboard_layout:#06x}")
        if self.channels:
            parts.append(f"channels {', '.join(self.channels)}")
        return "; ".join(parts)


def _text(raw: bytes, encoding: str) -> str:
    text = raw.decode(encoding, "replace")
    return text.split("\x00", 1)[0]


def parse_connect_initial(tpdu: bytes) -> ClientSettings:
    """Read the client data blocks of an MCS Connect Initial, after the TPKT header.

    The blocks follow the ``Duca`` key of the GCC conference request, after a PER
    length. The BER and PER around them carry nothing the honeypot uses.
    """
    if len(tpdu) < 3 or tpdu[1] & 0xF0 != X224_DATA:
        raise RDPError("not X.224 data")
    payload = tpdu[3:]
    if not payload.startswith(b"\x7f\x65"):
        raise RDPError("not an MCS Connect Initial")
    start = payload.find(b"Duca")
    if start < 0 or start + 6 > len(payload):
        raise RDPError("no GCC client data")
    position = start + 4
    length = payload[position]
    position += 1
    if length & 0x80:
        length = ((length & 0x7F) << 8) | payload[position]
        position += 1
    blocks = payload[position : position + length]
    core: tuple[int, int, int, int, int] | None = None
    name: str | None = None
    channels: tuple[str, ...] = ()
    offset = 0
    for _ in range(MAX_BLOCKS):
        if offset + 4 > len(blocks):
            break
        kind, size = struct.unpack_from("<HH", blocks, offset)
        if size < 4 or offset + size > len(blocks):
            raise RDPError("client data block outside the request")
        body = blocks[offset + 4 : offset + size]
        if kind == CS_CORE and len(body) >= 52:
            version, width, height, _, _, layout, build = struct.unpack_from("<IHHHHII", body)
            core = (version, width, height, layout, build)
            name = _text(body[20:52], "utf-16-le")
        elif kind == CS_NET and len(body) >= 4:
            (count,) = struct.unpack_from("<I", body)
            count = min(count, MAX_CHANNELS, (len(body) - 4) // 12)
            channels = tuple(
                _text(body[4 + 12 * index : 12 + 12 * index], "latin-1") for index in range(count)
            )
        offset += size
    if core is None:
        return ClientSettings(name=name, channels=channels)
    version, width, height, layout, build = core
    return ClientSettings(version, width, height, layout, build, name, channels)
