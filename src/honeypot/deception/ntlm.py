"""NTLM authentication and the SPNEGO tokens that carry it, as a server sees them.

SMB and RDP (through CredSSP) carry the same messages.

The honeypot issues an NTLM challenge and reads the client's answer. It never learns
the password: an NTLMv2 answer is checked against candidate passwords and recorded in
the format password crackers read. Every length and offset in a message is checked
before it is used.
"""

import hashlib
import hmac
import os
import struct
from dataclasses import dataclass

SIGNATURE = b"NTLMSSP\x00"
NTLMSSP_OID = bytes.fromhex("060a2b06010401823702020a")
"""The DER encoding of 1.3.6.1.4.1.311.2.2.10, NTLM Security Support Provider."""
SPNEGO_OID = bytes.fromhex("06062b0601050502")
NEG_HINT = b"not_defined_in_RFC4178@please_ignore"

NEGOTIATE_UNICODE = 0x00000001
NEGOTIATE_OEM = 0x00000002
REQUEST_TARGET = 0x00000004
NEGOTIATE_SIGN = 0x00000010
NEGOTIATE_SEAL = 0x00000020
NEGOTIATE_NTLM = 0x00000200
NEGOTIATE_ANONYMOUS = 0x00000800
NEGOTIATE_ALWAYS_SIGN = 0x00008000
TARGET_TYPE_DOMAIN = 0x00010000
NEGOTIATE_EXTENDED_SESSIONSECURITY = 0x00080000
NEGOTIATE_TARGET_INFO = 0x00800000
NEGOTIATE_VERSION = 0x02000000
NEGOTIATE_128 = 0x20000000
NEGOTIATE_KEY_EXCH = 0x40000000
NEGOTIATE_56 = 0x80000000
_ECHOED = (
    NEGOTIATE_SIGN
    | NEGOTIATE_SEAL
    | NEGOTIATE_ALWAYS_SIGN
    | NEGOTIATE_EXTENDED_SESSIONSECURITY
    | NEGOTIATE_128
    | NEGOTIATE_KEY_EXCH
    | NEGOTIATE_56
)
_ALWAYS = (
    NEGOTIATE_UNICODE
    | REQUEST_TARGET
    | NEGOTIATE_NTLM
    | TARGET_TYPE_DOMAIN
    | NEGOTIATE_TARGET_INFO
    | NEGOTIATE_VERSION
)
MAX_RESPONSE_FOR_HASH = 2048
"""NT responses longer than this are not written out as a crackable hash."""
MAX_DER_DEPTH = 8


class NTLMError(Exception):
    """A token is not a well-formed NTLM or SPNEGO token."""


def md4(data: bytes) -> bytes:
    """MD4 (RFC 1320). OpenSSL 3 no longer provides it, and NTLM needs it."""

    def rotl(value: int, shift: int) -> int:
        value &= 0xFFFFFFFF
        return ((value << shift) | (value >> (32 - shift))) & 0xFFFFFFFF

    message = bytearray(data)
    bit_length = (8 * len(data)) & 0xFFFFFFFFFFFFFFFF
    message += b"\x80" + b"\x00" * ((55 - len(data)) % 64) + bit_length.to_bytes(8, "little")
    a, b, c, d = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    for start in range(0, len(message), 64):
        x = struct.unpack("<16I", message[start : start + 64])
        aa, bb, cc, dd = a, b, c, d
        for i in range(16):
            k = i
            s = (3, 7, 11, 19)[i % 4]
            f = (b & c) | (~b & d)
            a, b, c, d = d, rotl(a + f + x[k], s), b, c
        for i in range(16):
            k = (i % 4) * 4 + i // 4
            s = (3, 5, 9, 13)[i % 4]
            g = (b & c) | (b & d) | (c & d)
            a, b, c, d = d, rotl(a + g + x[k] + 0x5A827999, s), b, c
        for i in range(16):
            k = (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15)[i]
            s = (3, 9, 11, 15)[i % 4]
            h = b ^ c ^ d
            a, b, c, d = d, rotl(a + h + x[k] + 0x6ED9EBA1, s), b, c
        a = (a + aa) & 0xFFFFFFFF
        b = (b + bb) & 0xFFFFFFFF
        c = (c + cc) & 0xFFFFFFFF
        d = (d + dd) & 0xFFFFFFFF
    return struct.pack("<4I", a, b, c, d)


def nt_hash(password: str) -> bytes:
    return md4(password.encode("utf-16-le"))


def ntlmv2_proof(password: str, username: str, domain: str, challenge: bytes, blob: bytes) -> bytes:
    """The NTProofStr an NTLMv2 client computes from ``password``."""
    key = hmac.new(
        nt_hash(password), (username.upper() + domain).encode("utf-16-le"), hashlib.md5
    ).digest()
    return hmac.new(key, challenge + blob, hashlib.md5).digest()


# DER


def _der_length(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(encoded)]) + encoded


def der(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _der_length(len(value)) + value


def read_der(data: bytes, offset: int = 0) -> tuple[int, bytes, int]:
    """Return the tag and value at ``offset``, and the offset after them."""
    if offset + 2 > len(data):
        raise NTLMError("truncated DER element")
    tag = data[offset]
    first = data[offset + 1]
    position = offset + 2
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0 or count > 4 or position + count > len(data):
            raise NTLMError("invalid DER length")
        length = int.from_bytes(data[position : position + count], "big")
        position += count
    end = position + length
    if end > len(data):
        raise NTLMError("DER element longer than its container")
    return tag, data[position:end], end


def _der_children(value: bytes) -> dict[int, bytes]:
    children: dict[int, bytes] = {}
    offset = 0
    while offset < len(value):
        tag, child, offset = read_der(value, offset)
        children.setdefault(tag, child)
    return children


@dataclass(frozen=True)
class GSSToken:
    ntlm: bytes | None
    """The NTLM message inside the token, if there is one."""
    spnego: bool
    """Whether the token was wrapped in SPNEGO, so the answer must be too."""
    mechanisms: tuple[bytes, ...] = ()
    """DER-encoded OIDs the client offered, for an initial SPNEGO token."""

    @property
    def offers_ntlm_later(self) -> bool:
        """An initial SPNEGO token without an NTLM message that lists NTLM: answer
        with :func:`spnego_response` and ``select_ntlm`` to have the client start it."""
        return self.ntlm is None and NTLMSSP_OID in self.mechanisms


def _only_ntlm(token: bytes | None) -> bytes | None:
    """The token if it is an NTLM message; a Kerberos or other token is not kept."""
    return token if token is not None and token.startswith(SIGNATURE) else None


def unwrap(token: bytes) -> GSSToken:
    """Find the NTLM message in a raw NTLM token or an SPNEGO token."""
    if token.startswith(SIGNATURE):
        return GSSToken(token, spnego=False)
    tag, value, _ = read_der(token)
    if tag == 0x60:  # GSS-API initial context token: the SPNEGO OID, then NegTokenInit.
        if not value.startswith(SPNEGO_OID):
            raise NTLMError("initial token is not SPNEGO")
        tag, value, _ = read_der(value, len(SPNEGO_OID))
        if tag != 0xA0:
            raise NTLMError("expected NegTokenInit")
        _, sequence, _ = read_der(value)
        fields = _der_children(sequence)
        mechanisms: list[bytes] = []
        if 0xA0 in fields:
            _, mech_list, _ = read_der(fields[0xA0])
            offset = 0
            while offset < len(mech_list) and len(mechanisms) < 16:
                start = offset
                _, _, offset = read_der(mech_list, offset)
                mechanisms.append(mech_list[start:offset])
        inner = None
        if 0xA2 in fields:
            _, inner, _ = read_der(fields[0xA2])
        return GSSToken(_only_ntlm(inner), spnego=True, mechanisms=tuple(mechanisms))
    if tag == 0xA1:  # NegTokenResp
        _, sequence, _ = read_der(value)
        fields = _der_children(sequence)
        inner = None
        if 0xA2 in fields:
            _, inner, _ = read_der(fields[0xA2])
        return GSSToken(_only_ntlm(inner), spnego=True)
    raise NTLMError("unknown security token")


def negotiate_token() -> bytes:
    """The SPNEGO hint a server sends in its negotiate response: NTLM only."""
    mech_types = der(0xA0, der(0x30, NTLMSSP_OID))
    hints = der(0xA3, der(0x30, der(0xA0, der(0x1B, NEG_HINT))))
    return der(0x60, SPNEGO_OID + der(0xA0, der(0x30, mech_types + hints)))


def spnego_response(state: int, ntlm: bytes | None = None, *, select_ntlm: bool = False) -> bytes:
    """A NegTokenResp: state 0 is accept-completed, 1 accept-incomplete, 2 reject.

    ``select_ntlm`` names NTLM as the chosen mechanism without a token, which asks a
    client whose first token was for another mechanism to start NTLM instead.
    """
    fields = der(0xA0, der(0x0A, bytes([state])))
    if ntlm is not None or select_ntlm:
        fields += der(0xA1, NTLMSSP_OID)
    if ntlm is not None:
        fields += der(0xA2, der(0x04, ntlm))
    return der(0xA1, der(0x30, fields))


# NTLM messages


@dataclass(frozen=True)
class OSVersion:
    major: int
    minor: int
    build: int

    def pack(self) -> bytes:
        return struct.pack("<BBH3xB", self.major, self.minor, self.build, 0x0F)

    @classmethod
    def unpack(cls, data: bytes) -> "OSVersion":
        major, minor, build = struct.unpack_from("<BBH", data)
        return cls(major, minor, build)

    def __str__(self) -> str:
        return f"{self.major}.{self.minor}.{self.build}"


def message_type(message: bytes) -> int:
    if len(message) < 12 or not message.startswith(SIGNATURE):
        raise NTLMError("not an NTLM message")
    return int(struct.unpack_from("<I", message, 8)[0])


@dataclass(frozen=True)
class Negotiate:
    flags: int
    version: OSVersion | None


def parse_negotiate(message: bytes) -> Negotiate:
    if message_type(message) != 1 or len(message) < 16:
        raise NTLMError("not an NTLM NEGOTIATE message")
    flags = int(struct.unpack_from("<I", message, 12)[0])
    version = None
    if flags & NEGOTIATE_VERSION and len(message) >= 40:
        version = OSVersion.unpack(message[32:40])
    return Negotiate(flags, version)


@dataclass(frozen=True)
class Identity:
    netbios_domain: str
    netbios_computer: str
    dns_domain: str
    dns_computer: str
    version: OSVersion


def _av_pair(av_id: int, value: bytes) -> bytes:
    return struct.pack("<HH", av_id, len(value)) + value


def build_challenge(
    identity: Identity, client_flags: int, challenge: bytes, timestamp: int
) -> bytes:
    """A CHALLENGE message as Windows sends it; ``timestamp`` is a FILETIME."""
    flags = _ALWAYS | (client_flags & _ECHOED)
    target_name = identity.netbios_domain.encode("utf-16-le")
    target_info = b"".join(
        [
            _av_pair(2, identity.netbios_domain.encode("utf-16-le")),
            _av_pair(1, identity.netbios_computer.encode("utf-16-le")),
            _av_pair(4, identity.dns_domain.encode("utf-16-le")),
            _av_pair(3, identity.dns_computer.encode("utf-16-le")),
            _av_pair(5, identity.dns_domain.encode("utf-16-le")),
            _av_pair(7, struct.pack("<Q", timestamp)),
            _av_pair(0, b""),
        ]
    )
    header_length = 56
    info_offset = header_length + len(target_name)
    return (
        SIGNATURE
        + struct.pack("<I", 2)
        + struct.pack("<HHI", len(target_name), len(target_name), header_length)
        + struct.pack("<I", flags)
        + challenge
        + bytes(8)
        + struct.pack("<HHI", len(target_info), len(target_info), info_offset)
        + identity.version.pack()
        + target_name
        + target_info
    )


def new_challenge() -> bytes:
    return os.urandom(8)


@dataclass(frozen=True)
class Authenticate:
    flags: int
    username: str
    domain: str
    workstation: str
    lm_response: bytes
    nt_response: bytes
    version: OSVersion | None

    @property
    def anonymous(self) -> bool:
        return not self.username and len(self.nt_response) == 0 and len(self.lm_response) <= 1

    @property
    def kind(self) -> str:
        if self.anonymous:
            return "anonymous"
        return "ntlmv2" if len(self.nt_response) > 24 else "ntlmv1"

    def hashcat(self, challenge: bytes) -> str | None:
        """The answer in the format of hashcat modes 5600 (NTLMv2) and 5500 (NTLMv1)."""
        if self.anonymous or len(self.nt_response) > MAX_RESPONSE_FOR_HASH:
            return None
        user = self.username.replace(":", "")
        domain = self.domain.replace(":", "")
        if len(self.nt_response) > 24:
            proof, blob = self.nt_response[:16], self.nt_response[16:]
            return f"{user}::{domain}:{challenge.hex()}:{proof.hex()}:{blob.hex()}"
        if len(self.nt_response) == 24:
            lm = self.lm_response.hex() if len(self.lm_response) == 24 else ""
            return f"{user}::{domain}:{lm}:{self.nt_response.hex()}:{challenge.hex()}"
        return None

    def check_password(self, password: str, challenge: bytes) -> bool:
        """Whether an NTLMv2 answer was computed from ``password``."""
        if len(self.nt_response) <= 24:
            return False
        proof, blob = self.nt_response[:16], self.nt_response[16:]
        expected = ntlmv2_proof(password, self.username, self.domain, challenge, blob)
        return hmac.compare_digest(proof, expected)


def _field(message: bytes, offset: int) -> bytes:
    length, _, start = struct.unpack_from("<HHI", message, offset)
    if length == 0:
        return b""
    if start + length > len(message):
        raise NTLMError("field points outside the message")
    return message[start : start + length]


def parse_authenticate(message: bytes) -> Authenticate:
    if message_type(message) != 3 or len(message) < 64:
        raise NTLMError("not an NTLM AUTHENTICATE message")
    flags = int(struct.unpack_from("<I", message, 60)[0])
    unicode = bool(flags & NEGOTIATE_UNICODE)

    def text(raw: bytes) -> str:
        if unicode:
            return raw.decode("utf-16-le", "replace")
        return raw.decode("latin-1")

    version = None
    lm_offset = int(struct.unpack_from("<I", message, 16)[0])
    if flags & NEGOTIATE_VERSION and len(message) >= 72 and lm_offset >= 72:
        version = OSVersion.unpack(message[64:72])
    return Authenticate(
        flags=flags,
        lm_response=_field(message, 12),
        nt_response=_field(message, 20),
        domain=text(_field(message, 28)),
        username=text(_field(message, 36)),
        workstation=text(_field(message, 44)),
        version=version,
    )
