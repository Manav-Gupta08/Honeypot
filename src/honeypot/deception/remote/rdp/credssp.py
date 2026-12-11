"""CredSSP (MS-CSSP): the TSRequest messages of Network Level Authentication.

Inside TLS, the client and server exchange TSRequest structures in DER. Their
``negoTokens`` carry NTLM, inside SPNEGO or on its own, which the honeypot reads with
the same code as SMB. The client's password, sent encrypted only after NTLM
succeeds, is never reached: the honeypot always refuses the login.
"""

import struct
from dataclasses import dataclass

from honeypot.deception.ntlm import NTLMError, der, read_der

MAX_TS_REQUEST = 65_536
SERVER_VERSION = 6
STATUS_LOGON_FAILURE = 0xC000006D


class CredSSPError(Exception):
    """Not a well-formed TSRequest."""


@dataclass(frozen=True)
class TSRequest:
    version: int
    token: bytes | None
    """The first negoToken, if there is one."""


def _integer(value: bytes) -> int:
    if not value or len(value) > 4:
        raise CredSSPError("invalid integer")
    return int.from_bytes(value, "big", signed=True)


def parse_ts_request(message: bytes) -> TSRequest:
    try:
        tag, body, end = read_der(message)
        if tag != 0x30 or end != len(message):
            raise CredSSPError("not a TSRequest")
        fields: dict[int, bytes] = {}
        offset = 0
        while offset < len(body):
            field_tag, value, offset = read_der(body, offset)
            fields.setdefault(field_tag, value)
        if 0xA0 not in fields:
            raise CredSSPError("TSRequest without a version")
        tag, version, _ = read_der(fields[0xA0])
        if tag != 0x02:
            raise CredSSPError("version is not an integer")
        token = None
        if 0xA1 in fields:
            _, tokens, _ = read_der(fields[0xA1])  # SEQUENCE OF NegoData
            _, first, _ = read_der(tokens)  # NegoData
            tag, wrapped, _ = read_der(first)  # [0]
            if tag != 0xA0:
                raise CredSSPError("negoToken without its tag")
            _, token, _ = read_der(wrapped)  # OCTET STRING
    except NTLMError as exc:
        raise CredSSPError(str(exc)) from None
    return TSRequest(_integer(version), token)


def _version(version: int) -> bytes:
    return der(0xA0, der(0x02, bytes([version])))


def challenge_request(version: int, token: bytes) -> bytes:
    """A TSRequest carrying a negoToken, such as an NTLM challenge."""
    tokens = der(0xA1, der(0x30, der(0x30, der(0xA0, der(0x04, token)))))
    return der(0x30, _version(version) + tokens)


def error_request(version: int, status: int) -> bytes:
    """A TSRequest with an NTSTATUS error code, which clients of version 3 and later read."""
    return der(0x30, _version(version) + der(0xA4, der(0x02, struct.pack(">I", status))))


def negotiated_version(client: int) -> int:
    return max(1, min(client, SERVER_VERSION))
