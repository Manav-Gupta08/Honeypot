"""SCRAM-SHA-1 and SCRAM-SHA-256 authentication, the server side.

SCRAM never sends the password, only a proof computed from it. The honeypot checks
the proof against candidate passwords, such as the exact passwords of its credential
rules; when one matches, the password the client used is known and recorded.
"""

import base64
import hashlib
import hmac
import os
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field

MECHANISMS = ("SCRAM-SHA-1", "SCRAM-SHA-256")
_HASHES = {"SCRAM-SHA-1": "sha1", "SCRAM-SHA-256": "sha256"}
MONGODB_ITERATIONS = {"SCRAM-SHA-1": 10_000, "SCRAM-SHA-256": 15_000}
MONGODB_SALT_BYTES = {"SCRAM-SHA-1": 16, "SCRAM-SHA-256": 28}
_MAX_SALTS = 1024
_MAX_KEYS = 256
MAX_PAYLOAD = 4096


class ScramError(Exception):
    """A malformed SCRAM message."""


def _attributes(message: str) -> dict[str, str]:
    attributes: dict[str, str] = {}
    for part in message.split(","):
        name, separator, value = part.partition("=")
        if not separator or len(name) != 1:
            raise ScramError(f"invalid SCRAM attribute {part[:32]!r}")
        attributes.setdefault(name, value)
    return attributes


def _unescape(name: str) -> str:
    return name.replace("=2C", ",").replace("=3D", "=")


@dataclass(frozen=True)
class ClientFirst:
    username: str
    nonce: str
    bare: str


def parse_client_first(payload: bytes) -> ClientFirst:
    text = payload[:MAX_PAYLOAD].decode("utf-8", "replace")
    flag, _, rest = text.partition(",")
    if flag not in ("n", "y"):
        raise ScramError("channel binding is not supported")
    _authzid, separator, bare = rest.partition(",")
    if not separator:
        raise ScramError("incomplete SCRAM client-first message")
    attributes = _attributes(bare)
    if "n" not in attributes or "r" not in attributes or not attributes["r"]:
        raise ScramError("SCRAM client-first message has no user name or nonce")
    return ClientFirst(_unescape(attributes["n"]), attributes["r"], bare)


@dataclass(frozen=True)
class Keys:
    stored_key: bytes
    server_key: bytes


@dataclass
class Conversation:
    mechanism: str
    username: str
    database: str
    client_first_bare: str
    server_first: str
    nonce: str
    salt: bytes
    passwords: list[str]
    finished: bool = False


def plain_secret(mechanism: str, username: str, password: str) -> str:
    """The password itself, which SCRAM-SHA-256 and PostgreSQL salt and hash."""
    return password


def mongodb_secret(mechanism: str, username: str, password: str) -> str:
    """MongoDB's SCRAM-SHA-1 hashes the MD5 digest MONGODB-CR used, not the password."""
    if mechanism == "SCRAM-SHA-1":
        return hashlib.md5(f"{username}:mongo:{password}".encode()).hexdigest()  # noqa: S324
    return password


@dataclass
class ScramServer:
    """Salts and derived keys, kept so that a user's salt stays the same between logins."""

    iterations: dict[str, int] = field(default_factory=lambda: dict(MONGODB_ITERATIONS))
    salt_bytes: dict[str, int] = field(default_factory=lambda: dict(MONGODB_SALT_BYTES))
    secret: Callable[[str, str, str], str] = mongodb_secret
    _salts: OrderedDict[tuple[str, str], bytes] = field(default_factory=OrderedDict)
    _keys: OrderedDict[tuple[str, str, str, bytes], Keys] = field(default_factory=OrderedDict)

    def salt(self, mechanism: str, username: str) -> bytes:
        key = (mechanism, username)
        salt = self._salts.get(key)
        if salt is None:
            salt = os.urandom(self.salt_bytes[mechanism])
            self._salts[key] = salt
            while len(self._salts) > _MAX_SALTS:
                self._salts.popitem(last=False)
        return salt

    def keys(self, mechanism: str, username: str, password: str, salt: bytes) -> Keys:
        cache_key = (mechanism, username, password, salt)
        cached = self._keys.get(cache_key)
        if cached is not None:
            return cached
        algorithm = _HASHES[mechanism]
        secret = self.secret(mechanism, username, password)
        salted = hashlib.pbkdf2_hmac(algorithm, secret.encode(), salt, self.iterations[mechanism])
        client_key = hmac.digest(salted, b"Client Key", algorithm)
        keys = Keys(
            stored_key=hashlib.new(algorithm, client_key).digest(),
            server_key=hmac.digest(salted, b"Server Key", algorithm),
        )
        self._keys[cache_key] = keys
        while len(self._keys) > _MAX_KEYS:
            self._keys.popitem(last=False)
        return keys

    def start(
        self,
        mechanism: str,
        first: ClientFirst,
        database: str,
        passwords: list[str],
        *,
        username: str | None = None,
    ) -> Conversation:
        """Begin a conversation; ``username`` replaces the one in the client's message."""
        username = first.username if username is None else username
        salt = self.salt(mechanism, username)
        nonce = first.nonce + base64.b64encode(os.urandom(24)).decode()
        iterations = self.iterations[mechanism]
        server_first = f"r={nonce},s={base64.b64encode(salt).decode()},i={iterations}"
        return Conversation(
            mechanism=mechanism,
            username=username,
            database=database,
            client_first_bare=first.bare,
            server_first=server_first,
            nonce=nonce,
            salt=salt,
            passwords=passwords,
        )

    def finish(self, conversation: Conversation, payload: bytes) -> tuple[str, bytes] | None:
        """Check the client's proof; return the password and the server's final message."""
        text = payload[:MAX_PAYLOAD].decode("utf-8", "replace")
        without_proof, separator, proof_part = text.rpartition(",p=")
        if not separator:
            raise ScramError("SCRAM client-final message has no proof")
        attributes = _attributes(without_proof)
        if attributes.get("r") != conversation.nonce:
            return None
        try:
            proof = base64.b64decode(proof_part, validate=True)
        except ValueError as exc:
            raise ScramError("SCRAM proof is not base64") from exc
        algorithm = _HASHES[conversation.mechanism]
        message = ",".join(
            (conversation.client_first_bare, conversation.server_first, without_proof)
        ).encode()
        for password in conversation.passwords:
            keys = self.keys(
                conversation.mechanism, conversation.username, password, conversation.salt
            )
            signature = hmac.digest(keys.stored_key, message, algorithm)
            if len(proof) != len(signature):
                return None
            client_key = bytes(a ^ b for a, b in zip(proof, signature, strict=True))
            if hmac.compare_digest(hashlib.new(algorithm, client_key).digest(), keys.stored_key):
                server_signature = hmac.digest(keys.server_key, message, algorithm)
                return password, b"v=" + base64.b64encode(server_signature)
        return None
