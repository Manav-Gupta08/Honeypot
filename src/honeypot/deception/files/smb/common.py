"""State, event recording and authentication of one SMB connection."""

import asyncio
import hashlib
import os
import uuid
from collections.abc import Iterable
from dataclasses import dataclass

from honeypot.deception import ntlm
from honeypot.deception.auth import record_login
from honeypot.deception.database.common import candidate_passwords, login_allowed
from honeypot.deception.files.smb.files import Budget, ShareTree
from honeypot.deception.files.smb.rpc import Server, Share
from honeypot.deception.files.smb.settings import SMBSettings
from honeypot.deception.files.smb.status import (
    STATUS_INVALID_PARAMETER,
    STATUS_LOGON_FAILURE,
    STATUS_MORE_PROCESSING_REQUIRED,
    STATUS_SUCCESS,
)
from honeypot.deception.windows import now_filetime
from honeypot.sessions.manager import Session
from honeypot.telemetry.events import EventType

EVIDENCE_LIMIT = 1024
RAW_PREVIEW_BYTES = 64


class Recorder:
    """Emits the events of one SMB connection, without repeating one-time findings."""

    def __init__(self, session: Session) -> None:
        self.session = session
        self._once: set[str] = set()

    def emit(
        self, event_type: EventType, data: dict[str, object], content: bytes | None = None
    ) -> str | None:
        if self.session.closed:
            return None
        return str(self.session.emit(event_type, data, content=content).event_id)

    def once(self, key: str) -> bool:
        """Return ``True`` the first time ``key`` is seen on this connection."""
        if key in self._once:
            return False
        self._once.add(key)
        return True

    def command(self, command: str, share: str | None = None) -> None:
        self.emit(EventType.COMMAND_EXECUTED, {"command": command, "working_directory": share})

    def violation(self, reason: str, detail: str | None = None, raw: bytes = b"") -> None:
        """Record a protocol violation; ``raw`` is shown as hex, at most 64 bytes."""
        self.emit(
            EventType.PROTOCOL_VIOLATION,
            {
                "reason": reason,
                "detail": detail,
                "raw_preview": raw[:RAW_PREVIEW_BYTES].hex() or None,
            },
        )

    def enumerated(self, rule_id: str, category: str, description: str, resource: str) -> None:
        if self.once(f"{rule_id}:{resource}"):
            self.emit(
                EventType.SERVICE_ENUMERATED,
                {
                    "category": category,
                    "rule_id": rule_id,
                    "description": description,
                    "resource": resource,
                },
            )

    def finding(
        self,
        rule_id: str,
        category: str,
        description: str,
        evidence: str,
        *,
        confidence: str = "high",
        location: str = "message",
    ) -> None:
        if self.once(f"finding:{rule_id}"):
            self.emit(
                EventType.EXPLOIT_ATTEMPT,
                {
                    "category": category,
                    "rule_id": rule_id,
                    "description": description,
                    "confidence": confidence,
                    "location": location,
                    "evidence": evidence[:EVIDENCE_LIMIT],
                },
            )

    def client(self, software: str, detail: str | None) -> None:
        if software and self.once("client"):
            self.emit(EventType.CLIENT_IDENTIFIED, {"software": software, "detail": detail})

    def transfer(
        self,
        event_type: EventType,
        filename: str,
        data: bytes,
        *,
        size: int | None = None,
        truncated: bool = False,
        content_type: str | None = None,
    ) -> None:
        self.emit(
            event_type,
            {
                "filename": filename,
                "size": len(data) if size is None else size,
                "sha256": hashlib.sha256(data).hexdigest(),
                "content_type": content_type,
                "truncated": truncated,
            },
            data if event_type is EventType.FILE_UPLOADED else None,
        )


@dataclass
class LoginResult:
    status: int
    token: bytes
    username: str | None = None
    anonymous: bool = False
    close: bool = False
    """Too many failed logins: the connection must end."""


class Authenticator:
    """One NTLM exchange: NEGOTIATE in, CHALLENGE out, AUTHENTICATE in."""

    def __init__(self, context: "Context") -> None:
        self.context = context
        self.challenge: bytes | None = None
        self.spnego = False

    async def step(self, token: bytes) -> LoginResult:
        recorder = self.context.recorder
        try:
            gss = ntlm.unwrap(token)
            if gss.spnego:
                self.spnego = True
            if gss.offers_ntlm_later:
                out = ntlm.spnego_response(1, select_ntlm=True)
                return LoginResult(STATUS_MORE_PROCESSING_REQUIRED, out)
            if gss.ntlm is None:
                recorder.violation("smb_unsupported_mechanism")
                return LoginResult(STATUS_LOGON_FAILURE, b"")
            kind = ntlm.message_type(gss.ntlm)
            if kind == 1:
                negotiate = ntlm.parse_negotiate(gss.ntlm)
                if negotiate.version is not None:
                    recorder.client(f"NTLM {negotiate.version}", None)
                self.challenge = ntlm.new_challenge()
                message = ntlm.build_challenge(
                    self.context.identity, negotiate.flags, self.challenge, now_filetime()
                )
                out = ntlm.spnego_response(1, message) if self.spnego else message
                return LoginResult(STATUS_MORE_PROCESSING_REQUIRED, out)
            if kind == 3 and self.challenge is not None:
                return await self._authenticate(ntlm.parse_authenticate(gss.ntlm), self.challenge)
        except (ntlm.NTLMError, ValueError, IndexError) as exc:
            recorder.violation("smb_invalid_security_blob", str(exc)[:200])
            return LoginResult(STATUS_INVALID_PARAMETER, b"")
        recorder.violation("smb_unexpected_ntlm_message")
        return LoginResult(STATUS_INVALID_PARAMETER, b"")

    async def _authenticate(self, message: ntlm.Authenticate, challenge: bytes) -> LoginResult:
        if message.version is not None:
            self.context.recorder.client(f"NTLM {message.version}", None)
        password = None
        if message.kind == "ntlmv2":
            for candidate in candidate_passwords(
                self.context.settings.credentials, message.username
            ):
                if message.check_password(candidate, challenge):
                    password = candidate
                    break
        return await self.context.finish_login(
            method=message.kind,
            username=message.username,
            password=password,
            domain=message.domain or None,
            workstation=message.workstation or None,
            credential_hash=message.hashcat(challenge),
            anonymous=message.anonymous,
            final_token=ntlm.spnego_response(0) if self.spnego else b"",
        )


class Context:
    """Everything one SMB connection knows, whichever SMB version it speaks."""

    def __init__(
        self,
        settings: SMBSettings,
        session: Session,
        server_guid: bytes,
        started: int,
    ) -> None:
        self.settings = settings
        self.recorder = Recorder(session)
        self.server_guid = server_guid
        self.started = started
        major, minor, _ = settings.version_numbers
        self.identity = settings.identity()
        self.server = Server(
            name=settings.netbios_name.upper(),
            comment="",
            version=(major, minor),
            shares=(
                *(Share(share.name, share.remark) for share in settings.shares),
                Share("IPC$", "Remote IPC", ipc=True),
            ),
        )
        self.budget = Budget(settings.max_upload_bytes, settings.max_files)
        self._trees: dict[str, ShareTree] = {}
        self.failures = 0

    def share(self, name: str) -> ShareTree | None:
        """The connection's copy of a configured share, made when first used."""
        key = name.upper()
        tree = self._trees.get(key)
        if tree is None:
            spec = next((s for s in self.settings.shares if s.name.upper() == key), None)
            if spec is None:
                return None
            tree = ShareTree(spec, now_filetime(), self.budget)
            self._trees[key] = tree
        return tree

    def unc(self, share: str, parts: Iterable[str] = ()) -> str:
        path = "\\".join(parts)
        name = f"\\\\{self.identity.netbios_computer}\\{share}"
        return f"{name}\\{path}" if path else name

    async def finish_login(
        self,
        *,
        method: str,
        username: str,
        password: str | None,
        domain: str | None,
        workstation: str | None,
        credential_hash: str | None,
        anonymous: bool,
        final_token: bytes,
    ) -> LoginResult:
        settings = self.settings
        if anonymous:
            allowed = settings.allow_anonymous
        else:
            allowed = login_allowed(settings.credentials, username, password)
        if not self.recorder.session.closed:
            record_login(
                self.recorder.session,
                method=method,
                username=username,
                password=password,
                domain=domain,
                workstation=workstation,
                credential_hash=credential_hash,
                allowed=allowed,
            )
        if allowed:
            return LoginResult(STATUS_SUCCESS, final_token, username, anonymous)
        self.failures += 1
        if settings.failure_delay_seconds:
            await asyncio.sleep(settings.failure_delay_seconds)
        return LoginResult(
            STATUS_LOGON_FAILURE, b"", close=self.failures >= settings.max_auth_attempts
        )


def new_server_guid() -> bytes:
    return uuid.uuid4().bytes_le


def random_id(size: int) -> bytes:
    return os.urandom(size)
