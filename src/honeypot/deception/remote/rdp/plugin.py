"""The RDP honeypot plugin: records who connects and the NTLM answers of their logins.

Clients that offer Network Level Authentication get a TLS session and a CredSSP
exchange, in which their NTLM answer is recorded before the login is refused.
Other clients are refused, or read up to the settings they send, and disconnected.
No login ever succeeds.
"""

import asyncio
import ssl

from honeypot.common.errors import PluginError
from honeypot.deception import ntlm
from honeypot.deception.auth import record_login
from honeypot.deception.database.common import candidate_passwords
from honeypot.deception.database.keys import CertificateSpec, server_tls_context
from honeypot.deception.remote.rdp.credssp import (
    MAX_TS_REQUEST,
    STATUS_LOGON_FAILURE,
    CredSSPError,
    challenge_request,
    error_request,
    negotiated_version,
    parse_ts_request,
)
from honeypot.deception.remote.rdp.settings import RDPSettings
from honeypot.deception.remote.rdp.x224 import (
    HYBRID_REQUIRED_BY_SERVER,
    PROTOCOL_HYBRID,
    PROTOCOL_HYBRID_EX,
    PROTOCOL_RDP,
    PROTOCOL_SSL,
    TPKT_VERSION,
    RDPError,
    connection_confirm,
    negotiation_failure,
    negotiation_response,
    parse_connect_initial,
    parse_connection_request,
)
from honeypot.deception.windows import now_filetime
from honeypot.network.stream import IncompleteMessageError, StreamBuffer, TLSStream
from honeypot.network.tcp import TCPConnection
from honeypot.plugins.base import (
    InteractionLevel,
    PluginCategory,
    PluginContext,
    PluginMetadata,
    ProtocolSpec,
)
from honeypot.plugins.network import NetworkHoneypot
from honeypot.sessions.manager import Session
from honeypot.telemetry.events import EventType, Transport

MAX_CONNECTION_REQUEST = 4096
MAX_CONNECT_INITIAL = 16_384
RAW_PREVIEW_BYTES = 64


class Stop(Exception):
    """The connection ends here; what happened has been recorded."""


class RDPSession:
    """One RDP connection."""

    def __init__(
        self,
        settings: RDPSettings,
        tls: ssl.SSLContext,
        connection: TCPConnection,
        session: Session,
    ) -> None:
        self.settings = settings
        self.tls = tls
        self.connection = connection
        self.session = session
        self.buffer = StreamBuffer(connection)
        self.identified = False

    # Recording

    def emit(self, event_type: EventType, data: dict[str, object]) -> None:
        if not self.session.closed:
            self.session.emit(event_type, data)

    def violation(self, reason: str, detail: str | None = None, raw: bytes = b"") -> None:
        self.emit(
            EventType.PROTOCOL_VIOLATION,
            {
                "reason": reason,
                "detail": detail,
                "raw_preview": raw[:RAW_PREVIEW_BYTES].hex() or None,
            },
        )

    def command(self, command: str) -> None:
        self.emit(EventType.COMMAND_EXECUTED, {"command": command, "working_directory": None})

    def client(self, software: str, detail: str | None) -> None:
        if not self.identified:
            self.identified = True
            self.emit(EventType.CLIENT_IDENTIFIED, {"software": software, "detail": detail})

    # Reading

    async def read(self, size: int) -> bytes:
        data = await self.buffer.read_exactly(size)
        if data is None:
            raise Stop
        return data

    def received(self) -> bytes:
        """The bytes that have arrived but were not read, without waiting for more.

        Only for the raw preview of a message that ends the connection.
        """
        return self.buffer.switch(self.buffer.stream)

    async def tpkt(self, limit: int, *, first: bool = False) -> bytes:
        """The payload of the next TPKT packet."""
        try:
            header = await self.buffer.read_exactly(4)
        except IncompleteMessageError:
            if first:
                self.violation("rdp_not_tpkt", "closed before a full header", self.received())
            raise Stop from None
        if header is None:
            raise Stop
        if header[0] != TPKT_VERSION:
            if first:
                self.violation("rdp_not_tpkt", None, header + self.received())
            else:
                self.violation("rdp_unexpected_message", None, header)
            raise Stop
        length = int.from_bytes(header[2:], "big")
        if length < 7 or length > limit:
            self.violation("rdp_invalid_length", str(length), header)
            raise Stop
        return await self.read(length - 4)

    async def ts_request(self) -> bytes:
        """The DER bytes of the next TSRequest."""
        head = await self.read(2)
        if head[0] != 0x30:
            self.violation("credssp_invalid_message", None, head + self.received())
            raise Stop
        size = head[1]
        extra = b""
        if size & 0x80:
            count = size & 0x7F
            if not 1 <= count <= 3:
                self.violation("credssp_invalid_message", "invalid length", head)
                raise Stop
            extra = await self.read(count)
            size = int.from_bytes(extra, "big")
        if size > MAX_TS_REQUEST:
            self.violation("credssp_message_too_large", str(size))
            raise Stop
        return head + extra + await self.read(size)

    # The connection

    async def run(self) -> None:
        try:
            await self._run()
        except (Stop, IncompleteMessageError):
            return

    async def _run(self) -> None:
        payload = await self.tpkt(MAX_CONNECTION_REQUEST, first=True)
        try:
            request = parse_connection_request(payload)
        except RDPError as exc:
            self.violation("rdp_invalid_connection_request", str(exc), payload)
            return
        self.command(f"CONNECT {request.description}")
        requested = request.protocols
        if requested is not None and requested & (PROTOCOL_HYBRID | PROTOCOL_HYBRID_EX):
            chosen = PROTOCOL_HYBRID_EX if requested & PROTOCOL_HYBRID_EX else PROTOCOL_HYBRID
            await self.connection.write(negotiation_response(chosen))
            await self._start_tls()
            await self._credssp()
        elif self.settings.require_nla:
            await self.connection.write(negotiation_failure(HYBRID_REQUIRED_BY_SERVER))
        elif requested is not None and requested & PROTOCOL_SSL:
            await self.connection.write(negotiation_response(PROTOCOL_SSL))
            await self._start_tls()
            await self._connect_initial()
        else:
            if requested is None:
                await self.connection.write(connection_confirm())
            else:
                await self.connection.write(negotiation_response(PROTOCOL_RDP))
            await self._connect_initial()

    async def _start_tls(self) -> None:
        early = self.buffer.switch(self.connection)
        tls = TLSStream(self.connection, self.tls, early)
        self.buffer.switch(tls)
        try:
            await tls.handshake()
        except (ssl.SSLError, OSError) as exc:
            self.violation("tls_handshake_failed", str(exc)[:200])
            raise Stop from None

    async def _connect_initial(self) -> None:
        payload = await self.tpkt(MAX_CONNECT_INITIAL)
        try:
            client = parse_connect_initial(payload)
        except RDPError as exc:
            self.violation("rdp_invalid_connect_initial", str(exc), payload)
            return
        self.client(client.software, client.detail or None)
        self.command(f"MCS CONNECT channels={','.join(client.channels) or 'none'}")
        if any(channel.upper() == "MS_T120" for channel in client.channels):
            self.emit(
                EventType.EXPLOIT_ATTEMPT,
                {
                    "category": "remote_code_execution",
                    "rule_id": "rdp-ms-t120-channel",
                    "description": "Asked for a virtual channel named MS_T120, as scanners "
                    "and exploits for BlueKeep (CVE-2019-0708) do",
                    "confidence": "high",
                    "location": "mcs_channels",
                    "evidence": ",".join(client.channels),
                },
            )

    async def _credssp(self) -> None:
        challenge: bytes | None = None
        spnego = False
        for _ in range(4):
            try:
                request = parse_ts_request(await self.ts_request())
            except CredSSPError as exc:
                self.violation("credssp_invalid_message", str(exc))
                return
            version = negotiated_version(request.version)
            if request.token is None:
                self.violation("credssp_unexpected_message", "no negotiation token")
                return
            try:
                token = ntlm.unwrap(request.token)
                spnego = spnego or token.spnego
                if token.offers_ntlm_later:
                    reply = ntlm.spnego_response(1, select_ntlm=True)
                    await self.send(challenge_request(version, reply))
                    continue
                if token.ntlm is None:
                    self.violation("credssp_unsupported_mechanism")
                    return
                kind = ntlm.message_type(token.ntlm)
                if kind == 1:
                    negotiate = ntlm.parse_negotiate(token.ntlm)
                    if negotiate.version is not None:
                        self.client(f"NTLM {negotiate.version}", None)
                    challenge = ntlm.new_challenge()
                    message = ntlm.build_challenge(
                        self.settings.identity(), negotiate.flags, challenge, now_filetime()
                    )
                    reply = ntlm.spnego_response(1, message) if spnego else message
                    await self.send(challenge_request(version, reply))
                    continue
                if kind == 3 and challenge is not None:
                    self._record(ntlm.parse_authenticate(token.ntlm), challenge)
                    if version >= 3:
                        await self.send(error_request(version, STATUS_LOGON_FAILURE))
                    return
            except (ntlm.NTLMError, ValueError, IndexError) as exc:
                self.violation("credssp_invalid_token", str(exc)[:200])
                return
            self.violation("credssp_unexpected_message", f"NTLM message type {kind}")
            return
        self.violation("credssp_too_many_messages")

    async def send(self, data: bytes) -> None:
        await self.buffer.stream.write(data)

    def _record(self, message: ntlm.Authenticate, challenge: bytes) -> None:
        if message.version is not None:
            self.client(f"NTLM {message.version}", None)
        password = None
        if message.kind == "ntlmv2":
            for candidate in candidate_passwords((), message.username):
                if message.check_password(candidate, challenge):
                    password = candidate
                    break
        if not self.session.closed:
            record_login(
                self.session,
                method=message.kind,
                username=message.username,
                password=password,
                domain=message.domain or None,
                workstation=message.workstation or None,
                credential_hash=message.hashcat(challenge),
                allowed=False,
            )


class RDPHoneypot(NetworkHoneypot):
    """RDP server that records connection requests, client settings and NTLM logins."""

    metadata = PluginMetadata(
        id="rdp",
        name="RDP honeypot",
        version="0.1.0",
        description=(
            "RDP server that records the usernames, NTLM answers and settings clients "
            "send while connecting, and detects BlueKeep scans. No login succeeds."
        ),
        category=PluginCategory.NETWORK,
        protocols=(ProtocolSpec(name="rdp", transport=Transport.TCP, default_port=3389),),
        interaction_levels=frozenset({InteractionLevel.APPLICATION}),
        settings_model=RDPSettings,
    )

    def __init__(self, context: PluginContext) -> None:
        super().__init__(context)
        if not isinstance(context.settings, RDPSettings):
            raise PluginError("RDP honeypot received settings of the wrong type")
        self._settings = context.settings
        self._tls: ssl.SSLContext | None = None

    @property
    def interaction_level(self) -> InteractionLevel:
        return InteractionLevel.APPLICATION

    async def prepare(self) -> None:
        settings = self._settings
        spec = CertificateSpec(file_prefix="rdp", common_name=settings.dns_computer)
        self._tls = await asyncio.to_thread(server_tls_context, spec, settings.key_directory)

    async def handle_connection(self, connection: TCPConnection, session: Session) -> None:
        if self._tls is None:
            raise PluginError("RDP honeypot used before it was prepared")
        await RDPSession(self._settings, self._tls, connection, session).run()
