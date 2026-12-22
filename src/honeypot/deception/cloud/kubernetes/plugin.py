"""The Kubernetes honeypot plugin."""

import asyncio
import ssl
import time
import uuid
from weakref import WeakKeyDictionary

from honeypot.common.errors import PluginError
from honeypot.common.text import decode_bytes
from honeypot.deception.auth import record_login
from honeypot.deception.cloud.common import report
from honeypot.deception.cloud.containers import HostProfiles
from honeypot.deception.cloud.kubernetes.api import (
    ANONYMOUS,
    Call,
    Kubelet,
    KubernetesAPI,
    User,
    failure,
    find_user,
    plain,
    read_query,
    token_claims,
)
from honeypot.deception.cloud.kubernetes.cluster import API_ADDRESS, Cluster, KubernetesError
from honeypot.deception.cloud.kubernetes.resources import text
from honeypot.deception.cloud.kubernetes.settings import KubernetesSettings
from honeypot.deception.database.common import SourceStates
from honeypot.deception.database.keys import CertificateSpec, server_certificate
from honeypot.deception.iot.common import RAW_PREVIEW_BYTES
from honeypot.deception.web.http.profiles import Response
from honeypot.deception.web.http.server import (
    Answer,
    HTTPRequest,
    HTTPServer,
    HTTPStream,
    parse_basic_credentials,
)
from honeypot.network.stream import StreamBuffer, TLSStream
from honeypot.network.tcp import TCPConnection
from honeypot.plugins.base import (
    InteractionLevel,
    PluginCategory,
    PluginContext,
    PluginMetadata,
    ProtocolSpec,
)
from honeypot.plugins.network import NetworkHoneypot
from honeypot.sessions.canary import CanaryRegistry
from honeypot.sessions.manager import Session
from honeypot.telemetry.events import EventType, Transport

API_SERVER = "kubernetes"
KUBELET = "kubelet"
_TLS_HANDSHAKE = 0x16
_PLAIN_REQUEST = (
    b"HTTP/1.0 400 Bad Request\r\n\r\nClient sent an HTTP request to an HTTPS server.\n"
)


class Clusters:
    """The cluster of every source address, which both ports show."""

    def __init__(
        self,
        settings: KubernetesSettings,
        profiles: HostProfiles,
        canaries: CanaryRegistry,
        instance: str,
        certificate: bytes,
    ) -> None:
        self._settings = settings
        self._profiles = profiles
        self._canaries = canaries
        self._instance = instance
        self._certificate = certificate
        self._started = time.time() - profiles.host.definition.uptime_days * 86_400
        self._states: SourceStates[dict[str, Cluster]] = SourceStates(
            dict, settings.max_tracked_sources
        )

    def get(self, source: str) -> Cluster:
        state = self._states.get(source)
        if "cluster" not in state:
            state["cluster"] = Cluster(
                self._settings,
                self._profiles,
                self._canaries,
                instance=self._instance,
                source=source,
                certificate=self._certificate,
                started=self._started,
            )
        return state["cluster"]


class ClusterServer(HTTPServer):
    """One HTTPS port of the cluster."""

    # Requests carry commands and paths by design. The container rules judge them.
    inspects_bodies = False
    ignored_rules = frozenset({"cmdi-download-execute", "lfi-unix-file"})

    def __init__(
        self, settings: KubernetesSettings, clusters: Clusters, service: KubernetesAPI | Kubelet
    ) -> None:
        super().__init__(settings)
        self._clusters = clusters
        self._service = service
        self._credentials: WeakKeyDictionary[Session, str] = WeakKeyDictionary()
        self._flow = (str(uuid.uuid4()), str(uuid.uuid4()))

    @property
    def is_kubelet(self) -> bool:
        return isinstance(self._service, Kubelet)

    def error(self, status: int) -> Response:
        return plain("400 Bad Request", status)

    def malformed_response(self) -> bytes | None:
        # The answer of the web server of the Go language, which Kubernetes is written in.
        return (
            b"HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\n"
            b"Connection: close\r\n\r\n400 Bad Request"
        )

    def response_headers(self, response: Response, *, keep_alive: bool) -> list[tuple[str, str]]:
        headers = super().response_headers(response, keep_alive=keep_alive)
        if self.is_kubelet:
            return headers
        return [
            ("Audit-Id", str(uuid.uuid4())),
            ("Cache-Control", "no-cache, private"),
            ("X-Kubernetes-Pf-Flowschema-Uid", self._flow[0]),
            ("X-Kubernetes-Pf-Prioritylevel-Uid", self._flow[1]),
            *headers,
        ]

    async def handle(self, request: HTTPRequest, session: Session) -> Answer:
        received = self.record_request(request, session)
        cluster = self._clusters.get(session.source.ip)
        user = self._authenticate(request, cluster, session)
        if user is None:
            if self.is_kubelet:
                return plain("Unauthorized", 401)
            return failure(KubernetesError(401, "Unauthorized", "Unauthorized"))
        if request.body_truncated:
            message = "Request entity too large: limit is 3145728"
            return failure(KubernetesError(413, "RequestEntityTooLarge", message))
        call = Call(request, cluster, session, user, read_query(request.query))
        answer = await self._service.handle(call)
        report(
            session,
            received,
            findings=call.findings,
            enumerations=call.enumerations,
            resource=call.resource,
        )
        return answer

    def _authenticate(
        self, request: HTTPRequest, cluster: Cluster, session: Session
    ) -> User | None:
        """The user a request comes from, or nothing if its token does not work.

        Kubernetes ignores usernames and passwords, so they leave a client anonymous.
        """
        header = request.header("authorization") or ""
        # Clients send their credentials with every request, so they are recorded once.
        is_new = self._credentials.get(session) != header
        self._credentials[session] = header
        kind, _, token = header.partition(" ")
        token = token.strip()
        if is_new and (credentials := parse_basic_credentials(request)):
            username, password = credentials
            record_login(
                session, method="http-basic", username=username, password=password, allowed=False
            )
        if kind.lower() != "bearer" or not token:
            return ANONYMOUS
        user = find_user(cluster, token)
        name = user.name if user is not None else text(token_claims(token).get("sub"))
        if is_new:
            record_login(
                session,
                method="kubernetes-token",
                username=name,
                password=token,
                allowed=user is not None,
            )
        return user


class KubernetesHoneypot(NetworkHoneypot):
    """Kubernetes API server and kubelet of a cluster that lets anyone in."""

    metadata = PluginMetadata(
        id="kubernetes",
        name="Kubernetes honeypot",
        version="0.1.0",
        description=(
            "Kubernetes API server and kubelet. Pods run in the simulated shell, container "
            "escapes lead to a simulated node, and planted secrets and service account tokens "
            "are recognised when they are used."
        ),
        category=PluginCategory.CLOUD,
        protocols=(
            ProtocolSpec(name=API_SERVER, transport=Transport.TCP, default_port=6443),
            ProtocolSpec(name=KUBELET, transport=Transport.TCP, default_port=10250),
        ),
        interaction_levels=frozenset({InteractionLevel.SYSTEM}),
        settings_model=KubernetesSettings,
    )

    def __init__(self, context: PluginContext) -> None:
        super().__init__(context)
        if not isinstance(context.settings, KubernetesSettings):
            raise PluginError("Kubernetes honeypot received settings of the wrong type")
        self._settings = context.settings
        self._servers: dict[str, ClusterServer] = {}
        self._tls: dict[str, ssl.SSLContext] = {}

    @property
    def interaction_level(self) -> InteractionLevel:
        return InteractionLevel.SYSTEM

    async def prepare(self) -> None:
        settings = self._settings
        host = await asyncio.to_thread(settings.load_system_profile)
        profiles = await asyncio.to_thread(HostProfiles, host)
        address = host.definition.network.address
        api_server, chain = await asyncio.to_thread(
            server_certificate,
            CertificateSpec(
                file_prefix="kube-apiserver",
                common_name="kube-apiserver",
                issuer_common_name="kubernetes",
                host_names=(
                    host.hostname,
                    "kubernetes",
                    "kubernetes.default",
                    "kubernetes.default.svc",
                    "kubernetes.default.svc.cluster.local",
                    API_ADDRESS,
                    address,
                ),
            ),
            settings.key_directory,
        )
        kubelet, _ = await asyncio.to_thread(
            server_certificate,
            CertificateSpec(
                file_prefix="kubelet",
                common_name=f"{host.hostname}@{int(time.time())}",
                issuer_common_name=f"{host.hostname}-ca@{int(time.time())}",
                host_names=(host.hostname,),
            ),
            settings.key_directory,
        )
        if settings.tls:
            self._tls = {API_SERVER: api_server, KUBELET: kubelet}
        # The last certificate of the chain is the one that issued the others.
        authority = chain[chain.rindex(b"-----BEGIN CERTIFICATE-----") :]
        clusters = Clusters(
            settings, profiles, self.context.canaries, self.context.instance_name, authority
        )
        built = time.time() - settings.build_age_days * 86_400
        self._servers = {
            API_SERVER: ClusterServer(settings, clusters, KubernetesAPI(settings, built)),
            KUBELET: ClusterServer(settings, clusters, Kubelet()),
        }

    async def handle_connection(self, connection: TCPConnection, session: Session) -> None:
        protocol = session.service.protocol
        server = self._servers.get(protocol)
        if server is None:
            raise PluginError("Kubernetes honeypot is not prepared")
        stream: HTTPStream | None = connection
        context = self._tls.get(protocol)
        if context is not None and not connection.tls:
            stream = await self._start_tls(connection, context, session)
        if stream is not None:
            await server(stream, session)

    @staticmethod
    async def _start_tls(
        connection: TCPConnection, context: ssl.SSLContext, session: Session
    ) -> TLSStream | None:
        buffer = StreamBuffer(connection)
        first = await buffer.peek(1)
        if not first:
            return None
        early = buffer.switch(connection)
        if first[0] != _TLS_HANDSHAKE:
            session.emit(
                EventType.PROTOCOL_VIOLATION,
                {
                    "reason": "plain_text_on_tls_port",
                    "detail": "data without TLS on a port that speaks HTTPS",
                    "raw_preview": decode_bytes(early[:RAW_PREVIEW_BYTES]),
                },
            )
            await connection.write(_PLAIN_REQUEST)
            return None
        stream = TLSStream(connection, context, early)
        try:
            await stream.handshake()
        except (ssl.SSLError, OSError) as error:
            session.emit(
                EventType.PROTOCOL_VIOLATION,
                {"reason": "tls_handshake_failed", "detail": str(error)[:256]},
            )
            return None
        return stream
