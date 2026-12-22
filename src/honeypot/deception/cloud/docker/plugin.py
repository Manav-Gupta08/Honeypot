"""The Docker honeypot plugin."""

import asyncio

from honeypot.common.errors import PluginError
from honeypot.deception.cloud.common import DecoySecrets, report
from honeypot.deception.cloud.containers import HostProfiles
from honeypot.deception.cloud.docker.api import Call, DockerAPI, failure, read_parameters
from honeypot.deception.cloud.docker.engine import Engine
from honeypot.deception.cloud.docker.settings import DockerSettings
from honeypot.deception.database.common import SourceStates
from honeypot.deception.web.http.profiles import Response
from honeypot.deception.web.http.server import Answer, HTTPRequest, HTTPServer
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
from honeypot.telemetry.events import Transport


class DockerServer(HTTPServer):
    """Serves the Docker Engine API without authentication."""

    # Requests carry commands and paths by design. The container rules judge them.
    inspects_bodies = False
    ignored_rules = frozenset({"cmdi-download-execute", "lfi-unix-file"})

    def __init__(
        self,
        settings: DockerSettings,
        profiles: HostProfiles,
        canaries: CanaryRegistry,
        instance: str,
    ) -> None:
        super().__init__(settings)
        self.settings = settings
        self.api = DockerAPI(settings, profiles.host)
        self._profiles = profiles
        self._canaries = canaries
        self._instance = instance
        self._engines: SourceStates[dict[str, Engine]] = SourceStates(
            dict, settings.max_tracked_sources
        )

    def error(self, status: int) -> Response:
        return failure(status, "malformed HTTP request")

    def malformed_response(self) -> bytes | None:
        # The answer of the web server of the Go language, which Docker is written in.
        return (
            b"HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\n"
            b"Connection: close\r\n\r\n400 Bad Request"
        )

    def response_headers(self, response: Response, *, keep_alive: bool) -> list[tuple[str, str]]:
        return [
            ("Api-Version", self.settings.api_version),
            ("Docker-Experimental", "false"),
            ("Ostype", "linux"),
            ("Server", self.api.server),
            *super().response_headers(response, keep_alive=keep_alive),
        ]

    async def handle(self, request: HTTPRequest, session: Session) -> Answer:
        received = self.record_request(request, session)
        call = Call(
            request, self._engine(session.source.ip), session, read_parameters(request.query)
        )
        if request.body_truncated:
            return failure(413, "http: request body too large")
        answer = await self.api.handle(call)
        report(
            session,
            received,
            findings=call.findings,
            enumerations=call.enumerations,
            resource=call.resource,
        )
        return answer

    def _engine(self, source: str) -> Engine:
        """The engine of a source, whose secrets are made for it."""
        state = self._engines.get(source)
        if "engine" not in state:
            decoys = DecoySecrets(
                self._canaries, prefix="docker", instance=self._instance, source=source
            )
            state["engine"] = Engine(self.settings, self._profiles, decoys)
        return state["engine"]


class DockerHoneypot(NetworkHoneypot):
    """Docker engine whose remote API is open to anyone."""

    metadata = PluginMetadata(
        id="docker",
        name="Docker honeypot",
        version="0.1.0",
        description=(
            "Docker Engine API without authentication. Containers run in the simulated shell, "
            "container escapes lead to a simulated host, and planted secrets are recognised when "
            "they are used."
        ),
        category=PluginCategory.CLOUD,
        protocols=(ProtocolSpec(name="docker", transport=Transport.TCP, default_port=2375),),
        interaction_levels=frozenset({InteractionLevel.SYSTEM}),
        settings_model=DockerSettings,
    )

    def __init__(self, context: PluginContext) -> None:
        super().__init__(context)
        if not isinstance(context.settings, DockerSettings):
            raise PluginError("Docker honeypot received settings of the wrong type")
        self._settings = context.settings
        self._server: DockerServer | None = None

    @property
    def interaction_level(self) -> InteractionLevel:
        return InteractionLevel.SYSTEM

    async def prepare(self) -> None:
        host = await asyncio.to_thread(self._settings.load_system_profile)
        profiles = await asyncio.to_thread(HostProfiles, host)
        self._server = DockerServer(
            self._settings, profiles, self.context.canaries, self.context.instance_name
        )

    async def handle_connection(self, connection: TCPConnection, session: Session) -> None:
        if self._server is None:
            raise PluginError("Docker honeypot is not prepared")
        await self._server(connection, session)
