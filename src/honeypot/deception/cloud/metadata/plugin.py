"""The cloud metadata honeypot plugin."""

from dataclasses import replace

from honeypot.common.errors import PluginError
from honeypot.deception.cloud.common import report
from honeypot.deception.cloud.metadata.services import SERVICES, MetadataService, SourceState
from honeypot.deception.cloud.metadata.settings import MetadataSettings
from honeypot.deception.database.common import SourceStates
from honeypot.deception.web.http.profiles import Response
from honeypot.deception.web.http.server import HTTPRequest, HTTPServer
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
from honeypot.telemetry.events import Transport


class MetadataServer(HTTPServer):
    """Answers like the metadata service of a cloud provider."""

    # Every request to a metadata service names the paths these rules look for.
    ignored_rules = frozenset({"ssrf-cloud-metadata"})

    def __init__(self, settings: MetadataSettings, service: MetadataService) -> None:
        super().__init__(settings)
        self.service = service
        self._states: SourceStates[SourceState] = SourceStates(
            SourceState, settings.max_tracked_sources
        )

    def error(self, status: int) -> Response:
        return self.service.error(status)

    def response_headers(self, response: Response, *, keep_alive: bool) -> list[tuple[str, str]]:
        headers = super().response_headers(response, keep_alive=keep_alive)
        headers.append(("Server", self.service.server))
        headers.extend(self.service.headers)
        return headers

    async def handle(self, request: HTTPRequest, session: Session) -> Response:
        received = self.record_request(request, session)
        state = self._states.get(session.source.ip)
        state.address = session.source.ip
        reply = self.service.answer(request, state)
        report(
            session,
            received,
            findings=[replace(finding, evidence=request.target) for finding in reply.findings],
            enumerations=reply.enumerations,
            resource=request.path,
        )
        return reply.response


class MetadataHoneypot(NetworkHoneypot):
    """Metadata service of a cloud instance that hands out credentials nobody can use."""

    metadata = PluginMetadata(
        id="cloud-metadata",
        name="Cloud metadata honeypot",
        version="0.1.0",
        description=(
            "Instance metadata service of AWS, Google Cloud or Azure. It hands out made-up "
            "credentials that are recognised when they are used on any honeypot."
        ),
        category=PluginCategory.CLOUD,
        protocols=(ProtocolSpec(name="http", transport=Transport.TCP, default_port=8169),),
        interaction_levels=frozenset({InteractionLevel.APPLICATION}),
        settings_model=MetadataSettings,
    )

    def __init__(self, context: PluginContext) -> None:
        super().__init__(context)
        if not isinstance(context.settings, MetadataSettings):
            raise PluginError("cloud metadata honeypot received settings of the wrong type")
        self._settings = context.settings
        self._server: MetadataServer | None = None

    @property
    def interaction_level(self) -> InteractionLevel:
        return InteractionLevel.APPLICATION

    async def prepare(self) -> None:
        service = SERVICES[self._settings.provider]
        self._server = MetadataServer(
            self._settings,
            service(self._settings, self.context.canaries, self.context.instance_name),
        )

    async def handle_connection(self, connection: TCPConnection, session: Session) -> None:
        if self._server is None:
            raise PluginError("cloud metadata honeypot is not prepared")
        await self._server(connection, session)
