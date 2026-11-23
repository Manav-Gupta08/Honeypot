"""The HTTP honeypot plugin."""

import asyncio

from honeypot.common.errors import PluginError
from honeypot.deception.web.http.profiles import Profile
from honeypot.deception.web.http.server import HTTPConnectionHandler
from honeypot.deception.web.http.settings import HTTPSettings
from honeypot.network.tcp import TCPConnection
from honeypot.plugins.base import (
    InteractionLevel,
    PluginCategory,
    PluginContext,
    PluginMetadata,
    ProtocolSpec,
    ResourceRequirements,
)
from honeypot.plugins.network import NetworkHoneypot
from honeypot.sessions.manager import Session
from honeypot.telemetry.events import Transport


class HTTPHoneypot(NetworkHoneypot):
    """HTTP/1.1 honeypot serving a configurable application profile.

    The same plugin serves HTTPS when a listen entry carries a ``tls`` section.
    """

    metadata = PluginMetadata(
        id="http",
        name="HTTP honeypot",
        version="0.1.0",
        description=(
            "HTTP/1.1 and HTTPS server that imitates a configurable web application, "
            "records requests and credentials, and classifies web attacks."
        ),
        category=PluginCategory.WEB,
        protocols=(ProtocolSpec(name="http", transport=Transport.TCP, default_port=8080),),
        interaction_levels=frozenset({InteractionLevel.BASIC, InteractionLevel.APPLICATION}),
        settings_model=HTTPSettings,
        resources=ResourceRequirements(memory_mb=128),
    )

    def __init__(self, context: PluginContext) -> None:
        super().__init__(context)
        if not isinstance(context.settings, HTTPSettings):
            raise PluginError("HTTP honeypot received settings of the wrong type")
        self._settings = context.settings
        self._profile: Profile | None = None
        self._handler: HTTPConnectionHandler | None = None

    @property
    def profile(self) -> Profile:
        if self._profile is None:
            raise RuntimeError("profile is not loaded")
        return self._profile

    @property
    def interaction_level(self) -> InteractionLevel:
        return InteractionLevel(self.profile.interaction_level)

    async def prepare(self) -> None:
        profile = await asyncio.to_thread(self._settings.load_profile)
        self._profile = profile
        self._handler = HTTPConnectionHandler(profile, self._settings)
        self.context.logger.info(
            "%s serving profile %r (interaction level %d)",
            self.context.instance_name,
            profile.name,
            profile.interaction_level,
        )

    async def handle_connection(self, connection: TCPConnection, session: Session) -> None:
        if self._handler is None:
            raise RuntimeError("HTTP honeypot is not prepared")
        await self._handler(connection, session)
