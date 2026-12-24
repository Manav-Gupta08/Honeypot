"""The Telnet honeypot plugin."""

import asyncio

from honeypot.common.errors import PluginError
from honeypot.deception.auth import is_allowed, record_login
from honeypot.deception.remote.common import open_shell, to_terminal
from honeypot.deception.remote.telnet.settings import TelnetSettings
from honeypot.deception.remote.telnet.terminal import TelnetTerminal
from honeypot.deception.remote.terminal import LineEnd
from honeypot.deception.shell import Shell
from honeypot.deception.system import SystemProfile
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


def _text(data: bytes) -> str:
    return data.decode("utf-8", "surrogateescape")


class TelnetHoneypot(NetworkHoneypot):
    """Telnet login prompt that records credentials and, if logins are allowed, a shell."""

    metadata = PluginMetadata(
        id="telnet",
        name="Telnet honeypot",
        version="0.1.0",
        description=(
            "Telnet server with a Linux login prompt. Records every login attempt and, "
            "when logins are allowed, provides a simulated shell."
        ),
        category=PluginCategory.NETWORK,
        protocols=(ProtocolSpec(name="telnet", transport=Transport.TCP, default_port=2323),),
        interaction_levels=frozenset({InteractionLevel.APPLICATION, InteractionLevel.SYSTEM}),
        settings_model=TelnetSettings,
    )

    def __init__(self, context: PluginContext) -> None:
        super().__init__(context)
        if not isinstance(context.settings, TelnetSettings):
            raise PluginError("Telnet honeypot received settings of the wrong type")
        self._settings = context.settings
        self._profile: SystemProfile | None = None

    @property
    def interaction_level(self) -> InteractionLevel:
        return self._settings.interaction_level

    async def prepare(self) -> None:
        self._profile = await asyncio.to_thread(self._settings.load_system_profile)

    async def handle_connection(self, connection: TCPConnection, session: Session) -> None:
        profile = self._profile
        if profile is None:
            raise RuntimeError("Telnet honeypot is not prepared")
        settings = self._settings
        terminal = TelnetTerminal(connection)
        await terminal.negotiate()
        banner = settings.banner
        if banner is None:
            banner = _text(profile.filesystem.read("/etc/issue.net"))
        await terminal.write(to_terminal(banner.encode("utf-8", "surrogateescape")))
        username = await self._login(terminal, session, profile)
        if username is None:
            return
        await terminal.write(
            to_terminal(profile.motd(now=session.started_at.timestamp(), users=1).encode())
        )
        shell = open_shell(profile, settings, session, username, interactive=True)
        try:
            await self._converse(terminal, shell)
        finally:
            shell.report_files()

    @staticmethod
    async def _converse(terminal: TelnetTerminal, shell: Shell) -> None:
        echo = True
        while True:
            await terminal.write(shell.prompt().encode("utf-8", "surrogateescape"))
            end, line = await terminal.read_line(echo=echo)
            if end is LineEnd.EOF:
                if not line:
                    await terminal.write(b"logout\r\n")
                    return
            elif end is LineEnd.INTERRUPT:
                echo = True
                shell.cancel_prompt()
                continue
            output = shell.feed(_text(line))
            await terminal.write(to_terminal(output.data))
            echo = output.echo
            if output.exited or end is LineEnd.EOF:
                return

    async def _login(
        self, terminal: TelnetTerminal, session: Session, profile: SystemProfile
    ) -> str | None:
        settings = self._settings
        failures = 0
        while failures < settings.max_auth_attempts:
            await terminal.write(f"{profile.hostname} login: ".encode())
            end, raw_user = await terminal.read_line()
            if end is LineEnd.EOF:
                return None
            username = _text(raw_user).strip()
            if end is LineEnd.INTERRUPT or not username:
                continue
            await terminal.write(b"Password: ")
            end, raw_password = await terminal.read_line(echo=False)
            if end is LineEnd.INTERRUPT:
                continue
            password = _text(raw_password)
            allowed = end is LineEnd.LINE and is_allowed(settings.credentials, username, password)
            record_login(
                session, method="password", username=username, password=password, allowed=allowed
            )
            if allowed:
                return username
            if end is LineEnd.EOF:
                return None
            failures += 1
            await asyncio.sleep(settings.failure_delay_seconds)
            await terminal.write(b"Login incorrect\r\n")
        return None
