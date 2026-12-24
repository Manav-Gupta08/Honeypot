"""The SSH honeypot plugin."""

import asyncio
import contextvars
from typing import Any

from honeypot.common.errors import PluginError
from honeypot.deception.remote.ssh._compat import asyncssh
from honeypot.deception.remote.ssh.keys import load_host_keys
from honeypot.deception.remote.ssh.server import SSHConnectionState
from honeypot.deception.remote.ssh.settings import SSHSettings
from honeypot.deception.system import SystemProfile
from honeypot.network.bridge import run_protocol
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

# The algorithms OpenSSH 8.2 offers, in its order, so the handshake looks like it.
KEX_ALGORITHMS = (
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384",
    "ecdh-sha2-nistp521",
    "diffie-hellman-group-exchange-sha256",
    "diffie-hellman-group16-sha512",
    "diffie-hellman-group18-sha512",
    "diffie-hellman-group14-sha256",
)
ENCRYPTION_ALGORITHMS = (
    "chacha20-poly1305@openssh.com",
    "aes128-ctr",
    "aes192-ctr",
    "aes256-ctr",
    "aes128-gcm@openssh.com",
    "aes256-gcm@openssh.com",
)
MAC_ALGORITHMS = (
    "umac-64-etm@openssh.com",
    "umac-128-etm@openssh.com",
    "hmac-sha2-256-etm@openssh.com",
    "hmac-sha2-512-etm@openssh.com",
    "hmac-sha1-etm@openssh.com",
    "umac-64@openssh.com",
    "umac-128@openssh.com",
    "hmac-sha2-256",
    "hmac-sha2-512",
    "hmac-sha1",
)
COMPRESSION_ALGORITHMS = ("none", "zlib@openssh.com")

_current: contextvars.ContextVar[SSHConnectionState] = contextvars.ContextVar("ssh_connection")


def _supported(wanted: tuple[str, ...], available: list[bytes]) -> list[str]:
    names = {name.decode("ascii") for name in available}
    return [name for name in wanted if name in names]


class SSHHoneypot(NetworkHoneypot):
    """SSH server that records logins and, when logins are allowed, runs a simulated shell."""

    metadata = PluginMetadata(
        id="ssh",
        name="SSH honeypot",
        version="0.1.0",
        description=(
            "SSH server that presents itself as OpenSSH, records password and public key "
            "logins, and provides a simulated shell, command execution, SCP uploads and "
            "SFTP when logins are allowed."
        ),
        category=PluginCategory.NETWORK,
        protocols=(ProtocolSpec(name="ssh", transport=Transport.TCP, default_port=2222),),
        interaction_levels=frozenset({InteractionLevel.APPLICATION, InteractionLevel.SYSTEM}),
        settings_model=SSHSettings,
        resources=ResourceRequirements(memory_mb=128, writable_storage=True),
    )

    def __init__(self, context: PluginContext) -> None:
        super().__init__(context)
        if not isinstance(context.settings, SSHSettings):
            raise PluginError("SSH honeypot received settings of the wrong type")
        self._settings = context.settings
        self._profile: SystemProfile | None = None
        self._options: asyncssh.SSHServerConnectionOptions | None = None

    @property
    def interaction_level(self) -> InteractionLevel:
        return self._settings.interaction_level

    async def prepare(self) -> None:
        settings = self._settings
        self._profile = await asyncio.to_thread(settings.load_system_profile)
        keys = await asyncio.to_thread(
            load_host_keys, settings.host_key_types, settings.host_key_directory
        )
        from asyncssh.compression import get_compression_algs
        from asyncssh.encryption import get_encryption_algs
        from asyncssh.kex import get_kex_algs
        from asyncssh.mac import get_mac_algs

        self._options = await asyncssh.SSHServerConnectionOptions.construct(
            config=None,
            server_factory=_current.get,
            server_version=settings.server_version,
            server_host_keys=keys,
            kex_algs=_supported(KEX_ALGORITHMS, get_kex_algs()),
            encryption_algs=_supported(ENCRYPTION_ALGORITHMS, get_encryption_algs()),
            mac_algs=_supported(MAC_ALGORITHMS, get_mac_algs()),
            compression_algs=_supported(COMPRESSION_ALGORITHMS, get_compression_algs()),
            login_timeout=settings.login_timeout_seconds,
            keepalive_interval=0,
            rdns_lookup=False,
            gss_kex=False,
            gss_auth=False,
            agent_forwarding=False,
            x11_forwarding=False,
            allow_scp=False,
            allow_pty=True,
            process_factory=self._process,
            sftp_factory=self._sftp,
            encoding="utf-8",
            errors="surrogateescape",
            line_editor=True,
            max_line_length=4096,
        )
        self.context.logger.info(
            "%s presenting %r with %d host key(s)",
            self.context.instance_name,
            settings.server_version,
            len(keys),
        )

    async def handle_connection(self, connection: TCPConnection, session: Session) -> None:
        if self._options is None or self._profile is None:
            raise RuntimeError("SSH honeypot is not prepared")
        state = SSHConnectionState(self._profile, self._settings, session)
        token = _current.set(state)
        try:
            protocol = asyncssh.SSHServerConnection(asyncio.get_running_loop(), self._options)
            await run_protocol(protocol, connection, on_data=state.report_client)
        finally:
            _current.reset(token)
            await state.finish()

    @staticmethod
    def _sftp(channel: "asyncssh.SSHServerChannel[bytes]") -> asyncssh.SFTPServer:
        owner = getattr(channel.get_connection(), "_owner", None)
        if not isinstance(owner, SSHConnectionState):
            raise RuntimeError("SFTP session without a connection")
        return owner.sftp_server(channel)

    @staticmethod
    async def _process(process: "asyncssh.SSHServerProcess[Any]") -> None:
        connection = process.get_extra_info("connection")
        owner = getattr(connection, "_owner", None)
        if not isinstance(owner, SSHConnectionState):
            process.exit(1)
            return
        await owner.run_process(process)
