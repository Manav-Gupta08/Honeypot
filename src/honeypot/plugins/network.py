"""Base class for honeypots that serve one or more TCP or UDP protocols."""

from abc import abstractmethod

from honeypot.common.errors import PluginError
from honeypot.config.models import ListenConfig
from honeypot.network.tcp import TCPConnection, TCPListener
from honeypot.network.udp import DatagramReply, UDPListener
from honeypot.plugins.base import (
    HealthReport,
    HealthState,
    HoneypotPlugin,
    InteractionLevel,
    PluginContext,
    ProtocolSpec,
)
from honeypot.sessions.manager import Session
from honeypot.telemetry.events import Transport


class NetworkHoneypot(HoneypotPlugin):
    """Starts a listener for every declared protocol on every configured address.

    Subclasses implement :meth:`handle_connection` for TCP protocols and/or
    :meth:`handle_datagram` for UDP protocols, and report their interaction level.
    The registry refuses a plugin that declares a transport without overriding the
    matching handler.
    """

    def __init__(self, context: PluginContext) -> None:
        super().__init__(context)
        self._listeners: list[TCPListener | UDPListener] = []
        self._started = False

    @property
    @abstractmethod
    def interaction_level(self) -> InteractionLevel:
        """The interaction level this instance provides, given its settings."""

    @property
    def listeners(self) -> tuple[TCPListener | UDPListener, ...]:
        return tuple(self._listeners)

    async def prepare(self) -> None:
        """Load resources before listeners start. Raise to abort startup."""

    async def handle_connection(self, connection: TCPConnection, session: Session) -> None:
        raise NotImplementedError(f"{type(self).__name__} does not handle TCP connections")

    async def handle_datagram(self, data: bytes, session: Session, reply: DatagramReply) -> None:
        raise NotImplementedError(f"{type(self).__name__} does not handle UDP datagrams")

    async def start(self) -> None:
        if self._started:
            raise RuntimeError("plugin already started")
        await self.prepare()
        level = self.interaction_level
        if level not in self.metadata.interaction_levels:
            raise PluginError(
                f"{self.metadata.id}: interaction level {int(level)} is not declared by the plugin"
            )
        listeners = [
            self._create_listener(protocol, listen, level)
            for protocol in self.metadata.protocols
            for listen in self.context.listen_addresses(protocol)
        ]
        if not listeners:
            raise PluginError(f"{self.context.instance_name}: no listen addresses configured")
        try:
            for listener in listeners:
                await listener.start()
                self._listeners.append(listener)
        except BaseException:
            await self._stop_listeners()
            raise
        self._started = True

    async def stop(self) -> None:
        await self._stop_listeners()
        self._started = False

    async def health(self) -> HealthReport:
        if not self._started:
            return HealthReport(HealthState.STOPPED)
        serving = accepted = datagrams = rejected = errors = active = 0
        for listener in self._listeners:
            serving += int(listener.serving)
            rejected += sum(listener.stats.rejected.values())
            errors += listener.stats.handler_errors
            if isinstance(listener, TCPListener):
                accepted += listener.stats.accepted
                active += listener.active_connections
            else:
                datagrams += listener.stats.received
                active += listener.active_sessions
        metrics = {
            "listeners": len(self._listeners),
            "listeners_serving": serving,
            "active_sessions": active,
            "connections_accepted": accepted,
            "datagrams_received": datagrams,
            "rejected": rejected,
            "handler_errors": errors,
        }
        if serving == len(self._listeners):
            return HealthReport(HealthState.HEALTHY, metrics=metrics)
        if serving == 0:
            return HealthReport(HealthState.FAILED, "no listener is serving", metrics)
        return HealthReport(
            HealthState.DEGRADED,
            f"{len(self._listeners) - serving} listener(s) not serving",
            metrics,
        )

    def _create_listener(
        self, protocol: ProtocolSpec, listen: ListenConfig, level: InteractionLevel
    ) -> TCPListener | UDPListener:
        if protocol.transport is Transport.TCP:
            return self.context.tcp_listener(listen, protocol, self.handle_connection, level)
        return self.context.udp_listener(listen, protocol, self.handle_datagram, level)

    async def _stop_listeners(self) -> None:
        listeners, self._listeners = self._listeners, []
        for listener in reversed(listeners):
            await listener.stop()
