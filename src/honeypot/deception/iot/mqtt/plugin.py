"""The MQTT honeypot plugin: a broker that looks like Mosquitto.

Clients log in, subscribe and publish as on a real broker, and see decoy messages
from smart home devices. Every login, subscription and message is recorded. A
message is only ever delivered back to the connection that sent it: the broker
never passes anything between clients, so it cannot relay commands to a botnet.
"""

import asyncio
import hashlib
import os
import time
from typing import NoReturn

from honeypot.common.errors import PluginError
from honeypot.deception.auth import is_allowed, record_login
from honeypot.deception.iot.mqtt import rules
from honeypot.deception.iot.mqtt.codec import (
    ASSIGNED_CLIENT_IDENTIFIER,
    AUTH,
    BAD_AUTHENTICATION_METHOD,
    BAD_USER_NAME_OR_PASSWORD,
    CONNECT,
    DISCONNECT,
    MALFORMED_PACKET,
    NO_SUBSCRIPTION_EXISTED,
    NOT_AUTHORIZED,
    PACKET_IDENTIFIER_NOT_FOUND,
    PACKET_NAMES,
    PACKET_TOO_LARGE,
    PINGREQ,
    PINGRESP,
    PROTOCOL_ERROR,
    PUBACK,
    PUBCOMP,
    PUBLISH,
    PUBREC,
    PUBREL,
    QUOTA_EXCEEDED,
    SUBSCRIBE,
    SUCCESS,
    TOPIC_ALIAS,
    TOPIC_ALIAS_INVALID,
    TOPIC_FILTER_INVALID,
    TOPIC_NAME_INVALID,
    UNSUBSCRIBE,
    V3_ACCEPTED,
    V3_BAD_USER_NAME_OR_PASSWORD,
    V3_IDENTIFIER_REJECTED,
    V3_NOT_AUTHORIZED,
    V3_SUBSCRIBE_FAILURE,
    V3_UNACCEPTABLE_PROTOCOL,
    Connect,
    MQTTError,
    Publish,
    Subscription,
    UnsupportedProtocolError,
    acknowledgement,
    connack,
    disconnect,
    matches,
    packet,
    parse_connect,
    parse_publish,
    parse_subscribe,
    parse_unsubscribe,
    publish,
    shared_filter,
    suback,
    unsuback,
    valid_topic_filter,
    valid_topic_name,
)
from honeypot.deception.iot.mqtt.settings import MQTTSettings
from honeypot.network.stream import IncompleteMessageError, StreamBuffer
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

BROKER_AGE_SECONDS = 1_664_220
"""How long the broker claims to have run when the honeypot starts: about 19 days."""
PREVIEW_CHARACTERS = 1024
BINARY_PREVIEW_BYTES = 64
DETECTION_CHARACTERS = 65_536
UPLOAD_THRESHOLD = 1024
"""Messages of at least this many bytes are also recorded as uploaded files."""
EVIDENCE_LIMIT = 1024
RAW_PREVIEW_BYTES = 64
_FLAGS = {PUBREL: 0x02, SUBSCRIBE: 0x02, UNSUBSCRIBE: 0x02}


class Stop(Exception):
    """The connection ends here; what happened has been recorded."""


def payload_text(payload: bytes) -> str:
    """A message's payload as text for the record: shortened, binary shown as hex."""
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError:
        return f"<{len(payload)} bytes: {payload[:BINARY_PREVIEW_BYTES].hex()}>"
    if len(text) > PREVIEW_CHARACTERS:
        return f"{text[:PREVIEW_CHARACTERS]} ... ({len(payload)} bytes)"
    return text


class MQTTSession:
    """One MQTT connection."""

    def __init__(
        self,
        settings: MQTTSettings,
        started: float,
        connection: TCPConnection,
        session: Session,
    ) -> None:
        self.settings = settings
        self.started = started
        self.connection = connection
        self.session = session
        self.buffer = StreamBuffer(connection)
        self.level = 4
        self.retained: dict[str, bytes] = {
            message.topic: message.payload.encode("utf-8") for message in settings.retained
        }
        self.client_retained = 0
        self.subscriptions: dict[str, Subscription] = {}
        self.pending_releases: set[int] = set()
        self._once: set[str] = set()

    # Recording

    def emit(self, event_type: EventType, data: dict[str, object]) -> None:
        if not self.session.closed:
            self.session.emit(event_type, data)

    def once(self, key: str) -> bool:
        if key in self._once:
            return False
        self._once.add(key)
        return True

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

    def record_message(self, kind: str, topic: str, payload: bytes) -> None:
        """Record a published or will message and what it tries to do."""
        self.command(f"{kind} {topic} {payload_text(payload)}".rstrip())
        if len(payload) >= UPLOAD_THRESHOLD:
            self.emit(
                EventType.FILE_UPLOADED,
                {
                    "filename": topic,
                    "size": len(payload),
                    "sha256": hashlib.sha256(payload).hexdigest(),
                    "content_type": None,
                    "truncated": False,
                },
            )
        text = payload[:DETECTION_CHARACTERS].decode("utf-8", "replace")
        for finding in rules.message_findings(topic, text):
            if self.once(finding.rule_id):
                self.emit(
                    EventType.EXPLOIT_ATTEMPT,
                    {
                        "category": finding.category,
                        "rule_id": finding.rule_id,
                        "description": finding.description,
                        "confidence": finding.confidence,
                        "location": "message",
                        "evidence": finding.evidence[:EVIDENCE_LIMIT],
                    },
                )

    # Reading and writing

    async def send(self, data: bytes) -> None:
        await self.connection.write(data)

    def received(self) -> bytes:
        """The bytes that arrived but were not read, without waiting for more."""
        return self.buffer.switch(self.buffer.stream)

    async def read(self, size: int) -> bytes:
        data = await self.buffer.read_exactly(size)
        if data is None:
            raise Stop
        return data

    async def packet(self) -> tuple[int, int, bytes] | None:
        """The next packet's type, flags and body; ``None`` at the end of the stream."""
        first = await self.buffer.read_exactly(1)
        if first is None:
            return None
        length = 0
        for shift in range(0, 28, 7):
            byte = (await self.read(1))[0]
            length |= (byte & 0x7F) << shift
            if not byte & 0x80:
                break
        else:
            await self.fail("mqtt_malformed_packet", "remaining length longer than four bytes")
        if length > self.settings.max_packet_bytes:
            await self.fail("mqtt_packet_too_large", str(length), code=PACKET_TOO_LARGE)
        body = await self.read(length)
        return first[0] >> 4, first[0] & 0x0F, body

    async def fail(
        self, reason: str, detail: str | None = None, *, code: int = MALFORMED_PACKET
    ) -> NoReturn:
        """Record a violation, tell an MQTT 5 client why, and end the connection."""
        self.violation(reason, detail)
        if self.level == 5:
            await self.send(disconnect(code))
        raise Stop

    # The connection

    async def run(self) -> None:
        try:
            first = await self.buffer.peek(1)
            if not first:
                return
            if first[0] != CONNECT << 4:
                self.violation("mqtt_expected_connect", None, self.received())
                return
            header = await self.packet()
            if header is None or not await self.connect(header[2]):
                return
            while True:
                header = await self.packet()
                if header is None:
                    return
                await self.dispatch(*header)
        except (Stop, IncompleteMessageError):
            return

    async def connect(self, body: bytes) -> bool:
        try:
            connect = parse_connect(body)
        except UnsupportedProtocolError as exc:
            self.violation("mqtt_unsupported_protocol", str(exc), body)
            await self.send(connack(4, V3_UNACCEPTABLE_PROTOCOL))
            return False
        except MQTTError as exc:
            self.violation("mqtt_malformed_packet", str(exc), body)
            return False
        self.level = connect.level
        self.identify(connect)
        if connect.will is not None:
            self.record_message("WILL", connect.will.topic, connect.will.payload)
        method = connect.authentication_method
        if method is not None:
            self.violation("mqtt_enhanced_authentication", method[:200])
            await self.send(connack(5, BAD_AUTHENTICATION_METHOD))
            return False
        if not connect.client_id and not connect.clean and self.level < 5:
            await self.send(connack(self.level, V3_IDENTIFIER_REJECTED))
            return False
        if not await self.login(connect):
            return False
        assigned = None
        if not connect.client_id and self.level == 5:
            assigned = {ASSIGNED_CLIENT_IDENTIFIER: f"auto-{os.urandom(16).hex().upper()}"}
        await self.send(connack(self.level, SUCCESS if self.level == 5 else V3_ACCEPTED, assigned))
        return True

    def identify(self, connect: Connect) -> None:
        parts = [f'client id "{connect.client_id}"' if connect.client_id else "no client id"]
        parts.append(f"keep alive {connect.keep_alive} s")
        if connect.clean:
            parts.append("clean start" if connect.level == 5 else "clean session")
        if connect.will is not None:
            parts.append(f'will topic "{connect.will.topic}"')
        self.emit(
            EventType.CLIENT_IDENTIFIED,
            {"software": f"MQTT {connect.version}", "detail": "; ".join(parts)},
        )

    async def login(self, connect: Connect) -> bool:
        password = None
        if connect.password is not None:
            password = connect.password.decode("utf-8", "replace")
        if connect.username is None:
            method = "anonymous"
            allowed = self.settings.allow_anonymous
        else:
            method = "password"
            allowed = is_allowed(self.settings.credentials, connect.username, password or "")
        if not self.session.closed:
            record_login(
                self.session,
                method=method,
                username=connect.username or "",
                password=password,
                allowed=allowed,
            )
        if allowed:
            return True
        if self.settings.failure_delay_seconds:
            await asyncio.sleep(self.settings.failure_delay_seconds)
        if self.level == 5:
            code = NOT_AUTHORIZED if connect.username is None else BAD_USER_NAME_OR_PASSWORD
        elif connect.username is None:
            code = V3_NOT_AUTHORIZED
        else:
            code = V3_BAD_USER_NAME_OR_PASSWORD
        await self.send(connack(self.level, code))
        return False

    async def dispatch(self, kind: int, flags: int, body: bytes) -> None:
        name = PACKET_NAMES[kind]
        if kind != PUBLISH and flags != _FLAGS.get(kind, 0):
            await self.fail("mqtt_malformed_packet", f"{name} with flags {flags:#x}")
        try:
            if kind == PUBLISH:
                await self.on_publish(parse_publish(flags, body, self.level))
            elif kind == PUBREL:
                await self.on_release(body)
            elif kind == SUBSCRIBE:
                await self.on_subscribe(*parse_subscribe(body, self.level))
            elif kind == UNSUBSCRIBE:
                await self.on_unsubscribe(*parse_unsubscribe(body, self.level))
            elif kind == PINGREQ:
                await self.send(packet(PINGRESP, b""))
            elif kind == DISCONNECT:
                raise Stop
            else:
                detail = "AUTH without enhanced authentication" if kind == AUTH else name
                await self.fail("mqtt_unexpected_packet", detail, code=PROTOCOL_ERROR)
        except MQTTError as exc:
            if exc.code == MALFORMED_PACKET:
                await self.fail("mqtt_malformed_packet", f"{name}: {exc}")
            await self.fail("mqtt_protocol_error", f"{name}: {exc}", code=exc.code)

    # Messages

    async def on_publish(self, message: Publish) -> None:
        if TOPIC_ALIAS in message.properties:
            await self.fail(
                "mqtt_protocol_error",
                "topic alias, which the broker did not allow",
                code=TOPIC_ALIAS_INVALID,
            )
        if not valid_topic_name(message.topic):
            await self.fail(
                "mqtt_protocol_error",
                f'invalid topic name "{message.topic[:200]}"',
                code=TOPIC_NAME_INVALID,
            )
        self.record_message("PUBLISH", message.topic, message.payload)
        if message.retain and not message.topic.startswith("$"):
            self.retain(message.topic, message.payload)
        if message.qos == 1 and message.packet_id is not None:
            await self.send(acknowledgement(PUBACK, message.packet_id, self.level))
        elif message.qos == 2 and message.packet_id is not None:
            self.pending_releases.add(message.packet_id)
            await self.send(acknowledgement(PUBREC, message.packet_id, self.level))
        await self.echo(message)

    def retain(self, topic: str, payload: bytes) -> None:
        if not payload:
            self.retained.pop(topic, None)
        elif topic in self.retained or self.client_retained < self.settings.max_retained_messages:
            if topic not in self.retained:
                self.client_retained += 1
            self.retained[topic] = payload

    async def echo(self, message: Publish) -> None:
        """Deliver a message to this connection's own matching subscriptions, once."""
        for topic_filter, subscription in self.subscriptions.items():
            inner = shared_filter(topic_filter)
            if subscription.no_local or not matches(inner or topic_filter, message.topic):
                continue
            retain = message.retain and subscription.retain_as_published
            await self.send(publish(message.topic, message.payload, self.level, retain=retain))
            return

    async def on_release(self, body: bytes) -> None:
        if len(body) < 2:
            raise MQTTError("PUBREL without a packet identifier")
        packet_id = int.from_bytes(body[:2], "big")
        known = packet_id in self.pending_releases
        self.pending_releases.discard(packet_id)
        code = SUCCESS if known else PACKET_IDENTIFIER_NOT_FOUND
        await self.send(acknowledgement(PUBCOMP, packet_id, self.level, code))

    # Subscriptions

    def broker_messages(self) -> dict[str, bytes]:
        if self.settings.broker_version is None:
            return {}
        uptime = BROKER_AGE_SECONDS + int(time.monotonic() - self.started)
        return {
            "$SYS/broker/version": self.settings.broker_version.encode(),
            "$SYS/broker/uptime": f"{uptime} seconds".encode(),
        }

    async def on_subscribe(self, packet_id: int, subscriptions: list[Subscription]) -> None:
        self.command(f"SUBSCRIBE {', '.join(item.topic_filter for item in subscriptions)}")
        codes = []
        deliveries: dict[str, bytes] = {}
        handled: set[str] = set()
        for item in subscriptions:
            topic_filter = item.topic_filter
            repeated = topic_filter in handled
            handled.add(topic_filter)
            inner = shared_filter(topic_filter)
            if not valid_topic_filter(inner if inner is not None else topic_filter):
                codes.append(TOPIC_FILTER_INVALID if self.level == 5 else V3_SUBSCRIBE_FAILURE)
                continue
            new = topic_filter not in self.subscriptions
            if new and len(self.subscriptions) >= self.settings.max_subscriptions:
                codes.append(QUOTA_EXCEEDED if self.level == 5 else V3_SUBSCRIBE_FAILURE)
                continue
            self.subscriptions[topic_filter] = item
            codes.append(item.qos)
            enumeration = rules.subscription_enumeration(inner or topic_filter)
            if enumeration is not None and self.once(f"{enumeration.rule_id}:{topic_filter}"):
                self.emit(
                    EventType.SERVICE_ENUMERATED,
                    {
                        "category": enumeration.category,
                        "rule_id": enumeration.rule_id,
                        "description": enumeration.description,
                        "resource": topic_filter,
                    },
                )
            if repeated or inner is not None or item.retain_handling == 2:
                continue
            if item.retain_handling == 1 and not new:
                continue
            for topic, payload in {**self.broker_messages(), **self.retained}.items():
                if topic not in deliveries and matches(topic_filter, topic):
                    deliveries[topic] = payload
        await self.send(suback(packet_id, codes, self.level))
        for topic, payload in deliveries.items():
            await self.send(publish(topic, payload, self.level, retain=True))

    async def on_unsubscribe(self, packet_id: int, filters: list[str]) -> None:
        self.command(f"UNSUBSCRIBE {', '.join(filters)}")
        codes = []
        for topic_filter in filters:
            existed = self.subscriptions.pop(topic_filter, None) is not None
            codes.append(SUCCESS if existed else NO_SUBSCRIPTION_EXISTED)
        await self.send(unsuback(packet_id, codes, self.level))


class MQTTHoneypot(NetworkHoneypot):
    """MQTT broker that records logins, subscriptions and messages."""

    metadata = PluginMetadata(
        id="mqtt",
        name="MQTT honeypot",
        version="0.1.0",
        description=(
            "MQTT broker that looks like Mosquitto with smart home devices. It records "
            "logins, subscriptions and messages, recognises device takeover and download "
            "commands, and never passes messages between clients."
        ),
        category=PluginCategory.IOT,
        protocols=(ProtocolSpec(name="mqtt", transport=Transport.TCP, default_port=1883),),
        interaction_levels=frozenset({InteractionLevel.APPLICATION}),
        settings_model=MQTTSettings,
    )

    def __init__(self, context: PluginContext) -> None:
        super().__init__(context)
        if not isinstance(context.settings, MQTTSettings):
            raise PluginError("MQTT honeypot received settings of the wrong type")
        self._settings = context.settings
        self._start_time = time.monotonic()

    @property
    def interaction_level(self) -> InteractionLevel:
        return InteractionLevel.APPLICATION

    async def handle_connection(self, connection: TCPConnection, session: Session) -> None:
        await MQTTSession(self._settings, self._start_time, connection, session).run()
