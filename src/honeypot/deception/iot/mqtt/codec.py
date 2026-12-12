"""MQTT 3.1, 3.1.1 and 5.0 packets, as a broker reads and writes them.

Every length is checked against the bytes that are there, strings must be valid
UTF-8 without U+0000, and MQTT 5 properties must be of a known kind.
"""

import struct
from dataclasses import dataclass, field

CONNECT = 1
CONNACK = 2
PUBLISH = 3
PUBACK = 4
PUBREC = 5
PUBREL = 6
PUBCOMP = 7
SUBSCRIBE = 8
SUBACK = 9
UNSUBSCRIBE = 10
UNSUBACK = 11
PINGREQ = 12
PINGRESP = 13
DISCONNECT = 14
AUTH = 15
PACKET_NAMES = {
    0: "reserved",
    CONNECT: "CONNECT",
    CONNACK: "CONNACK",
    PUBLISH: "PUBLISH",
    PUBACK: "PUBACK",
    PUBREC: "PUBREC",
    PUBREL: "PUBREL",
    PUBCOMP: "PUBCOMP",
    SUBSCRIBE: "SUBSCRIBE",
    SUBACK: "SUBACK",
    UNSUBSCRIBE: "UNSUBSCRIBE",
    UNSUBACK: "UNSUBACK",
    PINGREQ: "PINGREQ",
    PINGRESP: "PINGRESP",
    DISCONNECT: "DISCONNECT",
    AUTH: "AUTH",
}
MAX_REMAINING_LENGTH = 268_435_455
VERSION_NAMES = {3: "3.1", 4: "3.1.1", 5: "5.0"}

# MQTT 5 reason codes the broker sends
SUCCESS = 0x00
NO_SUBSCRIPTION_EXISTED = 0x11
UNSPECIFIED_ERROR = 0x80
MALFORMED_PACKET = 0x81
PROTOCOL_ERROR = 0x82
UNSUPPORTED_PROTOCOL_VERSION = 0x84
CLIENT_IDENTIFIER_NOT_VALID = 0x85
BAD_USER_NAME_OR_PASSWORD = 0x86
NOT_AUTHORIZED = 0x87
BAD_AUTHENTICATION_METHOD = 0x8C
TOPIC_FILTER_INVALID = 0x8F
TOPIC_NAME_INVALID = 0x90
PACKET_IDENTIFIER_NOT_FOUND = 0x92
TOPIC_ALIAS_INVALID = 0x94
PACKET_TOO_LARGE = 0x95
QUOTA_EXCEEDED = 0x97

# MQTT 3.1 and 3.1.1 CONNACK return codes
V3_ACCEPTED = 0
V3_UNACCEPTABLE_PROTOCOL = 1
V3_IDENTIFIER_REJECTED = 2
V3_BAD_USER_NAME_OR_PASSWORD = 4
V3_NOT_AUTHORIZED = 5
V3_SUBSCRIBE_FAILURE = 0x80

# MQTT 5 property identifiers and how their values are encoded
_BYTE, _U16, _U32, _VARINT, _STRING, _BINARY, _PAIR = range(7)
PAYLOAD_FORMAT = 0x01
ASSIGNED_CLIENT_IDENTIFIER = 0x12
AUTHENTICATION_METHOD = 0x15
TOPIC_ALIAS = 0x23
USER_PROPERTY = 0x26
_PROPERTIES = {
    PAYLOAD_FORMAT: _BYTE,
    0x02: _U32,  # message expiry interval
    0x03: _STRING,  # content type
    0x08: _STRING,  # response topic
    0x09: _BINARY,  # correlation data
    0x0B: _VARINT,  # subscription identifier
    0x11: _U32,  # session expiry interval
    ASSIGNED_CLIENT_IDENTIFIER: _STRING,
    0x13: _U16,  # server keep alive
    AUTHENTICATION_METHOD: _STRING,
    0x16: _BINARY,  # authentication data
    0x17: _BYTE,  # request problem information
    0x18: _U32,  # will delay interval
    0x19: _BYTE,  # request response information
    0x1A: _STRING,  # response information
    0x1C: _STRING,  # server reference
    0x1F: _STRING,  # reason string
    0x21: _U16,  # receive maximum
    0x22: _U16,  # topic alias maximum
    TOPIC_ALIAS: _U16,
    0x24: _BYTE,  # maximum QoS
    0x25: _BYTE,  # retain available
    USER_PROPERTY: _PAIR,
    0x27: _U32,  # maximum packet size
    0x28: _BYTE,  # wildcard subscription available
    0x29: _BYTE,  # subscription identifier available
    0x2A: _BYTE,  # shared subscription available
}
MAX_PROPERTIES = 64

PropertyValue = int | str | bytes | tuple[str, str]
Properties = dict[int, list[PropertyValue]]


class MQTTError(Exception):
    """A packet that is malformed, or not allowed where it is."""

    def __init__(self, message: str, code: int = MALFORMED_PACKET) -> None:
        super().__init__(message)
        self.code = code


class UnsupportedProtocolError(Exception):
    """A CONNECT for a protocol name or level the broker does not speak."""

    def __init__(self, name: str, level: int) -> None:
        super().__init__(f"{name} level {level}")
        self.name = name
        self.level = level


class Reader:
    """Reads the fields of one packet's body."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.position = 0

    @property
    def remaining(self) -> int:
        return len(self.data) - self.position

    def take(self, size: int) -> bytes:
        if size > self.remaining:
            raise MQTTError("field longer than the packet")
        start = self.position
        self.position += size
        return self.data[start : self.position]

    def byte(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return int(struct.unpack(">H", self.take(2))[0])

    def u32(self) -> int:
        return int(struct.unpack(">I", self.take(4))[0])

    def varint(self) -> int:
        value = 0
        for shift in range(0, 28, 7):
            byte = self.byte()
            value |= (byte & 0x7F) << shift
            if not byte & 0x80:
                return value
        raise MQTTError("variable byte integer longer than four bytes")

    def binary(self) -> bytes:
        return self.take(self.u16())

    def string(self) -> str:
        raw = self.binary()
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise MQTTError("string is not valid UTF-8") from None
        if "\x00" in text:
            raise MQTTError("string contains U+0000")
        return text

    def properties(self) -> Properties:
        length = self.varint()
        reader = Reader(self.take(length))
        found: Properties = {}
        count = 0
        while reader.remaining:
            count += 1
            if count > MAX_PROPERTIES:
                raise MQTTError("too many properties")
            identifier = reader.varint()
            kind = _PROPERTIES.get(identifier)
            if kind is None:
                raise MQTTError(f"unknown property {identifier:#x}")
            value: PropertyValue
            if kind == _BYTE:
                value = reader.byte()
            elif kind == _U16:
                value = reader.u16()
            elif kind == _U32:
                value = reader.u32()
            elif kind == _VARINT:
                value = reader.varint()
            elif kind == _STRING:
                value = reader.string()
            elif kind == _BINARY:
                value = reader.binary()
            else:
                value = (reader.string(), reader.string())
            found.setdefault(identifier, []).append(value)
        return found


# Writing


def varint(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def string(text: str) -> bytes:
    raw = text.encode("utf-8")
    return struct.pack(">H", len(raw)) + raw


def packet(kind: int, body: bytes, flags: int = 0) -> bytes:
    return bytes([kind << 4 | flags]) + varint(len(body)) + body


def properties(values: dict[int, str] | None = None) -> bytes:
    """MQTT 5 properties; only string properties are sent by the broker."""
    body = b"".join(varint(key) + string(value) for key, value in (values or {}).items())
    return varint(len(body)) + body


# CONNECT


@dataclass(frozen=True)
class Will:
    topic: str
    payload: bytes
    qos: int
    retain: bool


@dataclass(frozen=True)
class Connect:
    level: int
    """4 for MQTT 3.1.1, 5 for MQTT 5.0, 3 for MQTT 3.1."""
    clean: bool
    keep_alive: int
    client_id: str
    username: str | None
    password: bytes | None
    will: Will | None
    properties: Properties = field(default_factory=dict)

    @property
    def version(self) -> str:
        return VERSION_NAMES[self.level]

    @property
    def authentication_method(self) -> str | None:
        values = self.properties.get(AUTHENTICATION_METHOD)
        return str(values[0]) if values else None


def parse_connect(body: bytes) -> Connect:
    reader = Reader(body)
    name = reader.string()
    level = reader.byte()
    if (name, level) not in (("MQTT", 4), ("MQTT", 5), ("MQIsdp", 3)):
        raise UnsupportedProtocolError(name[:32], level)
    flags = reader.byte()
    if flags & 0x01:
        raise MQTTError("reserved CONNECT flag set")
    keep_alive = reader.u16()
    connect_properties = reader.properties() if level == 5 else {}
    client_id = reader.string()
    will = None
    will_qos = (flags >> 3) & 0x03
    if flags & 0x04:
        if will_qos == 3:
            raise MQTTError("will QoS 3")
        if level == 5:
            reader.properties()
        will_topic = reader.string()
        will = Will(will_topic, reader.binary(), will_qos, bool(flags & 0x20))
    elif flags & 0x38:
        raise MQTTError("will QoS or retain without a will")
    username = reader.string() if flags & 0x80 else None
    password = reader.binary() if flags & 0x40 else None
    if reader.remaining:
        raise MQTTError("bytes after the CONNECT payload")
    return Connect(
        level=level,
        clean=bool(flags & 0x02),
        keep_alive=keep_alive,
        client_id=client_id,
        username=username,
        password=password,
        will=will,
        properties=connect_properties,
    )


def connack(level: int, code: int, extra: dict[int, str] | None = None) -> bytes:
    """A CONNACK without a present session, in the format of ``level``."""
    if level == 5:
        return packet(CONNACK, bytes([0, code]) + properties(extra))
    return packet(CONNACK, bytes([0, code]))


# PUBLISH


@dataclass(frozen=True)
class Publish:
    topic: str
    payload: bytes
    qos: int
    retain: bool
    packet_id: int | None
    properties: Properties = field(default_factory=dict)


def parse_publish(flags: int, body: bytes, level: int) -> Publish:
    qos = (flags >> 1) & 0x03
    if qos == 3:
        raise MQTTError("PUBLISH with QoS 3")
    reader = Reader(body)
    topic = reader.string()
    packet_id = None
    if qos:
        packet_id = reader.u16()
        if packet_id == 0:
            raise MQTTError("packet identifier 0")
    publish_properties = reader.properties() if level == 5 else {}
    payload = reader.take(reader.remaining)
    return Publish(topic, payload, qos, bool(flags & 0x01), packet_id, publish_properties)


def publish(topic: str, payload: bytes, level: int, *, retain: bool = False) -> bytes:
    """A QoS 0 PUBLISH from the broker."""
    body = string(topic) + (properties() if level == 5 else b"") + payload
    return packet(PUBLISH, body, flags=int(retain))


def acknowledgement(kind: int, packet_id: int, level: int, code: int = SUCCESS) -> bytes:
    """PUBACK, PUBREC or PUBCOMP; MQTT 5 adds the reason code when it is not success."""
    body = struct.pack(">H", packet_id)
    if level == 5 and code != SUCCESS:
        body += bytes([code])
    return packet(kind, body)


# SUBSCRIBE and UNSUBSCRIBE


@dataclass(frozen=True)
class Subscription:
    topic_filter: str
    qos: int
    no_local: bool = False
    retain_as_published: bool = False
    retain_handling: int = 0


def parse_subscribe(body: bytes, level: int) -> tuple[int, list[Subscription]]:
    reader = Reader(body)
    packet_id = reader.u16()
    if level == 5:
        reader.properties()
    subscriptions = []
    while reader.remaining:
        topic_filter = reader.string()
        options = reader.byte()
        reserved = 0xC0 if level == 5 else 0xFC
        if options & reserved:
            raise MQTTError("reserved subscription option set")
        qos = options & 0x03
        if qos == 3 or (options >> 4) & 0x03 == 3:
            raise MQTTError("invalid subscription options")
        subscriptions.append(
            Subscription(
                topic_filter,
                qos,
                no_local=bool(options & 0x04),
                retain_as_published=bool(options & 0x08),
                retain_handling=(options >> 4) & 0x03,
            )
        )
    if not subscriptions:
        raise MQTTError("SUBSCRIBE without a topic filter", PROTOCOL_ERROR)
    return packet_id, subscriptions


def parse_unsubscribe(body: bytes, level: int) -> tuple[int, list[str]]:
    reader = Reader(body)
    packet_id = reader.u16()
    if level == 5:
        reader.properties()
    filters = []
    while reader.remaining:
        filters.append(reader.string())
    if not filters:
        raise MQTTError("UNSUBSCRIBE without a topic filter", PROTOCOL_ERROR)
    return packet_id, filters


def suback(packet_id: int, codes: list[int], level: int) -> bytes:
    body = struct.pack(">H", packet_id) + (properties() if level == 5 else b"") + bytes(codes)
    return packet(SUBACK, body)


def unsuback(packet_id: int, codes: list[int], level: int) -> bytes:
    if level == 5:
        return packet(UNSUBACK, struct.pack(">H", packet_id) + properties() + bytes(codes))
    return packet(UNSUBACK, struct.pack(">H", packet_id))


def disconnect(code: int) -> bytes:
    """An MQTT 5 DISCONNECT from the broker."""
    return packet(DISCONNECT, bytes([code]))


# Topics


def valid_topic_name(topic: str) -> bool:
    return bool(topic) and "+" not in topic and "#" not in topic


def valid_topic_filter(topic_filter: str) -> bool:
    if not topic_filter:
        return False
    levels = topic_filter.split("/")
    for index, level in enumerate(levels):
        if "#" in level and (level != "#" or index != len(levels) - 1):
            return False
        if "+" in level and level != "+":
            return False
    return True


def shared_filter(topic_filter: str) -> str | None:
    """The filter inside a shared subscription ``$share/<group>/<filter>``, if it is one."""
    if not topic_filter.startswith("$share/"):
        return None
    parts = topic_filter.split("/", 2)
    if len(parts) < 3 or not parts[1] or "+" in parts[1] or "#" in parts[1]:
        return ""
    return parts[2]


def matches(topic_filter: str, topic: str) -> bool:
    """Whether a valid topic filter matches a topic name."""
    filter_levels = topic_filter.split("/")
    topic_levels = topic.split("/")
    if topic.startswith("$") and filter_levels[0] in ("+", "#"):
        return False
    for index, level in enumerate(filter_levels):
        if level == "#":
            return True
        if index >= len(topic_levels):
            return False
        if level != "+" and level != topic_levels[index]:
            return False
    return len(filter_levels) == len(topic_levels)
