"""Settings accepted by the MQTT honeypot."""

from pydantic import Field, field_validator

from honeypot.config.models import StrictModel
from honeypot.deception.auth import CredentialRule


class RetainedMessage(StrictModel):
    """A message the broker holds for a topic and sends to every new subscriber."""

    topic: str = Field(min_length=1, max_length=256)
    payload: str = Field(max_length=65_536)

    @field_validator("topic")
    @classmethod
    def _check_topic(cls, value: str) -> str:
        if "+" in value or "#" in value or "\x00" in value:
            raise ValueError("a topic cannot contain +, # or U+0000")
        if value.startswith("$"):
            raise ValueError("topics starting with $ are reserved for the broker")
        return value


DEFAULT_RETAINED: tuple[RetainedMessage, ...] = tuple(
    RetainedMessage(topic=topic, payload=payload)
    for topic, payload in (
        ("home/livingroom/temperature", "21.4"),
        ("home/livingroom/humidity", "44"),
        ("home/garage/door", "closed"),
        ("tele/tasmota_5C2F1E/LWT", "Online"),
        ("tele/tasmota_5C2F1E/STATE", '{"POWER":"ON","Wifi":{"SSId":"HomeNet","RSSI":76}}'),
        ("stat/tasmota_5C2F1E/POWER", "ON"),
        ("zigbee2mqtt/bridge/state", '{"state":"online"}'),
        ("zigbee2mqtt/front_door_lock", '{"state":"LOCK","battery":87}'),
        ("homeassistant/status", "online"),
    )
)


class MQTTSettings(StrictModel):
    credentials: tuple[CredentialRule, ...] = Field(
        default=(CredentialRule(username="*"),), max_length=256
    )
    """Which logins with a username succeed. The default accepts every one."""
    allow_anonymous: bool = True
    """Accept clients that send no username, as an open broker does."""
    failure_delay_seconds: float = Field(default=1.0, ge=0, le=10)
    """Pause before a refused login is answered."""
    broker_version: str | None = Field(
        default="mosquitto version 2.0.18", pattern=r"^[\x20-\x7e]{1,100}$"
    )
    """Answer of ``$SYS/broker/version``. Null leaves out the ``$SYS`` topics."""
    retained: tuple[RetainedMessage, ...] = Field(default=DEFAULT_RETAINED, max_length=1000)
    """The decoy messages subscribers receive."""
    max_packet_bytes: int = Field(default=262_144, ge=1024, le=16 * 1024 * 1024)
    """Largest packet a client may send; a larger one closes the connection."""
    max_subscriptions: int = Field(default=100, ge=1, le=1000)
    """Topic filters one connection may subscribe to."""
    max_retained_messages: int = Field(default=100, ge=0, le=10_000)
    """Retained messages one connection may add. Each lasts as long as the connection."""
