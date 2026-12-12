"""What the MQTT honeypot recognises in subscriptions and messages.

Device firmwares that take commands over MQTT listen on well-known topics, so a
message on one of them is an attempt to control a device. Messages that carry
download commands are what botnets send to devices that run what they receive.
"""

import re
from dataclasses import dataclass

DEVICE_COMMAND_TOPICS = (
    ("Tasmota", re.compile(r"^cmnd/[^/]+/[^/]+$")),
    ("Shelly", re.compile(r"^shellies/(?:[^/]+/)*command$")),
    ("Zigbee2MQTT", re.compile(r"^zigbee2mqtt/(?:bridge/request/.+|[^/]+/set)$")),
    ("Home Assistant", re.compile(r"^homeassistant/[^/]+/(?:[^/]+/)?[^/]+/config$")),
)
_TASMOTA_FIRMWARE = re.compile(r"^cmnd/[^/]+/(?:otaurl|upgrade)$", re.IGNORECASE)
_TASMOTA_BACKLOG = re.compile(r"^cmnd/[^/]+/backlog$", re.IGNORECASE)
_FIRMWARE_WORDS = re.compile(r"\b(?:otaurl|upgrade)\b", re.IGNORECASE)
_ZIGBEE_FIRMWARE = re.compile(r"^zigbee2mqtt/bridge/request/device/ota_update/update$")
_DOWNLOADER = re.compile(r"\b(?:wget|curl|tftp|ftpget)\b", re.IGNORECASE)
_SOURCE = re.compile(r"(?:https?|t?ftp)://|\b\d{1,3}(?:\.\d{1,3}){3}\b", re.IGNORECASE)


@dataclass(frozen=True)
class Finding:
    rule_id: str
    category: str
    description: str
    confidence: str
    evidence: str


@dataclass(frozen=True)
class Enumeration:
    rule_id: str
    category: str
    description: str


def device_firmware(topic: str) -> str | None:
    """The firmware whose command topic this is, if any."""
    for name, pattern in DEVICE_COMMAND_TOPICS:
        if pattern.match(topic):
            return name
    return None


def firmware_update(topic: str, text: str) -> bool:
    """Whether a message asks a device to install firmware, possibly from elsewhere."""
    if _TASMOTA_FIRMWARE.match(topic) or _ZIGBEE_FIRMWARE.match(topic):
        return True
    if _TASMOTA_BACKLOG.match(topic) and _FIRMWARE_WORDS.search(text):
        return True
    return topic.startswith("shellies/") and topic.endswith("/command") and "update_fw" in text


def message_findings(topic: str, text: str) -> list[Finding]:
    """What a published message, or a will message, tries to do."""
    evidence = f"{topic} {text}"
    found = []
    firmware = device_firmware(topic)
    if firmware is not None:
        found.append(
            Finding(
                "mqtt-device-command",
                "device_control",
                f"Sent a message to a command topic of {firmware} devices, which act on it",
                "medium",
                evidence,
            )
        )
    if firmware_update(topic, text):
        found.append(
            Finding(
                "mqtt-firmware-update",
                "firmware_tampering",
                "Asked a device to install new firmware",
                "high",
                evidence,
            )
        )
    if _DOWNLOADER.search(text) and _SOURCE.search(text):
        found.append(
            Finding(
                "mqtt-download-command",
                "command_injection",
                "A message carries a command that downloads a file, as botnets send to "
                "devices that run commands they receive over MQTT",
                "medium",
                evidence,
            )
        )
    return found


def subscription_enumeration(topic_filter: str) -> Enumeration | None:
    """Whether a subscription reads everything, or the broker's own information."""
    levels = topic_filter.split("/")
    if levels[-1] == "#" and all(level == "+" for level in levels[:-1]):
        return Enumeration(
            "mqtt-subscribe-all",
            "topic_enumeration",
            "Subscribed to every topic, to read all the messages the broker carries",
        )
    if levels[0] == "$SYS":
        return Enumeration(
            "mqtt-sys-topics",
            "server_information",
            "Subscribed to the $SYS topics, which describe the broker and its version",
        )
    return None
