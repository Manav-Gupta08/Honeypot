"""What the CoAP honeypot recognises in requests.

Some device families use fixed paths, so a write to one of them is an attempt to
control such a device even though the honeypot does not have the path.
"""

import re

from honeypot.deception.iot.common import Enumeration, Finding, downloads_file

DEVICE_PATHS = (
    ("LwM2M", re.compile(r"^3/\d+/[45]$")),
    ("IKEA TRADFRI", re.compile(r"^1500[14]/\d+(?:/\d+)?$")),
    ("OCF", re.compile(r"^oic/sec/[a-z0-9]+$")),
)
_LWM2M_FIRMWARE = re.compile(r"^5/\d+(?:/[012])?$")
_FIRMWARE_PATH = re.compile(r"(?:^|/)(?:fw|firmware|ota|fota|upgrade)(?:/|$)", re.IGNORECASE)
_DISCOVERY = {
    ".well-known/core": "Asked for the list of resources",
    "oic/res": "Asked for the resources of an OCF device",
    "cit/d": "Asked for the description of a Shelly device",
}


def device_family(path: str) -> str | None:
    """The device family that acts on writes to this path, if any."""
    for name, pattern in DEVICE_PATHS:
        if pattern.match(path):
            return name
    return None


def firmware_path(path: str) -> bool:
    """Whether a write to this path installs firmware."""
    return bool(_LWM2M_FIRMWARE.match(path) or _FIRMWARE_PATH.search(path))


def discovery(method: str, path: str) -> Enumeration | None:
    """Whether a request asks what the device offers."""
    description = _DISCOVERY.get(path)
    if method != "GET" or description is None:
        return None
    return Enumeration("coap-resource-discovery", "resource_discovery", description)


def request_findings(
    method: str, path: str, segments: list[str], text: str, *, writable: bool
) -> list[Finding]:
    """What a request tries to do. ``text`` is its query and payload."""
    evidence = f"{method} /{path} {text}".rstrip()
    found = []
    if method not in ("GET", "FETCH"):
        family = device_family(path)
        if firmware_path(path):
            found.append(
                Finding(
                    "coap-firmware-update",
                    "firmware_tampering",
                    "Wrote to a path that installs firmware on the device",
                    "high",
                    evidence,
                )
            )
        elif writable or family is not None:
            target = "the device" if family is None else f"{family} devices"
            found.append(
                Finding(
                    "coap-device-control",
                    "device_control",
                    f"Sent a request that changes the state or settings of {target}",
                    "medium",
                    evidence,
                )
            )
    if downloads_file(text) or downloads_file(path):
        found.append(
            Finding(
                "coap-download-command",
                "command_injection",
                "A request carries a command that downloads a file, as botnets send to "
                "devices that run what they receive",
                "medium",
                evidence,
            )
        )
    if any(segment == ".." or "../" in segment for segment in segments):
        found.append(
            Finding(
                "coap-path-traversal",
                "directory_traversal",
                "The path climbs out of the resource tree with .. segments",
                "medium",
                evidence,
            )
        )
    return found
