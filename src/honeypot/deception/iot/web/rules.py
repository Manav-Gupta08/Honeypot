"""What the device honeypot recognises in the use of its own pages."""

from ipaddress import IPv4Address

from honeypot.deception.iot.common import Finding
from honeypot.deception.iot.web.devices import Action, Form
from honeypot.deception.iot.web.exploits import SHELL_SYNTAX, Attempt, Parameters


def exploit_finding(attempt: Attempt) -> Finding:
    exploit = attempt.exploit
    return Finding(exploit.rule_id, "command_injection", exploit.description, "high", attempt.value)


def bypass_finding(value: str) -> Finding:
    return Finding(
        "device-hikvision-bypass",
        "authentication_bypass",
        "Login bypass of Hikvision cameras with an auth parameter (CVE-2017-7921)",
        "high",
        f"auth={value}",
    )


def _is_address(value: str) -> bool:
    try:
        IPv4Address(value.strip())
    except ValueError:
        return False
    return True


def dns_finding(parameters: Parameters, known: frozenset[str]) -> Finding | None:
    """A request that sets DNS servers other than the ones in use.

    It looks at every request, because each router model has its own page for this.
    """
    changed = [
        f"{name}={value}"
        for name, value in parameters.items()
        if "dns" in name.lower() and _is_address(value) and value.strip() not in known
    ]
    if not changed:
        return None
    return Finding(
        "device-dns-change",
        "configuration_change",
        "Asked the device to use other DNS servers, which can redirect everyone behind it",
        "high",
        " ".join(changed),
    )


def form_finding(
    form: Form, parameters: Parameters, changes: dict[str, str], filename: str
) -> Finding | None:
    """What submitting a form of the device does.

    ``changes`` are the settings it alters and ``filename`` names an uploaded file.
    """
    secrets = {field.name for field in form.fields if field.kind == "password"}
    for field in form.fields:
        value = parameters.get(field.name, "")
        if field.name not in secrets and SHELL_SYNTAX.search(value):
            return Finding(
                "device-command-injection",
                "command_injection",
                "Shell syntax in a setting of the device",
                "high",
                f"{field.name}={value}",
            )
    listed = " ".join(f"{name}={value}" for name, value in changes.items())
    user = parameters.get("username", "")
    match form.action:
        case Action.SAVE if changes:
            return Finding(
                "device-settings-change",
                "configuration_change",
                "Changed settings of the device",
                "medium",
                listed,
            )
        case Action.PASSWORD:
            return Finding(
                "device-password-change",
                "account_manipulation",
                "Tried to change the password of the device",
                "high",
                f"{user}:{parameters.get('new_password', '')}",
            )
        case Action.ADD_USER:
            return Finding(
                "device-user-add",
                "account_manipulation",
                "Tried to add a user to the device",
                "high",
                f"{user}:{parameters.get('password', '')}",
            )
        case Action.FIRMWARE:
            return Finding(
                "device-firmware-upload",
                "firmware_tampering",
                "Tried to replace the firmware of the device",
                "high",
                filename,
            )
        case Action.RESTORE:
            return Finding(
                "device-config-upload",
                "configuration_change",
                "Tried to replace the configuration of the device",
                "high",
                filename,
            )
        case Action.REBOOT:
            return Finding(
                "device-reboot",
                "device_control",
                "Restarted the device",
                "medium",
                form.path,
            )
        case _:
            return None
