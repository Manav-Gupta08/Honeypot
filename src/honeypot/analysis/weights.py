"""The behaviours that are recognised and what each adds to a score.

The weights order investigations for a person to look at. They are judgements, not
measurements, and can be changed in the configuration.
"""

from typing import Final

SERVICE_DISCOVERY: Final = "service-discovery"
RECONNAISSANCE: Final = "reconnaissance"
REPEATED_LOGINS: Final = "repeated-logins"
PASSWORD_GUESSING: Final = "password-guessing"  # noqa: S105 - the name of a behaviour
PASSWORD_SPRAYING: Final = "password-spraying"  # noqa: S105 - the name of a behaviour
CREDENTIAL_ACCESS: Final = "credential-access"
CANARY_USE: Final = "canary-use"
PATH_TRAVERSAL: Final = "path-traversal"
EXPLOITATION: Final = "exploitation"
EXECUTION: Final = "execution"
COMMAND_SEQUENCE: Final = "command-sequence"
MALWARE_DELIVERY: Final = "malware-delivery"
PERSISTENCE: Final = "persistence"
PRIVILEGE_ESCALATION: Final = "privilege-escalation"
EVASION: Final = "evasion"
LATERAL_MOVEMENT: Final = "lateral-movement"
DATA_ACCESS: Final = "data-access"
PROXY_ABUSE: Final = "proxy-abuse"
DEVICE_TAMPERING: Final = "device-tampering"
IMPACT: Final = "impact"
REPEATED_ATTACK: Final = "repeated-attack"

SEVERAL_SERVICES: Final = "several-services"
SEVERAL_TACTICS: Final = "several-tactics"

TITLES: Final[dict[str, str]] = {
    SERVICE_DISCOVERY: "Service discovery",
    RECONNAISSANCE: "Reconnaissance",
    REPEATED_LOGINS: "Repeated logins",
    PASSWORD_GUESSING: "Password guessing",
    PASSWORD_SPRAYING: "Password spraying",
    CREDENTIAL_ACCESS: "Attempts to read credentials",
    CANARY_USE: "Use of a canary token",
    PATH_TRAVERSAL: "Path traversal",
    EXPLOITATION: "Exploitation attempts",
    EXECUTION: "Execution of commands or code",
    COMMAND_SEQUENCE: "Suspicious command sequence",
    MALWARE_DELIVERY: "Delivery of files or malware",
    PERSISTENCE: "Attempts to keep access",
    PRIVILEGE_ESCALATION: "Attempts to gain privileges",
    EVASION: "Attempts to hide or to disable defences",
    LATERAL_MOVEMENT: "Movement between systems",
    DATA_ACCESS: "Access to stored data",
    PROXY_ABUSE: "Attempts to relay traffic",
    DEVICE_TAMPERING: "Tampering with a device or process",
    IMPACT: "Destruction, extortion or misuse of resources",
    REPEATED_ATTACK: "Repeated attack pattern",
    SEVERAL_SERVICES: "Several services attacked",
    SEVERAL_TACTICS: "Several stages of an attack",
}

DEFAULT_WEIGHTS: Final[dict[str, int]] = {
    SERVICE_DISCOVERY: 5,
    RECONNAISSANCE: 5,
    REPEATED_LOGINS: 5,
    PASSWORD_GUESSING: 15,
    PASSWORD_SPRAYING: 15,
    CREDENTIAL_ACCESS: 30,
    CANARY_USE: 40,
    PATH_TRAVERSAL: 25,
    EXPLOITATION: 35,
    EXECUTION: 20,
    COMMAND_SEQUENCE: 15,
    MALWARE_DELIVERY: 40,
    PERSISTENCE: 30,
    PRIVILEGE_ESCALATION: 35,
    EVASION: 20,
    LATERAL_MOVEMENT: 25,
    DATA_ACCESS: 15,
    PROXY_ABUSE: 15,
    DEVICE_TAMPERING: 35,
    IMPACT: 40,
    REPEATED_ATTACK: 5,
    SEVERAL_SERVICES: 10,
    SEVERAL_TACTICS: 10,
}
