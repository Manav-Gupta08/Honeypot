"""What each finding of the honeypots means: the behaviour it shows and the MITRE ATT&CK
techniques it maps to.

Findings carry a category and a rule id. The tables below are looked up by rule first and
by category second, so a rule only needs an entry of its own where it says more than its
category does. A technique is *observed* when what the client sent is itself an instance
of the technique, and *suspected* when the technique is the likely purpose of it. Neither
means that an attack succeeded: nothing here can be broken into.
"""

import re
from dataclasses import dataclass

from honeypot.analysis import weights as w


@dataclass(frozen=True)
class TechniqueUse:
    technique: str
    observed: bool


@dataclass(frozen=True)
class Meaning:
    behaviour: str
    techniques: tuple[TechniqueUse, ...] = ()


def _means(behaviour: str, *techniques: str) -> Meaning:
    """A trailing ``?`` marks a technique as suspected."""
    return Meaning(
        behaviour,
        tuple(TechniqueUse(name.rstrip("?"), not name.endswith("?")) for name in techniques),
    )


ATTACK_CATEGORIES: dict[str, Meaning] = {
    # Web applications
    "sql_injection": _means(w.EXPLOITATION, "T1190"),
    "cross_site_scripting": _means(w.EXPLOITATION, "T1595.002?"),
    "directory_traversal": _means(w.PATH_TRAVERSAL, "T1190"),
    "local_file_inclusion": _means(w.PATH_TRAVERSAL, "T1190"),
    "remote_file_inclusion": _means(w.EXPLOITATION, "T1190"),
    "server_side_request_forgery": _means(w.EXPLOITATION, "T1190"),
    "command_injection": _means(w.EXPLOITATION, "T1190", "T1059.004?"),
    "template_injection": _means(w.EXPLOITATION, "T1190"),
    "expression_injection": _means(w.EXPLOITATION, "T1190"),
    "xml_external_entity": _means(w.EXPLOITATION, "T1190"),
    "deserialization": _means(w.EXPLOITATION, "T1190"),
    "jndi_injection": _means(w.EXPLOITATION, "T1190"),
    "authentication_bypass": _means(w.EXPLOITATION, "T1190"),
    "file_upload_abuse": _means(w.MALWARE_DELIVERY, "T1190", "T1505.003?"),
    # Services
    "buffer_overflow": _means(w.EXPLOITATION, "T1190"),
    "protocol_abuse": _means(w.EXPLOITATION, "T1190"),
    "remote_code_execution": _means(w.EXPLOITATION, "T1190"),
    "remote_execution": _means(w.EXECUTION, "T1021.002?"),
    "file_copy": _means(w.EXPLOITATION, "T1190"),
    "ftp_bounce": _means(w.PROXY_ABUSE, "T1090"),
    "proxy_abuse": _means(w.PROXY_ABUSE, "T1090"),
    # Databases
    "code_execution": _means(w.EXPLOITATION, "T1190", "T1059?"),
    "file_read": _means(w.DATA_ACCESS, "T1005"),
    "file_write": _means(w.EXPLOITATION, "T1190"),
    "configuration_tampering": _means(w.EXPLOITATION),
    "data_exfiltration": _means(w.DATA_ACCESS, "T1048?"),
    "ransom_note": _means(w.IMPACT, "T1657", "T1485?"),
    # Containers and clouds
    "container_deployment": _means(w.EXECUTION, "T1610"),
    "container_escape": _means(w.PRIVILEGE_ESCALATION, "T1611"),
    "credential_access": _means(w.CREDENTIAL_ACCESS, "T1552"),
    "cryptomining": _means(w.IMPACT, "T1496.001"),
    "persistence": _means(w.PERSISTENCE, "T1098"),
    "privilege_escalation": _means(w.PRIVILEGE_ESCALATION, "T1098"),
    "service_disruption": _means(w.IMPACT, "T1489"),
    "data_destruction": _means(w.IMPACT, "T1485"),
    "ransomware": _means(w.IMPACT, "T1486"),
    # Devices and industrial controllers
    "account_manipulation": _means(w.PERSISTENCE, "T1098"),
    "configuration_change": _means(w.DEVICE_TAMPERING),
    "firmware_tampering": _means(w.DEVICE_TAMPERING, "T1693.001?"),
    "device_control": _means(w.DEVICE_TAMPERING),
    "process_control": _means(w.DEVICE_TAMPERING, "T1692.001"),
    "controller_programming": _means(w.DEVICE_TAMPERING, "T0889"),
    "denial_of_service": _means(w.IMPACT, "T0814"),
    "network_intrusion": _means(w.DEVICE_TAMPERING),
}
"""Categories of ``exploit.attempt`` events."""

ENUMERATION_CATEGORIES: dict[str, Meaning] = {
    "sensitive_file": _means(w.CREDENTIAL_ACCESS, "T1595.003", "T1552.001?"),
    "source_control": _means(w.RECONNAISSANCE, "T1595.003"),
    "backup_file": _means(w.RECONNAISSANCE, "T1595.003"),
    "diagnostic_endpoint": _means(w.RECONNAISSANCE, "T1595.003"),
    "admin_interface": _means(w.RECONNAISSANCE, "T1595.003"),
    "vulnerable_endpoint": _means(w.RECONNAISSANCE, "T1595.002"),
    "proxy": _means(w.PROXY_ABUSE, "T1090"),
    "proxy_probe": _means(w.PROXY_ABUSE, "T1090?"),
    "relay_probe": _means(w.PROXY_ABUSE, "T1595?"),
    "zone_transfer": _means(w.RECONNAISSANCE, "T1590.002"),
    "open_resolver": _means(w.PROXY_ABUSE, "T1595?"),
    "fingerprinting": _means(w.RECONNAISSANCE, "T1592.002"),
    "server_information": _means(w.RECONNAISSANCE, "T1592.002"),
    "service_discovery": _means(w.RECONNAISSANCE, "T1595"),
    "resource_discovery": _means(w.RECONNAISSANCE, "T1595"),
    "network_information": _means(w.RECONNAISSANCE, "T1590"),
    "topic_enumeration": _means(w.RECONNAISSANCE, "T0861?"),
    "user_enumeration": _means(w.RECONNAISSANCE, "T1087"),
    "share_enumeration": _means(w.RECONNAISSANCE, "T1135"),
    "registry_access": _means(w.RECONNAISSANCE, "T1012?"),
    "database_enumeration": _means(w.RECONNAISSANCE, "T1213.006?"),
    "container_enumeration": _means(w.RECONNAISSANCE, "T1613"),
    "cloud_enumeration": _means(w.RECONNAISSANCE, "T1619"),
    "cloud_metadata": _means(w.RECONNAISSANCE, "T1082"),
    "device_enumeration": _means(w.RECONNAISSANCE, "T0846"),
    "device_information": _means(w.RECONNAISSANCE, "T0888"),
    "network_enumeration": _means(w.RECONNAISSANCE, "T0846"),
    "controller_program": _means(w.RECONNAISSANCE, "T0888"),
}
"""Categories of ``service.enumerated`` events."""

RULES: dict[str, Meaning] = {
    "ssrf-cloud-metadata": _means(w.CREDENTIAL_ACCESS, "T1190", "T1552.005"),
    "cmdi-download-execute": _means(w.EXPLOITATION, "T1190", "T1059.004", "T1105"),
    # Files on servers and shares
    "smb-rpc-svcctl": _means(w.EXECUTION, "T1021.002", "T1569.002?"),
    "smb-rpc-atsvc": _means(w.EXECUTION, "T1021.002", "T1053.005?"),
    "smb-rpc-taskschd": _means(w.EXECUTION, "T1021.002", "T1053.005?"),
    "smb-rpc-samr": _means(w.RECONNAISSANCE, "T1087?"),
    "smb-rpc-lsarpc": _means(w.RECONNAISSANCE, "T1087?"),
    # Mail
    "smtp-vrfy": _means(w.RECONNAISSANCE, "T1589.002"),
    "smtp-expn": _means(w.RECONNAISSANCE, "T1589.002"),
    "smtp-recipient-harvest": _means(w.RECONNAISSANCE, "T1589.002"),
    "smtp-starttls-injection": _means(w.EXPLOITATION, "T1557?"),
    "pop3-stls-injection": _means(w.EXPLOITATION, "T1557?"),
    "imap-starttls-injection": _means(w.EXPLOITATION, "T1557?"),
    # Databases
    "mysql-command-execution": _means(w.EXPLOITATION, "T1190", "T1059.004"),
    "postgresql-command-execution": _means(w.EXPLOITATION, "T1190", "T1059.004"),
    "mongodb-server-side-javascript": _means(w.EXPLOITATION, "T1059.007"),
    "redis-lua-sandbox-escape": _means(w.EXPLOITATION, "T1190", "T1059.011"),
    "redis-rogue-replication": _means(w.EXPLOITATION, "T1190", "T1105?"),
    "redis-config-protection": _means(w.EVASION, "T1685"),
    "mongodb-user-created": _means(w.PERSISTENCE, "T1136"),
    # Containers and clouds
    "metadata-credentials": _means(w.CREDENTIAL_ACCESS, "T1552.005"),
    "metadata-user-data": _means(w.CREDENTIAL_ACCESS, "T1552.005"),
    "docker-exec": _means(w.EXECUTION, "T1609"),
    "docker-image-pull": _means(w.EXECUTION, "T1610?"),
    "docker-image-build": _means(w.EXECUTION, "T1612"),
    "docker-image-load": _means(w.EXECUTION, "T1610?"),
    "docker-swarm-change": _means(w.PERSISTENCE, "T1543.005?"),
    "container-download-command": _means(w.MALWARE_DELIVERY, "T1105"),
    "kubernetes-exec": _means(w.EXECUTION, "T1609"),
    "kubernetes-node-proxy": _means(w.PRIVILEGE_ESCALATION, "T1609?"),
    "kubernetes-persistent-workload": _means(w.PERSISTENCE, "T1053.007?"),
    "kubernetes-webhook-change": _means(w.PERSISTENCE, "T1546?"),
    "kubernetes-secret-read": _means(w.CREDENTIAL_ACCESS, "T1552.007"),
    "kubernetes-token-request": _means(w.CREDENTIAL_ACCESS, "T1528"),
    "kubernetes-role-change": _means(w.PRIVILEGE_ESCALATION, "T1098.006"),
    "kubernetes-object-delete": _means(w.IMPACT, "T1485"),
    "s3-lifecycle-expiry": _means(w.IMPACT, "T1485.001"),
    "s3-versioning-suspended": _means(w.IMPACT, "T1490"),
    "s3-access-change": _means(w.DATA_ACCESS, "T1530?"),
    "s3-list-buckets": _means(w.RECONNAISSANCE, "T1580"),
    "s3-identity": _means(w.RECONNAISSANCE, "T1087.004"),
    # Routers, cameras and other devices
    "device-dns-change": _means(w.DEVICE_TAMPERING, "T1557?"),
    "device-user-add": _means(w.PERSISTENCE, "T1136.001"),
    "device-firmware-upload": _means(w.DEVICE_TAMPERING, "T1601.001?"),
    "device-reboot": _means(w.DEVICE_TAMPERING, "T1529"),
    "device-config-download": _means(w.CREDENTIAL_ACCESS, "T1602.002"),
    "device-user-list": _means(w.RECONNAISSANCE, "T1087"),
    "coap-download-command": _means(w.EXPLOITATION, "T1190", "T1105?"),
    "mqtt-download-command": _means(w.EXPLOITATION, "T1190", "T1105?"),
    "mqtt-device-command": _means(w.DEVICE_TAMPERING, "T1692.001?"),
    "coap-device-control": _means(w.DEVICE_TAMPERING, "T1692.001?"),
    "upnp-port-mapping": _means(w.DEVICE_TAMPERING, "T1686.002?"),
    "upnp-description": _means(w.RECONNAISSANCE, "T1592"),
    # Industrial controllers
    "modbus-listen-only": _means(w.IMPACT, "T0814"),
    "modbus-restart": _means(w.DEVICE_TAMPERING, "T0816"),
    "modbus-umas": _means(w.DEVICE_TAMPERING, "T0843?"),
    "s7-stop": _means(w.IMPACT, "T0858", "T0881"),
    "s7-start": _means(w.DEVICE_TAMPERING, "T0858"),
    "s7-block-download": _means(w.DEVICE_TAMPERING, "T0843"),
    "s7-block-upload": _means(w.DATA_ACCESS, "T0845"),
    "s7-clock-set": _means(w.DEVICE_TAMPERING, "T0836?"),
    "bacnet-time-set": _means(w.DEVICE_TAMPERING, "T0836?"),
    "bacnet-reinitialize": _means(w.DEVICE_TAMPERING, "T0816"),
    "bacnet-file-write": _means(w.DEVICE_TAMPERING, "T0843?"),
    "bacnet-file-read": _means(w.DATA_ACCESS, "T0893"),
}
"""Rules that say more than their category."""

DATABASE_RULES: dict[str, Meaning] = {
    "server-information": _means(w.RECONNAISSANCE, "T1082"),
    "cluster-information": _means(w.RECONNAISSANCE, "T1082"),
    "user-enumeration": _means(w.RECONNAISSANCE, "T1087"),
    "user-defined-function": _means(w.EXPLOITATION, "T1190", "T1505.001?"),
    "procedural-code": _means(w.EXPLOITATION, "T1190", "T1505.001?"),
}
"""Rules that several database honeypots have, by the rule id without the database."""

UNKNOWN_ATTACK = Meaning(w.EXPLOITATION)
UNKNOWN_ENUMERATION = Meaning(w.RECONNAISSANCE)
"""For categories of plugins that this table does not know."""


def attack(rule_id: str, category: str) -> Meaning:
    """The meaning of an ``exploit.attempt`` event."""
    return _look_up(rule_id) or ATTACK_CATEGORIES.get(category, UNKNOWN_ATTACK)


def enumeration(rule_id: str, category: str) -> Meaning:
    """The meaning of a ``service.enumerated`` event."""
    return _look_up(rule_id) or ENUMERATION_CATEGORIES.get(category, UNKNOWN_ENUMERATION)


def _look_up(rule_id: str) -> Meaning | None:
    return RULES.get(rule_id) or DATABASE_RULES.get(rule_id.partition("-")[2])


# Files

_PLACES: tuple[tuple[re.Pattern[str], TechniqueUse], ...] = (
    (re.compile(r"authorized_keys|\.ssh(?![\w.])"), TechniqueUse("T1098.004", True)),
    (
        re.compile(r"/etc/cron|/var/spool/cron|/etc/crontab|/etc/anacrontab"),
        TechniqueUse("T1053.003", True),
    ),
    (re.compile(r"/systemd/(?:system|user)(?![\w])"), TechniqueUse("T1543.002", True)),
    (re.compile(r"ld\.so\.preload"), TechniqueUse("T1574.006", True)),
    (
        re.compile(r"/\.(?:bashrc|profile|bash_profile)(?!\w)|/etc/profile"),
        TechniqueUse("T1546.004", True),
    ),
    (
        re.compile(r"(?i)/var/www|/htdocs|\.(?:php\d?|phtml|jspx?|aspx?)(?![\w.])"),
        TechniqueUse("T1505.003", False),
    ),
)


def persistence_places(text: str) -> tuple[TechniqueUse, ...]:
    """The ways of keeping access that writing to a place named in ``text`` serves."""
    return tuple(use for pattern, use in _PLACES if pattern.search(text))
