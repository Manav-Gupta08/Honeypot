"""The MITRE ATT&CK techniques that this release maps activity to.

Names, identifiers and tactics are those of version 20.2 of the Enterprise and ICS matrices.
MITRE ATT&CK is a registered trademark of The MITRE Corporation; its terms of use are at
https://attack.mitre.org/resources/legal-and-branding/terms-of-use/.
"""

from dataclasses import dataclass
from typing import Final, Literal

ATTACK_VERSION: Final = "20.2"


@dataclass(frozen=True)
class Technique:
    id: str
    name: str
    tactics: tuple[str, ...]
    """The tactic that fits what a honeypot sees comes first."""
    matrix: Literal["enterprise", "ics"] = "enterprise"

    @property
    def tactic(self) -> str:
        return self.tactics[0]

    @property
    def url(self) -> str:
        return f"https://attack.mitre.org/techniques/{self.id.replace('.', '/')}/"


TECHNIQUES: Final[dict[str, Technique]] = {
    technique.id: technique
    for technique in (
        Technique("T0814", "Denial of Service", ("Inhibit Response Function",), "ics"),
        Technique("T0816", "Device Restart/Shutdown", ("Inhibit Response Function",), "ics"),
        Technique("T0836", "Modify Parameter", ("Impair Process Control",), "ics"),
        Technique("T0843", "Program Download", ("Lateral Movement",), "ics"),
        Technique("T0845", "Program Upload", ("Collection",), "ics"),
        Technique("T0846", "Remote System Discovery", ("Discovery",), "ics"),
        Technique("T0858", "Change Operating Mode", ("Execution", "Evasion"), "ics"),
        Technique("T0861", "Point & Tag Identification", ("Collection",), "ics"),
        Technique("T0881", "Service Stop", ("Inhibit Response Function",), "ics"),
        Technique("T0888", "Remote System Information Discovery", ("Discovery",), "ics"),
        Technique("T0889", "Modify Program", ("Persistence",), "ics"),
        Technique("T0893", "Data from Local System", ("Collection",), "ics"),
        Technique(
            "T1003.008",
            "OS Credential Dumping: /etc/passwd and /etc/shadow",
            ("Credential Access",),
        ),
        Technique("T1005", "Data from Local System", ("Collection",)),
        Technique("T1012", "Query Registry", ("Discovery",)),
        Technique("T1016", "System Network Configuration Discovery", ("Discovery",)),
        Technique("T1021", "Remote Services", ("Lateral Movement",)),
        Technique("T1021.002", "Remote Services: SMB/Windows Admin Shares", ("Lateral Movement",)),
        Technique("T1021.004", "Remote Services: SSH", ("Lateral Movement",)),
        Technique("T1033", "System Owner/User Discovery", ("Discovery",)),
        Technique("T1046", "Network Service Discovery", ("Discovery",)),
        Technique("T1048", "Exfiltration Over Alternative Protocol", ("Exfiltration",)),
        Technique("T1049", "System Network Connections Discovery", ("Discovery",)),
        Technique(
            "T1053.003",
            "Scheduled Task/Job: Cron",
            ("Persistence", "Execution", "Privilege Escalation"),
        ),
        Technique(
            "T1053.005",
            "Scheduled Task/Job: Scheduled Task",
            ("Execution", "Persistence", "Privilege Escalation"),
        ),
        Technique(
            "T1053.007",
            "Scheduled Task/Job: Container Orchestration Job",
            ("Persistence", "Execution", "Privilege Escalation"),
        ),
        Technique("T1057", "Process Discovery", ("Discovery",)),
        Technique("T1059", "Command and Scripting Interpreter", ("Execution",)),
        Technique("T1059.004", "Command and Scripting Interpreter: Unix Shell", ("Execution",)),
        Technique("T1059.006", "Command and Scripting Interpreter: Python", ("Execution",)),
        Technique("T1059.007", "Command and Scripting Interpreter: JavaScript", ("Execution",)),
        Technique("T1059.011", "Command and Scripting Interpreter: Lua", ("Execution",)),
        Technique("T1070.003", "Indicator Removal: Clear Command History", ("Stealth",)),
        Technique("T1070.004", "Indicator Removal: File Deletion", ("Stealth",)),
        Technique(
            "T1078",
            "Valid Accounts",
            ("Initial Access", "Stealth", "Persistence", "Privilege Escalation"),
        ),
        Technique("T1082", "System Information Discovery", ("Discovery",)),
        Technique("T1083", "File and Directory Discovery", ("Discovery",)),
        Technique("T1087", "Account Discovery", ("Discovery",)),
        Technique("T1087.001", "Account Discovery: Local Account", ("Discovery",)),
        Technique("T1087.004", "Account Discovery: Cloud Account", ("Discovery",)),
        Technique("T1090", "Proxy", ("Command and Control",)),
        Technique("T1098", "Account Manipulation", ("Persistence", "Privilege Escalation")),
        Technique(
            "T1098.004",
            "Account Manipulation: SSH Authorized Keys",
            ("Persistence", "Privilege Escalation"),
        ),
        Technique(
            "T1098.006",
            "Account Manipulation: Additional Container Cluster Roles",
            ("Privilege Escalation", "Persistence"),
        ),
        Technique("T1105", "Ingress Tool Transfer", ("Command and Control",)),
        Technique("T1110", "Brute Force", ("Credential Access",)),
        Technique("T1110.001", "Brute Force: Password Guessing", ("Credential Access",)),
        Technique("T1110.003", "Brute Force: Password Spraying", ("Credential Access",)),
        Technique("T1114.002", "Email Collection: Remote Email Collection", ("Collection",)),
        Technique("T1135", "Network Share Discovery", ("Discovery",)),
        Technique("T1136", "Create Account", ("Persistence",)),
        Technique("T1136.001", "Create Account: Local Account", ("Persistence",)),
        Technique("T1140", "Deobfuscate/Decode Files or Information", ("Stealth",)),
        Technique("T1190", "Exploit Public-Facing Application", ("Initial Access",)),
        Technique("T1213.006", "Data from Information Repositories: Databases", ("Collection",)),
        Technique(
            "T1222.002",
            "File and Directory Permissions Modification: Linux and Mac Permissions",
            ("Defense Impairment",),
        ),
        Technique("T1485", "Data Destruction", ("Impact",)),
        Technique("T1485.001", "Data Destruction: Lifecycle-Triggered Deletion", ("Impact",)),
        Technique("T1486", "Data Encrypted for Impact", ("Impact",)),
        Technique("T1489", "Service Stop", ("Impact",)),
        Technique("T1490", "Inhibit System Recovery", ("Impact",)),
        Technique("T1496.001", "Resource Hijacking: Compute Hijacking", ("Impact",)),
        Technique(
            "T1505.001", "Server Software Component: SQL Stored Procedures", ("Persistence",)
        ),
        Technique("T1505.003", "Server Software Component: Web Shell", ("Persistence",)),
        Technique("T1528", "Steal Application Access Token", ("Credential Access",)),
        Technique("T1529", "System Shutdown/Reboot", ("Impact",)),
        Technique("T1530", "Data from Cloud Storage", ("Collection",)),
        Technique(
            "T1543.002",
            "Create or Modify System Process: Systemd Service",
            ("Persistence", "Privilege Escalation"),
        ),
        Technique(
            "T1543.005",
            "Create or Modify System Process: Container Service",
            ("Persistence", "Privilege Escalation"),
        ),
        Technique("T1546", "Event Triggered Execution", ("Persistence", "Privilege Escalation")),
        Technique(
            "T1546.004",
            "Event Triggered Execution: Unix Shell Configuration Modification",
            ("Persistence", "Privilege Escalation"),
        ),
        Technique("T1552", "Unsecured Credentials", ("Credential Access",)),
        Technique(
            "T1552.001", "Unsecured Credentials: Credentials In Files", ("Credential Access",)
        ),
        Technique("T1552.004", "Unsecured Credentials: Private Keys", ("Credential Access",)),
        Technique(
            "T1552.005",
            "Unsecured Credentials: Cloud Instance Metadata API",
            ("Credential Access",),
        ),
        Technique("T1552.007", "Unsecured Credentials: Container API", ("Credential Access",)),
        Technique("T1557", "Adversary-in-the-Middle", ("Credential Access", "Collection")),
        Technique("T1561", "Disk Wipe", ("Impact",)),
        Technique("T1566.001", "Phishing: Spearphishing Attachment", ("Initial Access",)),
        Technique("T1566.002", "Phishing: Spearphishing Link", ("Initial Access",)),
        Technique("T1569.002", "System Services: Service Execution", ("Execution",)),
        Technique(
            "T1574.006", "Hijack Execution Flow: Dynamic Linker Hijacking", ("Stealth", "Execution")
        ),
        Technique("T1580", "Cloud Infrastructure Discovery", ("Discovery",)),
        Technique(
            "T1589.002", "Gather Victim Identity Information: Email Addresses", ("Reconnaissance",)
        ),
        Technique("T1590", "Gather Victim Network Information", ("Reconnaissance",)),
        Technique("T1590.002", "Gather Victim Network Information: DNS", ("Reconnaissance",)),
        Technique("T1592", "Gather Victim Host Information", ("Reconnaissance",)),
        Technique("T1592.002", "Gather Victim Host Information: Software", ("Reconnaissance",)),
        Technique("T1595", "Active Scanning", ("Reconnaissance",)),
        Technique("T1595.002", "Active Scanning: Vulnerability Scanning", ("Reconnaissance",)),
        Technique("T1595.003", "Active Scanning: Wordlist Scanning", ("Reconnaissance",)),
        Technique("T1601.001", "Modify System Image: Patch System Image", ("Defense Impairment",)),
        Technique(
            "T1602.002",
            "Data from Configuration Repository: Network Device Configuration Dump",
            ("Collection",),
        ),
        Technique("T1609", "Container Administration Command", ("Execution",)),
        Technique("T1610", "Deploy Container", ("Execution",)),
        Technique("T1611", "Escape to Host", ("Privilege Escalation",)),
        Technique("T1612", "Build Image on Host", ("Stealth",)),
        Technique("T1613", "Container and Resource Discovery", ("Discovery",)),
        Technique("T1619", "Cloud Storage Object Discovery", ("Discovery",)),
        Technique("T1657", "Financial Theft", ("Impact",)),
        Technique("T1685", "Disable or Modify Tools", ("Defense Impairment",)),
        Technique(
            "T1685.006",
            "Disable or Modify Tools: Clear Linux or Mac System Logs",
            ("Defense Impairment",),
        ),
        Technique("T1686", "Disable or Modify System Firewall", ("Defense Impairment",)),
        Technique(
            "T1686.002",
            "Disable or Modify System Firewall: Network Device Firewall",
            ("Defense Impairment",),
        ),
        Technique("T1690", "Prevent Command History Logging", ("Defense Impairment",)),
        Technique(
            "T1692.001",
            "Unauthorized Message: Command Message",
            ("Impair Process Control", "Evasion"),
            "ics",
        ),
        Technique(
            "T1693.001",
            "Modify Firmware: System Firmware",
            ("Impair Process Control", "Persistence", "Inhibit Response Function"),
            "ics",
        ),
    )
}
