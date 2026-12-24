"""Maps shell command lines to MITRE ATT&CK techniques.

A command line is cut at the shell's separators and the first word of each part is looked
up, so ``cd /tmp; wget ...`` counts as a download and a file called ``wget.txt`` does not.
Files and settings that give an intention away are searched for in the whole line. This
reads text only; the line was handled by the simulated shell when it was typed. All
patterns run in linear time.
"""

import posixpath
import re
from collections.abc import Iterator
from dataclasses import dataclass

from honeypot.analysis import weights as w
from honeypot.analysis.classification import TechniqueUse

MAX_PARTS = 200
MAX_WORDS = 64

STAGES: dict[str, str] = {
    "recon": w.RECONNAISSANCE,
    "download": w.MALWARE_DELIVERY,
    "execution": w.EXECUTION,
    "persistence": w.PERSISTENCE,
    "credential-change": w.PERSISTENCE,
    "evasion": w.EVASION,
    "container-escape": w.PRIVILEGE_ESCALATION,
    "destruction": w.IMPACT,
}
"""The kinds of ``command:`` tags the simulated shell sets, and the behaviour each shows."""

_SEPARATORS = re.compile(r"[;&|\n()`{}]+")
_ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,99}=")
_WRAPPERS = frozenset(
    {"sudo", "busybox", "nohup", "exec", "command", "env", "time", "then", "do", "else", "if"}
)

_PROGRAMS: dict[str, TechniqueUse] = {
    name: TechniqueUse(technique, True)
    for technique, names in {
        "T1082": "uname lscpu nproc free df uptime arch lsb_release hostnamectl lsblk dmesg "
        "hostname mount dmidecode lspci",
        "T1033": "whoami id w who last groups users",
        "T1057": "ps top pgrep",
        "T1016": "ifconfig ip route arp",
        "T1049": "netstat ss lsof",
        "T1083": "ls find locate",
        "T1046": "nmap masscan zmap",
        "T1105": "wget curl tftp ftpget lwp-download",
        "T1136.001": "useradd adduser",
        "T1098": "passwd chpasswd usermod",
        "T1222.002": "chmod chown chattr",
        "T1059.004": "sh bash dash ash",
        "T1059.006": "python python2 python3",
        "T1489": "kill pkill killall",
        "T1529": "reboot shutdown halt poweroff",
        "T1021.004": "ssh sshpass",
    }.items()
    for name in names.split()
}
_REMOTE_LOGINS = frozenset({"ssh", "sshpass", "telnet"})


@dataclass(frozen=True)
class _Pattern:
    pattern: re.Pattern[str]
    use: TechniqueUse
    behaviour: str | None = None


_PATTERNS: tuple[_Pattern, ...] = (
    _Pattern(re.compile(r"/etc/shadow"), TechniqueUse("T1003.008", True), w.CREDENTIAL_ACCESS),
    _Pattern(re.compile(r"/etc/passwd"), TechniqueUse("T1087.001", True)),
    _Pattern(
        re.compile(r"\.ssh/id_[a-z0-9]{1,16}(?!\w|\.pub)"),
        TechniqueUse("T1552.004", True),
        w.CREDENTIAL_ACCESS,
    ),
    _Pattern(
        re.compile(r"\.aws/credentials|\.docker/config\.json|\.git-credentials|\.kube/config"),
        TechniqueUse("T1552.001", True),
        w.CREDENTIAL_ACCESS,
    ),
    _Pattern(
        re.compile(r"/proc/(?:cpuinfo|meminfo|version)|/etc/(?:os-release|issue)"),
        TechniqueUse("T1082", True),
    ),
    _Pattern(re.compile(r"authorized_keys"), TechniqueUse("T1098.004", True), w.PERSISTENCE),
    _Pattern(
        re.compile(r"/etc/cron|/var/spool/cron|crontab (?!-l)"),
        TechniqueUse("T1053.003", True),
        w.PERSISTENCE,
    ),
    _Pattern(
        re.compile(r"/etc/systemd/system/|systemctl enable"),
        TechniqueUse("T1543.002", True),
        w.PERSISTENCE,
    ),
    _Pattern(
        re.compile(r"/\.(?:bashrc|bash_profile|profile)(?!\w)|/etc/profile"),
        TechniqueUse("T1546.004", False),
    ),
    _Pattern(
        re.compile(r"ld\.so\.preload|LD_PRELOAD="),
        TechniqueUse("T1574.006", True),
        w.PERSISTENCE,
    ),
    _Pattern(re.compile(r"history -c|\.bash_history"), TechniqueUse("T1070.003", True), w.EVASION),
    _Pattern(re.compile(r"HISTFILE|HISTSIZE"), TechniqueUse("T1690", True), w.EVASION),
    _Pattern(
        re.compile(r"iptables (?:-F|--flush)|ufw disable"),
        TechniqueUse("T1686", True),
        w.EVASION,
    ),
    _Pattern(re.compile(r"setenforce 0"), TechniqueUse("T1685", True), w.EVASION),
    _Pattern(re.compile(r"base64 (?:-d|--decode)"), TechniqueUse("T1140", True)),
    _Pattern(
        re.compile(r"stratum\+(?:tcp|ssl)|xmrig|minerd|cpuminer"),
        TechniqueUse("T1496.001", True),
        w.IMPACT,
    ),
)


@dataclass(frozen=True)
class CommandMeaning:
    techniques: tuple[TechniqueUse, ...]
    behaviours: tuple[str, ...]


def interpret(line: str) -> CommandMeaning:
    """What one command line shows, beyond the tags that the simulated shell gave it."""
    techniques: dict[TechniqueUse, None] = {}
    behaviours: dict[str, None] = {}
    for name, arguments in _programs(line):
        use = _PROGRAMS.get(name)
        if use is not None:
            techniques[use] = None
        if name in _REMOTE_LOGINS and any(not word.startswith("-") for word in arguments):
            behaviours[w.LATERAL_MOVEMENT] = None
        if name == "rm" and any(word.startswith("/var/log") for word in arguments):
            techniques[TechniqueUse("T1685.006", True)] = None
        elif name == "rm":
            techniques[TechniqueUse("T1070.004", False)] = None
        if name == "dd" and any(word.startswith("of=/dev/") for word in arguments):
            techniques[TechniqueUse("T1561", True)] = None
    for entry in _PATTERNS:
        if entry.pattern.search(line):
            techniques[entry.use] = None
            if entry.behaviour is not None:
                behaviours[entry.behaviour] = None
    return CommandMeaning(tuple(techniques), tuple(behaviours))


def _programs(line: str) -> Iterator[tuple[str, list[str]]]:
    """The name and arguments of each command in a line."""
    for part in _SEPARATORS.split(line, maxsplit=MAX_PARTS)[:MAX_PARTS]:
        words = part.split(None, MAX_WORDS)[:MAX_WORDS]
        for index, word in enumerate(words):
            name = posixpath.basename(word)
            if name in _WRAPPERS or word.startswith("-") or _ASSIGNMENT.match(word):
                continue
            yield name, words[index + 1 :]
            break
