"""Command registry, option parsing and classification shared by all commands."""

import posixpath
import time
from collections.abc import Callable
from dataclasses import dataclass

from honeypot.deception.shell.shell import CommandFunction, Invocation
from honeypot.deception.system.filesystem import FilesystemError


@dataclass(frozen=True)
class CommandSpec:
    function: CommandFunction
    builtin: bool = False
    """Builtins run without a file on the PATH, as shell builtins do."""


COMMANDS: dict[str, CommandSpec] = {}


def command(*names: str, builtin: bool = False) -> Callable[[CommandFunction], CommandFunction]:
    def register(function: CommandFunction) -> CommandFunction:
        for name in names:
            if name in COMMANDS:
                raise ValueError(f"command {name!r} is registered twice")
            COMMANDS[name] = CommandSpec(function, builtin)
        return function

    return register


def _not_installed(name: str, package: str) -> str:
    return f"\nCommand '{name}' not found, but can be installed with:\n\napt install {package}\n\n"


MISSING_COMMANDS: dict[str, str] = {
    "ifconfig": _not_installed("ifconfig", "net-tools"),
    "netstat": _not_installed("netstat", "net-tools"),
    "route": _not_installed("route", "net-tools"),
    "arp": _not_installed("arp", "net-tools"),
    "tftp": _not_installed("tftp", "tftp-hpa"),
    "ftp": _not_installed("ftp", "ftp"),
    "gcc": _not_installed("gcc", "gcc"),
    "cc": _not_installed("cc", "gcc"),
    "make": _not_installed("make", "make"),
    "python": (
        "\nCommand 'python' not found, did you mean:\n\n"
        "  command 'python3' from deb python3\n"
        "  command 'python' from deb python-is-python3\n\n"
    ),
    "python2": _not_installed("python2", "python2"),
    "pip": _not_installed("pip", "python3-pip"),
    "pip3": _not_installed("pip3", "python3-pip"),
    "unzip": _not_installed("unzip", "unzip"),
    "zip": _not_installed("zip", "zip"),
    "nmap": _not_installed("nmap", "nmap"),
    "masscan": _not_installed("masscan", "masscan"),
    "docker": _not_installed("docker", "docker.io"),
    "lynx": _not_installed("lynx", "lynx"),
    "php": _not_installed("php", "php7.4-cli"),
}


def split_options(
    args: list[str], with_value: str = "", *, long_with_value: tuple[str, ...] = ()
) -> tuple[dict[str, str], list[str]]:
    """Separate short and long options from operands.

    ``with_value`` lists the short options that take a value; ``long_with_value``
    lists long options (without dashes) that take the following argument.
    """
    options: dict[str, str] = {}
    operands: list[str] = []
    index = 0
    while index < len(args):
        arg = args[index]
        index += 1
        if arg == "--":
            operands.extend(args[index:])
            break
        if arg.startswith("--") and len(arg) > 2:
            name, has_value, value = arg[2:].partition("=")
            if not has_value and name in long_with_value and index < len(args):
                value = args[index]
                index += 1
            options["--" + name] = value
            continue
        if arg.startswith("-") and len(arg) > 1:
            position = 1
            while position < len(arg):
                letter = arg[position]
                if letter in with_value:
                    value = arg[position + 1 :]
                    if not value and index < len(args):
                        value = args[index]
                        index += 1
                    options[letter] = value
                    break
                options[letter] = ""
                position += 1
            continue
        operands.append(arg)
    return options, operands


DEVICE_READ_SIZE = 64 * 1024
MAX_DEVICE_READ = 16 * 1024 * 1024
_ENDLESS_DEVICES = frozenset({"/dev/zero", "/dev/full", "/dev/random", "/dev/urandom"})


def read_input(invocation: Invocation, path: str, *, size: int | None = None) -> bytes:
    """Read a file operand, where ``-`` means standard input.

    Endless devices such as ``/dev/zero`` give ``size`` bytes, or
    :data:`DEVICE_READ_SIZE` when no size is known, never more than
    :data:`MAX_DEVICE_READ`.
    """
    if path == "-":
        return invocation.stdin
    absolute = invocation.fs.absolute(path, invocation.cwd)
    dynamic = dynamic_file(invocation, absolute)
    if dynamic is not None:
        return dynamic
    if absolute in _ENDLESS_DEVICES and invocation.fs.exists(absolute):
        amount = min(DEVICE_READ_SIZE if size is None else max(size, 0), MAX_DEVICE_READ)
        if absolute in ("/dev/zero", "/dev/full"):
            return bytes(amount)
        return invocation.shell.random.randbytes(amount)
    return invocation.fs.read(path, invocation.cwd)


def dynamic_file(invocation: Invocation, absolute: str) -> bytes | None:
    shell = invocation.shell
    if absolute == "/proc/uptime":
        uptime = shell.now() - shell.profile.boot_time
        cores = shell.profile.definition.cpu.cores
        return f"{uptime:.2f} {uptime * cores * 0.97:.2f}\n".encode()
    if absolute == "/proc/loadavg":
        load = shell.random.uniform(0.0, 0.2)
        processes = len(shell.profile.processes) + 2
        return f"{load:.2f} {load * 0.8:.2f} {load * 0.6:.2f} 1/{processes} {shell.pid}\n".encode()
    return None


def read_operands(invocation: Invocation, operands: list[str]) -> tuple[list[bytes], int]:
    """Read every operand (or standard input), reporting errors like coreutils."""
    if not operands:
        return [invocation.stdin], 0
    contents: list[bytes] = []
    status = 0
    for operand in operands:
        try:
            contents.append(read_input(invocation, operand))
        except FilesystemError as error:
            invocation.err(f"{invocation.name}: {operand}: {error.message}\n")
            status = 1
    return contents, status


def parse_int(text: str) -> int | None:
    try:
        return int(text, 10)
    except ValueError:
        return None


def format_time(timestamp: float, *, now: float) -> str:
    """Format a time as ``ls -l`` does."""
    local = time.gmtime(timestamp)
    if abs(now - timestamp) < 182 * 86_400:
        return time.strftime("%b %e %H:%M", local)
    return time.strftime("%b %e  %Y", local)


def user_name(invocation: Invocation, uid: int) -> str:
    shell = invocation.shell
    if uid == shell.account.uid:
        return shell.account.name
    account = shell.profile.account_by_uid(uid)
    return account.name if account is not None else str(uid)


def group_name(invocation: Invocation, gid: int) -> str:
    shell = invocation.shell
    if gid == shell.account.gid and shell.profile.account(shell.account.name) is None:
        return shell.account.name
    return shell.profile.group_name(gid)


# Classification

_RECON = frozenset(
    {
        "uname",
        "whoami",
        "id",
        "w",
        "who",
        "uptime",
        "ps",
        "top",
        "free",
        "df",
        "nproc",
        "lscpu",
        "ip",
        "ss",
        "hostname",
        "hostnamectl",
        "lsb_release",
        "env",
        "printenv",
        "last",
        "getent",
        "lsblk",
        "mount",
        "dmesg",
        "groups",
        "ifconfig",
        "netstat",
        "route",
        "arch",
    }
)
_DOWNLOAD = frozenset({"wget", "curl", "tftp", "ftpget", "scp", "rsync", "sftp", "ftp"})
_PERSISTENCE = frozenset(
    {"crontab", "useradd", "adduser", "usermod", "chattr", "update-rc.d", "ssh-keygen"}
)
_CREDENTIALS = frozenset({"passwd", "chpasswd"})
_EXECUTION = frozenset(
    {
        "sh",
        "bash",
        "dash",
        "ash",
        "source",
        ".",
        "nohup",
        "python3",
        "python3.8",
        "perl",
        "eval",
        "exec",
    }
)
_WRAPPERS = frozenset(
    {"busybox", "sudo", "nohup", "timeout", "command", "exec", "chroot", "nsenter", "unshare"}
)
_ESCAPES = frozenset({"chroot", "nsenter"})
_DESTRUCTIVE_TARGETS = frozenset(
    {"/", "/*", "/bin", "/boot", "/etc", "/home", "/lib", "/root", "/usr", "/var", "/sbin"}
)
_RECON_FILES = ("/proc/", "/etc/", "/sys/", "/var/log/")


def _makes_executable(invocation: Invocation, args: list[str]) -> bool:
    """Whether ``chmod`` makes a file (not a directory) executable by its owner."""
    _, operands = split_options(args)
    if len(operands) < 2:
        return False
    mode, *paths = operands
    if not ("+x" in mode or (mode.isdigit() and mode[-3:-2] in ("1", "3", "5", "7"))):
        return False
    return any(not invocation.fs.is_dir(path, invocation.cwd) for path in paths)


def classify(invocation: Invocation) -> None:
    """Add tags describing what the command tries to do."""
    args = invocation.args
    name = posixpath.basename(args[0])
    rest = args[1:]
    tags: set[str] = set()
    if name in _WRAPPERS and rest:
        # The wrapped command is classified when it runs.
        if name == "nohup":
            tags.add("command:execution")
        if name in _ESCAPES and invocation.shell.host is not None:
            tags.add("command:container-escape")
        invocation.tag(*tags)
        return
    if name in _RECON:
        tags.add("command:recon")
    if name in _DOWNLOAD or (name == "git" and "clone" in rest):
        tags.add("command:download")
    if name in _PERSISTENCE:
        tags.add("command:persistence")
    if name == "systemctl" and "enable" in rest:
        tags.add("command:persistence")
    if name in _CREDENTIALS or (name == "usermod" and "-p" in rest):
        tags.add("command:credential-change")
    if name in _EXECUTION:
        tags.add("command:execution")
    if name == "chmod" and _makes_executable(invocation, rest):
        tags.add("command:execution")
    if name in ("cat", "head", "tail", "more", "less", "grep") and any(
        arg.startswith(_RECON_FILES) for arg in rest
    ):
        tags.add("command:recon")
    if name == "rm":
        options, operands = split_options(rest)
        if ("r" in options or "R" in options or "--recursive" in options) and any(
            operand.rstrip("/") in _DESTRUCTIVE_TARGETS or operand in ("/", "/*")
            for operand in operands
        ):
            tags.add("command:destruction")
        if any(operand.endswith(".bash_history") for operand in operands):
            tags.add("command:evasion")
        if any(operand.startswith("/var/log") for operand in operands):
            tags.add("command:evasion")
    if name in ("mkfs", "shred", "wipefs") or name.startswith("mkfs."):
        tags.add("command:destruction")
    if name == "dd" and any(arg.startswith("of=/dev/") for arg in rest):
        tags.add("command:destruction")
    if name == "history" and "-c" in rest:
        tags.add("command:evasion")
    if name in ("unset", "export") and any("HISTFILE" in arg or "HISTSIZE" in arg for arg in rest):
        tags.add("command:evasion")
    if name in ("kill", "pkill", "killall") and rest[-1:] == ["-1"]:
        tags.add("command:destruction")
    if name in ("iptables", "ufw") and any(arg in ("-F", "--flush", "disable") for arg in rest):
        tags.add("command:evasion")
    invocation.tag(*tags)
