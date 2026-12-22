"""System profiles: descriptions of a simulated machine.

A profile is a directory with a ``profile.yaml`` file and an optional ``files/``
tree that is copied into the simulated filesystem. The YAML describes the machine:
host name, operating system, kernel, hardware, accounts, running processes, network
configuration and installed commands. Files that depend on these values, such as
``/etc/passwd`` or ``/proc/cpuinfo``, are generated from them so they stay
consistent.

Times are never stored in a profile. Ages are given in days and turned into times
when the profile is loaded.
"""

import hashlib
import posixpath
import random
import re
import struct
import time
from dataclasses import dataclass
from importlib import resources
from importlib.resources.abc import Traversable
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import Field, ValidationError, field_validator, model_validator

from honeypot.common.errors import ConfigurationError
from honeypot.config.loader import format_validation_error
from honeypot.config.models import StrictModel
from honeypot.deception.system.filesystem import Node, VirtualFilesystem, directory

MAX_PROFILE_FILE_BYTES = 1024 * 1024
MAX_PROFILE_FILES = 2000
MAX_PROFILE_TOTAL_BYTES = 16 * 1024 * 1024
DAY = 86_400.0

_PACKAGE = "honeypot.deception.system"
_NAME = r"^[a-z0-9][a-z0-9-]{0,63}$"
_ACCOUNT = r"^[a-z_][a-z0-9_-]{0,31}$"
_COMPONENT = re.compile(r"^(?!\.{1,2}$)[A-Za-z0-9._+-]{1,128}$")
_ABSOLUTE = r"^/[A-Za-z0-9._+/-]{0,511}$"


class SystemProfileError(ConfigurationError):
    """A system profile is missing, malformed or inconsistent."""


class Account(StrictModel):
    name: str = Field(pattern=_ACCOUNT)
    uid: int = Field(ge=0, le=65534)
    gid: int = Field(ge=0, le=65534)
    gecos: str = Field(default="", max_length=128)
    home: str = Field(pattern=_ABSOLUTE)
    shell: str = Field(default="/usr/sbin/nologin", pattern=_ABSOLUTE)
    login: bool = False
    """Whether the account has a password and a home directory."""


class Group(StrictModel):
    name: str = Field(pattern=_ACCOUNT)
    gid: int = Field(ge=0, le=65534)
    members: tuple[str, ...] = ()


class Kernel(StrictModel):
    name: str = "Linux"
    release: str = Field(min_length=1, max_length=64)
    version: str = Field(min_length=1, max_length=128)
    """Build string without the build time, for example ``#187-Ubuntu SMP``."""
    build_age_days: float = Field(default=180, ge=0, le=10_000)
    compiler: str = Field(
        default="(buildd@lcy02-amd64-001) (gcc version 9.4.0 (Ubuntu 9.4.0-1ubuntu1~20.04.2))",
        max_length=256,
    )
    """Builder and compiler shown in ``/proc/version``."""
    machine: Literal["x86_64", "aarch64", "armv7l", "mips"] = "x86_64"


class Cpu(StrictModel):
    vendor: str = "GenuineIntel"
    model_name: str = Field(min_length=1, max_length=128)
    family: int = 6
    model: int = 79
    stepping: int = 1
    mhz: float = 2400.0
    cache_kb: int = 30720
    cores: int = Field(default=2, ge=1, le=256)
    flags: str = "fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov"


class Network(StrictModel):
    interface: str = Field(default="eth0", pattern=r"^[a-z0-9]{1,15}$")
    address: str = "10.0.2.15"
    prefix: int = Field(default=24, ge=0, le=32)
    gateway: str = "10.0.2.2"
    mac: str = Field(default="52:54:00:12:34:56", pattern=r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
    mtu: int = 1500
    nameservers: tuple[str, ...] = ("127.0.0.53",)


class Process(StrictModel):
    user: str = Field(pattern=_ACCOUNT)
    command: str = Field(min_length=1, max_length=256)
    tty: str = "?"
    memory_kb: int = Field(default=4096, ge=0)


class Storage(StrictModel):
    device: str = "/dev/sda1"
    size_kb: int = Field(default=40_454_652, ge=1)
    used_kb: int = Field(default=9_486_312, ge=0)


class SystemProfileDefinition(StrictModel):
    name: str = Field(pattern=_NAME)
    description: str = ""
    hostname: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,62}$")
    os_release: dict[str, str]
    issue: str = Field(min_length=1, max_length=256)
    kernel: Kernel
    cpu: Cpu
    memory_kb: int = Field(ge=1024)
    swap_kb: int = Field(default=0, ge=0)
    storage: Storage = Field(default_factory=Storage)
    uptime_days: float = Field(default=12.0, ge=0, le=3650)
    install_age_days: float = Field(default=400.0, ge=0, le=10_000)
    network: Network = Field(default_factory=Network)
    accounts: tuple[Account, ...]
    groups: tuple[Group, ...] = ()
    processes: tuple[Process, ...] = ()
    commands: dict[str, tuple[str, ...]] = Field(default_factory=dict)
    """Directories mapped to the executables installed in them."""
    links: dict[str, str] = Field(default_factory=dict)
    """Symbolic links to create, mapped to their targets."""
    directories: tuple[str, ...] = ()
    motd: str = ""
    busybox: str | None = Field(default=None, pattern=r"^[0-9]+\.[0-9]+\.[0-9]+$")
    """BusyBox version of an embedded system. Its shell and tools then act like BusyBox's."""

    @field_validator("commands")
    @classmethod
    def _check_commands(cls, value: dict[str, tuple[str, ...]]) -> dict[str, tuple[str, ...]]:
        for folder, names in value.items():
            if not re.match(_ABSOLUTE, folder):
                raise ValueError(f"invalid directory {folder!r}")
            for name in names:
                if not _COMPONENT.match(name):
                    raise ValueError(f"invalid command name {name!r}")
        return value

    @field_validator("links")
    @classmethod
    def _check_links(cls, value: dict[str, str]) -> dict[str, str]:
        for path, target in value.items():
            if not re.match(_ABSOLUTE, path) or not 0 < len(target) <= 512:
                raise ValueError(f"invalid link {path!r} -> {target!r}")
        return value

    @field_validator("directories")
    @classmethod
    def _check_directories(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        for path in value:
            if not re.match(_ABSOLUTE, path):
                raise ValueError(f"invalid directory {path!r}")
        return value

    @model_validator(mode="after")
    def _check_accounts(self) -> "SystemProfileDefinition":
        names = [account.name for account in self.accounts]
        if len(names) != len(set(names)):
            raise ValueError("account names must be unique")
        if "root" not in names:
            raise ValueError("a root account is required")
        known = set(names)
        for process in self.processes:
            if process.user not in known:
                raise ValueError(f"process user {process.user!r} is not an account")
        return self


@dataclass(frozen=True)
class ProcessInfo:
    pid: int
    user: str
    command: str
    tty: str
    memory_kb: int
    start: float


class SystemProfile:
    """A loaded profile: its definition, base filesystem and derived values."""

    def __init__(
        self,
        definition: SystemProfileDefinition,
        files: dict[str, bytes],
        *,
        now: float | None = None,
    ) -> None:
        self.definition = definition
        self._files = files
        self.name = definition.name
        now = time.time() if now is None else now
        self.loaded_at = now
        self._random = random.Random(definition.name)
        # Offsets within a day keep these times from sharing the clock time of startup.
        self.boot_time = now - definition.uptime_days * DAY - self._jitter(3_600)
        self.kernel_build_time = now - definition.kernel.build_age_days * DAY - self._jitter(DAY)
        self.install_time = now - definition.install_age_days * DAY - self._jitter(DAY)
        self.processes = self._number_processes()
        self.binary = _elf_header(definition.kernel.machine)
        """Content of every installed command, so the shell can recognise them."""
        self.filesystem = VirtualFilesystem(self._build_tree(files))

    def derive(self, **changes: Any) -> "SystemProfile":
        """The same system with other values in its definition, such as its host name."""
        definition = self.definition.model_copy(update=changes)
        return SystemProfile(definition, self._files, now=self.loaded_at)

    @property
    def hostname(self) -> str:
        return self.definition.hostname

    @property
    def machine_id(self) -> str:
        return hashlib.sha256(f"{self.name}:{self.hostname}".encode()).hexdigest()[:32]

    def account(self, name: str) -> Account | None:
        for account in self.definition.accounts:
            if account.name == name:
                return account
        return None

    def account_by_uid(self, uid: int) -> Account | None:
        for account in self.definition.accounts:
            if account.uid == uid:
                return account
        return None

    def group_name(self, gid: int) -> str:
        for group in self.definition.groups:
            if group.gid == gid:
                return group.name
        return str(gid)

    def groups_of(self, account: Account) -> list[Group]:
        primary = [group for group in self.definition.groups if group.gid == account.gid]
        others = [
            group
            for group in self.definition.groups
            if account.name in group.members and group.gid != account.gid
        ]
        return primary + others

    def kernel_version(self) -> str:
        built = time.strftime("%a %b %d %H:%M:%S UTC %Y", time.gmtime(self.kernel_build_time))
        return f"{self.definition.kernel.version} {built}"

    def os_name(self) -> str:
        release = self.definition.os_release
        return release.get("PRETTY_NAME") or release.get("NAME") or "Linux"

    def motd(self, *, now: float, users: int) -> str:
        """Render the login message for a login at ``now``.

        The profile's ``motd`` may contain ``{{ name }}`` placeholders; the values
        describe the machine at the time of the login.
        """
        d = self.definition
        used = d.storage.used_kb / d.storage.size_kb if d.storage.size_kb else 0.0
        last_login = now - self._random.uniform(3_600, 5 * DAY)
        values = {
            "os": self.os_name(),
            "kernel": d.kernel.release,
            "machine": d.kernel.machine,
            "hostname": d.hostname,
            "now": time.strftime("%a %d %b %Y %I:%M:%S %p UTC", time.gmtime(now)),
            "load": f"{self._random.uniform(0.0, 0.3):.2f}",
            "disk_usage": f"{used * 100:.1f}%",
            "disk_total": f"{d.storage.size_kb / 1024 / 1024:.2f}GB",
            "memory_usage": "21%",
            "swap_usage": "0%",
            "processes": str(len(self.processes) + 1),
            "users": str(users),
            "interface": d.network.interface,
            "address": d.network.address,
            "last_login": time.strftime("%a %b %e %H:%M:%S %Y", time.gmtime(last_login)),
            "last_login_from": d.network.gateway,
        }
        return _PLACEHOLDER.sub(lambda match: values.get(match.group(1), match.group(0)), d.motd)

    def _number_processes(self) -> list[ProcessInfo]:
        processes: list[ProcessInfo] = []
        pid = 1
        for entry in self.definition.processes:
            processes.append(
                ProcessInfo(
                    pid=pid,
                    user=entry.user,
                    command=entry.command,
                    tty=entry.tty,
                    memory_kb=entry.memory_kb,
                    start=self.boot_time + len(processes) * 0.25,
                )
            )
            pid += 1 if pid < 2 else self._random.randint(1, 60)
        return processes

    def _jitter(self, span: float) -> float:
        return self._random.uniform(0, span)

    # Filesystem construction

    def _build_tree(self, files: dict[str, bytes]) -> Node:
        definition = self.definition
        root = directory("")
        fs = VirtualFilesystem(root, max_bytes=1 << 40, max_new_nodes=1 << 30)
        for path in _BASE_DIRECTORIES:
            fs.mkdir(path, parents=True)
        for path in definition.directories:
            fs.mkdir(path, parents=True)
        for path, mode in _DIRECTORY_MODES.items():
            if fs.exists(path):
                fs.lookup(path).mode = mode
        for path, (device, gid) in _DEVICES.items():
            fs.mknod(path, device, gid=gid)
        for path, target in _DEVICE_LINKS.items():
            fs.symlink(target, path)
        for folder, names in definition.commands.items():
            fs.mkdir(folder, parents=True)
            for name in names:
                node = fs.write(posixpath.join(folder, name), self.binary, mode=0o755)
                node.reported_size = self._random.randint(14_000, 1_200_000)
        for account in definition.accounts:
            if account.login:
                fs.mkdir(account.home, parents=True)
                home = fs.lookup(account.home)
                home.uid, home.gid = account.uid, account.gid
                home.mode = 0o700 if account.uid == 0 else 0o755
        for path, content in self._generated_files().items():
            fs.write(path, content)
        for path, content in files.items():
            fs.mkdir(posixpath.dirname(path), parents=True)
            fs.write(path, content, mode=0o755 if content.startswith(b"#!") else 0o644)
        self._fix_ownership(fs)
        for path, target in definition.links.items():
            parent = posixpath.dirname(path)
            fs.mkdir(parent, parents=True)
            if fs.exists(path):
                fs.remove(path, recursive=True)
            fs.symlink(target, path)
        shadow = fs.lookup("/etc/shadow")
        shadow.mode, shadow.gid = 0o640, 42
        self._stamp(root)
        return root

    def _fix_ownership(self, fs: VirtualFilesystem) -> None:
        for account in self.definition.accounts:
            if not account.login or account.uid == 0 or not fs.exists(account.home):
                continue
            for _, node in fs.walk(account.home):
                node.uid, node.gid = account.uid, account.gid

    def _stamp(self, root: Node) -> None:
        """Give every node a plausible modification time between installation and now."""
        span = max(self.boot_time - self.install_time, DAY)
        todo = [root]
        while todo:
            node = todo.pop()
            node.mtime = self.install_time + self._jitter(span)
            todo.extend(node.children.values())
        # Filesystems created at boot carry the boot time.
        for name in _BOOT_FILESYSTEMS:
            todo = [root.children[name]] if name in root.children else []
            while todo:
                node = todo.pop()
                node.mtime = self.boot_time + self._jitter(30.0)
                todo.extend(node.children.values())

    def _generated_files(self) -> dict[str, bytes]:
        d = self.definition
        passwd = "".join(
            f"{a.name}:x:{a.uid}:{a.gid}:{a.gecos}:{a.home}:{a.shell}\n" for a in d.accounts
        )
        group = "".join(f"{g.name}:x:{g.gid}:{','.join(g.members)}\n" for g in d.groups)
        last_change = int(self.install_time // DAY)
        shadow = "".join(
            f"{a.name}:{self._password_hash(a) if a.login else '*'}:{last_change}:0:99999:7:::\n"
            for a in d.accounts
        )
        os_release = "".join(
            f"{key}={_shell_value(value)}\n" for key, value in d.os_release.items()
        )
        hosts = (
            f"127.0.0.1 localhost\n127.0.1.1 {d.hostname}\n\n"
            "# The following lines are desirable for IPv6 capable hosts\n"
            "::1     ip6-localhost ip6-loopback\nfe00::0 ip6-localnet\n"
            "ff00::0 ip6-mcastprefix\nff02::1 ip6-allnodes\nff02::2 ip6-allrouters\n"
        )
        if d.busybox is not None:
            hosts = f"127.0.0.1\tlocalhost\n{d.network.address}\t{d.hostname}\n"
        resolv = "".join(f"nameserver {server}\n" for server in d.network.nameservers)
        return {
            "/etc/hostname": f"{d.hostname}\n".encode(),
            "/etc/machine-id": f"{self.machine_id}\n".encode(),
            "/etc/hosts": hosts.encode(),
            "/etc/passwd": passwd.encode(),
            "/etc/group": group.encode(),
            "/etc/shadow": shadow.encode(),
            "/etc/os-release": os_release.encode(),
            "/etc/issue": f"{d.issue} \\n \\l\n\n".encode(),
            "/etc/issue.net": f"{d.issue}\n".encode(),
            "/etc/resolv.conf": resolv.encode(),
            "/proc/cpuinfo": self.cpuinfo().encode(),
            "/proc/meminfo": self.meminfo().encode(),
            "/proc/version": self.proc_version().encode(),
            # The shell computes these two when they are read.
            "/proc/uptime": b"",
            "/proc/loadavg": b"",
        }

    def _password_hash(self, account: Account) -> str:
        """Return a stable, well-formed SHA-512 crypt string that matches no password."""
        digest = hashlib.shake_256(f"{self.name}:{account.name}".encode()).digest(102)
        alphabet = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
        encoded = "".join(alphabet[byte % 64] for byte in digest)
        return f"$6${encoded[:16]}${encoded[16:]}"

    def proc_version(self) -> str:
        k = self.definition.kernel
        return f"{k.name} version {k.release} {k.compiler} {self.kernel_version()}\n"

    def cpuinfo(self) -> str:
        cpu = self.definition.cpu
        blocks = []
        for index in range(cpu.cores):
            blocks.append(
                f"processor\t: {index}\nvendor_id\t: {cpu.vendor}\ncpu family\t: {cpu.family}\n"
                f"model\t\t: {cpu.model}\nmodel name\t: {cpu.model_name}\n"
                f"stepping\t: {cpu.stepping}\nmicrocode\t: 0x1\ncpu MHz\t\t: {cpu.mhz:.3f}\n"
                f"cache size\t: {cpu.cache_kb} KB\nphysical id\t: 0\nsiblings\t: {cpu.cores}\n"
                f"core id\t\t: {index}\ncpu cores\t: {cpu.cores}\napicid\t\t: {index}\n"
                f"fpu\t\t: yes\nfpu_exception\t: yes\ncpuid level\t: 13\nwp\t\t: yes\n"
                f"flags\t\t: {cpu.flags}\nbogomips\t: {cpu.mhz * 2:.2f}\n"
                "clflush size\t: 64\ncache_alignment\t: 64\n"
                "address sizes\t: 46 bits physical, 48 bits virtual\npower management:\n\n"
            )
        return "".join(blocks)

    def meminfo(self) -> str:
        total = self.definition.memory_kb
        free = int(total * 0.31)
        available = int(total * 0.74)
        buffers = int(total * 0.02)
        cached = int(total * 0.38)
        swap = self.definition.swap_kb
        rows = [
            ("MemTotal", total),
            ("MemFree", free),
            ("MemAvailable", available),
            ("Buffers", buffers),
            ("Cached", cached),
            ("SwapCached", 0),
            ("Active", int(total * 0.28)),
            ("Inactive", int(total * 0.31)),
            ("SwapTotal", swap),
            ("SwapFree", swap),
            ("Dirty", 132),
            ("Shmem", int(total * 0.003)),
        ]
        return "".join(f"{name + ':':<16}{value:>8} kB\n" for name, value in rows)


_PLACEHOLDER = re.compile(r"\{\{\s*([a-z_]{1,32})\s*\}\}")
_PLAIN_VALUE = re.compile(r"^[A-Za-z0-9._-]+$")


def _shell_value(value: str) -> str:
    """Quote a value for a shell-style ``KEY=value`` file when it needs quoting."""
    if _PLAIN_VALUE.match(value):
        return value
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


# Directories every Linux system has, created before profile content.
_BASE_DIRECTORIES = (
    "/boot",
    "/dev",
    "/dev/shm",
    "/etc/cron.d",
    "/etc/ssh",
    "/home",
    "/media",
    "/mnt",
    "/opt",
    "/proc",
    "/root",
    "/run",
    "/run/lock",
    "/srv",
    "/sys",
    "/tmp",
    "/usr/bin",
    "/usr/sbin",
    "/usr/lib",
    "/usr/local/bin",
    "/usr/share",
    "/var/backups",
    "/var/cache",
    "/var/lib",
    "/var/log",
    "/var/mail",
    "/var/spool/cron/crontabs",
    "/var/tmp",
)

_DIRECTORY_MODES = {
    "/root": 0o700,
    "/dev/shm": 0o1777,
    "/run/lock": 0o1777,
    "/tmp": 0o1777,
    "/var/tmp": 0o1777,
    "/var/spool/cron/crontabs": 0o1730,
}

_BOOT_FILESYSTEMS = ("dev", "proc", "run", "sys")

# Character devices: path -> ((major, minor), group id).
_DEVICES = {
    "/dev/full": ((1, 7), 0),
    "/dev/null": ((1, 3), 0),
    "/dev/random": ((1, 8), 0),
    "/dev/tty": ((5, 0), 5),
    "/dev/urandom": ((1, 9), 0),
    "/dev/zero": ((1, 5), 0),
}

_DEVICE_LINKS = {
    "/dev/fd": "/proc/self/fd",
    "/dev/stderr": "/proc/self/fd/2",
    "/dev/stdin": "/proc/self/fd/0",
    "/dev/stdout": "/proc/self/fd/1",
}

_ELF_MACHINES = {
    # machine: (ELF class, data encoding, e_machine)
    "x86_64": (2, 1, 0x3E),
    "aarch64": (2, 1, 0xB7),
    "armv7l": (1, 1, 0x28),
    "mips": (1, 2, 0x08),
}


def _elf_header(machine: str) -> bytes:
    """Return the start of an ELF executable for the machine.

    Some malware reads the header of a system binary to decide which build to
    download, so the header must match the simulated architecture.
    """
    elf_class, encoding, e_machine = _ELF_MACHINES[machine]
    order = "<" if encoding == 1 else ">"
    ident = b"\x7fELF" + bytes([elf_class, encoding, 1, 0]) + bytes(8)
    if elf_class == 2:
        rest = struct.pack(
            order + "HHIQQQIHHHHHH", 3, e_machine, 1, 0x6AB0, 64, 0x22A48, 0, 64, 56, 13, 64, 30, 29
        )
    else:
        rest = struct.pack(
            order + "HHIIIIIHHHHHH",
            2,
            e_machine,
            1,
            0x10A0C,
            52,
            0x18C14,
            0x5000402,
            52,
            32,
            9,
            40,
            27,
            26,
        )
    return ident + rest


# Loading


def builtin_system_profiles() -> list[str]:
    root = resources.files(_PACKAGE).joinpath("profiles")
    return sorted(
        entry.name
        for entry in root.iterdir()
        if entry.is_dir() and entry.joinpath("profile.yaml").is_file()
    )


def load_builtin_system_profile(
    name: str, *, hostname: str | None = None, address: str | None = None
) -> SystemProfile:
    """Load a built-in profile, optionally under another host name and address."""
    if not re.match(_NAME, name) or name not in builtin_system_profiles():
        available = ", ".join(builtin_system_profiles())
        raise SystemProfileError(f"unknown system profile {name!r} (built-in: {available})")
    root = resources.files(_PACKAGE).joinpath("profiles", name)
    return _load(root, f"built-in system profile {name!r}", hostname=hostname, address=address)


def load_system_profile_directory(path: Path) -> SystemProfile:
    if not path.is_dir():
        raise SystemProfileError(f"system profile directory not found: {path}")
    return _load(path, f"system profile {path}")


def _load(
    root: Traversable, label: str, *, hostname: str | None = None, address: str | None = None
) -> SystemProfile:
    entry = root.joinpath("profile.yaml")
    if not entry.is_file():
        raise SystemProfileError(f"{label}: profile.yaml not found")
    raw = _read(entry, root, "profile.yaml", label)
    try:
        data = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        raise SystemProfileError(f"{label}: invalid YAML: {exc}") from exc
    try:
        definition = SystemProfileDefinition.model_validate(data)
    except ValidationError as exc:
        raise SystemProfileError(format_validation_error(exc, f"{label} is invalid")) from exc
    if hostname is not None:
        definition = definition.model_copy(update={"hostname": hostname})
    if address is not None:
        network = definition.network.model_copy(update={"address": address})
        definition = definition.model_copy(update={"network": network})
    files = _collect_files(root, label)
    try:
        return SystemProfile(definition, files)
    except Exception as exc:
        raise SystemProfileError(f"{label}: cannot build the filesystem: {exc}") from exc


def _read(entry: Traversable, root: Traversable, name: str, label: str) -> bytes:
    if (
        isinstance(root, Path)
        and isinstance(entry, Path)
        and not entry.resolve().is_relative_to(root.resolve())
    ):
        raise SystemProfileError(f"{label}: {name!r} resolves outside the profile directory")
    with entry.open("rb") as handle:
        data = handle.read(MAX_PROFILE_FILE_BYTES + 1)
    if len(data) > MAX_PROFILE_FILE_BYTES:
        raise SystemProfileError(f"{label}: {name} is larger than {MAX_PROFILE_FILE_BYTES} bytes")
    return data


def _collect_files(root: Traversable, label: str) -> dict[str, bytes]:
    base = root.joinpath("files")
    if not base.is_dir():
        return {}
    collected: dict[str, bytes] = {}
    total = 0
    folders = 0
    todo: list[tuple[str, Traversable]] = [("/", base)]
    while todo:
        prefix, folder = todo.pop()
        for entry in sorted(folder.iterdir(), key=lambda item: item.name):
            if not _COMPONENT.match(entry.name):
                raise SystemProfileError(f"{label}: invalid file name {entry.name!r}")
            path = posixpath.join(prefix, entry.name)
            if entry.is_dir():
                # A linked directory could lead outside the profile or back into itself.
                if isinstance(entry, Path) and entry.is_symlink():
                    raise SystemProfileError(f"{label}: files{path} is a link to a directory")
                folders += 1
                if folders > MAX_PROFILE_FILES:
                    raise SystemProfileError(f"{label}: more than {MAX_PROFILE_FILES} directories")
                todo.append((path, entry))
                continue
            if len(collected) >= MAX_PROFILE_FILES:
                raise SystemProfileError(f"{label}: more than {MAX_PROFILE_FILES} files")
            data = _read(entry, root, f"files{path}", label)
            total += len(data)
            if total > MAX_PROFILE_TOTAL_BYTES:
                raise SystemProfileError(f"{label}: files exceed {MAX_PROFILE_TOTAL_BYTES} bytes")
            collected[path] = data
    return collected
