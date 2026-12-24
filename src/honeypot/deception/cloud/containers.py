"""What the Docker and Kubernetes honeypots share: containers and the machine below them.

A container is a simulated system of its own. Its commands run in the simulated shell,
and what it mounts from its host are the files of a second simulated system, so an
attacker who breaks out of the container lands on another decoy.
"""

import re
import shlex
from collections.abc import Iterable
from dataclasses import dataclass, field
from posixpath import basename, normpath

from honeypot.config.models import StrictModel
from honeypot.deception.iot.common import Enumeration, Finding, downloads_file
from honeypot.deception.remote.common import SystemSettings, open_shell
from honeypot.deception.shell import ContainerHost, Shell
from honeypot.deception.system import (
    SystemProfile,
    VirtualFilesystem,
    load_builtin_system_profile,
)
from honeypot.deception.system.filesystem import FilesystemError, SharedQuota
from honeypot.deception.system.profile import Process
from honeypot.sessions.manager import Session

MAX_MOUNTS = 32
MAX_COMMAND_CHARACTERS = 16_384
MAX_LOG_BYTES = 65_536
"""Most output of a container that is kept."""
COMMAND_NOT_FOUND = 127
CONTAINER_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
_SCAN_LIMIT = 65_536
_SHELLS = frozenset({"sh", "bash", "ash", "dash", "zsh"})
_ENTERING = frozenset({"chroot", "nsenter", "unshare"})
_ALPINE_IMAGES = frozenset({"alpine", "busybox", "docker"})
_BASE_IMAGES = frozenset(
    {"alpine", "busybox", "centos", "debian", "docker", "fedora", "hello-world", "ubuntu"}
)
_SENSITIVE_MOUNTS = (
    "/boot",
    "/dev",
    "/etc",
    "/home",
    "/lib",
    "/proc",
    "/root",
    "/run/containerd",
    "/run/docker.sock",
    "/sys",
    "/usr",
    "/var/lib/docker",
    "/var/lib/kubelet",
    "/var/lib/rancher",
    "/var/run",
    "/var/spool/cron",
)
_ENGINE_SOCKETS = ("docker.sock", "containerd.sock", "crio.sock", "dockershim.sock")
_DANGEROUS_CAPABILITIES = frozenset(
    {
        "ALL",
        "BPF",
        "DAC_READ_SEARCH",
        "NET_ADMIN",
        "SYS_ADMIN",
        "SYS_MODULE",
        "SYS_PTRACE",
        "SYS_RAWIO",
    }
)
_MINER = re.compile(
    r"xmrig|xmr-stak|minerd\b|cpuminer|cgminer|nicehash|stratum\+(?:tcp|ssl)|moneroocean"
    r"|supportxmr|--donate-level|\bmonero|kinsing|kdevtmpfsi|randomx",
    re.IGNORECASE,
)
_ESCAPE = re.compile(
    r"\bnsenter\b|\bchroot\s|release_agent|/proc/1/root|/proc/sys/kernel/core_pattern"
    r"|uevent_helper|\bmount\s[^\n;|&]{0,200}?/dev/(?:sd|vd|xvd|nvme|mapper)",
)
_LASTING = re.compile(
    r"\bsleep\s{1,8}(?:infinity|inf|\d{2,})|\btail\s{1,8}-[fF]|\bwhile\s|\bwatch\s|/dev/null\s*$"
)


class DecoyContainer(StrictModel):
    """A container that runs on the decoy before anyone touches it."""

    image: str
    command: tuple[str, ...] = ()
    environment: tuple[str, ...] = ()
    """``NAME=value`` pairs. Values may contain the placeholders of decoy secrets."""


@dataclass(frozen=True)
class Mount:
    source: str
    """Path on the host, or the name of a volume."""
    target: str
    read_only: bool = False

    @property
    def from_host(self) -> bool:
        return self.source.startswith("/")


@dataclass(frozen=True)
class ContainerSpec:
    """What a client asked to run, however it was written."""

    image: str
    command: tuple[str, ...] = ()
    environment: tuple[str, ...] = ()
    mounts: tuple[Mount, ...] = ()
    privileged: bool = False
    host_namespaces: tuple[str, ...] = ()
    """The kinds of namespaces shared with the host: ``pid``, ``network``, ``ipc``."""
    capabilities: tuple[str, ...] = ()

    @property
    def command_line(self) -> str:
        return command_line(self.command)


def command_line(arguments: Iterable[str]) -> str:
    return shlex.join(arguments)[:MAX_COMMAND_CHARACTERS]


def clip(arguments: Iterable[str]) -> tuple[str, ...]:
    """The first arguments of a command, as many as are kept."""
    kept, room = [], MAX_COMMAND_CHARACTERS
    for argument in arguments:
        kept.append(argument[:room])
        room -= len(argument)
        if room <= 0:
            break
    return tuple(kept)


# Detection


def _is_sensitive(path: str) -> bool:
    path = normpath(path)
    return path in ("/", "//", "/var") or any(
        path == item or path.startswith(item + "/") for item in _SENSITIVE_MOUNTS
    )


def spec_findings(spec: ContainerSpec) -> list[Finding]:
    """Recognise containers that are made to take over their host."""
    found: list[Finding] = []
    evidence = f"{spec.image} {spec.command_line}".strip()

    def add(rule_id: str, description: str, confidence: str, detail: str) -> None:
        found.append(
            Finding(rule_id, "container_escape", description, confidence, f"{detail}: {evidence}")
        )

    sockets = [mount.source for mount in spec.mounts if mount.source.endswith(_ENGINE_SOCKETS)]
    if sockets:
        add(
            "container-engine-socket",
            "A container is given the socket that controls the container engine",
            "high",
            ", ".join(sockets),
        )
    paths = [
        f"{mount.source} on {mount.target}"
        for mount in spec.mounts
        if mount.from_host and mount.source not in sockets and _is_sensitive(mount.source)
    ]
    if paths:
        add(
            "container-host-mount",
            "A container is given system files of its host",
            "high",
            ", ".join(paths),
        )
    if spec.privileged:
        add(
            "container-privileged",
            "A container runs with all privileges of its host",
            "medium",
            "privileged",
        )
    if spec.host_namespaces:
        add(
            "container-host-namespace",
            "A container shares namespaces with its host",
            "medium",
            ", ".join(spec.host_namespaces),
        )
    capabilities = {name.upper().removeprefix("CAP_") for name in spec.capabilities}
    if dangerous := sorted(capabilities & _DANGEROUS_CAPABILITIES):
        add(
            "container-capability",
            "A container is given capabilities that allow leaving it",
            "medium",
            ", ".join(dangerous),
        )
    found.extend(command_findings("\n".join((evidence, *spec.environment))))
    return found


def command_findings(text: str) -> list[Finding]:
    """Recognise commands that attackers run in containers."""
    sample = text[:_SCAN_LIMIT]
    found: list[Finding] = []
    if _ESCAPE.search(sample):
        found.append(
            Finding(
                "container-escape-command",
                "container_escape",
                "A command leaves the container for its host",
                "high",
                sample,
            )
        )
    if _MINER.search(sample):
        found.append(
            Finding(
                "container-cryptominer",
                "cryptomining",
                "An image or a command belongs to a cryptocurrency miner",
                "high",
                sample,
            )
        )
    if downloads_file(sample):
        found.append(
            Finding(
                "container-download-command",
                "command_injection",
                "A container runs a command that downloads a file",
                "medium",
                sample,
            )
        )
    return found


def enumeration(rule_id: str, description: str) -> Enumeration:
    return Enumeration(rule_id, "container_enumeration", description)


# Running


def is_interactive(arguments: tuple[str, ...]) -> bool:
    """Whether a command is a shell that reads its commands from the client."""
    if not arguments:
        return False
    if basename(arguments[0]) in _ENTERING and len(arguments) < 3:
        return True
    return basename(arguments[-1]) in _SHELLS or (
        basename(arguments[0]) in _SHELLS
        and all(item.startswith("-") and "c" not in item for item in arguments[1:])
    )


def is_base_image(image: str) -> bool:
    """Whether the image holds only an operating system, so that its commands are known."""
    return image.rsplit("/", 1)[-1].partition(":")[0] in _BASE_IMAGES


def runs_unknown_program(spec: ContainerSpec) -> bool:
    """Whether the image decides what runs, and the client gives at most its options."""
    return not is_base_image(spec.image) and (not spec.command or spec.command[0].startswith("-"))


def keeps_running(spec: ContainerSpec, status: int) -> bool:
    """Whether the container would still run after its command ended with ``status``."""
    if runs_unknown_program(spec) or (
        status == COMMAND_NOT_FOUND and not is_base_image(spec.image)
    ):
        return True
    return bool(_LASTING.search(spec.command_line))


def missing_command(name: str) -> str:
    """What the container runtime says about a command that the image does not have."""
    return (
        f'unable to start container process: exec: "{name[:256]}": executable file not found in '
        "$PATH: unknown"
    )


class ContainerMachine:
    """The simulated machine that runs the containers of one source address."""

    def __init__(self, host: "HostProfiles", settings: SystemSettings) -> None:
        self._profiles = host
        self._settings = settings
        self._filesystem: VirtualFilesystem | None = None
        self.quota = SharedQuota(settings.filesystem_quota_bytes, settings.max_new_files)
        """What the source may write to the machine and all of its containers together."""

    @property
    def filesystem(self) -> VirtualFilesystem:
        """The files of the machine, copied when a container first needs them."""
        if self._filesystem is None:
            self._filesystem = self._profiles.host.filesystem.clone()
            self._filesystem.max_bytes = self._settings.filesystem_quota_bytes
            self._filesystem.max_new_nodes = self._settings.max_new_files
            self._filesystem.shared = self.quota
        return self._filesystem

    def create(self, spec: ContainerSpec, hostname: str, address: str) -> "ContainerSystem":
        return ContainerSystem(self, self._profiles, self._settings, spec, hostname, address)


class HostProfiles:
    """The system profiles that containers are made from."""

    def __init__(self, host: SystemProfile) -> None:
        self.host = host
        self._alpine = load_builtin_system_profile("alpine-container")
        self._debian = load_builtin_system_profile("debian-container")

    def container(self, spec: ContainerSpec, hostname: str, address: str) -> SystemProfile:
        name, _, tag = spec.image.rsplit("/", 1)[-1].partition(":")
        base = self._alpine if name in _ALPINE_IMAGES or "alpine" in tag else self._debian
        host = self.host.definition
        parts = [int(part) for part in address.split(".")]
        network = base.definition.network.model_copy(
            update={
                "address": address,
                "gateway": f"{parts[0]}.{parts[1]}.0.1",
                "mac": "02:42:" + ":".join(f"{part:02x}" for part in parts),
            }
        )
        processes: tuple[Process, ...] = (
            Process(user="root", command=(spec.command_line or name or "sh")[:256]),
        )
        if "pid" in spec.host_namespaces:
            names = {account.name for account in base.definition.accounts}
            processes = tuple(item for item in host.processes if item.user in names)
        return base.derive(
            hostname=host.hostname if "network" in spec.host_namespaces else hostname,
            kernel=host.kernel,
            cpu=host.cpu,
            memory_kb=host.memory_kb,
            swap_kb=host.swap_kb,
            uptime_days=host.uptime_days,
            storage=host.storage.model_copy(update={"device": "overlay"}),
            network=host.network if "network" in spec.host_namespaces else network,
            processes=processes,
        )


@dataclass
class ContainerSystem:
    """The inside of one container. Its files are made when it first runs something."""

    machine: ContainerMachine
    profiles: HostProfiles
    settings: SystemSettings
    spec: ContainerSpec
    hostname: str
    address: str
    files: dict[str, bytes] = field(default_factory=dict)
    """Files added to the image, such as mounted secrets."""
    variables: dict[str, str] = field(default_factory=dict)
    """Environment variables that the client did not ask for."""
    _profile: SystemProfile | None = None
    _filesystem: VirtualFilesystem | None = None

    @property
    def profile(self) -> SystemProfile:
        if self._profile is None:
            self._profile = self.profiles.container(self.spec, self.hostname, self.address)
        return self._profile

    @property
    def filesystem(self) -> VirtualFilesystem:
        if self._filesystem is None:
            self._filesystem = self._build()
        return self._filesystem

    def _build(self) -> VirtualFilesystem:
        filesystem = self.profile.filesystem
        filesystem.max_bytes = self.settings.filesystem_quota_bytes
        filesystem.max_new_nodes = self.settings.max_new_files
        filesystem.bytes_written = filesystem.nodes_created = 0
        filesystem.shared = self.machine.quota
        for path, content in self.files.items():
            try:
                _place(filesystem, path)
                filesystem.write(path, content)
            except FilesystemError:
                continue
        for mount in self.spec.mounts[:MAX_MOUNTS]:
            try:
                if mount.from_host:
                    self._mount(filesystem, mount)
                else:
                    filesystem.mkdir(mount.target, parents=True)
            except FilesystemError:
                continue  # The path cannot exist, so nothing appears there.
        filesystem.take_written()  # Only what the client writes later is of interest.
        return filesystem

    def _mount(self, filesystem: VirtualFilesystem, mount: Mount) -> None:
        host = self.machine.filesystem
        if not host.exists(mount.source):
            if basename(mount.source).endswith(".sock"):
                host.mkdir(normpath(mount.source).rpartition("/")[0] or "/", parents=True)
                host.write(mount.source, b"")
            else:
                # The engine creates missing directories on the host.
                host.mkdir(mount.source, parents=True)
        _place(filesystem, mount.target)
        filesystem.mount(host.lookup(mount.source), mount.target)

    def open_shell(self, session: Session, *, interactive: bool, directory: str = "/") -> Shell:
        environment = {
            "PATH": CONTAINER_PATH,
            "HOSTNAME": self.profile.hostname,
            **self.variables,
            **dict(item.split("=", 1) for item in self.spec.environment[:256] if "=" in item),
        }
        shell = open_shell(
            self.profile,
            self.settings,
            session,
            "root",
            interactive=interactive,
            environment=environment,
            filesystem=self.filesystem,
            host=ContainerHost(
                self.profiles.host,
                self.machine.filesystem,
                reachable=self.spec.privileged,
                shows_processes="pid" in self.spec.host_namespaces,
            ),
        )
        shell.cwd = directory if shell.fs.is_dir(directory) else "/"
        return shell


def _place(filesystem: VirtualFilesystem, path: str) -> None:
    """Make the directory that ``path`` is in."""
    filesystem.mkdir(normpath(path).rpartition("/")[0] or "/", parents=True)
