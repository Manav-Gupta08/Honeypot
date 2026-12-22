"""The state of a Docker engine: containers, images, networks and volumes.

Every source address has an engine of its own. Images are only names, and nothing
is pulled or run: commands go to the simulated shell of the container.
"""

import asyncio
import hashlib
import re
import secrets
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any

from honeypot.deception.cloud.common import DecoySecrets, memory_size
from honeypot.deception.cloud.containers import (
    COMMAND_NOT_FOUND,
    MAX_LOG_BYTES,
    ContainerMachine,
    ContainerSpec,
    ContainerSystem,
    HostProfiles,
    Mount,
    clip,
    command_line,
    is_base_image,
    is_interactive,
    keeps_running,
    missing_command,
    runs_unknown_program,
)
from honeypot.deception.cloud.docker.settings import DockerSettings
from honeypot.sessions.manager import Session

MAX_IMAGES = 64
MAX_EXECS = 100
MAX_NETWORKS = 32
_CONTAINER_NAME = re.compile(r"^/?[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$")
_IMAGE_NAME = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._/:@-]{0,255}$")
_ADJECTIVES = ("brave", "eager", "gentle", "jolly", "keen", "nifty", "quiet", "sharp", "vivid")
_NAMES = ("bell", "curie", "euler", "hopper", "kepler", "lovelace", "noether", "turing", "wiles")


class DockerError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


def zero_time() -> str:
    return "0001-01-01T00:00:00Z"


def nano_time(timestamp: float) -> str:
    """A time the way Go writes it."""
    fraction = f"{timestamp % 1:.9f}"[2:]
    return time.strftime("%Y-%m-%dT%H:%M:%S.", time.gmtime(timestamp)) + fraction + "Z"


def normalize_image(name: str) -> str:
    """The name of an image as Docker shows it, with a tag."""
    for prefix in ("docker.io/", "index.docker.io/", "registry-1.docker.io/"):
        name = name.removeprefix(prefix)
    name = name.removeprefix("library/")
    if "@" not in name and ":" not in name.rsplit("/", 1)[-1]:
        name += ":latest"
    return name


@dataclass
class Image:
    name: str
    created: float
    size: int
    containers: int = 0

    @property
    def id(self) -> str:
        return "sha256:" + hashlib.sha256(self.name.encode()).hexdigest()

    @property
    def digest(self) -> str:
        return "sha256:" + hashlib.sha256(f"digest:{self.name}".encode()).hexdigest()


@dataclass
class Container:
    id: str
    name: str
    spec: ContainerSpec
    system: ContainerSystem
    created: float
    config: dict[str, Any] = field(default_factory=dict)
    """What the client asked for, shown when the container is inspected."""
    host_config: dict[str, Any] = field(default_factory=dict)
    terminal: bool = False
    open_stdin: bool = False
    auto_remove: bool = False
    size: int = 0
    """What the request that created the container takes from the quota."""
    decoy: bool = False
    """Whether the container was there before the client came."""
    status: str = "created"
    started: float = 0.0
    finished: float = 0.0
    exit_code: int = 0
    exits: int = 0
    """How often the container has exited."""
    log: bytes = b""
    changed: asyncio.Event = field(default_factory=asyncio.Event)
    """Set and replaced whenever the status changes."""

    @property
    def interactive(self) -> bool:
        """Whether the container waits for a client to type commands."""
        return self.open_stdin and is_interactive(self.command)

    @property
    def command(self) -> tuple[str, ...]:
        return self.spec.command or ("/bin/sh",)

    def set_status(self, status: str) -> None:
        self.status = status
        now = time.time()
        if status == "running":
            self.started = now
        elif status == "exited":
            self.finished = now
            self.exits += 1
        event, self.changed = self.changed, asyncio.Event()
        event.set()


@dataclass
class Execution:
    """A command that a client runs in a container."""

    id: str
    container: Container
    command: tuple[str, ...]
    terminal: bool
    attach_stdin: bool
    directory: str
    running: bool = False
    exit_code: int | None = None


def _dictionary(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _strings(value: object, limit: int = 256) -> tuple[str, ...]:
    if isinstance(value, str):
        return (value,)
    if not isinstance(value, list):
        return ()
    return tuple(str(item) for item in value[:limit])


def read_spec(config: dict[str, Any]) -> ContainerSpec:
    """Read the body of a request that creates a container."""
    host = _dictionary(config.get("HostConfig"))
    mounts = []
    for bind in _strings(host.get("Binds")):
        source, _, rest = bind.partition(":")
        target, _, options = rest.partition(":")
        if source and target:
            mounts.append(Mount(source, target, "ro" in options.split(",")))
    entries = host.get("Mounts")
    for item in entries[:64] if isinstance(entries, list) else ():
        entry = _dictionary(item)
        source, target = str(entry.get("Source") or ""), str(entry.get("Target") or "")
        if target.startswith("/"):
            mounts.append(Mount(source, target, bool(entry.get("ReadOnly"))))
    namespaces = tuple(
        kind
        for kind, key in (("pid", "PidMode"), ("network", "NetworkMode"), ("ipc", "IpcMode"))
        if host.get(key) == "host"
    )
    return ContainerSpec(
        image=str(config.get("Image") or ""),
        command=_strings(config.get("Entrypoint")) + _strings(config.get("Cmd")),
        environment=_strings(config.get("Env")),
        mounts=tuple(mounts),
        privileged=bool(host.get("Privileged")),
        host_namespaces=namespaces,
        capabilities=_strings(host.get("CapAdd")),
    )


class Engine:
    """The Docker engine that one source address sees."""

    def __init__(
        self, settings: DockerSettings, profiles: HostProfiles, decoys: DecoySecrets
    ) -> None:
        self.settings = settings
        self.machine = ContainerMachine(profiles, settings)
        self.images: OrderedDict[str, Image] = OrderedDict()
        self.containers: OrderedDict[str, Container] = OrderedDict()
        self.executions: OrderedDict[str, Execution] = OrderedDict()
        self.volumes: dict[str, float] = {}
        now = time.time()
        self.networks: dict[str, dict[str, Any]] = {
            name: _network(name, driver, profiles.host.boot_time)
            for name, driver in (("bridge", "bridge"), ("host", "host"), ("none", "null"))
        }
        self._created = 0
        self._address = 1
        self._random = secrets.SystemRandom()
        for name, decoy in settings.containers.items():
            started = now - self._random.uniform(3, 30) * 86_400
            self.add_image(decoy.image, started - self._random.uniform(5, 60) * 86_400)
            environment = tuple(decoys.fill(item) for item in decoy.environment)
            spec = ContainerSpec(normalize_image(decoy.image), decoy.command, environment)
            container = self._add(name, spec, started)
            container.decoy = True
            container.status = "running"
            container.started = started + 0.4
        self.add_image("alpine:latest", now - self._random.uniform(20, 90) * 86_400)

    # Images

    def find_image(self, name: str) -> Image:
        wanted = normalize_image(name)
        image = self.images.get(wanted)
        if image is None:
            short = name.removeprefix("sha256:")
            image = next(
                (
                    item
                    for item in self.images.values()
                    if len(short) >= 4 and item.id.removeprefix("sha256:").startswith(short)
                ),
                None,
            )
        if image is None:
            raise DockerError(404, f"No such image: {wanted[:256]}")
        return image

    def add_image(self, name: str, created: float | None = None) -> Image:
        name = normalize_image(name)
        if not _IMAGE_NAME.match(name):
            raise DockerError(400, "invalid reference format")
        image = self.images.get(name)
        if image is None:
            age = self._random.uniform(3, 60) * 86_400
            size = 7_377_000 if name.startswith("alpine") else self._random.randint(40, 420) * 10**6
            image = Image(name, created if created is not None else time.time() - age, size)
            self.images[name] = image
            while len(self.images) > MAX_IMAGES:
                self.images.popitem(last=False)
        return image

    # Containers

    def find(self, reference: str) -> Container:
        """The container with this name, or whose ID starts with it."""
        for container in self.containers.values():
            if container.name == reference.removeprefix("/"):
                return container
        if len(reference) >= 2:
            for container in self.containers.values():
                if container.id.startswith(reference):
                    return container
        raise DockerError(404, f"No such container: {reference[:128]}")

    def _add(self, name: str, spec: ContainerSpec, created: float) -> Container:
        identifier = secrets.token_hex(32)
        self._address += 1
        address = f"172.17.{self._address // 256 % 256}.{self._address % 256}"
        container = Container(
            id=identifier,
            name=name,
            spec=spec,
            system=self.machine.create(spec, identifier[:12], address),
            created=created,
        )
        self.containers[identifier] = container
        return container

    def create(self, config: dict[str, Any], name: str) -> Container:
        spec = read_spec(config)
        if not spec.image:
            raise DockerError(400, "config cannot be empty in order to create a container")
        image = self.find_image(spec.image)
        if name and not _CONTAINER_NAME.match(name):
            raise DockerError(
                400,
                f"Invalid container name ({name[:128]}), only [a-zA-Z0-9][a-zA-Z0-9_.-] "
                "are allowed",
            )
        name = name.removeprefix("/") or self._new_name()
        for other in self.containers.values():
            if other.name == name:
                raise DockerError(
                    409,
                    f'Conflict. The container name "/{name}" is already in use by container '
                    f'"{other.id}". You have to remove (or rename) that container to be able to '
                    "reuse that name.",
                )
        size = memory_size(config)
        if self._created >= self.settings.max_containers or not self.machine.quota.charge(0, size):
            raise DockerError(500, "mkdir /var/lib/docker/overlay2: no space left on device")
        container = self._add(name, spec, time.time())
        container.size = size
        self._created += 1
        host = _dictionary(config.get("HostConfig"))
        container.host_config = host
        container.config = {
            key: value for key, value in config.items() if key not in ("HostConfig",)
        }
        container.terminal = bool(config.get("Tty"))
        container.open_stdin = bool(config.get("OpenStdin"))
        container.auto_remove = bool(host.get("AutoRemove"))
        image.containers += 1
        return container

    def _new_name(self) -> str:
        return (
            f"{self._random.choice(_ADJECTIVES)}_{self._random.choice(_NAMES)}"
            f"{secrets.randbelow(900) + 100}"
        )

    def remove(self, container: Container) -> None:
        if self.containers.pop(container.id, None) is None:
            return
        if container.status == "running":
            container.set_status("exited")
        for execution in list(self.executions.values()):
            if execution.container is container:
                del self.executions[execution.id]
        if not container.decoy:
            self._created = max(0, self._created - 1)
            self.machine.quota.bytes_written -= container.size

    def start(self, container: Container, session: Session) -> None:
        """Run the command of a container, unless it waits for someone to type."""
        container.set_status("running")
        if container.interactive or container.decoy:
            return
        spec = container.spec
        if spec.command and not runs_unknown_program(spec):
            shell = container.system.open_shell(
                session, interactive=False, directory=self.directory(container)
            )
            output, status = shell.execute(command_line(spec.command))
            if status == COMMAND_NOT_FOUND and shell.which(spec.command[0]) is None:
                output = b""
                if is_base_image(spec.image):
                    self.finish(container, status)
                    raise DockerError(
                        400,
                        "failed to create task for container: failed to create shim task: OCI "
                        "runtime create failed: runc create failed: "
                        + missing_command(spec.command[0]),
                    )
            self.write_log(container, output)
            container.exit_code = status
        if keeps_running(spec, container.exit_code):
            container.exit_code = 0
        else:
            self.finish(container, container.exit_code)

    def finish(self, container: Container, status: int) -> None:
        container.exit_code = status
        container.set_status("exited")
        if container.auto_remove:
            self.remove(container)

    @staticmethod
    def write_log(container: Container, data: bytes) -> None:
        container.log = (container.log + data)[-MAX_LOG_BYTES:]

    @staticmethod
    def directory(container: Container) -> str:
        return str(container.config.get("WorkingDir") or "/")

    # Commands in containers

    def create_execution(self, container: Container, config: dict[str, Any]) -> Execution:
        if container.status != "running":
            raise DockerError(409, f"container {container.id} is not running")
        command = clip(_strings(config.get("Cmd")))
        if not command:
            raise DockerError(400, "No exec command specified")
        execution = Execution(
            id=secrets.token_hex(32),
            container=container,
            command=command,
            terminal=bool(config.get("Tty")),
            attach_stdin=bool(config.get("AttachStdin")),
            directory=str(config.get("WorkingDir") or self.directory(container)),
        )
        self.executions[execution.id] = execution
        while len(self.executions) > MAX_EXECS:
            self.executions.popitem(last=False)
        return execution

    def find_execution(self, identifier: str) -> Execution:
        execution = self.executions.get(identifier)
        if execution is None:
            raise DockerError(404, f"No such exec instance: {identifier[:128]}")
        return execution

    # Networks

    def add_network(self, name: str, driver: str) -> dict[str, Any]:
        name = name[:128]
        if name in self.networks:
            raise DockerError(409, f"network with name {name} already exists")
        if len(self.networks) >= MAX_NETWORKS:
            raise DockerError(500, "all predefined address pools have been fully subnetted")
        network = _network(name, driver[:32], time.time())
        self.networks[name] = network
        return network


def _network(name: str, driver: str, created: float) -> dict[str, Any]:
    pool = [{"Subnet": "172.17.0.0/16", "Gateway": "172.17.0.1"}] if driver == "bridge" else []
    return {
        "Name": name,
        "Id": secrets.token_hex(32),
        "Created": nano_time(created),
        "Scope": "local",
        "Driver": driver,
        "EnableIPv6": False,
        "IPAM": {"Driver": "default", "Options": None, "Config": pool},
        "Internal": False,
        "Attachable": False,
        "Ingress": False,
        "Containers": {},
        "Options": {},
        "Labels": {},
    }
