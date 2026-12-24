"""The Docker Engine API."""

import base64
import binascii
import hashlib
import json
import posixpath
import re
import secrets
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any, Final
from urllib.parse import unquote

from honeypot.common.text import decode_bytes
from honeypot.deception.auth import record_login
from honeypot.deception.cloud.common import JSON_TYPE, load_json
from honeypot.deception.cloud.containers import (
    ContainerSpec,
    command_findings,
    command_line,
    enumeration,
    spec_findings,
)
from honeypot.deception.cloud.docker.archive import read_archive, write_archive
from honeypot.deception.cloud.docker.engine import (
    Container,
    DockerError,
    Engine,
    Image,
    nano_time,
    normalize_image,
    zero_time,
)
from honeypot.deception.cloud.docker.settings import DockerSettings
from honeypot.deception.cloud.docker.streams import attach, frame, run_execution, wait_for_exit
from honeypot.deception.iot.common import Enumeration, Finding
from honeypot.deception.system import SystemProfile
from honeypot.deception.system.filesystem import FilesystemError
from honeypot.deception.web.forms import parse_urlencoded
from honeypot.deception.web.http.profiles import Response
from honeypot.deception.web.http.server import (
    Answer,
    HTTPRequest,
    HTTPStream,
    StreamingResponse,
    Takeover,
)
from honeypot.sessions.manager import Session
from honeypot.telemetry.events import EventType

RAW_STREAM = "application/vnd.docker.raw-stream"
MULTIPLEXED_STREAM = "application/vnd.docker.multiplexed-stream"
MAX_RECORDED_FILES = 20
MAX_BUILD_STEPS = 100
MAX_CREDENTIAL_CHARACTERS = 16_384
_VERSION = re.compile(r"^/v1\.[0-9]{1,3}(?=/)")


@dataclass
class Call:
    """One request and what it turned out to be."""

    request: HTTPRequest
    engine: Engine
    session: Session
    parameters: dict[str, str]
    findings: list[Finding] = field(default_factory=list)
    enumerations: list[Enumeration] = field(default_factory=list)
    resource: str = ""

    def flag(self, name: str) -> bool:
        return self.parameters.get(name, "").lower() in ("1", "true")

    def body(self) -> dict[str, Any]:
        if not self.request.body.strip():
            return {}
        try:
            value = load_json(self.request.body)
        except (ValueError, RecursionError):
            raise DockerError(400, "invalid JSON: invalid character in request body") from None
        if not isinstance(value, dict):
            raise DockerError(400, "invalid JSON: cannot unmarshal into Go value of type object")
        return value

    def enumerate(self, rule_id: str, description: str) -> None:
        self.enumerations.append(enumeration(rule_id, description))

    def find(
        self, rule_id: str, category: str, description: str, confidence: str, evidence: str
    ) -> None:
        self.findings.append(Finding(rule_id, category, description, confidence, evidence))


Handler = Callable[[Call, str], "Answer | Awaitable[Answer]"]


def _json(value: object, status: int = 200) -> Response:
    return Response(status, JSON_TYPE, (), json.dumps(value).encode() + b"\n")


def _empty(status: int = 204) -> Response:
    return Response(status, JSON_TYPE, (), b"")


def failure(status: int, message: str) -> Response:
    return _json({"message": message}, status)


class DockerAPI:
    """Answers the requests of Docker clients from the engine of their source."""

    def __init__(self, settings: DockerSettings, host: SystemProfile) -> None:
        self.settings = settings
        self.host = host
        self.engine_id = secrets.token_hex(16)
        built = time.time() - settings.build_age_days * 86_400
        self.built = nano_time(built - built % 86_400 + secrets.randbelow(80_000))[:19] + (
            ".000000000+00:00"
        )
        self.commit = secrets.token_hex(4)[:7]

    @property
    def server(self) -> str:
        return f"Docker/{self.settings.version} (linux)"

    async def handle(self, call: Call) -> Answer:
        path = _VERSION.sub("", unquote(call.request.path, errors="replace"))
        call.resource = path
        method = "GET" if call.request.method == "HEAD" else call.request.method
        self._registry_login(call)
        for route in _ROUTES:
            if route.method != method:
                continue
            match = route.pattern.fullmatch(path)
            if match is None:
                continue
            name = match.group(1) if match.groups() else ""
            try:
                answer = getattr(self, route.handler)(call, name)
                if isinstance(answer, Awaitable):
                    answer = await answer
            except DockerError as error:
                return failure(error.status, error.message)
            result: Answer = answer
            return result
        return failure(404, "page not found")

    # The system

    def ping(self, call: Call, _: str) -> Answer:
        headers = (
            ("Builder-Version", "2"),
            ("Cache-Control", "no-cache, no-store, must-revalidate"),
            ("Pragma", "no-cache"),
            ("Swarm", "inactive"),
        )
        return Response(200, "text/plain; charset=utf-8", headers, b"OK")

    def version(self, call: Call, _: str) -> Answer:
        call.enumerate("docker-version", "Asked for the version of the Docker engine")
        settings, kernel = self.settings, self.host.definition.kernel
        details = {
            "ApiVersion": settings.api_version,
            "Arch": "amd64",
            "BuildTime": self.built,
            "Experimental": "false",
            "GitCommit": self.commit,
            "GoVersion": "go1.22.11",
            "KernelVersion": kernel.release,
            "MinAPIVersion": "1.24",
            "Os": "linux",
        }
        return _json(
            {
                "Platform": {"Name": "Docker Engine - Community"},
                "Components": [
                    {"Name": "Engine", "Version": settings.version, "Details": details},
                    {"Name": "containerd", "Version": "1.7.25", "Details": {}},
                    {"Name": "runc", "Version": "1.2.4", "Details": {}},
                ],
                "Version": settings.version,
                "ApiVersion": settings.api_version,
                "MinAPIVersion": "1.24",
                "GitCommit": self.commit,
                "GoVersion": "go1.22.11",
                "Os": "linux",
                "Arch": "amd64",
                "KernelVersion": kernel.release,
                "BuildTime": self.built,
            }
        )

    def info(self, call: Call, _: str) -> Answer:
        call.enumerate("docker-info", "Read the description of the Docker host")
        definition = self.host.definition
        containers = list(call.engine.containers.values())
        running = sum(container.status == "running" for container in containers)
        paused = sum(container.status == "paused" for container in containers)
        return _json(
            {
                "ID": self.engine_id,
                "Containers": len(containers),
                "ContainersRunning": running,
                "ContainersPaused": paused,
                "ContainersStopped": len(containers) - running - paused,
                "Images": len(call.engine.images),
                "Driver": "overlay2",
                "DriverStatus": [["Backing Filesystem", "extfs"], ["Supports d_type", "true"]],
                "Plugins": {
                    "Volume": ["local"],
                    "Network": ["bridge", "host", "ipvlan", "macvlan", "null", "overlay"],
                    "Authorization": None,
                    "Log": ["json-file", "local", "none", "syslog"],
                },
                "MemoryLimit": True,
                "SwapLimit": True,
                "CpuCfsPeriod": True,
                "CpuCfsQuota": True,
                "CPUShares": True,
                "CPUSet": True,
                "PidsLimit": True,
                "IPv4Forwarding": True,
                "Debug": False,
                "OomKillDisable": False,
                "NGoroutines": 47,
                "SystemTime": nano_time(time.time()),
                "LoggingDriver": "json-file",
                "CgroupDriver": "cgroupfs",
                "CgroupVersion": "1",
                "NEventsListener": 0,
                "KernelVersion": definition.kernel.release,
                "OperatingSystem": self.host.os_name(),
                "OSVersion": definition.os_release.get("VERSION_ID", ""),
                "OSType": "linux",
                "Architecture": definition.kernel.machine,
                "IndexServerAddress": "https://index.docker.io/v1/",
                "RegistryConfig": {
                    "InsecureRegistryCIDRs": ["127.0.0.0/8"],
                    "IndexConfigs": {},
                    "Mirrors": [],
                },
                "NCPU": definition.cpu.cores,
                "MemTotal": definition.memory_kb * 1024,
                "GenericResources": None,
                "DockerRootDir": "/var/lib/docker",
                "HttpProxy": "",
                "HttpsProxy": "",
                "NoProxy": "",
                "Name": definition.hostname,
                "Labels": [],
                "ExperimentalBuild": False,
                "ServerVersion": self.settings.version,
                "Runtimes": {"runc": {"path": "runc"}},
                "DefaultRuntime": "runc",
                "Swarm": {"NodeID": "", "NodeAddr": "", "LocalNodeState": "inactive"},
                "LiveRestoreEnabled": False,
                "Isolation": "",
                "InitBinary": "docker-init",
                "SecurityOptions": ["name=apparmor", "name=seccomp,profile=builtin"],
                "Warnings": [
                    "WARNING: API is accessible on http://0.0.0.0:2375 without encryption.\n"
                    "         Access to the remote API is equivalent to root access on the host."
                ],
            }
        )

    def events(self, call: Call, _: str) -> Answer:
        return _json({})

    def disk_usage(self, call: Call, _: str) -> Answer:
        engine = call.engine
        return _json(
            {
                "LayersSize": sum(image.size for image in engine.images.values()),
                "Images": [_image_summary(image) for image in engine.images.values()],
                "Containers": [_summary(item) for item in engine.containers.values()],
                "Volumes": [_volume(name, made) for name, made in engine.volumes.items()],
                "BuildCache": [],
            }
        )

    def swarm(self, call: Call, _: str) -> Answer:
        call.enumerate("docker-swarm", "Asked for the services or secrets of a Docker swarm")
        raise DockerError(
            503,
            'This node is not a swarm manager. Use "docker swarm init" or "docker swarm join" to '
            "connect this node to swarm and try again.",
        )

    def swarm_change(self, call: Call, _: str) -> Answer:
        call.find(
            "docker-swarm-change",
            "persistence",
            "Tried to make the engine part of a swarm",
            "high",
            decode_bytes(call.request.body, 1024) or call.resource,
        )
        raise DockerError(500, "could not find the system's IP address")

    def login(self, call: Call, _: str) -> Answer:
        self._record_registry_login(call, call.body())
        raise DockerError(
            401,
            "Get https://registry-1.docker.io/v2/: unauthorized: incorrect username or password",
        )

    def _registry_login(self, call: Call) -> None:
        """Record the registry credentials that clients send along with an image."""
        header = call.request.header("x-registry-auth")
        if not header or len(header) > MAX_CREDENTIAL_CHARACTERS:
            return
        try:
            padded = header + "=" * (-len(header) % 4)
            value = load_json(base64.urlsafe_b64decode(padded))
        except (binascii.Error, ValueError, RecursionError):
            return
        if isinstance(value, dict):
            self._record_registry_login(call, value)

    @staticmethod
    def _record_registry_login(call: Call, value: dict[str, Any]) -> None:
        lowered = {str(key).lower(): item for key, item in value.items()}
        username = str(lowered.get("username") or "")
        password = str(lowered.get("password") or lowered.get("identitytoken") or "")
        if username or password:
            record_login(
                call.session,
                method="docker-registry",
                username=username,
                password=password,
                target=str(lowered.get("serveraddress") or "") or None,
                allowed=False,
            )

    # Containers

    def list_containers(self, call: Call, _: str) -> Answer:
        call.enumerate("docker-list-containers", "Listed the containers")
        everything = call.flag("all")
        return _json(
            [
                _summary(container)
                for container in reversed(call.engine.containers.values())
                if everything or container.status in ("running", "paused")
            ]
        )

    def create_container(self, call: Call, _: str) -> Answer:
        config = call.body()
        container_name = call.parameters.get("name", "")
        try:
            container = call.engine.create(config, container_name)
        except DockerError as error:
            if error.status != 404:
                raise
            # Clients now pull the image and try again, which is reported then.
            return failure(error.status, error.message)
        spec = container.spec
        call.find(
            "docker-container-create",
            "container_deployment",
            "Created a container on an engine that is open to anyone",
            "medium",
            f"{spec.image} {spec.command_line}".strip(),
        )
        call.findings.extend(spec_findings(spec))
        return _json({"Id": container.id, "Warnings": []}, 201)

    def inspect_container(self, call: Call, name: str) -> Answer:
        call.enumerate(
            "docker-inspect-container", "Read the configuration and environment of a container"
        )
        return _json(self._describe(call.engine.find(name)))

    def _describe(self, container: Container) -> dict[str, Any]:
        spec, root = container.spec, f"/var/lib/docker/containers/{container.id}"
        host_config = {
            "Binds": None,
            "NetworkMode": "default",
            "RestartPolicy": {"Name": "no", "MaximumRetryCount": 0},
            "AutoRemove": container.auto_remove,
            "Privileged": spec.privileged,
            "PidMode": "",
            "CapAdd": None,
            **container.host_config,
            "LogConfig": {"Type": "json-file", "Config": {}},
        }
        config = {
            "Hostname": container.id[:12],
            "User": "",
            "Tty": container.terminal,
            "OpenStdin": container.open_stdin,
            "Env": list(spec.environment),
            "Cmd": list(spec.command),
            "Image": spec.image,
            "WorkingDir": "",
            "Entrypoint": None,
            "Labels": {},
            **container.config,
        }
        running = container.status in ("running", "paused")
        network = {
            "NetworkID": "",
            "Gateway": "172.17.0.1" if running else "",
            "IPAddress": container.system.address if running else "",
            "IPPrefixLen": 16 if running else 0,
            "MacAddress": _mac(container) if running else "",
        }
        mounts = [
            {
                "Type": "bind" if mount.from_host else "volume",
                "Source": mount.source,
                "Destination": mount.target,
                "Mode": "ro" if mount.read_only else "",
                "RW": not mount.read_only,
                "Propagation": "rprivate",
            }
            for mount in spec.mounts
        ]
        return {
            "Id": container.id,
            "Created": nano_time(container.created),
            "Path": container.command[0],
            "Args": list(container.command[1:]),
            "State": {
                "Status": container.status,
                "Running": running,
                "Paused": container.status == "paused",
                "Restarting": False,
                "OOMKilled": False,
                "Dead": False,
                "Pid": 1200 + int(container.id[:3], 16) if running else 0,
                "ExitCode": container.exit_code,
                "Error": "",
                "StartedAt": nano_time(container.started) if container.started else zero_time(),
                "FinishedAt": nano_time(container.finished) if container.finished else zero_time(),
            },
            "Image": Image(normalize_image(spec.image), 0, 0).id,
            "ResolvConfPath": f"{root}/resolv.conf",
            "HostnamePath": f"{root}/hostname",
            "HostsPath": f"{root}/hosts",
            "LogPath": f"{root}/{container.id}-json.log",
            "Name": f"/{container.name}",
            "RestartCount": 0,
            "Driver": "overlay2",
            "Platform": "linux",
            "MountLabel": "",
            "ProcessLabel": "",
            "AppArmorProfile": "unconfined" if spec.privileged else "docker-default",
            "ExecIDs": None,
            "HostConfig": host_config,
            "GraphDriver": {"Name": "overlay2", "Data": {}},
            "Mounts": mounts,
            "Config": config,
            "NetworkSettings": {**network, "Ports": {}, "Networks": {"bridge": network}},
        }

    def start_container(self, call: Call, name: str) -> Answer:
        container = call.engine.find(name)
        if container.status == "running":
            return _empty(304)
        call.engine.start(container, call.session)
        return _empty()

    def restart_container(self, call: Call, name: str) -> Answer:
        container = call.engine.find(name)
        if container.status == "running":
            container.set_status("exited")
        call.engine.start(container, call.session)
        return _empty()

    def stop_container(self, call: Call, name: str) -> Answer:
        container = call.engine.find(name)
        self._disturb(call, container, "Stopped")
        if container.status != "running":
            if call.resource.endswith("/kill"):
                raise DockerError(409, f"container {container.id} is not running")
            return _empty(304)
        call.engine.finish(container, 137)
        return _empty()

    @staticmethod
    def _disturb(call: Call, container: Container, action: str) -> None:
        """Report changes to containers that were there before the client."""
        if container.decoy:
            call.find(
                "docker-container-disruption",
                "service_disruption",
                "Stopped, paused or deleted a container that belongs to the host",
                "medium",
                f"{action} {container.name} ({container.spec.image})",
            )

    def pause_container(self, call: Call, name: str) -> Answer:
        container = call.engine.find(name)
        if container.status != "running":
            raise DockerError(409, f"container {container.id} is not running")
        self._disturb(call, container, "Paused")
        container.set_status("paused")
        return _empty()

    def unpause_container(self, call: Call, name: str) -> Answer:
        container = call.engine.find(name)
        if container.status != "paused":
            raise DockerError(500, f"Container {container.id} is not paused")
        container.status = "running"
        return _empty()

    def remove_container(self, call: Call, name: str) -> Answer:
        container = call.engine.find(name)
        self._disturb(call, container, "Deleted")
        if container.status == "running" and not call.flag("force"):
            raise DockerError(
                409,
                f'cannot remove container "/{container.name}": container is running: stop the '
                "container before removing or force remove",
            )
        call.engine.remove(container)
        return _empty()

    def rename_container(self, call: Call, name: str) -> Answer:
        container = call.engine.find(name)
        container.name = call.parameters.get("name", container.name).removeprefix("/")[:128]
        return _empty()

    def update_container(self, call: Call, name: str) -> Answer:
        call.engine.find(name)
        return _json({"Warnings": None})

    def resize(self, call: Call, _: str) -> Answer:
        return _empty(200)

    def prune(self, call: Call, _: str) -> Answer:
        stopped = [
            item for item in call.engine.containers.values() if item.status in ("created", "exited")
        ]
        if call.resource.startswith("/containers"):
            for container in stopped:
                call.engine.remove(container)
            return _json({"ContainersDeleted": [i.id for i in stopped], "SpaceReclaimed": 0})
        return _json({"SpaceReclaimed": 0})

    def wait_container(self, call: Call, name: str) -> Answer:
        container = call.engine.find(name)
        condition = call.parameters.get("condition", "not-running")
        exits = container.exits
        if condition == "not-running" and container.status not in ("running", "paused"):
            return _json({"StatusCode": container.exit_code})

        async def result() -> AsyncIterator[bytes]:
            # The client waits for the headers before it starts the container.
            await wait_for_exit(container, exits)
            yield json.dumps({"StatusCode": container.exit_code}).encode() + b"\n"

        return StreamingResponse(200, JSON_TYPE, (), result())

    def container_logs(self, call: Call, name: str) -> Answer:
        container = call.engine.find(name)
        call.enumerate("docker-container-logs", "Read the output of a container")
        lines = container.log.splitlines(keepends=True)
        tail = call.parameters.get("tail", "")
        if tail.isdigit() and len(tail) < 6:
            lines = lines[-int(tail) :] if int(tail) else []
        content_type = RAW_STREAM if container.terminal else MULTIPLEXED_STREAM
        body = b"".join(frame(line, terminal=container.terminal) for line in lines)
        return Response(200, content_type, (), body)

    def processes(self, call: Call, name: str) -> Answer:
        container = call.engine.find(name)
        if container.status != "running":
            raise DockerError(409, f"container {container.id} is not running")
        started = time.strftime("%H:%M", time.gmtime(container.started))
        pid = str(1200 + int(container.id[:3], 16))
        command = command_line(container.command)
        return _json(
            {
                "Titles": ["UID", "PID", "PPID", "C", "STIME", "TTY", "TIME", "CMD"],
                "Processes": [["root", pid, "1180", "0", started, "?", "00:00:00", command]],
            }
        )

    def stats(self, call: Call, name: str) -> Answer:
        container = call.engine.find(name)
        now = nano_time(time.time())
        memory = {"usage": 18_300_000, "limit": self.host.definition.memory_kb * 1024, "stats": {}}
        return _json(
            {
                "id": container.id,
                "name": f"/{container.name}",
                "read": now,
                "preread": zero_time(),
                "pids_stats": {"current": 1},
                "num_procs": 0,
                "cpu_stats": {"cpu_usage": {"total_usage": 48_211_000}, "online_cpus": 2},
                "precpu_stats": {"cpu_usage": {"total_usage": 0}},
                "memory_stats": memory,
                "networks": {},
            }
        )

    def changes(self, call: Call, name: str) -> Answer:
        call.engine.find(name)
        return _json(None)

    # Connections to containers

    def attach_container(self, call: Call, name: str) -> Answer:
        container = call.engine.find(name)

        async def run(connection: HTTPStream, early: bytes) -> None:
            await attach(
                call.engine,
                container,
                call.session,
                connection,
                early,
                logs=call.flag("logs"),
            )

        return self._takeover(call, run)

    @staticmethod
    def _takeover(call: Call, run: Callable[[HTTPStream, bytes], Awaitable[None]]) -> Takeover:
        headers = [("Content-Type", RAW_STREAM)]
        if call.request.header("upgrade") is not None:
            headers += [("Connection", "Upgrade"), ("Upgrade", "tcp")]
            return Takeover(101, "UPGRADED", tuple(headers), run)
        return Takeover(200, "OK", tuple(headers), run)

    def create_execution(self, call: Call, name: str) -> Answer:
        execution = call.engine.create_execution(call.engine.find(name), call.body())
        text = command_line(execution.command)
        call.find(
            "docker-exec",
            "container_deployment",
            "Prepared a command to run in a container",
            "medium",
            f"{execution.container.name}: {text}",
        )
        call.findings.extend(command_findings(text))
        return _json({"Id": execution.id}, 201)

    async def start_execution(self, call: Call, name: str) -> Answer:
        execution = call.engine.find_execution(name)
        options = call.body()
        if execution.exit_code is not None or execution.running:
            raise DockerError(409, f"Error: Exec command {execution.id} has already run")
        if options.get("Detach"):
            await run_execution(execution, call.session)
            return _empty(200)

        async def run(connection: HTTPStream, early: bytes) -> None:
            await run_execution(execution, call.session, connection, early)

        return self._takeover(call, run)

    def inspect_execution(self, call: Call, name: str) -> Answer:
        execution = call.engine.find_execution(name)
        return _json(
            {
                "ID": execution.id,
                "Running": execution.running,
                "ExitCode": execution.exit_code,
                "ProcessConfig": {
                    "tty": execution.terminal,
                    "entrypoint": execution.command[0],
                    "arguments": list(execution.command[1:]),
                    "privileged": False,
                },
                "OpenStdin": execution.attach_stdin,
                "OpenStderr": True,
                "OpenStdout": True,
                "CanRemove": False,
                "ContainerID": execution.container.id,
                "DetachKeys": "",
                "Pid": 0,
            }
        )

    # Files

    def get_archive(self, call: Call, name: str) -> Answer:
        container = call.engine.find(name)
        path = call.parameters.get("path", "")
        try:
            node = container.system.filesystem.lookup(path)
        except FilesystemError:
            raise DockerError(
                404, f"Could not find the file {path[:256]} in container {container.id}"
            ) from None
        directory = 0x80000000 if node.is_dir else 0
        stat = {
            "name": node.name or "/",
            "size": node.size,
            "mode": directory | node.mode,
            "mtime": nano_time(node.mtime),
            "linkTarget": node.target,
        }
        header = base64.b64encode(json.dumps(stat).encode()).decode()
        headers = (("X-Docker-Container-Path-Stat", header),)
        if call.request.method == "HEAD":
            return Response(200, "application/octet-stream", headers, b"")
        body = write_archive(node, node.name or "root")
        self._record_file(call.session, EventType.FILE_DOWNLOADED, path, body)
        return Response(200, "application/x-tar", headers, body)

    def put_archive(self, call: Call, name: str) -> Answer:
        container = call.engine.find(name)
        folder = call.parameters.get("path", "")
        filesystem = container.system.filesystem
        if not filesystem.is_dir(folder):
            raise DockerError(
                404, f"Could not find the file {folder[:256]} in container {container.id}"
            )
        files = read_archive(call.request.body)
        if not files and call.request.body:
            self._record_file(call.session, EventType.FILE_UPLOADED, folder, call.request.body)
        for item in files:
            target = posixpath.join(folder, item.path.lstrip("/"))
            if files.index(item) < MAX_RECORDED_FILES:
                self._record_file(call.session, EventType.FILE_UPLOADED, target, item.data)
            try:
                filesystem.mkdir(posixpath.dirname(target), parents=True)
                filesystem.write(target, item.data, mode=item.mode)
                filesystem.forget_written(target)  # already recorded above
            except FilesystemError as error:
                raise DockerError(500, f"{target[:256]}: {error.message.lower()}") from None
        return _empty(200)

    @staticmethod
    def _record_file(session: Session, event_type: EventType, name: str, data: bytes) -> None:
        session.emit(
            event_type,
            {"filename": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()},
            content=data if event_type is EventType.FILE_UPLOADED else None,
        )

    # Images

    def list_images(self, call: Call, _: str) -> Answer:
        call.enumerate("docker-list-images", "Listed the images")
        return _json([_image_summary(image) for image in call.engine.images.values()])

    def pull_image(self, call: Call, _: str) -> Answer:
        name = call.parameters.get("fromImage", "")
        tag = call.parameters.get("tag", "")
        if not name:
            source = call.parameters.get("fromSrc", "")
            raise DockerError(500, f"cannot import {source[:256] or 'image'}: connection refused")
        if tag:
            name += f"@{tag}" if ":" in tag else f":{tag}"
        call.find(
            "docker-image-pull",
            "container_deployment",
            "Told the engine to download an image",
            "low",
            name,
        )
        call.findings.extend(command_findings(name))
        known = normalize_image(name) in call.engine.images
        image = call.engine.add_image(name)
        shown = image.name.rpartition("@" if "@" in image.name else ":")
        repository = shown[0] if "/" in shown[0] else f"library/{shown[0]}"
        messages: list[dict[str, Any]] = [
            {"status": f"Pulling from {repository}", "id": shown[2]},
        ]
        if not known:
            for index in range(2):
                layer = hashlib.sha256(f"{image.name}:{index}".encode()).hexdigest()[:12]
                messages.extend(
                    {"status": status, "progressDetail": {}, "id": layer}
                    for status in ("Pulling fs layer", "Download complete", "Pull complete")
                )
        messages.append({"status": f"Digest: {image.digest}"})
        outcome = "Image is up to date" if known else "Downloaded newer image"
        messages.append({"status": f"Status: {outcome} for {image.name}"})
        body = "".join(json.dumps(message) + "\r\n" for message in messages)
        return Response(200, JSON_TYPE, (), body.encode())

    def push_image(self, call: Call, name: str) -> Answer:
        call.engine.find_image(name)
        message = {"error": "denied: requested access to the resource is denied"}
        return _json({**message, "errorDetail": {"message": message["error"]}})

    def inspect_image(self, call: Call, name: str) -> Answer:
        image = call.engine.find_image(name)
        return _json(
            {
                "Id": image.id,
                "RepoTags": [image.name],
                "RepoDigests": [f"{image.name.rpartition(':')[0]}@{image.digest}"],
                "Parent": "",
                "Comment": "",
                "Created": nano_time(image.created),
                "Author": "",
                "Config": {"Env": [], "Cmd": None, "Labels": None},
                "Architecture": "amd64",
                "Os": "linux",
                "Size": image.size,
                "RootFS": {"Type": "layers", "Layers": [image.digest]},
            }
        )

    def image_history(self, call: Call, name: str) -> Answer:
        image = call.engine.find_image(name)
        entry = {
            "Id": image.id,
            "Created": int(image.created),
            "CreatedBy": "/bin/sh -c #(nop) ADD file in / ",
            "Tags": [image.name],
            "Size": image.size,
            "Comment": "",
        }
        return _json([entry])

    def tag_image(self, call: Call, name: str) -> Answer:
        image = call.engine.find_image(name)
        repository = call.parameters.get("repo", "")
        copy = call.engine.add_image(f"{repository}:{call.parameters.get('tag') or 'latest'}")
        copy.created, copy.size = image.created, image.size
        return _empty(201)

    def remove_image(self, call: Call, name: str) -> Answer:
        image = call.engine.find_image(name)
        del call.engine.images[image.name]
        return _json([{"Untagged": image.name}, {"Deleted": image.id}])

    def search_images(self, call: Call, _: str) -> Answer:
        raise DockerError(
            500,
            "Get https://index.docker.io/v1/search: dial tcp: lookup index.docker.io: i/o timeout",
        )

    def load_image(self, call: Call, _: str) -> Answer:
        self._record_file(call.session, EventType.FILE_UPLOADED, "image.tar", call.request.body)
        call.find(
            "docker-image-load",
            "container_deployment",
            "Uploaded an image to the engine",
            "medium",
            f"{len(call.request.body)} bytes",
        )
        return _json({"stream": "Loaded image\n"})

    def build_image(self, call: Call, _: str) -> Answer:
        """Build an image by running its steps in a container that is then forgotten."""
        wanted = posixpath.normpath("/" + call.parameters.get("dockerfile", "Dockerfile"))
        files = read_archive(call.request.body)
        for item in files[:MAX_RECORDED_FILES]:
            self._record_file(call.session, EventType.FILE_UPLOADED, item.path, item.data)
        source = next((item.data for item in files if item.path == wanted), None)
        if source is None:
            remote = call.parameters.get("remote", "")
            if remote:
                call.find(
                    "docker-image-build",
                    "container_deployment",
                    "Asked an engine that is open to anyone to build an image from an address",
                    "medium",
                    remote,
                )
                call.findings.extend(command_findings(remote))
                raise DockerError(500, f"error fetching {remote[:1024]}: dial tcp: i/o timeout")
            raise DockerError(
                500, f"Cannot locate specified Dockerfile: {wanted.lstrip('/')[:256]}"
            )
        text = decode_bytes(source, 65_536)
        call.find(
            "docker-image-build",
            "container_deployment",
            "Built an image on an engine that is open to anyone",
            "medium",
            text,
        )
        call.findings.extend(command_findings(text))
        output = self._run_steps(call, text)
        name = call.parameters.get("t", "") or "build:latest"
        image = call.engine.add_image(name)
        output.append(f"Successfully built {image.id[7:19]}\n")
        output.append(f"Successfully tagged {image.name}\n")
        body = "".join(json.dumps({"stream": line}) + "\r\n" for line in output)
        return Response(200, JSON_TYPE, (), body.encode())

    @staticmethod
    def _run_steps(call: Call, dockerfile: str) -> list[str]:
        steps = [
            step.strip()
            for step in re.sub(r"\\\r?\n", " ", dockerfile).splitlines()
            if step.strip() and not step.lstrip().startswith("#")
        ][:MAX_BUILD_STEPS]
        base = next((s.split()[1] for s in steps if re.match(r"(?i)from\s+\S", s)), "alpine")
        system = call.engine.machine.create(
            ContainerSpec(normalize_image(base)), secrets.token_hex(6), "172.17.0.2"
        )
        output: list[str] = []
        for number, step in enumerate(steps, 1):
            output.append(f"Step {number}/{len(steps)} : {step}\n")
            keyword, _, rest = step.partition(" ")
            if keyword.upper() == "RUN" and rest.strip():
                shell = system.open_shell(call.session, interactive=False)
                result, _status = shell.execute(rest.strip())
                output.append(result.decode("utf-8", "replace"))
            output.append(f" ---> {secrets.token_hex(6)}\n")
        return output

    # Networks and volumes

    def list_networks(self, call: Call, _: str) -> Answer:
        return _json(list(call.engine.networks.values()))

    def inspect_network(self, call: Call, name: str) -> Answer:
        for network in call.engine.networks.values():
            if name == network["Name"] or (len(name) > 3 and network["Id"].startswith(name)):
                return _json(network)
        raise DockerError(404, f"network {name[:128]} not found")

    def create_network(self, call: Call, _: str) -> Answer:
        body = call.body()
        network = call.engine.add_network(
            str(body.get("Name") or ""), str(body.get("Driver") or "bridge")
        )
        return _json({"Id": network["Id"], "Warning": ""}, 201)

    def remove_network(self, call: Call, name: str) -> Answer:
        if name in ("bridge", "host", "none"):
            raise DockerError(403, f"{name} is a pre-defined network and cannot be removed")
        if call.engine.networks.pop(name, None) is None:
            raise DockerError(404, f"network {name[:128]} not found")
        return _empty()

    def connect_network(self, call: Call, _: str) -> Answer:
        return _empty(200)

    def list_volumes(self, call: Call, _: str) -> Answer:
        volumes = [_volume(name, created) for name, created in call.engine.volumes.items()]
        return _json({"Volumes": volumes, "Warnings": None})

    def create_volume(self, call: Call, _: str) -> Answer:
        name = str(call.body().get("Name") or secrets.token_hex(32))[:128]
        if len(call.engine.volumes) < 64:
            call.engine.volumes.setdefault(name, time.time())
        return _json(_volume(name, call.engine.volumes.get(name, time.time())), 201)

    def inspect_volume(self, call: Call, name: str) -> Answer:
        if name not in call.engine.volumes:
            raise DockerError(404, f"get {name[:128]}: no such volume")
        return _json(_volume(name, call.engine.volumes[name]))

    def remove_volume(self, call: Call, name: str) -> Answer:
        if call.engine.volumes.pop(name, None) is None:
            raise DockerError(404, f"get {name[:128]}: no such volume")
        return _empty()


# Descriptions


def _mac(container: Container) -> str:
    return "02:42:" + ":".join(f"{int(part):02x}" for part in container.system.address.split("."))


def _age(seconds: float) -> str:
    for size, name in ((604_800 * 2, "week"), (86_400 * 2, "day"), (7200, "hour"), (120, "minute")):
        if seconds >= size:
            unit = {"week": 604_800, "day": 86_400, "hour": 3600, "minute": 60}[name]
            return f"{int(seconds // unit)} {name}s"
    return "About a minute" if seconds >= 60 else f"{max(1, int(seconds))} seconds"


def _summary(container: Container) -> dict[str, Any]:
    now = time.time()
    status = {
        "created": "Created",
        "running": f"Up {_age(now - container.started)}",
        "paused": f"Up {_age(now - container.started)} (Paused)",
        "exited": f"Exited ({container.exit_code}) {_age(now - container.finished)} ago",
    }[container.status]
    return {
        "Id": container.id,
        "Names": [f"/{container.name}"],
        "Image": container.spec.image,
        "ImageID": Image(normalize_image(container.spec.image), 0, 0).id,
        "Command": command_line(container.command)[:256],
        "Created": int(container.created),
        "Ports": [],
        "Labels": {},
        "State": container.status,
        "Status": status,
        "HostConfig": {"NetworkMode": "default"},
        "NetworkSettings": {"Networks": {"bridge": {"IPAddress": container.system.address}}},
        "Mounts": [],
    }


def _image_summary(image: Image) -> dict[str, Any]:
    return {
        "Id": image.id,
        "ParentId": "",
        "RepoTags": [image.name],
        "RepoDigests": [f"{image.name.rpartition(':')[0]}@{image.digest}"],
        "Created": int(image.created),
        "Size": image.size,
        "SharedSize": -1,
        "Labels": None,
        "Containers": -1,
    }


def _volume(name: str, created: float) -> dict[str, Any]:
    return {
        "Name": name,
        "Driver": "local",
        "Mountpoint": f"/var/lib/docker/volumes/{name}/_data",
        "CreatedAt": nano_time(created),
        "Labels": None,
        "Scope": "local",
        "Options": None,
    }


@dataclass(frozen=True)
class Route:
    method: str
    pattern: re.Pattern[str]
    handler: str


def _route(method: str, path: str, handler: str) -> Route:
    # Names of images may contain slashes, the other names may not.
    pattern = path.replace("{image}", "(.{1,512})").replace("{name}", "([^/]{1,256})")
    return Route(method, re.compile(pattern), handler)


_ROUTES: Final[tuple[Route, ...]] = (
    _route("GET", "/_ping", "ping"),
    _route("GET", "/version", "version"),
    _route("GET", "/info", "info"),
    _route("GET", "/events", "events"),
    _route("GET", "/system/df", "disk_usage"),
    _route("POST", "/auth", "login"),
    _route("GET", "/(?:swarm|nodes|services|tasks|secrets|configs)(?:/.*)?", "swarm"),
    _route("POST", "/swarm/(?:init|join)", "swarm_change"),
    _route("GET", "/containers/json", "list_containers"),
    _route("POST", "/containers/create", "create_container"),
    _route("POST", "/(?:containers|images|networks|volumes|build)/prune", "prune"),
    _route("GET", "/containers/{name}/json", "inspect_container"),
    _route("GET", "/containers/{name}/logs", "container_logs"),
    _route("GET", "/containers/{name}/top", "processes"),
    _route("GET", "/containers/{name}/stats", "stats"),
    _route("GET", "/containers/{name}/changes", "changes"),
    _route("GET", "/containers/{name}/archive", "get_archive"),
    _route("PUT", "/containers/{name}/archive", "put_archive"),
    _route("POST", "/containers/{name}/start", "start_container"),
    _route("POST", "/containers/{name}/restart", "restart_container"),
    _route("POST", "/containers/{name}/(?:stop|kill)", "stop_container"),
    _route("POST", "/containers/{name}/pause", "pause_container"),
    _route("POST", "/containers/{name}/unpause", "unpause_container"),
    _route("POST", "/containers/{name}/rename", "rename_container"),
    _route("POST", "/containers/{name}/update", "update_container"),
    _route("POST", "/(?:containers|exec)/{name}/resize", "resize"),
    _route("POST", "/containers/{name}/wait", "wait_container"),
    _route("POST", "/containers/{name}/attach", "attach_container"),
    _route("POST", "/containers/{name}/exec", "create_execution"),
    _route("DELETE", "/containers/{name}", "remove_container"),
    _route("POST", "/exec/{name}/start", "start_execution"),
    _route("GET", "/exec/{name}/json", "inspect_execution"),
    _route("GET", "/images/json", "list_images"),
    _route("GET", "/images/search", "search_images"),
    _route("POST", "/images/create", "pull_image"),
    _route("POST", "/images/load", "load_image"),
    _route("GET", "/images/{image}/json", "inspect_image"),
    _route("GET", "/images/{image}/history", "image_history"),
    _route("POST", "/images/{image}/push", "push_image"),
    _route("POST", "/images/{image}/tag", "tag_image"),
    _route("DELETE", "/images/{image}", "remove_image"),
    _route("POST", "/build", "build_image"),
    _route("GET", "/networks", "list_networks"),
    _route("POST", "/networks/create", "create_network"),
    _route("POST", "/networks/{name}/(?:connect|disconnect)", "connect_network"),
    _route("GET", "/networks/{name}", "inspect_network"),
    _route("DELETE", "/networks/{name}", "remove_network"),
    _route("GET", "/volumes", "list_volumes"),
    _route("POST", "/volumes/create", "create_volume"),
    _route("GET", "/volumes/{name}", "inspect_volume"),
    _route("DELETE", "/volumes/{name}", "remove_volume"),
)


def read_parameters(query: str) -> dict[str, str]:
    return dict(parse_urlencoded(query.encode()))
