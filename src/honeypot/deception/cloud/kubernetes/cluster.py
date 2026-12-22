"""The cluster that one source address sees: its objects and the pods that run."""

import asyncio
import base64
import json
import re
import secrets
import time
import uuid
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from typing import Any, Final

from honeypot.deception.cloud.common import (
    DecoySecrets,
    issue_secret,
    memory_size,
    new_json_web_token,
    utc_time,
)
from honeypot.deception.cloud.containers import (
    COMMAND_NOT_FOUND,
    ContainerMachine,
    ContainerSpec,
    ContainerSystem,
    DecoyContainer,
    HostProfiles,
    Mount,
    command_line,
    is_base_image,
    is_interactive,
    keeps_running,
    runs_unknown_program,
)
from honeypot.deception.cloud.kubernetes.resources import (
    BY_NAME,
    Object,
    ResourceType,
    dictionary,
    objects,
    resource,
    text,
)
from honeypot.deception.cloud.kubernetes.settings import KubernetesSettings
from honeypot.deception.database.common import Quota
from honeypot.sessions.canary import CanaryRegistry
from honeypot.sessions.manager import Session

TOKEN_NAME = "kubernetes-service-account"  # noqa: S105 - the name of a canary, not a token
SERVICE_ACCOUNT_PATH = "/var/run/secrets/kubernetes.io/serviceaccount"
API_ADDRESS = "10.96.0.1"
DNS_ADDRESS = "10.96.0.10"
ISSUER = "https://kubernetes.default.svc.cluster.local"
SERVICE_VARIABLES: Final = {
    "KUBERNETES_PORT": f"tcp://{API_ADDRESS}:443",
    "KUBERNETES_SERVICE_HOST": API_ADDRESS,
    "KUBERNETES_SERVICE_PORT": "443",
}
"""How a program in a pod finds the API server."""
MAX_CHANGES = 500
MAX_CHANGE_BYTES = 1024 * 1024
"""Most bytes of past changes that are kept for clients that watch."""
MAX_CONTAINERS = 8
MAX_LOG_BYTES = 16_384
MAX_INSERTED_CHARACTERS = 65_536
"""Most text of other objects that the containers of a pod get as variables, and as files."""
MAX_TOKENS = 50
_SUFFIX = "bcdfghjklmnpqrstvwxz2456789"
_DEPLOYMENT_POD = re.compile(r"^(.{1,200})-([a-z0-9]{8,10})-([a-z0-9]{5})$")
_STATEFUL_POD = re.compile(r"^(.{1,200})-[0-9]{1,3}$")
_DAEMON_POD = re.compile(r"^(.{1,200})-[a-z0-9]{5}$")
_NAME = re.compile(r"^[a-z0-9]([a-z0-9.:-]{0,251}[a-z0-9])?$")

# Objects that start pods, and where they keep the description of the pod.
WORKLOADS: Final = frozenset({"daemonsets", "deployments", "jobs", "replicasets", "statefulsets"})
RUNNING: Final = WORKLOADS | {"cronjobs", "pods"}
"""Everything whose description says what to run."""
_STRATEGY: Final = {
    "daemonsets": "updateStrategy",
    "deployments": "strategy",
    "statefulsets": "updateStrategy",
}

Key = tuple[str, str]


class KubernetesError(Exception):
    def __init__(self, code: int, reason: str, message: str, **details: Any) -> None:
        super().__init__(message)
        self.code = code
        self.reason = reason
        self.message = message
        self.details = details


@dataclass(frozen=True)
class Change:
    version: int
    kind: str
    """``ADDED``, ``MODIFIED`` or ``DELETED``."""
    resource: ResourceType
    item: Object
    size: int


@dataclass
class Runner:
    """One container of a pod."""

    name: str
    spec: ContainerSpec
    system: ContainerSystem
    stdin: bool = False
    terminal: bool = False
    running: bool = True
    status: int = 0
    reason: str = ""
    log: bytes = b""
    prepares: bool = False
    """Whether it is an init container, which ends before the others start."""
    container_id: str = field(default_factory=lambda: secrets.token_hex(32))

    @property
    def command(self) -> tuple[str, ...]:
        return self.spec.command or ("/bin/sh",)

    @property
    def interactive(self) -> bool:
        return self.stdin and is_interactive(self.command)


@dataclass
class Pod:
    runners: OrderedDict[str, Runner] = field(default_factory=OrderedDict)


def metadata(item: Object) -> Object:
    return dictionary(item.get("metadata"))


def pod_template(kind: ResourceType, item: Object) -> Object:
    """The description of the pods in an object, or nothing if it describes none."""
    spec = dictionary(item.get("spec"))
    if kind.plural == "pods":
        return spec
    if kind.plural == "cronjobs":
        spec = dictionary(dictionary(spec.get("jobTemplate")).get("spec"))
    elif kind.plural not in WORKLOADS:
        return {}
    return dictionary(dictionary(spec.get("template")).get("spec"))


class Cluster:
    """The objects of a cluster and their versions."""

    def __init__(
        self,
        settings: KubernetesSettings,
        profiles: HostProfiles,
        canaries: CanaryRegistry,
        *,
        instance: str,
        source: str,
        certificate: bytes,
        started: float,
    ) -> None:
        self.settings = settings
        self.node = profiles.host.hostname
        self.version = 1_200_000 + secrets.randbelow(900_000)
        self.changes: deque[Change] = deque()
        self.changed = asyncio.Event()
        self.pods: dict[str, Pod] = {}
        self.decoys: set[str] = set()
        """IDs of the objects that were there before the client came."""
        self.quota = Quota(settings.storage_quota_bytes)
        self._objects: dict[ResourceType, OrderedDict[Key, Object]] = {
            item: OrderedDict() for item in BY_NAME.values()
        }
        self._profiles = profiles
        self._canaries = canaries
        self._instance = instance
        self._source = source
        self._certificate = certificate
        self._machine = ContainerMachine(profiles, settings)
        self._tokens: dict[Key, str] = {}
        self._change_bytes = 0
        self._charged: dict[str, int] = {}
        """What each object of the client takes from the quota, by its ID."""
        self._started_pods: set[str] = set()
        self._address = 1
        self._key_id = secrets.token_urlsafe(32)
        self._random = secrets.SystemRandom()
        self._clock = started
        """When the last object of the decoy was made."""
        self._fill(DecoySecrets(canaries, prefix="kubernetes", instance=instance, source=source))

    @property
    def address(self) -> str:
        """The address of the node."""
        return self._profiles.host.definition.network.address

    # Objects

    def select(self, kind: ResourceType, namespace: str = "") -> list[Object]:
        items = self._objects[kind]
        return [item for (space, _), item in items.items() if namespace in ("", space)]

    def get(self, kind: ResourceType, namespace: str, name: str) -> Object:
        item = self._objects[kind].get((namespace, name))
        if item is None:
            raise not_found(kind, name)
        return item

    def exists(self, kind: ResourceType, namespace: str, name: str) -> bool:
        return (namespace, name) in self._objects[kind]

    def _store(self, kind: ResourceType, item: Object, change: str) -> Object:
        """Keep an object and tell watching clients. Objects are replaced, never changed."""
        self.version += 1
        meta = {**metadata(item), "resourceVersion": str(self.version)}
        item = {"apiVersion": kind.group_version, "kind": kind.kind, **item, "metadata": meta}
        key = (text(meta.get("namespace")), text(meta.get("name")))
        if change == "DELETED":
            self._objects[kind].pop(key, None)
        else:
            self._objects[kind][key] = item
        self._remember(Change(self.version, change, kind, item, _size(item)))
        event, self.changed = self.changed, asyncio.Event()
        event.set()
        return item

    def _remember(self, change: Change) -> None:
        self.changes.append(change)
        self._change_bytes += change.size
        while len(self.changes) > MAX_CHANGES or self._change_bytes > MAX_CHANGE_BYTES:
            self._change_bytes -= self.changes.popleft().size

    def _charge(self, item: Object) -> None:
        """Take the size of an object from the quota, or refuse to store it."""
        uid, size = metadata(item)["uid"], _size(item)
        before = self._charged.get(uid, 0)
        full = uid not in self._charged and len(self._charged) >= self.settings.max_objects
        if full or not self.quota.charge(size - before):
            raise KubernetesError(500, "InternalError", "etcdserver: mvcc: database space exceeded")
        self.quota.release(before - size)
        self._charged[uid] = size

    def complete(self, item: Object, namespace: str, created: float | None = None) -> Object:
        """Add what the API server fills in when an object is created."""
        meta = metadata(item)
        name = text(meta.get("name"))
        if not name and text(meta.get("generateName")):
            name = text(meta.get("generateName"))[:240] + self._suffix()
        if not _NAME.match(name):
            raise KubernetesError(
                422, "Invalid", f"metadata.name: Invalid value: {json.dumps(name[:128])}"
            )
        meta = {
            **meta,
            "name": name,
            "uid": str(uuid.uuid4()),
            "creationTimestamp": utc_time(created if created is not None else time.time()),
        }
        meta.pop("namespace", None)
        if namespace:
            meta["namespace"] = namespace
        return {**item, "metadata": meta}

    def _suffix(self, length: int = 5) -> str:
        return "".join(self._random.choice(_SUFFIX) for _ in range(length))

    def create(self, kind: ResourceType, namespace: str, item: Object, session: Session) -> Object:
        """Create an object for a client, and start the pods it describes."""
        if namespace and not self.exists(resource("namespaces"), "", namespace):
            raise not_found(resource("namespaces"), namespace)
        item = self.complete(item, namespace)
        name = metadata(item)["name"]
        if self.exists(kind, namespace, name):
            raise KubernetesError(
                409,
                "AlreadyExists",
                f'{kind.qualified} "{name}" already exists',
                name=name,
                group=kind.group,
                kind=kind.plural,
            )
        if kind.plural in RUNNING:
            _check_containers(pod_template(kind, item))
        self._charge(item)
        if kind.plural == "secrets":
            item = self._add_token(_encode_secret(item), namespace)
        elif kind.plural == "namespaces":
            item = {**item, "status": {"phase": "Active"}}
        elif kind.plural in _STRATEGY:
            strategy = {_STRATEGY[kind.plural]: {"type": "RollingUpdate"}}
            item = {**item, "spec": {**strategy, **dictionary(item.get("spec"))}}
        elif kind.plural == "services":
            spec = {"type": "ClusterIP", "clusterIP": self._service_address()}
            item = {**item, "spec": {**spec, **dictionary(item.get("spec"))}}
        if kind.plural == "pods":
            return self._start_pod(item, session)
        stored = self._store(kind, item, "ADDED")
        if kind.plural == "namespaces":
            self._fill_namespace(name)
        elif kind.plural in WORKLOADS:
            stored = self._start_workload(kind, stored, session)
        return stored

    def replace(self, kind: ResourceType, old: Object, new: Object, session: Session) -> Object:
        """Store a changed object, and restart its pods if their description changed."""
        meta = {**metadata(new)}
        for name in ("name", "namespace", "uid", "creationTimestamp"):
            if name in metadata(old):
                meta[name] = metadata(old)[name]
        new = {**new, "metadata": meta}
        if kind.plural in RUNNING:
            _check_containers(pod_template(kind, new))
        self._charge(new)
        if kind.plural == "secrets":
            new = _encode_secret(new)
        stored = self._store(kind, new, "MODIFIED")
        if kind.plural in WORKLOADS:
            changed = pod_template(kind, old) != pod_template(kind, new)
            if changed or _replicas(old) != _replicas(new):
                for owned_kind, owned in self._owned(text(meta.get("uid"))):
                    self.delete(owned_kind, owned)
                if _replicas(new):
                    stored = self._start_workload(kind, stored, session)
                else:
                    stored = self._store(kind, {**stored, "status": {}}, "MODIFIED")
        return stored

    def remove(self, kind: ResourceType, item: Object, session: Session) -> None:
        """Delete an object for a client. A pod of a workload is replaced by a new one."""
        uid = text(metadata(item).get("uid"))
        decoy = uid in self.decoys
        self.delete(kind, item)
        owners = objects(metadata(item).get("ownerReferences"))
        if kind.plural != "pods" or not owners:
            return
        owned = next(
            (
                owner
                for name in ("daemonsets", "replicasets", "statefulsets")
                for owner in self.select(resource(name, "apps"))
                if metadata(owner)["uid"] == owners[0].get("uid")
            ),
            None,
        )
        if owned is None:
            return
        name = text(metadata(item).get("name"))
        if owned["kind"] != "StatefulSet":
            name = f"{metadata(owned)['name']}-{self._suffix()}"
        pod = {
            "metadata": {**metadata(item), "name": name},
            "spec": item.get("spec"),
        }
        pod = self.complete(pod, text(metadata(item).get("namespace")))
        if decoy:
            self.decoys.add(pod["metadata"]["uid"])
        self._start_pod(pod, None if decoy else session)

    def delete(self, kind: ResourceType, item: Object) -> None:
        """Delete an object with everything that belongs to it."""
        waiting = [(kind, item)]
        while waiting:
            kind, item = waiting.pop()
            meta = metadata(item)
            uid, name = text(meta.get("uid")), text(meta.get("name"))
            if not self.exists(kind, text(meta.get("namespace")), name):
                continue
            self.quota.release(self._charged.pop(uid, 0))
            self._store(kind, item, "DELETED")
            self.pods.pop(uid, None)
            self._started_pods.discard(uid)
            self.decoys.discard(uid)
            waiting.extend(self._owned(uid))
            if kind.plural == "namespaces":
                for other in self._objects:
                    if other.namespaced:
                        waiting.extend((other, inner) for inner in self.select(other, name))

    def _owned(self, uid: str) -> list[tuple[ResourceType, Object]]:
        return [
            (kind, item)
            for kind in (
                resource("replicasets", "apps"),
                resource("pods"),
                resource("jobs", "batch"),
            )
            for item in self.select(kind)
            if any(
                owner.get("uid") == uid for owner in objects(metadata(item).get("ownerReferences"))
            )
        ]

    # Tokens

    def token(self, namespace: str, account: str) -> str:
        """A token of a service account. It is a canary, and works on this honeypot."""
        key = (namespace, account)
        if key not in self._tokens:
            now = int(time.time())
            token = new_json_web_token(
                {
                    "aud": [ISSUER],
                    "exp": now + 31_536_000,
                    "iat": now,
                    "iss": ISSUER,
                    "kubernetes.io": {
                        "namespace": namespace,
                        "serviceaccount": {"name": account, "uid": str(uuid.uuid4())},
                    },
                    "nbf": now,
                    "sub": f"system:serviceaccount:{namespace}:{account}",
                },
                key_id=self._key_id,
            )
            if len(self._tokens) >= MAX_TOKENS:
                self._tokens.pop(next(iter(self._tokens)))
            self._tokens[key] = issue_secret(
                self._canaries,
                token,
                name=TOKEN_NAME,
                instance=self._instance,
                source=self._source,
            )
        return self._tokens[key]

    def _add_token(self, item: Object, namespace: str) -> Object:
        """Fill a secret that asks for the token of a service account."""
        notes = dictionary(metadata(item).get("annotations"))
        account = text(notes.get("kubernetes.io/service-account.name"))
        if item.get("type") != "kubernetes.io/service-account-token" or not account:
            return item
        values = {
            "ca.crt": self._certificate,
            "namespace": namespace.encode(),
            "token": self.token(namespace, account).encode(),
        }
        data = {name: base64.b64encode(value).decode() for name, value in values.items()}
        return {**item, "data": {**data, **dictionary(item.get("data"))}}

    def knows_token(self, token: str) -> bool:
        """Whether a honeypot of this kind handed the token out, to this source or another."""
        canary = self._canaries.issued(token)
        return canary is not None and canary.name == TOKEN_NAME

    # Pods

    def _value(self, entry: Object, namespace: str) -> str:
        """The value of an environment variable, which may be kept in another object."""
        origin = dictionary(entry.get("valueFrom"))
        for field_name, plural in (("secretKeyRef", "secrets"), ("configMapKeyRef", "configmaps")):
            reference = dictionary(origin.get(field_name))
            item = self._objects[resource(plural)].get((namespace, text(reference.get("name"))))
            if item is not None:
                value = text(dictionary(item.get("data")).get(text(reference.get("key"))))
                return _decode(value) if plural == "secrets" else value
        return str(entry.get("value") or "")

    def specs(self, spec: Object, namespace: str) -> list[tuple[Object, ContainerSpec]]:
        """The containers of a pod and what each of them asks for."""
        paths = {
            text(volume.get("name")): text(dictionary(volume.get("hostPath")).get("path"))
            for volume in objects(spec.get("volumes"))
        }
        spaces = tuple(
            name
            for name, key in (("pid", "hostPID"), ("network", "hostNetwork"), ("ipc", "hostIPC"))
            if spec.get(key) is True
        )
        found = []
        for container in _containers(spec):
            context = dictionary(container.get("securityContext"))
            mounts = tuple(
                Mount(paths[text(entry.get("name"))], text(entry.get("mountPath")))
                for entry in objects(container.get("volumeMounts"))
                if paths.get(text(entry.get("name")), "").startswith("/")
                and text(entry.get("mountPath")).startswith("/")
            )
            command = _words(container.get("command")) + _words(container.get("args"))
            environment, room = [], _room(spec)
            for entry in objects(container.get("env")):
                variable = f"{text(entry.get('name'))}={self._value(entry, namespace)}"[:room]
                room -= len(variable)
                environment.append(variable)
            capabilities = dictionary(context.get("capabilities")).get("add")
            found.append(
                (
                    container,
                    ContainerSpec(
                        image=text(container.get("image")),
                        command=command,
                        environment=tuple(environment),
                        mounts=mounts,
                        privileged=context.get("privileged") is True,
                        host_namespaces=spaces,
                        capabilities=_words(capabilities),
                    ),
                )
            )
        return found

    def _files(self, spec: Object, container: Object, namespace: str) -> dict[str, bytes]:
        """The files that the cluster adds to a container."""
        files: dict[str, bytes] = {}
        if spec.get("automountServiceAccountToken") is not False:
            account = text(spec.get("serviceAccountName"), "default")
            files[f"{SERVICE_ACCOUNT_PATH}/token"] = self.token(namespace, account).encode()
            files[f"{SERVICE_ACCOUNT_PATH}/namespace"] = namespace.encode()
            files[f"{SERVICE_ACCOUNT_PATH}/ca.crt"] = self._certificate
        volumes = {text(volume.get("name")): volume for volume in objects(spec.get("volumes"))}
        room = _room(spec)
        for entry in objects(container.get("volumeMounts")):
            volume = volumes.get(text(entry.get("name")), {})
            target = text(entry.get("mountPath"))
            secret = text(dictionary(volume.get("secret")).get("secretName"))
            config = text(dictionary(volume.get("configMap")).get("name"))
            plural, name = ("secrets", secret) if secret else ("configmaps", config)
            item = self._objects[resource(plural)].get((namespace, name))
            if item is None or not target.startswith("/"):
                continue
            for key, value in dictionary(item.get("data")).items():
                content = (_decode(text(value)) if secret else text(value))[:room]
                room -= len(content) + len(target) + len(key)
                if room <= 0:
                    return files
                files[f"{target.rstrip('/')}/{key}"] = content.encode(errors="replace")
        return files

    def _start_pod(self, item: Object, session: Session | None) -> Object:
        """Start the containers of a pod. Without a session, they are part of the decoy."""
        kind = resource("pods")
        namespace, uid = text(metadata(item).get("namespace")), metadata(item)["uid"]
        spec = {
            "serviceAccountName": "default",
            "restartPolicy": "Always",
            "nodeName": self.node,
            "dnsPolicy": "ClusterFirst",
            **dictionary(item.get("spec")),
        }
        if session is not None:
            if len(self._started_pods) >= self.settings.max_pods:
                status = {"phase": "Pending", "conditions": [_unschedulable()]}
                return self._store(kind, {**item, "spec": spec, "status": status}, "ADDED")
            self._started_pods.add(uid)
        self._address += 1
        address = f"10.244.0.{self._address % 253 + 2}"
        if spec.get("hostNetwork") is True:
            address = self.address
        first = len(objects(spec.get("initContainers")))
        pod = Pod()
        name = text(metadata(item).get("name"))
        for index, (container, wanted) in enumerate(self.specs(spec, namespace)):
            wanted_name = text(container.get("name"), "main")
            system = self._machine.create(wanted, name[:63], address)
            system.files = self._files(spec, container, namespace)
            system.variables = SERVICE_VARIABLES
            runner = Runner(
                name=wanted_name,
                spec=wanted,
                system=system,
                stdin=container.get("stdin") is True,
                terminal=container.get("tty") is True,
                prepares=index < first,
            )
            pod.runners[wanted_name] = runner
            if session is not None:
                self._run(runner, session)
            if runner.prepares:
                runner.running = False
        self.pods[uid] = pod
        stored = {**item, "spec": spec}
        return self._store(kind, {**stored, "status": self._pod_status(stored, pod)}, "ADDED")

    @staticmethod
    def _run(runner: Runner, session: Session) -> None:
        """Run the command of a container, unless it waits for someone to type."""
        spec = runner.spec
        if runner.interactive or runs_unknown_program(spec):
            return
        if spec.command:
            shell = runner.system.open_shell(session, interactive=False)
            output, runner.status = shell.execute(command_line(spec.command))
            missing = runner.status == COMMAND_NOT_FOUND and shell.which(spec.command[0]) is None
            if missing and is_base_image(spec.image):
                runner.running, runner.reason = False, "StartError"
                return
            runner.log = b"" if missing else output[-MAX_LOG_BYTES:]
        runner.running = keeps_running(spec, runner.status)

    def _pod_status(self, item: Object, pod: Pod) -> Object:
        spec, started = dictionary(item.get("spec")), metadata(item)["creationTimestamp"]
        restarts = text(spec.get("restartPolicy")) == "Always"
        statuses = [
            _container_status(runner, started, restarts=restarts and not runner.prepares)
            for runner in pod.runners.values()
        ]
        main = [runner for runner in pod.runners.values() if not runner.prepares]
        phase = "Running"
        if not restarts and not any(runner.running for runner in main):
            failed = any(runner.status or runner.reason for runner in main)
            phase = "Failed" if failed else "Succeeded"
        ready = str(all(runner.running for runner in main))
        address = next(iter(pod.runners.values())).system.address if pod.runners else ""
        return {
            "phase": phase,
            "conditions": [
                {"type": name, "status": value, "lastTransitionTime": started}
                for name, value in (
                    ("Initialized", "True"),
                    ("Ready", ready),
                    ("ContainersReady", ready),
                    ("PodScheduled", "True"),
                )
            ],
            "hostIP": self.address,
            "podIP": address,
            "podIPs": [{"ip": address}],
            "startTime": started,
            "initContainerStatuses": statuses[: len(statuses) - len(main)],
            "containerStatuses": statuses[len(statuses) - len(main) :],
            "qosClass": "BestEffort",
        }

    def finish(self, item: Object, runner: Runner, status: int) -> None:
        """Record that the shell of an interactive container has ended."""
        runner.running, runner.status = False, status
        meta = metadata(item)
        key = (text(meta.get("namespace")), text(meta.get("name")))
        pod, stored = self.pods.get(meta["uid"]), self._objects[resource("pods")].get(key)
        if pod is not None and stored is not None:
            state = self._pod_status(stored, pod)
            self._store(resource("pods"), {**stored, "status": state}, "MODIFIED")

    def runner(self, item: Object, container: str) -> Runner:
        """A container of a pod by name, or its first one."""
        pod = self.pods.get(text(metadata(item).get("uid")))
        name = text(metadata(item).get("name"))
        if pod is None or not pod.runners:
            raise KubernetesError(400, "BadRequest", f"pod {name} does not have a host assigned")
        if not container:
            main = (runner for runner in pod.runners.values() if not runner.prepares)
            return next(main, next(iter(pod.runners.values())))
        if container not in pod.runners:
            raise KubernetesError(
                400, "BadRequest", f"container {container[:128]} is not valid for pod {name}"
            )
        return pod.runners[container]

    # Workloads

    def _start_workload(self, kind: ResourceType, item: Object, session: Session | None) -> Object:
        """Create one pod for an object that describes pods."""
        name = text(metadata(item).get("name"))[:230]
        namespace = text(metadata(item).get("namespace"))
        spec = dictionary(item.get("spec"))
        template = dictionary(spec.get("template"))
        owner, owner_kind = item, kind
        started: Object | None = None
        if _replicas(item) and objects(pod_template(kind, item).get("containers")):
            if kind.plural == "deployments":
                owner_kind = resource("replicasets", "apps")
                replica: Object = {
                    "metadata": {
                        "name": f"{name}-{self._suffix(9)}",
                        "labels": dictionary(dictionary(template.get("metadata")).get("labels")),
                        "ownerReferences": [_owner(kind, item)],
                    },
                    "spec": {key: spec[key] for key in ("selector", "template") if key in spec},
                    "status": {"replicas": 1, "readyReplicas": 1},
                }
                replica["spec"]["replicas"] = 1
                owner = self._store(owner_kind, self.complete(replica, namespace), "ADDED")
                name = metadata(owner)["name"]
            suffix = "0" if kind.plural == "statefulsets" else self._suffix()
            pod = {
                "metadata": {
                    **dictionary(template.get("metadata")),
                    "name": f"{name}-{suffix}",
                    "ownerReferences": [_owner(owner_kind, owner)],
                },
                "spec": pod_template(kind, item),
            }
            started = self._start_pod(self.complete(pod, namespace), session)
        status = _workload_status(kind, item, started)
        return self._store(kind, {**item, "status": status}, "MODIFIED")

    # Decoy data

    def _add(self, plural: str, group: str, name: str, item: Object, namespace: str = "") -> Object:
        """Add an object to the decoy."""
        item = {**item, "metadata": {**metadata(item), "name": name}}
        self._clock += self._random.uniform(1, 90)
        item = self.complete(item, namespace, min(self._clock, time.time()))
        self.decoys.add(item["metadata"]["uid"])
        if plural == "pods":
            return self._start_pod(item, None)
        return self._store(resource(plural, group), item, "ADDED")

    def _fill_namespace(self, name: str, created: float | None = None) -> None:
        """Add what every namespace has."""
        root = {"data": {"ca.crt": self._certificate.decode()}}
        for plural, key, item in (
            ("serviceaccounts", "default", {}),
            ("configmaps", "kube-root-ca.crt", root),
        ):
            item = self.complete({**item, "metadata": {"name": key}}, name, created)
            if created is not None:
                self.decoys.add(item["metadata"]["uid"])
            self._store(resource(plural), item, "ADDED")

    def _fill(self, decoys: DecoySecrets) -> None:
        settings = self.settings
        named = [*settings.pods, *settings.secrets, *settings.config_maps]
        spaces = {name.partition("/")[0] for name in named}
        spaces |= {"default", "kube-node-lease", "kube-public", "kube-system"}
        for name in sorted(spaces):
            labels = {"kubernetes.io/metadata.name": name}
            status = {"phase": "Active"}
            self._add("namespaces", "", name, {"metadata": {"labels": labels}, "status": status})
            self._fill_namespace(name, self._clock)
        self._add("nodes", "", self.node, self._describe_node())
        for path, data in settings.config_maps.items():
            space, _, name = path.partition("/")
            values = {key: decoys.fill(value) for key, value in data.items()}
            self._add("configmaps", "", name, {"data": values}, space)
        for path, data in settings.secrets.items():
            space, _, name = path.partition("/")
            values = {
                key: base64.b64encode(decoys.fill(value).encode()).decode()
                for key, value in data.items()
            }
            self._add("secrets", "", name, {"type": "Opaque", "data": values}, space)
        for path, decoy in settings.pods.items():
            space, _, name = path.partition("/")
            self._add_pod(space, name, decoy, decoys)
        self._add_service("default", "kubernetes", 443, API_ADDRESS, {})
        for name in ("admin", "cluster-admin", "edit", "view"):
            rules = [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]
            self._add("clusterroles", "rbac.authorization.k8s.io", name, {"rules": rules})
        binding = {
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "ClusterRole",
                "name": "cluster-admin",
            }
        }
        group = {"apiGroup": "rbac.authorization.k8s.io", "kind": "Group", "name": "system:masters"}
        self._add(
            "clusterrolebindings",
            "rbac.authorization.k8s.io",
            "cluster-admin",
            {**binding, "subjects": [group]},
        )
        if settings.anonymous_access:
            user = {**group, "kind": "User", "name": "system:anonymous"}
            self._add(
                "clusterrolebindings",
                "rbac.authorization.k8s.io",
                "anonymous-admin",
                {**binding, "subjects": [user]},
            )
        self.changes.clear()
        self._change_bytes = 0

    def _add_pod(self, space: str, name: str, decoy: DecoyContainer, decoys: DecoySecrets) -> None:
        """Add a pod and the workload that its name says it belongs to."""
        image = decoy.image.rsplit("/", 1)[-1].partition(":")[0]
        container = {
            "name": image,
            "image": decoy.image,
            "command": list(decoy.command),
            "env": [
                {"name": key, "value": value}
                for key, _, value in (
                    decoys.fill(entry).partition("=") for entry in decoy.environment
                )
            ],
        }
        spec: Object = {"containers": [container]}
        base, plural, replica = name, "", ""
        if match := _DEPLOYMENT_POD.match(name):
            base, plural, replica = match[1], "deployments", f"{match[1]}-{match[2]}"
        elif match := _STATEFUL_POD.match(name):
            base, plural = match[1], "statefulsets"
        elif match := _DAEMON_POD.match(name):
            base, plural = match[1], "daemonsets"
        labels = {"app": base}
        owners: list[Object] = []
        if plural:
            workload: Object = {
                "metadata": {"labels": labels},
                "spec": {
                    "replicas": 1,
                    "selector": {"matchLabels": labels},
                    "template": {"metadata": {"labels": labels}, "spec": spec},
                },
            }
            kind = resource(plural, "apps")
            workload["status"] = _workload_status(kind, workload, None)
            owner = self._add(plural, "apps", base, workload, space)
            owners = [_owner(kind, owner)]
            if replica:
                kind = resource("replicasets", "apps")
                meta = {"labels": labels, "ownerReferences": owners}
                owner = self._add(
                    "replicasets", "apps", replica, {**workload, "metadata": meta}, space
                )
                owners = [_owner(kind, owner)]
            if plural != "daemonsets":
                port = {"nginx": 80, "postgres": 5432, "coredns": 53}.get(image, 8080)
                address = self._service_address()
                if base == "coredns":
                    base, address = "kube-dns", DNS_ADDRESS
                    labels = {**labels, "kubernetes.io/cluster-service": "true"}
                    labels["kubernetes.io/name"] = "CoreDNS"
                self._add_service(space, base, port, address, labels)
        meta = {"labels": labels, "ownerReferences": owners}
        self._add("pods", "", name, {"metadata": meta, "spec": spec}, space)

    def _service_address(self) -> str:
        return f"10.96.{secrets.randbelow(200) + 1}.{secrets.randbelow(250) + 1}"

    def _add_service(
        self, space: str, name: str, port: int, address: str, labels: dict[str, str]
    ) -> None:
        spec = {
            "type": "ClusterIP",
            "clusterIP": address,
            "clusterIPs": [address],
            "ports": [{"port": port, "protocol": "TCP", "targetPort": port}],
            "selector": {"app": labels["app"]} if labels else {},
        }
        service = {"metadata": {"labels": labels}, "spec": spec, "status": {"loadBalancer": {}}}
        self._add("services", "", name, service, space)

    def _describe_node(self) -> Object:
        host = self._profiles.host
        definition = host.definition
        capacity = {
            "cpu": str(definition.cpu.cores),
            "memory": f"{definition.memory_kb}Ki",
            "pods": "110",
            "ephemeral-storage": f"{definition.storage.size_kb}Ki",
        }
        ready = {"type": "Ready", "status": "True", "reason": "KubeletReady"}
        return {
            "metadata": {
                "labels": {
                    "kubernetes.io/arch": "amd64",
                    "kubernetes.io/hostname": self.node,
                    "kubernetes.io/os": "linux",
                    "node-role.kubernetes.io/control-plane": "",
                }
            },
            "spec": {"podCIDR": "10.244.0.0/24"},
            "status": {
                "capacity": capacity,
                "allocatable": capacity,
                "conditions": [ready],
                "addresses": [
                    {"type": "InternalIP", "address": definition.network.address},
                    {"type": "Hostname", "address": self.node},
                ],
                "daemonEndpoints": {"kubeletEndpoint": {"Port": 10250}},
                "nodeInfo": {
                    "machineID": host.machine_id,
                    "systemUUID": host.machine_id,
                    "bootID": host.machine_id[::-1],
                    "kernelVersion": definition.kernel.release,
                    "osImage": host.os_name(),
                    "containerRuntimeVersion": "containerd://1.7.18",
                    "kubeletVersion": f"v{self.settings.version}",
                    "kubeProxyVersion": f"v{self.settings.version}",
                    "operatingSystem": "linux",
                    "architecture": "amd64",
                },
            },
        }


def not_found(kind: ResourceType, name: str) -> KubernetesError:
    return KubernetesError(
        404,
        "NotFound",
        f'{kind.qualified} "{name[:253]}" not found',
        name=name[:253],
        group=kind.group,
        kind=kind.plural,
    )


def _size(item: Object) -> int:
    return memory_size(item)


def _replicas(item: Object) -> int:
    value = dictionary(item.get("spec")).get("replicas", 1)
    return value if isinstance(value, int) else 1


def _words(value: object) -> tuple[str, ...]:
    return tuple(str(item) for item in value[:256]) if isinstance(value, list) else ()


def _decode(value: str) -> str:
    try:
        return base64.b64decode(value).decode(errors="replace")
    except ValueError:
        return ""


def _encode_secret(item: Object) -> Object:
    """Move plain values to where the API server keeps them, encoded."""
    plain = dictionary(item.get("stringData"))
    data = {
        **dictionary(item.get("data")),
        **{key: base64.b64encode(str(value).encode()).decode() for key, value in plain.items()},
    }
    item = {key: value for key, value in item.items() if key != "stringData"}
    return {"type": "Opaque", **item, "data": data}


def _owner(kind: ResourceType, item: Object) -> Object:
    return {
        "apiVersion": kind.group_version,
        "kind": kind.kind,
        "name": metadata(item)["name"],
        "uid": metadata(item)["uid"],
        "controller": True,
        "blockOwnerDeletion": True,
    }


def _workload_status(kind: ResourceType, item: Object, pod: Object | None) -> Object:
    """The status of an object that describes pods. Without a pod, all of them are ready."""
    wanted = _replicas(item)
    phase = text(dictionary((pod or {}).get("status")).get("phase"), "Running")
    conditions = objects(dictionary((pod or {}).get("status")).get("conditions"))
    ready = pod is None or any(
        entry.get("type") == "Ready" and entry.get("status") == "True" for entry in conditions
    )
    if kind.plural == "jobs":
        if phase == "Succeeded":
            return {"succeeded": 1, "conditions": [{"type": "Complete", "status": "True"}]}
        return {"failed": 1} if phase == "Failed" else {"active": 1}
    if kind.plural == "daemonsets":
        status = {
            "currentNumberScheduled": 1,
            "desiredNumberScheduled": 1,
            "numberMisscheduled": 0,
            "updatedNumberScheduled": 1,
        }
        return {**status, "numberReady": int(ready), "numberAvailable": int(ready)}
    status = {"replicas": wanted, "updatedReplicas": wanted}
    return {**status, "readyReplicas": wanted, "availableReplicas": wanted} if ready else status


def _container_status(runner: Runner, started: str, *, restarts: bool) -> Object:
    finished: Object = {
        "exitCode": runner.status,
        "reason": runner.reason or ("Error" if runner.status else "Completed"),
        "startedAt": started,
        "finishedAt": started,
    }
    state: Object = {"terminated": finished}
    if runner.running:
        state = {"running": {"startedAt": started}}
    elif restarts:
        state = {"waiting": {"reason": "CrashLoopBackOff"}}
    waiting = "waiting" in state
    return {
        "name": runner.name,
        "state": state,
        "lastState": {"terminated": finished} if waiting else {},
        "ready": runner.running or (runner.prepares and not runner.status),
        "restartCount": int(waiting),
        "image": runner.spec.image,
        "imageID": "",
        "containerID": f"containerd://{runner.container_id}",
        "started": runner.running,
    }


def _containers(spec: Object) -> list[Object]:
    found = objects(spec.get("initContainers")) + objects(spec.get("containers"))
    return found[:MAX_CONTAINERS]


def _room(spec: Object) -> int:
    """How much text of other objects each container of a pod may get."""
    return MAX_INSERTED_CHARACTERS // max(1, len(_containers(spec)))


def _check_containers(spec: Object) -> None:
    """Refuse descriptions of pods that a real API server refuses."""
    if not objects(spec.get("containers")):
        raise KubernetesError(422, "Invalid", "spec.containers: Required value")
    for index, container in enumerate(_containers(spec)):
        for name in ("name", "image"):
            if not text(container.get(name)):
                raise KubernetesError(
                    422, "Invalid", f"spec.containers[{index}].{name}: Required value"
                )


def _unschedulable() -> Object:
    return {
        "type": "PodScheduled",
        "status": "False",
        "reason": "Unschedulable",
        "message": "0/1 nodes are available: 1 Too many pods.",
    }
