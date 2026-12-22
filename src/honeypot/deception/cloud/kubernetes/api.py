"""The requests that the API server and the kubelet answer."""

import asyncio
import base64
import binascii
import json
import time
import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from urllib.parse import unquote

from honeypot.deception.cloud.common import JSON_TYPE, load_json, utc_time
from honeypot.deception.cloud.containers import (
    COMMAND_NOT_FOUND,
    command_findings,
    command_line,
    enumeration,
    is_interactive,
    missing_command,
    spec_findings,
)
from honeypot.deception.cloud.kubernetes.cluster import (
    DNS_ADDRESS,
    ISSUER,
    RUNNING,
    Cluster,
    KubernetesError,
    Runner,
    metadata,
    not_found,
    pod_template,
)
from honeypot.deception.cloud.kubernetes.documents import (
    is_small,
    json_patch,
    matches,
    merge,
    openapi_paths,
    read_document,
    strategic_merge,
)
from honeypot.deception.cloud.kubernetes.resources import (
    BY_NAME,
    GROUPS,
    RESOURCES,
    Object,
    ResourceType,
    dictionary,
    resource,
    table,
    text,
)
from honeypot.deception.cloud.kubernetes.settings import KubernetesSettings
from honeypot.deception.cloud.kubernetes.websocket import (
    ChannelStream,
    accept_value,
    choose_protocol,
)
from honeypot.deception.cloud.streams import (
    MAX_WAIT_SECONDS,
    EarlyStream,
    converse,
    opening_command,
)
from honeypot.deception.iot.common import EVIDENCE_LIMIT, Enumeration, Finding
from honeypot.deception.remote.common import to_terminal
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

TEXT_TYPE = "text/plain; charset=utf-8"
OPENAPI_TYPE = "application/com.github.proto-openapi.spec.v2.v1.0+protobuf"
MAX_PARAMETERS = 300
PUBLIC_PATHS = frozenset({"/healthz", "/livez", "/readyz", "/version"})
"""What a cluster tells everyone, whatever its rules are."""
_ROLES = frozenset({"clusterrolebindings", "clusterroles", "rolebindings", "roles"})
_WEBHOOKS = frozenset({"mutatingwebhookconfigurations", "validatingwebhookconfigurations"})
_VERBS = {"GET": "get", "POST": "create", "PUT": "update", "PATCH": "patch", "DELETE": "delete"}


@dataclass(frozen=True)
class User:
    name: str
    groups: tuple[str, ...]

    @property
    def is_anonymous(self) -> bool:
        return self.name == "system:anonymous"


ANONYMOUS = User("system:anonymous", ("system:unauthenticated",))


@dataclass
class Call:
    """One request and what it turned out to be."""

    request: HTTPRequest
    cluster: Cluster
    session: Session
    user: User
    parameters: list[tuple[str, str]] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    enumerations: list[Enumeration] = field(default_factory=list)
    resource: str = ""

    def parameter(self, name: str) -> str:
        return next((value for key, value in self.parameters if key == name), "")

    def values(self, name: str) -> tuple[str, ...]:
        return tuple(value for key, value in self.parameters if key == name)

    def flag(self, name: str) -> bool:
        return self.parameter(name).lower() in ("1", "true")

    def document(self) -> object:
        return read_document(self.request.body, self.request.header("content-type") or "")

    def object(self) -> Object:
        value = self.document()
        if not isinstance(value, dict):
            raise KubernetesError(
                400, "BadRequest", "the object provided is unrecognized (must be of type Object)"
            )
        return value

    def enumerate(self, rule_id: str, description: str) -> None:
        self.enumerations.append(enumeration(rule_id, description))

    def find(
        self, rule_id: str, category: str, description: str, confidence: str, evidence: str
    ) -> None:
        self.findings.append(
            Finding(rule_id, category, description, confidence, evidence[:EVIDENCE_LIMIT])
        )


@dataclass(frozen=True)
class Target:
    """What the path of a request is about."""

    kind: ResourceType
    namespace: str = ""
    name: str = ""
    subresource: str = ""
    rest: str = ""


def reply(value: object, status: int = 200) -> Response:
    body = json.dumps(value, separators=(",", ":")).encode() + b"\n"
    return Response(status, JSON_TYPE, (), body)


def plain(value: str, status: int = 200) -> Response:
    return Response(status, TEXT_TYPE, (), value.encode(errors="replace"))


def failure(error: KubernetesError) -> Response:
    status: Object = {
        "kind": "Status",
        "apiVersion": "v1",
        "metadata": {},
        "status": "Failure",
        "message": error.message,
        "reason": error.reason,
        "details": {key: value for key, value in error.details.items() if value},
        "code": error.code,
    }
    if error.code == 401:
        del status["details"]
    return reply(status, error.code)


def read_query(query: str) -> list[tuple[str, str]]:
    return list(parse_urlencoded(query.encode(errors="replace")))[:MAX_PARAMETERS]


class KubernetesAPI:
    """The API server."""

    def __init__(self, settings: KubernetesSettings, built: float) -> None:
        self.settings = settings
        major, minor, _ = settings.version.split(".")
        self.version = {
            "major": major,
            "minor": minor,
            "gitVersion": f"v{settings.version}",
            "gitCommit": uuid.uuid4().hex + uuid.uuid4().hex[:8],
            "gitTreeState": "clean",
            "buildDate": utc_time(built),
            "goVersion": "go1.21.11",
            "compiler": "gc",
            "platform": "linux/amd64",
        }

    async def handle(self, call: Call) -> Answer:
        path = unquote(call.request.path, errors="replace")
        call.resource = path
        try:
            return await self._answer(call, path)
        except KubernetesError as error:
            return failure(error)

    async def _answer(self, call: Call, path: str) -> Answer:
        method = "GET" if call.request.method == "HEAD" else call.request.method
        parts = [part for part in path.split("/") if part]
        target = self._target(parts)
        allowed = self.settings.anonymous_access or not call.user.is_anonymous
        if not allowed and path.rstrip("/") not in PUBLIC_PATHS:
            raise _forbidden(call, method, path, target)
        if target is not None:
            return await self._resource(call, method, target)
        if method != "GET":
            raise KubernetesError(
                405,
                "MethodNotAllowed",
                "the server does not allow this method on the requested resource",
            )
        return self._document(call, path.rstrip("/") or "/", parts)

    # Documents about the server

    def _document(self, call: Call, path: str, parts: list[str]) -> Answer:
        if path == "/version":
            call.enumerate("kubernetes-version", "Asked for the version of the cluster")
            return reply(self.version)
        if parts and parts[0] in ("healthz", "livez", "readyz"):
            return plain("ok")
        discovery = self._discovery(parts)
        if path == "/":
            discovery = {
                "paths": [
                    "/api",
                    "/api/v1",
                    "/apis",
                    *self._group_paths(),
                    "/healthz",
                    "/livez",
                    "/metrics",
                    "/openapi/v2",
                    "/openapi/v3",
                    "/readyz",
                    "/version",
                ]
            }
        if discovery is not None:
            call.enumerate("kubernetes-api-discovery", "Asked which resources the cluster has")
            return reply(discovery)
        if path == "/metrics":
            labels = ",".join(
                f'{name}="{self.version[key]}"'
                for name, key in (
                    ("git_version", "gitVersion"),
                    ("major", "major"),
                    ("minor", "minor"),
                    ("platform", "platform"),
                )
            )
            return plain(
                "# HELP kubernetes_build_info [BETA] A metric with a constant '1' value labeled by "
                "major, minor, git version, git commit, git tree state, build date, Go version, "
                "and compiler from which Kubernetes was built, and platform on which it is "
                "running.\n# TYPE kubernetes_build_info gauge\n"
                f"kubernetes_build_info{{{labels}}} 1\n"
            )
        if path == "/openid/v1/jwks":
            return reply({"keys": []})
        if path == "/.well-known/openid-configuration":
            return reply(
                {
                    "issuer": ISSUER,
                    "jwks_uri": f"{ISSUER}/openid/v1/jwks",
                    "response_types_supported": ["id_token"],
                    "subject_types_supported": ["public"],
                    "id_token_signing_alg_values_supported": ["RS256"],
                }
            )
        if parts[:1] == ["openapi"]:
            return self._openapi(call, parts[1:])
        return plain("404 page not found\n", 404)

    @staticmethod
    def _group_paths() -> list[str]:
        return [path for group in GROUPS for path in (f"/apis/{group}", f"/apis/{group}/v1")]

    def _discovery(self, parts: list[str]) -> Object | None:
        """What clients read to learn the resources of the server."""
        if parts == ["api"]:
            return {
                "kind": "APIVersions",
                "versions": ["v1"],
                "serverAddressByClientCIDRs": [
                    {"clientCIDR": "0.0.0.0/0", "serverAddress": "10.0.2.15:6443"}
                ],
            }
        if parts == ["apis"]:
            groups = [_describe_group(group) for group in GROUPS]
            return {"kind": "APIGroupList", "apiVersion": "v1", "groups": groups}
        if len(parts) == 2 and parts[0] == "apis" and parts[1] in GROUPS:
            return {"kind": "APIGroup", "apiVersion": "v1", **_describe_group(parts[1])}
        group = _group_of(parts)
        if group is None or len(parts) != (3 if group else 2):
            return None
        entries = [entry for item in RESOURCES if item.group == group for entry in item.describe()]
        version = f"{group}/v1" if group else "v1"
        return {
            "kind": "APIResourceList",
            "apiVersion": "v1",
            "groupVersion": version,
            "resources": entries,
        }

    def _openapi(self, call: Call, parts: list[str]) -> Answer:
        information = {"title": "Kubernetes", "version": self.version["gitVersion"]}
        if parts == ["v2"] and "protobuf" in (call.request.header("accept") or ""):
            return Response(200, OPENAPI_TYPE, (), _openapi_v2(information))
        if parts == ["v2"]:
            return reply({"swagger": "2.0", "info": information, "paths": {}})
        if parts == ["v3"]:
            paths = ["api/v1", *(f"apis/{group}/v1" for group in GROUPS)]
            return reply(
                {"paths": {path: {"serverRelativeURL": f"/openapi/v3/{path}"} for path in paths}}
            )
        group = _group_of(parts[1:])
        if parts[:1] != ["v3"] or group is None:
            return plain("404 page not found\n", 404)
        prefix = f"/apis/{group}/v1" if group else "/api/v1"
        kinds = [
            (
                f"{prefix}/{'namespaces/{namespace}/' if item.namespaced else ''}"
                f"{item.plural}/{{name}}",
                item.group_version,
                item.kind,
            )
            for item in RESOURCES
            if item.group == group
        ]
        return reply(
            {
                "openapi": "3.0.0",
                "info": information,
                "paths": openapi_paths(kinds),
                "components": {"schemas": {}},
            }
        )

    # Objects

    @staticmethod
    def _target(parts: list[str]) -> Target | None:
        group = _group_of(parts)
        if group is None:
            return None
        rest = parts[3:] if group else parts[2:]
        namespace = ""
        if len(rest) >= 3 and rest[0] == "namespaces" and rest[2] not in ("finalize", "status"):
            namespace, rest = rest[1], rest[2:]
        if not rest or (group, rest[0]) not in BY_NAME:
            return None
        kind = BY_NAME[group, rest[0]]
        name = rest[1] if len(rest) > 1 else ""
        if name and kind.namespaced and not namespace:
            return None
        return Target(
            kind,
            namespace if kind.namespaced else "",
            name,
            rest[2] if len(rest) > 2 else "",
            "/".join(rest[3:]),
        )

    async def _resource(self, call: Call, method: str, target: Target) -> Answer:
        kind = target.kind
        if "create" in kind.verbs and len(kind.verbs) == 1:
            if method != "POST" or target.name:
                raise _not_allowed()
            return self._review(call, kind)
        if target.subresource and target.subresource != "status":
            return await self._subresource(call, method, target)
        if method == "GET":
            if target.name and not call.flag("watch"):
                return self._get(call, target)
            return self._list(call, target)
        if method == "POST" and not target.name:
            return self._create(call, target)
        if method in ("PUT", "PATCH") and target.name:
            return self._change(call, target, method)
        if method == "DELETE":
            return self._delete(call, target)
        raise _not_allowed()

    @staticmethod
    def _observe_read(call: Call, target: Target) -> None:
        plural = target.kind.plural
        if plural == "secrets":
            call.find(
                "kubernetes-secret-read",
                "credential_access",
                "Read the secrets of the cluster",
                "high",
                call.resource,
            )
        else:
            call.enumerate(f"kubernetes-read-{plural}", f"Read the {plural} of the cluster")

    def _get(self, call: Call, target: Target) -> Answer:
        self._observe_read(call, target)
        item = call.cluster.get(target.kind, target.namespace, target.name)
        if _wants_table(call.request):
            return reply(table(target.kind, [item], str(call.cluster.version)))
        return reply(item)

    def _list(self, call: Call, target: Target) -> Answer:
        cluster, kind = call.cluster, target.kind
        labels, fields = call.parameter("labelSelector"), call.parameter("fieldSelector")
        if target.name:
            fields = f"metadata.name={target.name}"
        if call.flag("watch"):
            if call.parameter("sendInitialEvents"):
                raise KubernetesError(
                    422,
                    "Invalid",
                    'ListOptions.meta.k8s.io "" is invalid: sendInitialEvents: Forbidden: '
                    "sendInitialEvents is forbidden for watch unless the WatchList feature gate is "
                    "enabled",
                )
            return StreamingResponse(200, JSON_TYPE, (), self._watch(call, target, labels, fields))
        self._observe_read(call, target)
        items = [
            item for item in cluster.select(kind, target.namespace) if matches(item, labels, fields)
        ]
        version = str(cluster.version)
        if _wants_table(call.request):
            return reply(table(kind, items, version))
        hidden = ("apiVersion", "kind")
        return reply(
            {
                "kind": f"{kind.kind}List",
                "apiVersion": kind.group_version,
                "metadata": {"resourceVersion": version},
                "items": [
                    {key: value for key, value in item.items() if key not in hidden}
                    for item in items
                ],
            }
        )

    @staticmethod
    async def _watch(call: Call, target: Target, labels: str, fields: str) -> AsyncIterator[bytes]:
        """Tell the client what changes, until it has waited long enough."""
        cluster, kind = call.cluster, target.kind
        as_table = _wants_table(call.request)

        def line(change: str, item: Object) -> bytes:
            shown = table(kind, [item], str(cluster.version)) if as_table else item
            return (
                json.dumps({"type": change, "object": shown}, separators=(",", ":")).encode()
                + b"\n"
            )

        def is_wanted(item: Object) -> bool:
            space = text(metadata(item).get("namespace"))
            return target.namespace in ("", space) and matches(item, labels, fields)

        wanted = call.parameter("timeoutSeconds")
        seconds = min(float(wanted), MAX_WAIT_SECONDS) if _is_number(wanted) else MAX_WAIT_SECONDS
        until = time.monotonic() + seconds
        since = call.parameter("resourceVersion")
        seen = int(since) if _is_number(since) else 0
        if not seen:
            seen = cluster.version
            for item in cluster.select(kind, target.namespace):
                if is_wanted(item):
                    yield line("ADDED", item)
        while True:
            event = cluster.changed
            for change in list(cluster.changes):
                if change.version > seen and change.resource is kind and is_wanted(change.item):
                    yield line(change.kind, change.item)
            seen = max(seen, cluster.version)
            remaining = until - time.monotonic()
            if remaining <= 0 or not await _wait(event, remaining):
                return

    def _create(self, call: Call, target: Target) -> Answer:
        kind, item = target.kind, call.object()
        _check_kind(kind, item)
        namespace = target.namespace
        if kind.namespaced and not namespace:
            raise KubernetesError(405, "MethodNotAllowed", "an object needs a namespace")
        self._observe_write(call, kind, namespace, item, "Created")
        if call.parameter("dryRun"):
            return reply(_with_type(kind, call.cluster.complete(item, namespace)), 201)
        return reply(call.cluster.create(kind, namespace, item, call.session), 201)

    def _change(self, call: Call, target: Target, method: str) -> Answer:
        cluster, kind = call.cluster, target.kind
        content_type = call.request.header("content-type") or ""
        change = call.document()
        old: Object | None = None
        if cluster.exists(kind, target.namespace, target.name):
            old = cluster.get(kind, target.namespace, target.name)
        elif "apply-patch" not in content_type:
            raise not_found(kind, target.name)
        new = _changed(old or {}, change, method, content_type)
        _check_kind(kind, new)
        if target.subresource == "status" and old is not None:
            new = {**old, "status": new.get("status")}
        if old is None:
            new = {**new, "metadata": {**metadata(new), "name": target.name}}
        described = old is None or pod_template(kind, old) != pod_template(kind, new)
        if described or kind.plural not in RUNNING:
            self._observe_write(call, kind, target.namespace, new, "Changed")
        if call.parameter("dryRun"):
            return reply(_with_type(kind, new))
        if old is None:
            return reply(cluster.create(kind, target.namespace, new, call.session), 201)
        return reply(cluster.replace(kind, old, new, call.session))

    @staticmethod
    def _observe_write(
        call: Call, kind: ResourceType, namespace: str, item: Object, action: str
    ) -> None:
        """Recognise objects that run something or give someone more rights."""
        name = text(metadata(item).get("name")) or text(metadata(item).get("generateName"))
        subject = f"{kind.kind} {namespace + '/' if namespace else ''}{name}"
        if kind.plural in RUNNING:
            specs = [spec for _, spec in call.cluster.specs(pod_template(kind, item), namespace)]
            shown = "; ".join(f"{spec.image} {spec.command_line}".strip() for spec in specs)
            call.find(
                "kubernetes-workload-create",
                "container_deployment",
                f"{action} an object that runs containers",
                "medium",
                f"{subject}: {shown}",
            )
            if kind.plural in ("cronjobs", "daemonsets"):
                call.find(
                    "kubernetes-persistent-workload",
                    "persistence",
                    f"{action} an object that runs containers again and again, or on every node",
                    "medium",
                    f"{subject}: {shown}",
                )
            for spec in specs:
                call.findings.extend(spec_findings(spec))
        elif kind.plural in _ROLES:
            detail = {key: item[key] for key in ("roleRef", "subjects", "rules") if key in item}
            call.find(
                "kubernetes-role-change",
                "privilege_escalation",
                f"{action} an object that gives rights in the cluster",
                "high",
                f"{subject}: {json.dumps(detail)}",
            )
        elif kind.plural in _WEBHOOKS:
            call.find(
                "kubernetes-webhook-change",
                "persistence",
                f"{action} a webhook that sees or changes every new object",
                "high",
                f"{subject}: {json.dumps(item.get('webhooks'))}",
            )

    def _delete(self, call: Call, target: Target) -> Answer:
        cluster, kind = call.cluster, target.kind
        options = call.object() if call.request.body.strip() else {}
        if target.name:
            items = [cluster.get(kind, target.namespace, target.name)]
        else:
            labels, fields = call.parameter("labelSelector"), call.parameter("fieldSelector")
            items = [
                item
                for item in cluster.select(kind, target.namespace)
                if matches(item, labels, fields)
            ]
        if any(metadata(item)["uid"] in cluster.decoys for item in items):
            call.find(
                "kubernetes-object-delete",
                "service_disruption",
                f"Deleted {kind.plural} that belong to the cluster",
                "high",
                call.resource,
            )
        if not call.parameter("dryRun") and not options.get("dryRun"):
            for item in items:
                cluster.remove(kind, item, call.session)
        if target.name and kind.plural == "pods":
            ended = {**metadata(items[0]), "deletionTimestamp": utc_time(time.time())}
            return reply({**items[0], "metadata": ended})
        details: Object = {"kind": kind.plural}
        if target.name:
            details |= {"name": target.name, "uid": metadata(items[0])["uid"]}
        if kind.group:
            details["group"] = kind.group
        return reply(
            {
                "kind": "Status",
                "apiVersion": "v1",
                "metadata": {},
                "status": "Success",
                "details": details,
            }
        )

    # Rights

    def _review(self, call: Call, kind: ResourceType) -> Answer:
        item = call.object()
        spec = dictionary(item.get("spec"))
        status: Object
        user = {"username": call.user.name, "groups": list(call.user.groups)}
        call.enumerate("kubernetes-permission-check", "Asked what the client may do")
        everything = ["*"]
        if kind.plural == "selfsubjectreviews":
            status = {"userInfo": user}
        elif kind.plural == "selfsubjectaccessreviews":
            status = {"allowed": True, "reason": "RBAC: allowed by ClusterRole cluster-admin"}
        elif kind.plural == "selfsubjectrulesreviews":
            rule = {"verbs": everything, "apiGroups": everything, "resources": everything}
            status = {
                "resourceRules": [rule],
                "nonResourceRules": [{"verbs": everything, "nonResourceURLs": everything}],
                "incomplete": False,
            }
        else:
            token = text(spec.get("token"))
            claims = token_claims(token)
            found = find_user(call.cluster, token)
            status = {"authenticated": found is not None}
            if found is not None:
                status["user"] = {"username": found.name, "groups": list(found.groups)}
            elif claims:
                status["error"] = (
                    "[invalid bearer token, square/go-jose: error in cryptographic primitive]"
                )
        created = {"creationTimestamp": None}
        return reply(_with_type(kind, {"metadata": created, "spec": spec, "status": status}), 201)

    # What lies below an object

    async def _subresource(self, call: Call, method: str, target: Target) -> Answer:
        cluster, kind, name = call.cluster, target.kind, target.subresource
        item = cluster.get(kind, target.namespace, target.name)
        if kind.plural == "pods":
            if name == "log" and method == "GET":
                call.enumerate("kubernetes-pod-logs", "Read the output of a container")
                return read_logs(call, item)
            if name in ("attach", "exec") and method in ("GET", "POST"):
                return open_stream(call, item, name, call.parameter("container"))
        if kind.plural == "nodes" and name == "proxy":
            call.find(
                "kubernetes-node-proxy",
                "container_escape",
                "Reached the kubelet of a node through the API server",
                "medium",
                call.resource,
            )
            return Kubelet().answer(call, method, "/" + target.rest)
        if kind.plural in ("pods", "services") and name in ("portforward", "proxy"):
            raise KubernetesError(
                503,
                "ServiceUnavailable",
                f'no endpoints available for service "{target.name[:253]}"'
                if kind.plural == "services"
                else "error trying to reach service: dial tcp: connect: connection refused",
            )
        if kind.plural == "serviceaccounts" and name == "token" and method == "POST":
            call.find(
                "kubernetes-token-request",
                "credential_access",
                "Asked for the token of a service account",
                "high",
                call.resource,
            )
            token = cluster.token(target.namespace, target.name)
            status = {"token": token, "expirationTimestamp": utc_time(time.time() + 3600)}
            return reply(
                {
                    "kind": "TokenRequest",
                    "apiVersion": "authentication.k8s.io/v1",
                    "metadata": {"name": target.name, "namespace": target.namespace},
                    "spec": {"audiences": [ISSUER], "expirationSeconds": 3600},
                    "status": status,
                },
                201,
            )
        if name == "scale" and any(entry[0] == "scale" for entry in kind.subresources):
            return self._scale(call, method, target, item)
        raise KubernetesError(404, "NotFound", "the server could not find the requested resource")

    @staticmethod
    def _scale(call: Call, method: str, target: Target, item: Object) -> Answer:
        spec, meta = dictionary(item.get("spec")), metadata(item)
        replicas = spec.get("replicas", 1)
        names = ("name", "namespace", "uid", "resourceVersion", "creationTimestamp")
        scale: Object = {
            "kind": "Scale",
            "apiVersion": "autoscaling/v1",
            "metadata": {name: meta[name] for name in names if name in meta},
            "spec": {"replicas": replicas},
            "status": {"replicas": replicas},
        }
        if method == "GET":
            return reply(scale)
        if method not in ("PUT", "PATCH"):
            raise _not_allowed()
        content_type = call.request.header("content-type") or ""
        wanted = dictionary(_changed(scale, call.document(), method, content_type).get("spec"))
        count = wanted.get("replicas", 0)
        if not isinstance(count, int) or isinstance(count, bool) or not 0 <= count <= 100_000:
            raise KubernetesError(422, "Invalid", "spec.replicas: Invalid value")
        if count == 0 and meta["uid"] in call.cluster.decoys:
            call.find(
                "kubernetes-object-delete",
                "service_disruption",
                f"Stopped {target.kind.plural} that belong to the cluster",
                "high",
                call.resource,
            )
        changed = {**item, "spec": {**spec, "replicas": count}}
        call.cluster.replace(target.kind, item, changed, call.session)
        return reply({**scale, "spec": {"replicas": count}})


class Kubelet:
    """The agent of a node, which serves the pods of the node on a port of its own."""

    async def handle(self, call: Call) -> Answer:
        path = unquote(call.request.path, errors="replace")
        call.resource = path
        method = "GET" if call.request.method == "HEAD" else call.request.method
        allowed = call.cluster.settings.anonymous_access or not call.user.is_anonymous
        if not allowed and path != "/healthz":
            return plain("Unauthorized", 401)
        return self.answer(call, method, path)

    def answer(self, call: Call, method: str, path: str) -> Answer:
        parts = [part for part in path.split("/") if part]
        first = parts[0] if parts else ""
        try:
            if first == "healthz":
                return plain("ok")
            if first in ("pods", "runningpods") and method == "GET":
                call.enumerate("kubelet-list-pods", "Asked a node which pods run on it")
                pods = resource("pods")
                items = call.cluster.select(pods)
                return reply(
                    {"kind": "PodList", "apiVersion": "v1", "metadata": {}, "items": items}
                )
            if first == "metrics" and method == "GET":
                return plain(
                    "# HELP kubelet_running_pods [ALPHA] Number of pods that have a running pod "
                    "sandbox\n# TYPE kubelet_running_pods gauge\n"
                    f"kubelet_running_pods {len(call.cluster.pods)}\n"
                )
            if first == "configz" and method == "GET":
                call.enumerate("kubelet-configuration", "Read the configuration of a node")
                return reply(_kubelet_configuration(call.cluster.settings.anonymous_access))
            if first == "containerLogs" and len(parts) == 4 and method == "GET":
                call.enumerate("kubernetes-pod-logs", "Read the output of a container")
                return read_logs(call, self._pod(call, parts), parts[3])
            if first == "run" and len(parts) in (4, 5) and method == "POST":
                return self._run(call, parts)
            if first in ("attach", "exec") and len(parts) in (4, 5) and method in ("GET", "POST"):
                return open_stream(call, self._pod(call, parts), first, parts[-1])
        except KubernetesError as error:
            return plain(error.message, error.code)
        if first in ("attach", "containerLogs", "exec", "run"):
            return plain("405: Method Not Allowed", 405)
        return plain("404 page not found\n", 404)

    @staticmethod
    def _pod(call: Call, parts: list[str]) -> Object:
        """The pod in a path, which names the pod, optionally its ID, and a container."""
        try:
            return call.cluster.get(resource("pods"), parts[1], parts[2])
        except KubernetesError:
            raise KubernetesError(404, "NotFound", "pod does not exist") from None

    def _run(self, call: Call, parts: list[str]) -> Answer:
        fields = dict(parse_urlencoded(call.request.body)[:MAX_PARAMETERS])
        command = fields.get("cmd") or call.parameter("cmd")
        runner = call.cluster.runner(self._pod(call, parts), parts[-1])
        observe_command(call, (command,), command)
        shell = runner.system.open_shell(call.session, interactive=False)
        output, _ = shell.execute(command)
        return Response(200, TEXT_TYPE, (), output)


# Containers


def observe_command(call: Call, command: tuple[str, ...], line: str) -> None:
    call.find(
        "kubernetes-exec",
        "container_deployment",
        "Ran a command in a container" if command else "Connected to a container",
        "medium",
        f"{call.resource} {line}".strip(),
    )
    call.findings.extend(command_findings(line))


def read_logs(call: Call, item: Object, container: str = "") -> Answer:
    runner = call.cluster.runner(item, container or call.parameter("container"))
    log = runner.log
    lines = call.parameter("tailLines") or call.parameter("tail")
    if _is_number(lines):
        kept = log.splitlines(keepends=True)
        log = b"".join(kept[len(kept) - min(int(lines), len(kept)) :])
    if not call.flag("follow"):
        return Response(200, TEXT_TYPE, (), log)

    async def follow() -> AsyncIterator[bytes]:
        yield log
        await _until_stopped(call.cluster, runner)

    return StreamingResponse(200, TEXT_TYPE, (), follow())


def open_stream(call: Call, item: Object, action: str, container: str) -> Answer:
    """Connect a client to a container, or run a command in it."""
    runner = call.cluster.runner(item, container)
    command = call.values("command") if action == "exec" else ()
    observe_command(call, command, command_line(command))
    if action == "exec" and not command:
        raise KubernetesError(
            400, "BadRequest", "you must specify at least 1 command for the container"
        )
    if not runner.running:
        name = text(metadata(item).get("name"))
        raise KubernetesError(
            400, "BadRequest", f"cannot {action} in a container in a completed pod; pod {name}"
        )
    request = call.request
    upgrade, key = (request.header("upgrade") or "").lower(), request.header("sec-websocket-key")
    if not upgrade:
        raise KubernetesError(400, "BadRequest", "Upgrade request required")
    protocol = choose_protocol(request.header("sec-websocket-protocol") or "")
    if upgrade != "websocket" or not key or protocol is None or request.method != "GET":
        # Streams over SPDY, which older clients use, are not supported.
        address = call.cluster.address
        raise KubernetesError(
            500,
            "InternalError",
            f"error dialing backend: dial tcp {address}:10250: connect: connection refused",
        )
    terminal = call.flag("tty")
    stdin = call.flag("stdin") or call.flag("input")

    async def run(connection: HTTPStream, early: bytes) -> None:
        stream = ChannelStream(EarlyStream(connection, early))
        if action == "attach":
            await _attach(call, item, runner, stream)
        else:
            await _execute(call, runner, command, stream, stdin=stdin, terminal=terminal)

    headers = (
        ("Upgrade", "websocket"),
        ("Connection", "Upgrade"),
        ("Sec-WebSocket-Accept", accept_value(key)),
        ("Sec-WebSocket-Protocol", protocol),
    )
    return Takeover(101, "Switching Protocols", headers, run)


async def _execute(
    call: Call,
    runner: Runner,
    command: tuple[str, ...],
    stream: ChannelStream,
    *,
    stdin: bool,
    terminal: bool,
) -> None:
    interactive = stdin and is_interactive(command)
    shell = runner.system.open_shell(call.session, interactive=interactive and terminal)
    if interactive:
        status = await converse(shell, stream, terminal=terminal, first=opening_command(command))
        await stream.finish(status)
        return
    output, status = shell.execute(command_line(command))
    if status == COMMAND_NOT_FOUND and shell.which(command[0]) is None:
        message = (
            "Internal error occurred: Internal error occurred: error executing command in "
            f"container: failed to exec in container: failed to start exec "
            f'"{uuid.uuid4().hex}{uuid.uuid4().hex}": OCI runtime exec failed: exec failed: '
            f"{missing_command(command[0])}"
        )
        await stream.report(
            {
                "metadata": {},
                "status": "Failure",
                "message": message,
                "reason": "InternalError",
                "details": {"causes": [{"message": message}]},
                "code": 500,
            }
        )
        return
    await stream.write(to_terminal(output) if terminal else output)
    await stream.finish(status)


async def _attach(call: Call, item: Object, runner: Runner, stream: ChannelStream) -> None:
    if not runner.interactive:
        await stream.write(to_terminal(runner.log) if runner.terminal else runner.log)
        await _until_stopped(call.cluster, runner)
        await stream.finish(runner.status)
        return
    shell = runner.system.open_shell(call.session, interactive=runner.terminal)
    status = await converse(
        shell, stream, terminal=runner.terminal, first=opening_command(runner.command)
    )
    call.cluster.finish(item, runner, status)
    await stream.finish(status)


async def _until_stopped(cluster: Cluster, runner: Runner) -> None:
    until = time.monotonic() + MAX_WAIT_SECONDS
    while runner.running and (remaining := until - time.monotonic()) > 0:
        await _wait(cluster.changed, remaining)


async def _wait(event: asyncio.Event, seconds: float) -> bool:
    try:
        async with asyncio.timeout(seconds):
            await event.wait()
    except TimeoutError:
        return False
    return True


# Users


def token_claims(token: str) -> Object:
    """What a JSON Web Token says about itself. Nothing in it is verified."""
    parts = token.split(".")
    if len(parts) != 3 or len(token) > 16_384:
        return {}
    try:
        value = load_json(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except (binascii.Error, ValueError, RecursionError):
        return {}
    return dictionary(value)


def find_user(cluster: Cluster, token: str) -> User | None:
    """The user that a bearer token stands for, if the token works here."""
    for entry in cluster.settings.tokens:
        if entry.token == token:
            return User(entry.username, ("system:authenticated",))
    if cluster.knows_token(token):
        name = text(token_claims(token).get("sub"))
        space = name.split(":")[2] if name.count(":") == 3 else "default"
        groups = (
            "system:serviceaccounts",
            f"system:serviceaccounts:{space}",
            "system:authenticated",
        )
        return User(name, groups)
    return None


# Helpers


def _group_of(parts: list[str]) -> str | None:
    """The API group that a path belongs to; the core group has an empty name."""
    if parts[:2] == ["api", "v1"]:
        return ""
    if len(parts) >= 3 and parts[0] == "apis" and parts[1] in GROUPS and parts[2] == "v1":
        return parts[1]
    return None


def _describe_group(group: str) -> Object:
    version = {"groupVersion": f"{group}/v1", "version": "v1"}
    return {"name": group, "versions": [version], "preferredVersion": version}


def _openapi_v2(information: dict[str, str]) -> bytes:
    """An OpenAPI 2 document without paths, in the only form that older clients read."""

    def field(number: int, value: bytes) -> bytes:
        return bytes((number << 3 | 2, len(value))) + value

    title, version = information["title"].encode(), information["version"].encode()
    return field(1, b"2.0") + field(2, field(1, title) + field(2, version)) + field(8, b"")


def _wants_table(request: HTTPRequest) -> bool:
    return "as=table" in (request.header("accept") or "").lower()


def _is_number(value: str) -> bool:
    return value.isascii() and value.isdigit() and len(value) <= 18


def _with_type(kind: ResourceType, item: Object) -> Object:
    return {"kind": kind.kind, "apiVersion": kind.group_version, **item}


def _check_kind(kind: ResourceType, item: Object) -> None:
    given = text(item.get("kind"), kind.kind), text(item.get("apiVersion"), kind.group_version)
    if given != (kind.kind, kind.group_version):
        raise KubernetesError(
            400,
            "BadRequest",
            f"{given[0][:128]} in version {given[1][:128]!r} cannot be handled as a {kind.kind}",
        )


def _changed(old: Object, change: object, method: str, content_type: str) -> Object:
    """An object after a request to replace or patch it."""
    if method == "PUT" or not old:
        new = change
    elif "json-patch" in content_type:
        new = json_patch(old, change)
    elif "strategic-merge-patch" in content_type or "apply-patch" in content_type:
        new = strategic_merge(old, change)
    else:
        new = merge(old, change)
    if not isinstance(new, dict):
        raise KubernetesError(400, "BadRequest", "the object provided is unrecognized")
    if not is_small(new):
        raise KubernetesError(413, "RequestEntityTooLarge", "limit is 3145728")
    return new


def _not_allowed() -> KubernetesError:
    return KubernetesError(
        405,
        "MethodNotAllowed",
        "the server does not allow this method on the requested resource",
    )


def _forbidden(call: Call, method: str, path: str, target: Target | None) -> KubernetesError:
    user = call.user.name
    if target is None:
        verb = _VERBS.get(method, method.lower())
        return KubernetesError(
            403, "Forbidden", f'forbidden: User "{user}" cannot {verb} path "{path[:1024]}"'
        )
    kind = target.kind
    verb = _VERBS.get(method, method.lower())
    if not target.name:
        verb = {"get": "list", "delete": "deletecollection"}.get(verb, verb)
        verb = "watch" if call.flag("watch") else verb
    where = f'in the namespace "{target.namespace}"' if target.namespace else "at the cluster scope"
    name = f' "{target.name[:253]}"' if target.name else ""
    plural = f"{kind.plural}/{target.subresource}" if target.subresource else kind.plural
    return KubernetesError(
        403,
        "Forbidden",
        f'{kind.qualified}{name} is forbidden: User "{user}" cannot {verb} resource '
        f'"{plural}" in API group "{kind.group}" {where}',
        name=target.name[:253],
        group=kind.group,
        kind=kind.plural,
    )


def _kubelet_configuration(anonymous: bool) -> Object:
    return {
        "kubeletconfig": {
            "enableServer": True,
            "staticPodPath": "/etc/kubernetes/manifests",
            "address": "0.0.0.0",  # noqa: S104 - shown to clients, not listened on
            "port": 10250,
            "authentication": {
                "x509": {"clientCAFile": "/etc/kubernetes/pki/ca.crt"},
                "webhook": {"enabled": not anonymous, "cacheTTL": "2m0s"},
                "anonymous": {"enabled": anonymous},
            },
            "authorization": {"mode": "AlwaysAllow" if anonymous else "Webhook"},
            "clusterDomain": "cluster.local",
            "clusterDNS": [DNS_ADDRESS],
            "cgroupDriver": "systemd",
        }
    }
