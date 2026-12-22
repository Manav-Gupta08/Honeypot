"""The kinds of objects a Kubernetes cluster has, and how lists of them are printed."""

import time
from calendar import timegm
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Final

Object = dict[str, Any]
Row = Callable[[Object], list[Any]]

ALL_VERBS = ("create", "delete", "deletecollection", "get", "list", "patch", "update", "watch")
READ_VERBS = ("get", "list", "watch")


def dictionary(value: object) -> Object:
    return value if isinstance(value, dict) else {}


def objects(value: object, limit: int = 100) -> list[Object]:
    """The mappings in a list that a client sent."""
    if not isinstance(value, list):
        return []
    return [item for item in value[:limit] if isinstance(item, dict)]


def text(value: object, default: str = "") -> str:
    return value if isinstance(value, str) else default


@dataclass(frozen=True)
class ResourceType:
    group: str
    version: str
    plural: str
    kind: str
    namespaced: bool = True
    short: tuple[str, ...] = ()
    verbs: tuple[str, ...] = ALL_VERBS
    subresources: tuple[tuple[str, str, tuple[str, ...]], ...] = ()
    """Name, kind and verbs of what lies below an object."""
    columns: tuple[str, ...] = ()
    """Columns after the name. The last one is always the age."""
    row: Row | None = field(default=None, compare=False)

    @property
    def group_version(self) -> str:
        return f"{self.group}/{self.version}" if self.group else self.version

    @property
    def qualified(self) -> str:
        """The name of the resource as error messages show it."""
        return f"{self.plural}.{self.group}" if self.group else self.plural

    def describe(self) -> list[Object]:
        """The entries of the resource in a discovery document."""
        entry: Object = {
            "name": self.plural,
            "singularName": self.kind.lower(),
            "namespaced": self.namespaced,
            "kind": self.kind,
            "verbs": list(self.verbs),
        }
        if self.short:
            entry["shortNames"] = list(self.short)
        if self.plural in _ALL_CATEGORY:
            entry["categories"] = ["all"]
        below = [
            {
                "name": f"{self.plural}/{name}",
                "singularName": "",
                "namespaced": self.namespaced,
                "kind": kind,
                "verbs": list(verbs),
            }
            for name, kind, verbs in self.subresources
        ]
        return [entry, *below]


_ALL_CATEGORY: Final = frozenset(
    {
        "cronjobs",
        "daemonsets",
        "deployments",
        "jobs",
        "pods",
        "replicasets",
        "services",
        "statefulsets",
    }
)


# Rows


def age(timestamp: object) -> str:
    """The time since an object was made, as kubectl prints it."""
    try:
        made = timegm(time.strptime(text(timestamp), "%Y-%m-%dT%H:%M:%SZ"))
    except ValueError:
        return "<unknown>"
    seconds = max(0, int(time.time()) - made)
    if seconds < 120:
        return f"{seconds}s"
    if seconds < 7200:
        return f"{seconds // 60}m"
    if seconds < 172_800:
        return f"{seconds // 3600}h"
    return f"{seconds // 86_400}d"


def _spec(item: Object) -> Object:
    return dictionary(item.get("spec"))


def _status(item: Object) -> Object:
    return dictionary(item.get("status"))


def _images(item: Object) -> str:
    template = dictionary(dictionary(_spec(item).get("template")).get("spec"))
    return ",".join(text(entry.get("image")) for entry in objects(template.get("containers")))


def _pod_row(item: Object) -> list[Any]:
    statuses = objects(_status(item).get("containerStatuses"))
    ready = sum(bool(entry.get("ready")) for entry in statuses)
    shown = text(_status(item).get("phase"), "Pending")
    for entry in statuses:
        for state in dictionary(entry.get("state")).values():
            shown = text(dictionary(state).get("reason")) or shown
    restarts = sum(int(entry.get("restartCount") or 0) for entry in statuses)
    return [
        f"{ready}/{len(statuses)}",
        shown,
        str(restarts),
        text(_status(item).get("podIP"), "<none>"),
        text(_spec(item).get("nodeName"), "<none>"),
    ]


def _node_row(item: Object) -> list[Any]:
    information = dictionary(_status(item).get("nodeInfo"))
    address = objects(_status(item).get("addresses"))
    return [
        "Ready",
        "control-plane",
        text(information.get("kubeletVersion")),
        text(address[0].get("address")) if address else "<none>",
        text(information.get("osImage")),
        text(information.get("kernelVersion")),
        text(information.get("containerRuntimeVersion")),
    ]


def _service_row(item: Object) -> list[Any]:
    ports = ",".join(
        f"{entry.get('port')}/{entry.get('protocol', 'TCP')}"
        for entry in objects(_spec(item).get("ports"))
    )
    kind = text(_spec(item).get("type"), "ClusterIP")
    return [kind, text(_spec(item).get("clusterIP"), "None"), "<none>", ports or "<none>"]


def _deployment_row(item: Object) -> list[Any]:
    wanted = _spec(item).get("replicas", 1)
    ready = _status(item).get("readyReplicas", 0)
    return [f"{ready}/{wanted}", str(wanted), str(ready), _images(item)]


def _replica_set_row(item: Object) -> list[Any]:
    wanted = _spec(item).get("replicas", 1)
    ready = _status(item).get("readyReplicas", 0)
    return [str(wanted), str(wanted), str(ready), _images(item)]


def _stateful_set_row(item: Object) -> list[Any]:
    ready = _status(item).get("readyReplicas", 0)
    return [f"{ready}/{_spec(item).get('replicas', 1)}", _images(item)]


def _daemon_set_row(item: Object) -> list[Any]:
    ready = str(_status(item).get("numberReady", 0))
    return ["1", "1", ready, "1", ready, "<none>", _images(item)]


def _job_row(item: Object) -> list[Any]:
    return [f"{_status(item).get('succeeded', 0)}/{_spec(item).get('completions', 1)}", "3s"]


def _cron_job_row(item: Object) -> list[Any]:
    return [text(_spec(item).get("schedule")), "False", "0", "<none>"]


def _data_row(item: Object) -> list[Any]:
    return [str(len(dictionary(item.get("data"))))]


def _secret_row(item: Object) -> list[Any]:
    return [text(item.get("type"), "Opaque"), str(len(dictionary(item.get("data"))))]


def _binding_row(item: Object) -> list[Any]:
    reference = dictionary(item.get("roleRef"))
    return [f"{text(reference.get('kind'))}/{text(reference.get('name'))}"]


_LOG = ("log", "Pod", ("get",))
_EXEC = ("exec", "PodExecOptions", ("create", "get"))
_ATTACH = ("attach", "PodAttachOptions", ("create", "get"))
_SCALE = ("scale", "Scale", ("get", "patch", "update"))

RESOURCES: Final[tuple[ResourceType, ...]] = (
    ResourceType(
        "", "v1", "configmaps", "ConfigMap", short=("cm",), columns=("Data",), row=_data_row
    ),
    ResourceType("", "v1", "endpoints", "Endpoints", short=("ep",)),
    ResourceType("", "v1", "events", "Event", short=("ev",)),
    ResourceType(
        "",
        "v1",
        "namespaces",
        "Namespace",
        False,
        ("ns",),
        columns=("Status",),
        row=lambda item: [text(_status(item).get("phase"), "Active")],
    ),
    ResourceType(
        "",
        "v1",
        "nodes",
        "Node",
        False,
        ("no",),
        row=_node_row,
        subresources=(("proxy", "NodeProxyOptions", ("create", "get")),),
        columns=(
            "Status",
            "Roles",
            "Version",
            "Internal-IP",
            "OS-Image",
            "Kernel-Version",
            "Container-Runtime",
        ),
    ),
    ResourceType("", "v1", "persistentvolumeclaims", "PersistentVolumeClaim", short=("pvc",)),
    ResourceType("", "v1", "persistentvolumes", "PersistentVolume", False, ("pv",)),
    ResourceType(
        "",
        "v1",
        "pods",
        "Pod",
        short=("po",),
        row=_pod_row,
        subresources=(_ATTACH, _EXEC, _LOG),
        columns=("Ready", "Status", "Restarts", "IP", "Node"),
    ),
    ResourceType("", "v1", "secrets", "Secret", columns=("Type", "Data"), row=_secret_row),
    ResourceType(
        "",
        "v1",
        "serviceaccounts",
        "ServiceAccount",
        short=("sa",),
        columns=("Secrets",),
        row=lambda item: ["0"],
        subresources=(("token", "TokenRequest", ("create",)),),
    ),
    ResourceType(
        "",
        "v1",
        "services",
        "Service",
        short=("svc",),
        row=_service_row,
        columns=("Type", "Cluster-IP", "External-IP", "Port(s)"),
    ),
    ResourceType(
        "admissionregistration.k8s.io",
        "v1",
        "mutatingwebhookconfigurations",
        "MutatingWebhookConfiguration",
        False,
    ),
    ResourceType(
        "admissionregistration.k8s.io",
        "v1",
        "validatingwebhookconfigurations",
        "ValidatingWebhookConfiguration",
        False,
    ),
    ResourceType(
        "apiextensions.k8s.io",
        "v1",
        "customresourcedefinitions",
        "CustomResourceDefinition",
        False,
        ("crd", "crds"),
    ),
    ResourceType(
        "apps",
        "v1",
        "daemonsets",
        "DaemonSet",
        short=("ds",),
        row=_daemon_set_row,
        columns=(
            "Desired",
            "Current",
            "Ready",
            "Up-to-date",
            "Available",
            "Node Selector",
            "Images",
        ),
    ),
    ResourceType(
        "apps",
        "v1",
        "deployments",
        "Deployment",
        short=("deploy",),
        row=_deployment_row,
        subresources=(_SCALE,),
        columns=("Ready", "Up-to-date", "Available", "Images"),
    ),
    ResourceType(
        "apps",
        "v1",
        "replicasets",
        "ReplicaSet",
        short=("rs",),
        row=_replica_set_row,
        subresources=(_SCALE,),
        columns=("Desired", "Current", "Ready", "Images"),
    ),
    ResourceType(
        "apps",
        "v1",
        "statefulsets",
        "StatefulSet",
        short=("sts",),
        row=_stateful_set_row,
        subresources=(_SCALE,),
        columns=("Ready", "Images"),
    ),
    ResourceType(
        "authentication.k8s.io",
        "v1",
        "selfsubjectreviews",
        "SelfSubjectReview",
        False,
        verbs=("create",),
    ),
    ResourceType(
        "authentication.k8s.io", "v1", "tokenreviews", "TokenReview", False, verbs=("create",)
    ),
    ResourceType(
        "authorization.k8s.io",
        "v1",
        "selfsubjectaccessreviews",
        "SelfSubjectAccessReview",
        False,
        verbs=("create",),
    ),
    ResourceType(
        "authorization.k8s.io",
        "v1",
        "selfsubjectrulesreviews",
        "SelfSubjectRulesReview",
        False,
        verbs=("create",),
    ),
    ResourceType(
        "batch",
        "v1",
        "cronjobs",
        "CronJob",
        short=("cj",),
        row=_cron_job_row,
        columns=("Schedule", "Suspend", "Active", "Last Schedule"),
    ),
    ResourceType("batch", "v1", "jobs", "Job", row=_job_row, columns=("Completions", "Duration")),
    ResourceType(
        "certificates.k8s.io",
        "v1",
        "certificatesigningrequests",
        "CertificateSigningRequest",
        False,
        ("csr",),
    ),
    ResourceType("networking.k8s.io", "v1", "ingresses", "Ingress", short=("ing",)),
    ResourceType("networking.k8s.io", "v1", "networkpolicies", "NetworkPolicy", short=("netpol",)),
    ResourceType(
        "rbac.authorization.k8s.io",
        "v1",
        "clusterrolebindings",
        "ClusterRoleBinding",
        False,
        columns=("Role",),
        row=_binding_row,
    ),
    ResourceType("rbac.authorization.k8s.io", "v1", "clusterroles", "ClusterRole", False),
    ResourceType(
        "rbac.authorization.k8s.io",
        "v1",
        "rolebindings",
        "RoleBinding",
        columns=("Role",),
        row=_binding_row,
    ),
    ResourceType("rbac.authorization.k8s.io", "v1", "roles", "Role"),
    ResourceType("storage.k8s.io", "v1", "storageclasses", "StorageClass", False, ("sc",)),
)

_WIDE: Final = frozenset(
    {"IP", "Node", "Internal-IP", "OS-Image", "Kernel-Version", "Container-Runtime", "Images"}
)
BY_NAME: Final = {(item.group, item.plural): item for item in RESOURCES}
GROUPS: Final = tuple(sorted({item.group for item in RESOURCES if item.group}))


def resource(plural: str, group: str = "") -> ResourceType:
    return BY_NAME[group, plural]


def table(kind: ResourceType, items: list[Object], version: str) -> Object:
    """A list in the form that kubectl asks for when it prints one."""
    row = kind.row
    names = ("Name", *kind.columns, "Age")
    rows = []
    for item in items:
        metadata = dictionary(item.get("metadata"))
        cells = [text(metadata.get("name")), *(row(item) if row is not None else [])]
        rows.append(
            {
                "cells": [*cells, age(metadata.get("creationTimestamp"))],
                "object": {
                    "kind": "PartialObjectMetadata",
                    "apiVersion": "meta.k8s.io/v1",
                    "metadata": metadata,
                },
            }
        )
    return {
        "kind": "Table",
        "apiVersion": "meta.k8s.io/v1",
        "metadata": {"resourceVersion": version},
        "columnDefinitions": [
            {
                "name": name,
                "type": "string",
                "format": "name" if name == "Name" else "",
                "description": "",
                "priority": int(name in _WIDE),
            }
            for name in names
        ],
        "rows": rows,
    }
