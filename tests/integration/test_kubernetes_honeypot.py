"""The Kubernetes honeypot against the official client library and raw requests."""

import asyncio
import json
import ssl
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import pytest
from kubernetes import client as kube
from kubernetes import watch
from kubernetes.client.exceptions import ApiException
from kubernetes.stream import stream

from honeypot.telemetry.events import EventType
from tests.helpers import exchange
from tests.integration.conftest import PluginStarter, RunningPlugin

# The library warns about certificates that it was told not to check.
pytestmark = pytest.mark.filterwarnings("ignore:Unverified HTTPS request")

LISTEN = [
    {"host": "127.0.0.1", "port": 0, "protocol": "kubernetes"},
    {"host": "127.0.0.1", "port": 0, "protocol": "kubelet"},
]
TOKEN_FILE = "/var/run/secrets/kubernetes.io/serviceaccount/token"


def pod(name: str, *command: str, **options: Any) -> dict[str, Any]:
    container = {"name": "main", "image": "alpine", "command": list(command)}
    container.update(options.pop("container", {}))
    return {"metadata": {"name": name}, "spec": {"containers": [container], **options}}


def access(running: RunningPlugin, token: str | None = None) -> Any:
    configuration = kube.Configuration()
    configuration.host = f"https://127.0.0.1:{running.port_of('kubernetes')}"
    configuration.verify_ssl = False
    configuration.retries = False
    if token is not None:
        configuration.api_key = {"authorization": f"Bearer {token}"}
    return kube.ApiClient(configuration)


@dataclass
class Reply:
    status: int
    body: bytes

    @property
    def json(self) -> Any:
        return json.loads(self.body)


async def send(
    running: RunningPlugin,
    path: str,
    body: bytes | None = None,
    *,
    protocol: str = "kubernetes",
    method: str | None = None,
    **headers: str,
) -> Reply:
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    names = {name.replace("_", "-"): value for name, value in headers.items()}
    request = urllib.request.Request(
        f"https://127.0.0.1:{running.port_of(protocol)}{path}", body, names, method=method
    )

    def ask() -> Reply:
        try:
            with urllib.request.urlopen(request, timeout=5, context=context) as response:  # noqa: S310
                return Reply(response.status, response.read())
        except urllib.error.HTTPError as error:
            return Reply(error.code, error.read())

    return await asyncio.to_thread(ask)


async def do(call: Callable[[], Any]) -> Any:
    return await asyncio.to_thread(call)


def execute(core: Any, name: str, *command: str) -> tuple[str, str]:
    """Run a command in a pod. Returns its output and what the server says about its end."""
    session = stream(
        core.connect_get_namespaced_pod_exec,
        name,
        "default",
        command=list(command),
        stdout=True,
        stderr=True,
        _preload_content=False,
    )
    session.run_forever(timeout=5)
    # The library leaves the connection open.
    session.sock.shutdown()
    return session.read_stdout(), session.read_channel(3)


async def rules(running: RunningPlugin, kind: EventType = EventType.EXPLOIT_ATTEMPT) -> set[str]:
    await running.flush()
    return {event.data["rule_id"] for event in running.events(kind)}


async def start(start_plugin: PluginStarter, **settings: Any) -> RunningPlugin:
    return await start_plugin("kubernetes", settings, listen=LISTEN)


async def test_reconnaissance(start_plugin: PluginStarter) -> None:
    running = await start(start_plugin)
    core: Any = kube.CoreV1Api(access(running))
    version = await do(kube.VersionApi(access(running)).get_code)
    assert version.git_version == "v1.29.6"
    pods = await do(core.list_pod_for_all_namespaces)
    assert {item.metadata.name for item in pods.items} == {
        "web-7d4b9c6f5-k2x8p",
        "webapp-6c8f7d9b4-qz5tn",
        "db-0",
        "coredns-5dd5756b68-9wq4r",
        "kube-proxy-h7m2d",
    }
    assert {item.status.phase for item in pods.items} == {"Running"}
    chosen = await do(lambda: core.list_namespaced_pod("default", label_selector="app=web"))
    assert [item.metadata.name for item in chosen.items] == ["web-7d4b9c6f5-k2x8p"]
    nodes = await do(core.list_node)
    assert nodes.items[0].status.node_info.kubelet_version == "v1.29.6"
    secret = await do(lambda: core.read_namespaced_secret("webapp-database", "default"))
    assert "{{" not in str(secret.data)
    assert await rules(running, EventType.SERVICE_ENUMERATED) == {
        "kubernetes-read-nodes",
        "kubernetes-read-pods",
        "kubernetes-version",
    }
    assert await rules(running) == {"kubernetes-secret-read"}


async def test_escape_through_a_pod(start_plugin: PluginStarter) -> None:
    running = await start(start_plugin)
    core: Any = kube.CoreV1Api(access(running))
    body = pod(
        "evil",
        "sh",
        "-c",
        "chroot /host hostname; sleep infinity",
        hostPID=True,
        volumes=[{"name": "host", "hostPath": {"path": "/"}}],
        container={
            "securityContext": {"privileged": True},
            "volumeMounts": [{"name": "host", "mountPath": "/host"}],
        },
    )
    made = await do(lambda: core.create_namespaced_pod("default", body))
    assert made.status.phase == "Running"
    assert await do(lambda: core.read_namespaced_pod_log("evil", "default")) == "web01\n"

    def run(*command: str) -> str:
        return execute(core, "evil", *command)[0]

    assert await do(lambda: run("chroot", "/host", "cat", "/etc/hostname")) == "web01\n"
    assert (await do(lambda: run("cat", TOKEN_FILE))).count(".") == 2
    assert await rules(running) >= {
        "container-escape-command",
        "container-host-mount",
        "container-host-namespace",
        "container-privileged",
        "kubernetes-exec",
        "kubernetes-workload-create",
    }


async def test_interactive_exec(start_plugin: PluginStarter) -> None:
    running = await start(start_plugin)
    core: Any = kube.CoreV1Api(access(running))

    def talk() -> tuple[str, int]:
        session = stream(
            core.connect_get_namespaced_pod_exec,
            "db-0",
            "default",
            command=["sh"],
            stdin=True,
            stdout=True,
            stderr=True,
            tty=False,
            _preload_content=False,
        )
        session.write_stdin("cd /tmp\npwd\n")
        output = session.readline_stdout(timeout=5)
        session.write_stdin("exit 3\n")
        session.run_forever(timeout=5)
        session.sock.shutdown()
        return str(output), int(session.returncode)

    assert await do(talk) == ("/tmp", 3)
    await running.flush()
    commands = running.events(EventType.COMMAND_EXECUTED)
    assert [event.data["command"] for event in commands] == ["cd /tmp", "pwd", "exit 3"]


async def test_exec_reports_missing_programs(start_plugin: PluginStarter) -> None:
    running = await start(start_plugin)
    core: Any = kube.CoreV1Api(access(running))

    assert (
        "executable file not found"
        in json.loads((await do(lambda: execute(core, "db-0", "nosuch")))[1])["message"]
    )


async def test_workloads_start_pods(start_plugin: PluginStarter) -> None:
    running = await start(start_plugin)
    connection = access(running)
    apps: Any = kube.AppsV1Api(connection)
    core: Any = kube.CoreV1Api(connection)
    template = {"metadata": {"labels": {"app": "m"}}, "spec": pod("m")["spec"]}
    template["spec"]["containers"][0] = {
        "name": "m",
        "image": "xmrig/xmrig",
        "args": ["-o", "stratum+tcp://192.0.2.1:3333"],
    }
    body = {
        "metadata": {"name": "miner"},
        "spec": {"selector": {"matchLabels": {"app": "m"}}, "template": template},
    }

    def names() -> list[str]:
        found = core.list_namespaced_pod("default", label_selector="app=m")
        return [item.metadata.name for item in found.items]

    await do(lambda: apps.create_namespaced_daemon_set("default", body))
    (first,) = await do(names)
    assert first.startswith("miner-")
    await do(lambda: core.delete_namespaced_pod(first, "default"))
    (second,) = await do(names)
    assert second != first
    await do(lambda: apps.delete_namespaced_daemon_set("miner", "default"))
    assert await do(names) == []
    await do(lambda: apps.create_namespaced_deployment("default", {**body}))
    await do(
        lambda: apps.patch_namespaced_deployment_scale(
            "miner", "default", {"spec": {"replicas": 0}}
        )
    )
    assert await do(names) == []
    assert await rules(running) == {
        "container-cryptominer",
        "kubernetes-persistent-workload",
        "kubernetes-workload-create",
    }


async def test_rights_and_disruption(start_plugin: PluginStarter) -> None:
    running = await start(start_plugin)
    connection = access(running)
    core: Any = kube.CoreV1Api(connection)
    rbac: Any = kube.RbacAuthorizationV1Api(connection)
    binding = {
        "metadata": {"name": "mine"},
        "roleRef": {
            "apiGroup": "rbac.authorization.k8s.io",
            "kind": "ClusterRole",
            "name": "cluster-admin",
        },
        "subjects": [{"kind": "ServiceAccount", "name": "default", "namespace": "default"}],
    }
    await do(lambda: rbac.create_cluster_role_binding(binding))
    with pytest.raises(ApiException) as conflict:
        await do(lambda: rbac.create_cluster_role_binding(binding))
    assert conflict.value.status == 409
    # Deleting what the client made itself disrupts nothing.
    await do(lambda: rbac.delete_cluster_role_binding("mine"))
    await do(lambda: core.create_namespace({"metadata": {"name": "work"}}))
    await do(lambda: core.create_namespaced_pod("work", pod("a", "sleep", "infinity")))
    await do(lambda: core.delete_namespace("work"))
    assert (await do(core.list_pod_for_all_namespaces)).items[-1].metadata.name != "a"
    assert await rules(running) == {"kubernetes-role-change", "kubernetes-workload-create"}

    running = await start(start_plugin)
    core = kube.CoreV1Api(access(running))
    await do(lambda: core.delete_namespace("default"))
    assert await rules(running) == {"kubernetes-object-delete"}


async def test_watch_reports_changes(start_plugin: PluginStarter) -> None:
    running = await start(start_plugin)
    core: Any = kube.CoreV1Api(access(running))
    other: Any = kube.CoreV1Api(access(running))
    version = (await do(lambda: core.list_namespaced_pod("default"))).metadata.resource_version

    def follow() -> list[tuple[str, str]]:
        seen = []
        watcher: Any = watch.Watch()  # type: ignore[no-untyped-call]
        for event in watcher.stream(
            core.list_namespaced_pod, "default", resource_version=version, timeout_seconds=5
        ):
            seen.append((event["type"], event["object"].metadata.name))
            if event["type"] == "DELETED":
                watcher.stop()
        return seen

    following = asyncio.create_task(do(follow))
    await do(lambda: other.create_namespaced_pod("default", pod("a", "id")))
    await do(lambda: other.delete_namespaced_pod("a", "default"))
    assert await following == [("ADDED", "a"), ("DELETED", "a")]


async def test_tokens(start_plugin: PluginStarter) -> None:
    running = await start(
        start_plugin,
        anonymous_access=False,
        tokens=[{"token": "0123456789abcdef.x", "username": "dev"}],
    )
    core: Any = kube.CoreV1Api(access(running))
    with pytest.raises(ApiException) as refused:
        await do(core.list_node)
    assert refused.value.status == 403
    assert "system:anonymous" in str(refused.value.body)
    with pytest.raises(ApiException) as refused:
        await do(kube.CoreV1Api(access(running, "wrong-token")).list_node)
    assert refused.value.status == 401
    allowed: Any = kube.CoreV1Api(access(running, "0123456789abcdef.x"))
    assert len((await do(allowed.list_node)).items) == 1
    request: dict[str, Any] = {"spec": {"audiences": []}}
    made = await do(
        lambda: allowed.create_namespaced_service_account_token("default", "default", request)
    )
    review: Any = kube.AuthenticationV1Api(access(running, made.status.token))
    found = await do(lambda: review.create_self_subject_review({}))
    assert found.status.user_info.username == "system:serviceaccount:default:default"
    assert await rules(running) == {"kubernetes-token-request"}
    logins = running.events(EventType.AUTHENTICATION_SUCCESS)
    assert [event.data["username"] for event in logins] == [
        "dev",
        "system:serviceaccount:default:default",
    ]
    (canary,) = running.events(EventType.CANARY_TRIGGERED)
    assert canary.data["canary"] == "kubernetes-service-account"


async def test_kubelet(start_plugin: PluginStarter) -> None:
    running = await start(start_plugin)

    async def kubelet(path: str, body: bytes | None = None) -> Reply:
        return await send(running, path, body, protocol="kubelet")

    assert len((await kubelet("/pods")).json["items"]) == 5
    command = urllib.parse.urlencode({"cmd": "id -un"}).encode()
    assert (await kubelet("/run/default/db-0/postgres", command)).body == b"root\n"
    assert (await kubelet("/run/default/nosuch/x", command)).status == 404
    assert (await kubelet("/exec/default/db-0/postgres?command=id&output=1")).status == 400
    assert (await kubelet("/configz")).json["kubeletconfig"]["port"] == 10250
    assert (await kubelet("/nosuch")).status == 404
    through = await send(running, "/api/v1/nodes/web01/proxy/pods")
    assert len(through.json["items"]) == 5
    assert await rules(running) == {"kubernetes-exec", "kubernetes-node-proxy"}
    kinds = {event.protocol for event in running.events(EventType.REQUEST_RECEIVED)}
    assert kinds == {"kubelet", "kubernetes"}


async def test_kubelet_without_anonymous_access(start_plugin: PluginStarter) -> None:
    running = await start(start_plugin, anonymous_access=False)
    assert (await send(running, "/pods", protocol="kubelet")).status == 401
    assert (await send(running, "/healthz", protocol="kubelet")).body == b"ok"
    assert (await send(running, "/version")).status == 200


async def test_yaml_and_bad_bodies(start_plugin: PluginStarter) -> None:
    running = await start(start_plugin)
    path = "/api/v1/namespaces/default/configmaps"
    text = b"metadata: {name: notes}\ndata: {when: 'x'}\n"
    made = await send(running, path, text, Content_Type="application/yaml")
    assert made.status == 201
    assert made.json["data"] == {"when": "x"}
    bomb = b"a: &a [1, 1]\nb: [*a, *a]\n"
    assert (await send(running, path, bomb, Content_Type="application/yaml")).status == 400
    for body, status in (
        (b"{", 400),
        (b"[1]", 400),
        (b'{"kind": "Pod"}', 400),
        (b'{"metadata": {"name": "Not Valid"}}', 422),
        (b'{"a":' * 60 + b"1" + b"}" * 60, 413),
        (b"k8s\x00\xff", 400),
    ):
        assert (await send(running, path, body)).status == status, body
    empty = b'{"metadata": {"name": "a"}, "spec": {"containers": []}}'
    assert (await send(running, "/api/v1/namespaces/default/pods", empty)).status == 422


async def test_storage_and_pods_are_bounded(start_plugin: PluginStarter) -> None:
    running = await start(start_plugin, max_objects=4, max_pods=2, storage_quota_bytes=16_000)
    core: Any = kube.CoreV1Api(access(running))

    def fill() -> list[str]:
        made = [
            core.create_namespaced_pod("default", pod(f"p{number}", "sleep", "infinity"))
            for number in range(3)
        ]
        return [item.status.phase for item in made]

    assert await do(fill) == ["Running", "Running", "Pending"]
    big = {"metadata": {"name": "big"}, "data": {"x": "y" * 20_000}}
    with pytest.raises(ApiException, match="database space exceeded"):
        await do(lambda: core.create_namespaced_config_map("default", big))
    await do(lambda: core.create_namespaced_pod("default", pod("last", "id")))
    with pytest.raises(ApiException, match="database space exceeded"):
        await do(lambda: core.create_namespaced_pod("default", pod("more", "id")))


async def test_a_secret_is_not_multiplied(start_plugin: PluginStarter) -> None:
    core: Any = kube.CoreV1Api(access(await start(start_plugin)))
    secret = {"metadata": {"name": "big"}, "stringData": {"key": "s" * 50_000, "small": "abc"}}
    reference = {"secretKeyRef": {"name": "big", "key": "key"}}
    body = pod("many", "sh", "-c", "env | wc -c; cat /m*/key | wc -c; cat /m0/small")
    body["spec"]["volumes"] = [{"name": "v", "secret": {"secretName": "big"}}]
    body["spec"]["containers"][0] |= {
        "env": [{"name": f"E{number}", "valueFrom": reference} for number in range(50)],
        "volumeMounts": [{"name": "v", "mountPath": f"/m{number}"} for number in range(50)],
    }

    def fill() -> str:
        core.create_namespaced_secret("default", secret)
        core.create_namespaced_pod("default", body)
        return str(core.read_namespaced_pod_log("many", "default"))

    variables, files, small = (await do(fill)).split()
    assert 50_000 < int(variables) < 70_000
    assert 50_000 <= int(files) < 70_000
    assert small == "abc"


async def test_patches_do_not_nest_objects_without_end(start_plugin: PluginStarter) -> None:
    core: Any = kube.CoreV1Api(access(await start(start_plugin)))

    def nest() -> None:
        core.create_namespaced_config_map("default", {"metadata": {"name": "deep"}})
        value: dict[str, Any] = {}
        for _ in range(30):
            value = {"a": value}
        for number in range(3):
            step = {"op": "add", "path": "/data" + "/a" * 30 * number, "value": value}
            core.patch_namespaced_config_map("deep", "default", [step], _preload_content=False)

    with pytest.raises(ApiException) as refused:
        await do(nest)
    assert refused.value.status == 413


async def test_plain_text_on_the_tls_port(start_plugin: PluginStarter) -> None:
    running = await start(start_plugin)
    reply = await exchange(running.port(), b"GET / HTTP/1.1\r\nHost: k\r\n\r\n")
    assert reply.endswith(b"Client sent an HTTP request to an HTTPS server.\n")
    await exchange(running.port(), b"\x16\x03\x01\x00\x05hello")
    await running.flush()
    reasons = [event.data["reason"] for event in running.events(EventType.PROTOCOL_VIOLATION)]
    assert reasons == ["plain_text_on_tls_port", "tls_handshake_failed"]


async def test_certificate_is_kept(start_plugin: PluginStarter, tmp_path: Any) -> None:
    async def certificate(running: RunningPlugin) -> str:
        address = ("127.0.0.1", running.port_of("kubernetes"))
        return await asyncio.to_thread(ssl.get_server_certificate, address)

    settings = {"key_directory": str(tmp_path / "keys")}
    first = await start(start_plugin, **settings)
    shown = await certificate(first)
    second = await start(start_plugin, **settings)
    assert await certificate(second) == shown
    assert (await certificate(await start(start_plugin))) != shown


async def test_without_tls(start_plugin: PluginStarter) -> None:
    running = await start(start_plugin, tls=False)
    request = b"GET /healthz HTTP/1.1\r\nHost: k\r\nConnection: close\r\n\r\n"
    assert (await exchange(running.port(), request)).endswith(b"\r\n\r\nok")
