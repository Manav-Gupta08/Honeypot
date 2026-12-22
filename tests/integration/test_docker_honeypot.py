"""The Docker honeypot against the official Docker client library."""

import asyncio
import io
import json
import socket
import tarfile
from collections.abc import Callable
from typing import Any

import docker
import pytest
from docker.errors import APIError, ImageNotFound, NotFound

from honeypot.telemetry.events import EventType
from tests.helpers import exchange
from tests.integration.conftest import PluginStarter, RunningPlugin


class Client:
    """Runs the blocking client library in a thread."""

    def __init__(self, running: RunningPlugin) -> None:
        self.running = running

    async def do(self, call: Callable[[Any], Any]) -> Any:
        def run() -> Any:
            api = docker.DockerClient(f"tcp://127.0.0.1:{self.running.port()}", timeout=5)
            try:
                return call(api)
            finally:
                api.close()

        return await asyncio.to_thread(run)

    async def rules(self, event_type: EventType = EventType.EXPLOIT_ATTEMPT) -> set[str]:
        await self.running.flush()
        return {event.data["rule_id"] for event in self.running.events(event_type)}


@pytest.fixture
async def client(start_plugin: PluginStarter) -> Client:
    return Client(await start_plugin("docker"))


async def test_reconnaissance(client: Client) -> None:
    assert (await client.do(lambda api: api.version()))["ApiVersion"] == "1.47"
    assert (await client.do(lambda api: api.info()))["ContainersRunning"] == 3
    names = await client.do(lambda api: sorted(item.name for item in api.containers.list()))
    assert names == ["db", "web", "webapp"]
    images = await client.do(lambda api: [tag for item in api.images.list() for tag in item.tags])
    assert "nginx:1.25" in images
    environment = await client.do(lambda api: api.containers.get("db").attrs["Config"]["Env"])
    assert any(entry.startswith("POSTGRES_PASSWORD=") for entry in environment)
    assert not any("{{" in entry for entry in environment)
    with pytest.raises(NotFound):
        await client.do(lambda api: api.containers.get("nosuch"))
    assert await client.rules(EventType.SERVICE_ENUMERATED) == {
        "docker-info",
        "docker-inspect-container",
        "docker-list-containers",
        "docker-list-images",
        "docker-version",
    }


async def test_container_escape(client: Client) -> None:
    mounts = {"/": {"bind": "/mnt", "mode": "rw"}}
    command = ["chroot", "/mnt", "sh", "-c", "echo '* * * * * root id' >> /etc/crontab; hostname"]
    output = await client.do(
        lambda api: api.containers.run("alpine", command, remove=True, volumes=mounts)
    )
    assert output == b"web01\n"
    shown = await client.do(
        lambda api: api.containers.run("alpine", "tail -1 /mnt/etc/crontab", volumes=mounts)
    )
    assert shown == b"* * * * * root id\n"
    assert await client.rules() >= {
        "container-escape-command",
        "container-host-mount",
        "docker-container-create",
    }
    tags = [event.tags for event in client.running.events(EventType.COMMAND_EXECUTED)]
    assert "command:container-escape" in tags[0]


async def test_miner_keeps_running(client: Client) -> None:
    def deploy(api: Any) -> str:
        api.images.pull("xmrig/xmrig", tag="latest")
        options = {"command": ["-o", "stratum+tcp://192.0.2.1:3333"], "detach": True}
        container = api.containers.run("xmrig/xmrig", name="miner", **options)
        container.reload()
        return str(container.status)

    assert await client.do(deploy) == "running"
    assert await client.rules() == {
        "container-cryptominer",
        "docker-container-create",
        "docker-image-pull",
    }


async def test_commands_and_files_in_a_container(client: Client) -> None:
    def work(api: Any) -> None:
        web = api.containers.get("web")
        assert web.exec_run("cat /etc/hostname").output.strip() == web.short_id.encode()
        assert web.exec_run("sh -c 'exit 4'").exit_code == 4
        assert web.exec_run("nosuch").exit_code in (126, 127)
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as archive:
            info = tarfile.TarInfo("x.sh")
            info.size = 9
            archive.addfile(info, io.BytesIO(b"echo hey\n"))
        assert web.put_archive("/tmp", buffer.getvalue())
        assert web.exec_run("sh /tmp/x.sh").output == b"hey\n"
        stream, status = web.get_archive("/etc/passwd")
        assert status["name"] == "passwd"
        with tarfile.open(fileobj=io.BytesIO(b"".join(stream))) as archive:
            found = archive.extractfile("passwd")
            assert found is not None
            assert found.read().startswith(b"root:x:0:0:")

    await client.do(work)
    assert "docker-exec" in await client.rules()
    names = [event.data["filename"] for event in client.running.events(EventType.FILE_UPLOADED)]
    assert names == ["/tmp/x.sh"]


async def test_interactive_shell(client: Client) -> None:
    def talk(api: Any) -> bytes:
        container = api.containers.create("alpine", "sh", stdin_open=True, tty=True)
        path = f"/containers/{container.id}/attach?stream=1&stdin=1&stdout=1"
        head = "Host: d\r\nConnection: Upgrade\r\nUpgrade: tcp\r\nContent-Length: 0\r\n\r\n"
        address = ("127.0.0.1", client.running.port())
        with socket.create_connection(address, timeout=5) as connection:
            connection.sendall(f"POST {path} HTTP/1.1\r\n{head}".encode())
            received = connection.recv(4096)
            assert received.startswith(b"HTTP/1.1 101 UPGRADED\r\n")
            container.start()
            connection.sendall(b"echo $((6*7))\r")
            while b"42" not in received:
                received += connection.recv(4096)
            connection.sendall(b"exit\r")
            while chunk := connection.recv(4096):
                received += chunk
        assert container.wait()["StatusCode"] == 0
        return received

    assert b"\r\n42\r\n" in await client.do(talk)
    await client.running.flush()
    commands = client.running.events(EventType.COMMAND_EXECUTED)
    assert [event.data["command"] for event in commands] == ["echo $((6*7))", "exit"]


async def test_missing_command(client: Client) -> None:
    with pytest.raises(APIError, match="executable file not found"):
        await client.do(lambda api: api.containers.run("alpine", "bash"))


async def test_limits(start_plugin: PluginStarter) -> None:
    client = Client(await start_plugin("docker", {"max_containers": 2}))

    def fill(api: Any) -> int:
        made = 0
        for _ in range(5):
            try:
                api.containers.create("alpine", "id")
            except APIError:
                break
            made += 1
        return made

    assert await client.do(fill) == 2


async def test_disruption_and_swarm(client: Client) -> None:
    await client.do(lambda api: api.containers.get("db").remove(force=True))
    with pytest.raises(APIError):
        await client.do(lambda api: api.swarm.init())
    with pytest.raises(ImageNotFound):
        await client.do(lambda api: api.images.get("nosuch"))
    assert await client.rules() == {"docker-container-disruption", "docker-swarm-change"}


async def test_registry_login_is_recorded(client: Client) -> None:
    with pytest.raises(APIError):
        await client.do(lambda api: api.login("bob", "hunter22", registry="registry.example"))
    await client.running.flush()
    (login,) = client.running.events(EventType.AUTHENTICATION_ATTEMPT)
    assert login.data["method"] == "docker-registry"
    assert login.data["password"] == "hunter22"


async def test_stolen_password_is_recognised(client: Client) -> None:
    environment = await client.do(lambda api: api.containers.get("db").attrs["Config"]["Env"])
    password = dict(entry.split("=", 1) for entry in environment)["POSTGRES_PASSWORD"]
    await client.do(lambda api: api.containers.get("web").exec_run(["echo", password]))
    await client.running.flush()
    events = client.running.events(EventType.CANARY_TRIGGERED)
    assert {event.data["canary"] for event in events} == {"docker-password"}


async def test_raw_requests(start_plugin: PluginStarter) -> None:
    running = await start_plugin("docker")
    head = b" HTTP/1.1\r\nHost: d\r\nConnection: close\r\n"
    assert (await exchange(running.port(), b"GET /_ping" + head + b"\r\n")).endswith(b"\r\n\r\nOK")
    missing = await exchange(running.port(), b"GET /nosuch" + head + b"\r\n")
    assert json.loads(missing.partition(b"\r\n\r\n")[2]) == {"message": "page not found"}
    body = b"Content-Length: 5\r\n\r\n[1,2]"
    assert b" 400 " in await exchange(running.port(), b"POST /containers/create" + head + body)
    assert (await exchange(running.port(), b"\x16\x03\x01\x00\r\n\r\n")).endswith(
        b"400 Bad Request"
    )
