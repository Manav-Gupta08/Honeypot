"""The cloud metadata honeypot against the requests that tools and attackers send."""

import asyncio
import http.client
import json
import time
from dataclasses import dataclass

import pytest
from botocore.utils import InstanceMetadataFetcher

from honeypot.telemetry.events import EventType
from tests.helpers import exchange
from tests.integration.conftest import PluginStarter, RunningPlugin

CREDENTIALS = "/latest/meta-data/iam/security-credentials/"
GOOGLE = {"Metadata-Flavor": "Google"}
AZURE = {"Metadata": "true"}
VERSION = "api-version=" + time.strftime("%Y-%m-%d", time.gmtime())
"""The versions of the interface are dates, and any of them will do."""


@dataclass
class Reply:
    status: int
    headers: dict[str, str]
    text: str


async def ask(
    running: RunningPlugin,
    path: str,
    headers: dict[str, str] | None = None,
    *,
    method: str = "GET",
    source: str = "127.0.0.1",
) -> Reply:
    def send() -> Reply:
        client = http.client.HTTPConnection(
            "127.0.0.1", running.port(), timeout=5, source_address=(source, 0)
        )
        try:
            client.request(method, path, headers=headers or {})
            response = client.getresponse()
            names = {name.lower(): value for name, value in response.getheaders()}
            return Reply(response.status, names, response.read().decode())
        finally:
            client.close()

    return await asyncio.to_thread(send)


def rule_ids(running: RunningPlugin, event_type: EventType) -> set[str]:
    return {event.data["rule_id"] for event in running.events(event_type)}


async def test_aws_hands_out_made_up_credentials(start_plugin: PluginStarter) -> None:
    running = await start_plugin("cloud-metadata")
    assert "iam/" in (await ask(running, "/latest/meta-data/")).text
    role = (await ask(running, CREDENTIALS)).text
    assert role == "web-app-role"
    first = json.loads((await ask(running, CREDENTIALS + role)).text)
    again = json.loads((await ask(running, CREDENTIALS + role)).text)
    other = json.loads((await ask(running, CREDENTIALS + role, source="127.0.0.2")).text)
    assert first == again
    assert first["AccessKeyId"].startswith("ASIA")
    assert other["AccessKeyId"] != first["AccessKeyId"]
    assert "DB_PASSWORD=" in (await ask(running, "/latest/user-data")).text
    assert (await ask(running, "/latest/nosuch")).status == 404

    await running.flush()
    assert rule_ids(running, EventType.EXPLOIT_ATTEMPT) == {
        "metadata-credentials",
        "metadata-user-data",
    }
    assert rule_ids(running, EventType.SERVICE_ENUMERATED) == {"metadata-instance"}
    assert {event.protocol for event in running.sink.events} == {"http"}


async def test_aws_session_tokens(start_plugin: PluginStarter) -> None:
    running = await start_plugin("cloud-metadata", {"require_token": True})
    assert (await ask(running, "/latest/meta-data/")).status == 401
    lifetime = {"X-aws-ec2-metadata-token-ttl-seconds": "60"}
    token = await ask(running, "/latest/api/token", lifetime, method="PUT")
    assert token.status == 200
    header = {"X-aws-ec2-metadata-token": token.text}
    assert (await ask(running, "/latest/meta-data/", header)).status == 200
    wrong = {"X-aws-ec2-metadata-token": "x"}
    assert (await ask(running, "/latest/meta-data/", wrong)).status == 401
    assert (await ask(running, "/latest/api/token", method="PUT")).status == 400


async def test_boto_reads_the_credentials(start_plugin: PluginStarter) -> None:
    running = await start_plugin("cloud-metadata", {"require_token": True})
    fetcher = InstanceMetadataFetcher(base_url=f"http://127.0.0.1:{running.port()}/")
    found = await asyncio.to_thread(fetcher.retrieve_iam_role_credentials)
    assert found["role_name"] == "web-app-role"
    assert found["access_key"].startswith("ASIA")


async def test_google_cloud(start_plugin: PluginStarter) -> None:
    running = await start_plugin("cloud-metadata", {"provider": "gcp"})
    account = "/computeMetadata/v1/instance/service-accounts/default/"
    refused = await ask(running, account + "token")
    assert refused.status == 403
    allowed = await ask(running, account + "token", GOOGLE)
    assert allowed.headers["metadata-flavor"] == "Google"
    token = json.loads(allowed.text)
    assert token["token_type"] == "Bearer"
    assert token["access_token"].startswith("ya29.")
    tree = await ask(running, "/computeMetadata/v1/?recursive=true", GOOGLE)
    assert "projectId" in json.loads(tree.text)["project"]
    await running.flush()
    assert "metadata-credentials" in rule_ids(running, EventType.EXPLOIT_ATTEMPT)


async def test_azure(start_plugin: PluginStarter) -> None:
    running = await start_plugin("cloud-metadata", {"provider": "azure"})
    path = f"/metadata/instance?{VERSION}"
    assert (await ask(running, path)).status == 400
    assert "compute" in json.loads((await ask(running, path, AZURE)).text)
    resource = "https%3A%2F%2Fmanagement.azure.com%2F"
    identity = f"/metadata/identity/oauth2/token?{VERSION}&resource={resource}"
    token = json.loads((await ask(running, identity, AZURE)).text)
    assert token["access_token"].count(".") == 2
    assert token["resource"] == "https://management.azure.com/"


async def test_stolen_token_is_recognised(start_plugin: PluginStarter) -> None:
    running = await start_plugin("cloud-metadata", {"provider": "gcp"})
    path = "/computeMetadata/v1/instance/service-accounts/default/token"
    token = json.loads((await ask(running, path, GOOGLE)).text)["access_token"]
    await ask(running, "/", {"Authorization": f"Bearer {token}"}, source="127.0.0.3")
    await running.flush()
    (event,) = running.events(EventType.CANARY_TRIGGERED)
    assert event.data["canary"] == "metadata-gcp-token"
    assert event.data["issued_by"] == "cloud-metadata-01"
    assert event.data["issued_to"] == "127.0.0.1"
    assert event.data["field"] == "headers"
    assert event.source is not None
    assert event.source.ip == "127.0.0.3"


@pytest.mark.parametrize("provider", ["aws", "gcp", "azure"])
async def test_malformed_requests(start_plugin: PluginStarter, provider: str) -> None:
    running = await start_plugin("cloud-metadata", {"provider": provider})
    assert b" 400 " in await exchange(running.port(), b"\x00\x01garbage\r\n\r\n")
    await running.flush()
    assert len(running.events(EventType.PROTOCOL_VIOLATION)) == 1
