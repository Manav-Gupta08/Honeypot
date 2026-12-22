"""The S3 honeypot against boto3 and unsigned requests."""

import asyncio
import json
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any

import boto3
import pytest
from botocore.config import Config
from botocore.exceptions import ClientError

from honeypot.config.loader import parse_config
from honeypot.core.engine import Engine
from honeypot.plugins import NetworkHoneypot
from honeypot.plugins.registry import create_registry
from honeypot.telemetry.events import EventType
from tests.helpers import RecordingSink
from tests.integration.conftest import PluginStarter, RunningPlugin

KEY = {"access_key_id": "AKIAEXAMPLEEXAMPLE00", "secret_access_key": "made-up-secret-for-tests"}
SETTINGS = {"credentials": [KEY]}


def connect(
    port: int, key: dict[str, str] = KEY, *, service: str = "s3", token: str | None = None
) -> Any:
    options: dict[str, Any] = {"signature_version": "s3v4", "s3": {"addressing_style": "path"}}
    if service != "s3":
        options = {}
    return boto3.client(
        service,
        endpoint_url=f"http://127.0.0.1:{port}",
        aws_access_key_id=key["access_key_id"],
        aws_secret_access_key=key["secret_access_key"],
        aws_session_token=token,
        region_name="us-east-1",
        config=Config(retries={"max_attempts": 0}, **options),
    )


def read(url: str) -> tuple[int, bytes]:
    try:
        with urllib.request.urlopen(url, timeout=5) as response:  # noqa: S310 - loopback
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()


def error_code(call: Callable[..., Any], **arguments: Any) -> str:
    with pytest.raises(ClientError) as caught:
        call(**arguments)
    return str(caught.value.response["Error"]["Code"])


def rule_ids(running: RunningPlugin, event_type: EventType) -> set[str]:
    return {event.data["rule_id"] for event in running.events(event_type)}


async def test_public_buckets_need_no_key(start_plugin: PluginStarter) -> None:
    running = await start_plugin("s3")
    base = f"http://127.0.0.1:{running.port()}"

    def browse() -> None:
        status, listing = read(f"{base}/webapp-backups?list-type=2")
        assert status == 200
        assert b"<Key>config/webapp.env</Key>" in listing
        status, content = read(f"{base}/webapp-backups/config/webapp.env")
        assert status == 200
        assert b"DB_PASSWORD=" in content
        assert b"{{" not in content
        for path in ("/", "/finance-reports", "/finance-reports/quarterly/summary.csv"):
            assert read(base + path)[0] == 403, path
        assert b"NoSuchBucket" in read(f"{base}/nosuch-bucket")[1]
        assert b"NoSuchKey" in read(f"{base}/webapp-assets/nosuch")[1]

    await asyncio.to_thread(browse)
    await running.flush()
    assert {"s3-list-objects"} <= rule_ids(running, EventType.SERVICE_ENUMERATED)


async def test_boto_reads_and_writes(start_plugin: PluginStarter) -> None:
    running = await start_plugin("s3", SETTINGS)
    client = connect(running.port())

    def work() -> None:
        names = [bucket["Name"] for bucket in client.list_buckets()["Buckets"]]
        assert names == ["finance-reports", "webapp-assets", "webapp-backups"]
        client.put_object(Bucket="webapp-assets", Key="a b/é.txt", Body=b"0123456789")
        part = client.get_object(Bucket="webapp-assets", Key="a b/é.txt", Range="bytes=2-4")
        assert part["Body"].read() == b"234"
        pages = client.get_paginator("list_objects_v2").paginate(
            Bucket="webapp-assets", PaginationConfig={"PageSize": 1}
        )
        keys = [item["Key"] for page in pages for item in page["Contents"]]
        assert keys == ["a b/é.txt", "css/site.css", "js/config.js", "robots.txt"]
        source = {"Bucket": "webapp-assets", "Key": "robots.txt"}
        client.copy_object(Bucket="finance-reports", Key="copy", CopySource=source)
        client.create_bucket(Bucket="new-bucket")
        client.delete_bucket(Bucket="new-bucket")
        url = client.generate_presigned_url(
            "get_object", Params={"Bucket": "finance-reports", "Key": "copy"}
        )
        assert read(url)[1].startswith(b"User-agent")
        assert read(url + "0")[0] == 403

    await asyncio.to_thread(work)
    await running.flush()
    (upload,) = running.events(EventType.FILE_UPLOADED)
    assert upload.data["size"] == 10
    login = running.events(EventType.AUTHENTICATION_SUCCESS)[0]
    assert login.data == {"method": "aws-sigv4", "username": KEY["access_key_id"]}


async def test_wrong_keys_are_refused(start_plugin: PluginStarter) -> None:
    running = await start_plugin("s3", SETTINGS)
    wrong = connect(running.port(), {**KEY, "secret_access_key": "x" * 20})
    unknown = connect(running.port(), {**KEY, "access_key_id": "AKIAEXAMPLEEXAMPLE99"})
    assert await asyncio.to_thread(error_code, wrong.list_buckets) == "SignatureDoesNotMatch"
    assert await asyncio.to_thread(error_code, unknown.list_buckets) == "InvalidAccessKeyId"
    await running.flush()
    names = [event.data["username"] for event in running.events(EventType.AUTHENTICATION_ATTEMPT)]
    assert names == [KEY["access_key_id"], "AKIAEXAMPLEEXAMPLE99"]
    assert running.events(EventType.AUTHENTICATION_SUCCESS) == []


async def test_ransom_and_destruction(start_plugin: PluginStarter) -> None:
    running = await start_plugin("s3", SETTINGS)
    client = connect(running.port())

    def attack() -> None:
        bucket = "finance-reports"
        source = {"Bucket": bucket, "Key": "quarterly/summary.csv"}
        client.copy_object(
            Bucket=bucket,
            Key="quarterly/summary.csv",
            CopySource=source,
            SSECustomerAlgorithm="AES256",
            SSECustomerKey="0" * 32,
        )
        client.delete_object(Bucket=bucket, Key="payroll/README.txt")
        note = b"Your files are encrypted. Send 1 bitcoin to recover your files."
        client.put_object(Bucket=bucket, Key="READ_ME.txt", Body=note)
        client.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Suspended"})
        client.put_bucket_policy(Bucket=bucket, Policy="{}")

    await asyncio.to_thread(attack)
    await running.flush()
    assert rule_ids(running, EventType.EXPLOIT_ATTEMPT) == {
        "s3-access-change",
        "s3-customer-key-encryption",
        "s3-object-delete",
        "s3-ransom-note",
        "s3-versioning-suspended",
    }


async def test_storage_is_bounded(start_plugin: PluginStarter) -> None:
    running = await start_plugin("s3", {**SETTINGS, "storage_quota_bytes": 2000})
    client = connect(running.port())

    def fill() -> int:
        stored = 0
        for number in range(10):
            try:
                client.put_object(Bucket="webapp-assets", Key=f"f{number}", Body=b"x" * 500)
            except ClientError:
                break
            stored += 1
        return stored

    assert await asyncio.to_thread(fill) == 2


async def test_changes_stay_with_their_source(start_plugin: PluginStarter) -> None:
    running = await start_plugin("s3", SETTINGS)
    client = connect(running.port())
    await asyncio.to_thread(client.delete_object, Bucket="webapp-assets", Key="robots.txt")
    reader, writer = await asyncio.open_connection(
        "127.0.0.1", running.port(), local_addr=("127.0.0.2", 0)
    )
    writer.write(b"GET /webapp-assets/robots.txt HTTP/1.1\r\nHost: s3\r\nConnection: close\r\n\r\n")
    assert b"User-agent" in await reader.read()
    writer.close()


async def test_keys_of_the_metadata_decoy_work_here(tmp_path: Path) -> None:
    listen = [{"host": "127.0.0.1", "port": 0}]
    config = parse_config(
        {
            "honeypots": [
                {"plugin": "cloud-metadata", "listen": listen},
                {"plugin": "s3", "listen": listen},
            ]
        },
        base_dir=tmp_path,
    )
    sink = RecordingSink()
    engine = Engine(config, create_registry(include_entry_points=False), sinks=[sink])
    await engine.start()
    ports = {}
    for running in engine.plugins:
        assert isinstance(running.plugin, NetworkHoneypot)
        ports[running.plugin.metadata.id] = running.plugin.listeners[0].addresses[0][1]
    path = "/latest/meta-data/iam/security-credentials/web-app-role"

    def steal() -> str:
        found = json.loads(read(f"http://127.0.0.1:{ports['cloud-metadata']}{path}")[1])
        key = {
            "access_key_id": found["AccessKeyId"],
            "secret_access_key": found["SecretAccessKey"],
        }
        client = connect(ports["s3"], key, token=found["Token"])
        assert len(client.list_buckets()["Buckets"]) == 3
        identity = connect(ports["s3"], key, service="sts", token=found["Token"])
        return str(identity.get_caller_identity()["Account"])

    try:
        assert await asyncio.to_thread(steal) == "123456789012"
    finally:
        await engine.stop()
    triggered = sink.of_type(EventType.CANARY_TRIGGERED)
    assert {event.data["canary"] for event in triggered} == {"metadata-aws-key"}
    assert {event.honeypot for event in triggered} == {"s3"}
    assert {event.data["issued_by"] for event in triggered} == {"cloud-metadata"}
