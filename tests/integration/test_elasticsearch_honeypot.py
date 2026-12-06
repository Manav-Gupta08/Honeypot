import base64
import json
from typing import Any

from honeypot.telemetry.events import Event, EventType
from tests.helpers import exchange
from tests.integration.conftest import PluginStarter, RunningPlugin


async def call(
    running: RunningPlugin,
    method: str,
    target: str,
    body: Any = None,
    *,
    content_type: str = "application/json",
    headers: tuple[str, ...] = (),
) -> tuple[int, dict[str, str], bytes]:
    payload = (
        body if isinstance(body, bytes) else b"" if body is None else json.dumps(body).encode()
    )
    head = [f"{method} {target} HTTP/1.1", "Host: es", "Connection: close", *headers]
    if payload:
        head += [f"Content-Type: {content_type}", f"Content-Length: {len(payload)}"]
    raw = await exchange(running.port(), ("\r\n".join(head) + "\r\n\r\n").encode() + payload)
    head_bytes, _, content = raw.partition(b"\r\n\r\n")
    status_line, *header_lines = head_bytes.decode().split("\r\n")
    parsed = {}
    for line in header_lines:
        name, _, value = line.partition(":")
        parsed[name.strip().lower()] = value.strip()
    return int(status_line.split()[1]), parsed, content


async def call_json(running: RunningPlugin, method: str, target: str, body: Any = None) -> Any:
    _, _, content = await call(running, method, target, body)
    return json.loads(content)


def queries(running: RunningPlugin, operation: str | None = None) -> list[Event]:
    events = running.events(EventType.DATABASE_QUERY)
    return [event for event in events if operation in (None, event.data["operation"])]


def findings(running: RunningPlugin) -> dict[str, Event]:
    return {event.data["rule_id"]: event for event in running.events(EventType.EXPLOIT_ATTEMPT)}


async def test_cluster_information(start_plugin: PluginStarter) -> None:
    running = await start_plugin("elasticsearch")
    status, headers, content = await call(running, "GET", "/")
    assert status == 200
    assert headers["x-elastic-product"] == "Elasticsearch"
    assert "security features are not enabled" in headers["warning"]
    assert headers["content-type"] == "application/json; charset=UTF-8"
    root = json.loads(content)
    assert root["version"]["number"] == "7.17.15"
    assert root["tagline"] == "You Know, for Search"
    _, _, pretty = await call(running, "GET", "/_cluster/health?pretty")
    assert pretty.startswith(b'{\n  "cluster_name" : "elasticsearch",\n  "status" : "yellow"')
    _, headers, table = await call(running, "GET", "/_cat/indices?v")
    assert headers["content-type"] == "text/plain; charset=UTF-8"
    lines = table.decode().splitlines()
    assert lines[0].split() == [
        "health",
        "status",
        "index",
        "uuid",
        "pri",
        "rep",
        "docs.count",
        "docs.deleted",
        "store.size",
        "pri.store.size",
    ]
    assert [line.split()[2] for line in lines[1:]] == ["app-logs", "customers"]
    nodes = await call_json(running, "GET", "/_nodes?filter_path=nodes.*.settings.path")
    (node,) = nodes["nodes"].values()
    assert node == {
        "settings": {"path": {"logs": "/var/log/elasticsearch", "home": "/usr/share/elasticsearch"}}
    }
    await running.flush()
    enumerated = {event.data["rule_id"] for event in running.events(EventType.SERVICE_ENUMERATED)}
    assert enumerated == {"elasticsearch-cluster-information", "elasticsearch-index-enumeration"}
    (cat,) = queries(running, "cat.indices")
    assert cat.data["statement"] == "GET /_cat/indices?v"
    assert "database:recon" in cat.tags


async def test_documents_and_search_kept_per_source(start_plugin: PluginStarter) -> None:
    running = await start_plugin("elasticsearch")
    created = await call_json(running, "PUT", "/notes/_doc/1", {"title": "first note", "n": 1})
    assert created["result"] == "created"
    assert (await call(running, "PUT", "/notes/_doc/1", {"title": "first note", "n": 2}))[0] == 200
    bulk = (
        b'{"index":{"_index":"notes","_id":"2"}}\n{"title":"second note","n":5}\n'
        b'{"create":{"_index":"notes","_id":"1"}}\n{"title":"duplicate"}\n'
    )
    status, _, content = await call(
        running, "POST", "/_bulk", bulk, content_type="application/x-ndjson"
    )
    result = json.loads(content)
    assert status == 200
    assert result["errors"] is True
    assert result["items"][1]["create"]["status"] == 409
    search = await call_json(
        running,
        "POST",
        "/notes/_search",
        {"query": {"range": {"n": {"gte": 2}}}, "sort": [{"n": "desc"}], "_source": ["title"]},
    )
    assert [hit["_id"] for hit in search["hits"]["hits"]] == ["2", "1"]
    assert search["hits"]["hits"][0]["_source"] == {"title": "second note"}
    count = await call_json(running, "GET", "/notes/_count?q=title:second")
    assert count["count"] == 1
    mapping = await call_json(running, "GET", "/notes/_mapping")
    assert mapping["notes"]["mappings"]["properties"]["n"] == {"type": "long"}
    missing = await call(running, "GET", "/nosuch/_search")
    assert missing[0] == 404
    assert json.loads(missing[2])["error"]["type"] == "index_not_found_exception"
    form = await call(
        running,
        "POST",
        "/notes/_search",
        b'{"query":{"match_all":{}}}',
        content_type="application/x-www-form-urlencoded",
    )
    assert form[0] == 406
    await running.flush()
    (missing_query,) = [event for event in queries(running, "search") if event.data["error"]][:1]
    assert missing_query.data["database"] == "nosuch"


async def test_index_wipe_and_ransom_note(start_plugin: PluginStarter) -> None:
    running = await start_plugin("elasticsearch")
    assert await call_json(running, "DELETE", "/*") == {"acknowledged": True}
    note = {
        "message": "All your data is backed up. You must pay 0.01 BTC to "
        "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh to recover it."
    }
    assert (await call(running, "PUT", "/read_me/_doc/1", note))[0] == 201
    _, _, table = await call(running, "GET", "/_cat/indices")
    assert [line.split()[2] for line in table.decode().splitlines()] == ["read_me"]
    await running.flush()
    (wipe,) = queries(running, "indices.delete")
    assert "database:destruction" in wipe.tags
    ransom = findings(running)["database-ransom-note"].data
    assert ransom["confidence"] == "high"


async def test_exploits_are_recognised(start_plugin: PluginStarter) -> None:
    running = await start_plugin("elasticsearch")
    script = 'java.lang.Math.class.forName("java.lang.Runtime").getRuntime().exec("id").getText()'
    status, _, content = await call(
        running,
        "POST",
        "/_search?pretty",
        {"size": 1, "script_fields": {"lupin": {"script": script}}},
    )
    assert status == 400
    error = json.loads(content)["error"]
    assert error["type"] == "search_phase_execution_exception"
    assert error["root_cause"][0]["type"] == "script_exception"
    groovy = await call(
        running,
        "POST",
        "/_search",
        {"script_fields": {"x": {"script": {"source": "1", "lang": "groovy"}}}},
    )
    assert json.loads(groovy[2])["error"]["reason"] == "script_lang not supported [groovy]"
    repository = await call(
        running, "PUT", "/_snapshot/x", {"type": "fs", "settings": {"location": "/tmp/x"}}
    )
    assert repository[0] == 500
    assert b"path.repo because this setting is empty" in repository[2]
    traversal = await call(running, "GET", "/_snapshot/x/backdata%2f..%2f..%2fetc%2fpasswd")
    assert traversal[0] == 404
    settings = await call_json(
        running,
        "PUT",
        "/_cluster/settings",
        {"persistent": {"cluster.routing.allocation.enable": "none"}},
    )
    assert settings["acknowledged"] is True
    await running.flush()
    found = findings(running)
    scripts = [
        event.data
        for event in running.events(EventType.EXPLOIT_ATTEMPT)
        if event.data["rule_id"] == "elasticsearch-script"
    ]
    assert [data["confidence"] for data in scripts] == ["high", "medium"]
    assert script in scripts[0]["evidence"]
    assert found["elasticsearch-snapshot-repository"].data["category"] == "file_write"
    assert found["elasticsearch-snapshot-traversal"].data["category"] == "file_read"
    assert found["elasticsearch-cluster-settings"].data["category"] == "configuration_tampering"


async def test_security_enabled(start_plugin: PluginStarter) -> None:
    running = await start_plugin(
        "elasticsearch", {"credentials": [{"username": "elastic", "password": "changeme"}]}
    )
    status, headers, content = await call(running, "GET", "/")
    assert status == 401
    assert headers["www-authenticate"] == 'Basic realm="security" charset="UTF-8"'
    assert "warning" not in headers
    assert json.loads(content)["error"]["type"] == "security_exception"
    wrong = base64.b64encode(b"elastic:password").decode()
    assert (await call(running, "GET", "/", headers=(f"Authorization: Basic {wrong}",)))[0] == 401
    right = base64.b64encode(b"elastic:changeme").decode()
    status, _, content = await call(
        running, "GET", "/_security/_authenticate", headers=(f"Authorization: Basic {right}",)
    )
    assert status == 200
    assert json.loads(content)["username"] == "elastic"
    await running.flush()
    attempts = [
        (event.data["username"], event.data["password"])
        for event in running.events(EventType.AUTHENTICATION_ATTEMPT)
    ]
    assert attempts == [("elastic", "password"), ("elastic", "changeme")]
    assert len(running.events(EventType.AUTHENTICATION_SUCCESS)) == 1


async def test_storage_quota(start_plugin: PluginStarter) -> None:
    running = await start_plugin("elasticsearch", {"storage_quota_bytes": 4096, "indices": {}})
    status, _, content = await call(running, "PUT", "/big/_doc/1", {"blob": "x" * 5000})
    assert status == 429
    assert json.loads(content)["error"]["type"] == "cluster_block_exception"
