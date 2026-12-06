"""The REST API of the Elasticsearch honeypot, answered as Elasticsearch 7.17 answers it."""

import datetime
import json
import random
import re
import time
from collections import OrderedDict
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, unquote

from honeypot.deception.database.common import (
    Classification,
    Enumeration,
    Finding,
    Quota,
    detect_ransom_note,
    glob_match,
)
from honeypot.deception.database.elasticsearch.indices import (
    MAX_RESULT_WINDOW,
    Document,
    ESError,
    Indices,
    PlainError,
    Query,
    aggregate,
    filter_source,
    illegal_argument,
    index_not_found,
    new_id,
    parsing_error,
    query_string_matches,
    sort_hits,
)

JSON_TYPE = "application/json; charset=UTF-8"
TEXT_TYPE = "text/plain; charset=UTF-8"
MAX_SCROLLS = 32
MAX_BULK_ITEMS = 1000
_ACCEPTED_TYPES = frozenset(
    {"application/json", "application/x-ndjson", "application/vnd.elasticsearch+json"}
)
_SUSPICIOUS_SCRIPT = re.compile(
    r"java\.|Runtime|getRuntime|ProcessBuilder|\bexec\s*\(|getClass|forName|"
    r"\bimport\s|Scanner|FileInputStream|FileOutputStream|getDeclared|\.class\b",
)
_SCRIPT_LANGUAGES = frozenset({"painless", "expression", "mustache"})


@dataclass
class ServerState:
    version: str
    lucene_version: str
    build_hash: str
    build_date: str
    cluster_name: str
    node_name: str
    publish_address: str
    started: float
    port: int
    security: bool
    cluster_uuid: str = field(default_factory=lambda: new_id(16)[:22])
    node_id: str = field(default_factory=lambda: new_id(16)[:22])
    process_id: int = field(default_factory=lambda: random.randint(700, 1_600))  # noqa: S311

    @property
    def version_id(self) -> str:
        major, minor, revision = (int(part) for part in self.version.split("."))
        return str(major * 1_000_000 + minor * 10_000 + revision * 100 + 99)


@dataclass
class Scroll:
    hits: list[dict[str, Any]]
    total: int
    size: int
    position: int


@dataclass
class SourceState:
    indices: Indices
    cluster_settings: dict[str, dict[str, Any]] = field(
        default_factory=lambda: {"persistent": {}, "transient": {}}
    )
    scrolls: OrderedDict[str, Scroll] = field(default_factory=OrderedDict)


@dataclass(frozen=True)
class ApiRequest:
    method: str
    path: str
    params: dict[str, str]
    body: bytes
    content_type: str | None

    @property
    def segments(self) -> list[str]:
        return [unquote(part, errors="replace") for part in self.path.split("/") if part]


@dataclass
class ApiResult:
    status: int
    body: Any
    operation: str
    index: str | None = None
    text: bool = False
    headers: list[tuple[str, str]] = field(default_factory=list)
    error: str | None = None


@dataclass
class Context:
    server: ServerState
    source: SourceState
    request: ApiRequest
    classification: Classification = field(default_factory=Classification)
    _body: Any = None
    _parsed: bool = False

    def body(self) -> Any:
        """The request body as JSON, from the body or the ``source`` parameter."""
        if not self._parsed:
            self._body = _parse_json(self.request)
            self._parsed = True
        return self._body

    def param(self, name: str, default: str | None = None) -> str | None:
        return self.request.params.get(name, default)


def _parse_json(request: ApiRequest) -> Any:
    raw = request.body
    if not raw and "source" in request.params:
        raw = request.params["source"].encode()
    if not raw.strip():
        return None
    _check_content_type(request)
    try:
        return json.loads(raw)
    except (ValueError, RecursionError) as exc:
        raise ESError(
            400,
            "json_parse_exception",
            "Unexpected character: was expecting a JSON value in the request body",
        ) from exc


def _check_content_type(request: ApiRequest) -> None:
    content_type = (request.content_type or "").split(";")[0].strip().lower()
    if "source" in request.params and not request.body:
        content_type = request.params.get("source_content_type", content_type).lower()
    if content_type not in _ACCEPTED_TYPES:
        raise PlainError(
            406, f"Content-Type header [{request.content_type or ''}] is not supported"
        )


def _object(value: Any, what: str) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise parsing_error(f"request body or source parameter is required for [{what}]")
    return value


def _int_param(ctx: Context, name: str, default: int) -> int:
    value = ctx.param(name)
    if value is None:
        return default
    try:
        return int(value)
    except ValueError as exc:
        raise illegal_argument(
            f"Failed to parse int parameter [{name}] with value [{value}]"
        ) from exc


def _shards(count: int) -> dict[str, int]:
    return {"total": count, "successful": count, "skipped": 0, "failed": 0}


def _write_shards() -> dict[str, int]:
    return {"total": 2, "successful": 1, "failed": 0}


def _iso(at: float) -> str:
    stamp = datetime.datetime.fromtimestamp(at, datetime.UTC)
    return stamp.isoformat(timespec="microseconds").replace("+00:00", "Z")


def human_size(size: int) -> str:
    """Sizes as the cat APIs write them: ``225b``, ``5.1kb``, ``1.2mb``."""
    value = float(size)
    for unit in ("b", "kb", "mb", "gb"):
        if value < 1024 or unit == "gb":
            text = f"{value:.1f}".rstrip("0").rstrip(".") if unit != "b" else str(int(value))
            return text + unit
        value /= 1024
    return f"{size}b"


# --- Cluster and node information ---------------------------------------------------


def info(ctx: Context) -> ApiResult:
    server = ctx.server
    return ApiResult(
        200,
        {
            "name": server.node_name,
            "cluster_name": server.cluster_name,
            "cluster_uuid": server.cluster_uuid,
            "version": {
                "number": server.version,
                "build_flavor": "default",
                "build_type": "deb",
                "build_hash": server.build_hash,
                "build_date": server.build_date,
                "build_snapshot": False,
                "lucene_version": server.lucene_version,
                "minimum_wire_compatibility_version": "6.8.0",
                "minimum_index_compatibility_version": "6.0.0-beta1",
            },
            "tagline": "You Know, for Search",
        },
        "info",
    )


def _shard_counts(ctx: Context, names: list[str] | None = None) -> tuple[int, int]:
    indices = ctx.source.indices.indices
    selected = [indices[name] for name in (names if names is not None else list(indices))]
    primaries = sum(int(index.settings.get("number_of_shards", "1")) for index in selected)
    replicas = sum(
        int(index.settings.get("number_of_shards", "1"))
        * int(index.settings.get("number_of_replicas", "1"))
        for index in selected
    )
    return primaries, replicas


def _health_status(primaries: int, unassigned: int) -> str:
    del primaries
    return "yellow" if unassigned else "green"


def cluster_health(ctx: Context, expression: str | None) -> ApiResult:
    names = ctx.source.indices.resolve(expression) if expression else None
    primaries, unassigned = _shard_counts(ctx, names)
    total = primaries + unassigned
    return ApiResult(
        200,
        {
            "cluster_name": ctx.server.cluster_name,
            "status": _health_status(primaries, unassigned),
            "timed_out": False,
            "number_of_nodes": 1,
            "number_of_data_nodes": 1,
            "active_primary_shards": primaries,
            "active_shards": primaries,
            "relocating_shards": 0,
            "initializing_shards": 0,
            "unassigned_shards": unassigned,
            "delayed_unassigned_shards": 0,
            "number_of_pending_tasks": 0,
            "number_of_in_flight_fetch": 0,
            "task_max_waiting_in_queue_millis": 0,
            "active_shards_percent_as_number": 100.0 * primaries / total if total else 100.0,
        },
        "cluster.health",
        index=expression,
    )


_ROLES = [
    "data",
    "data_cold",
    "data_content",
    "data_frozen",
    "data_hot",
    "data_warm",
    "ingest",
    "master",
    "ml",
    "remote_cluster_client",
    "transform",
]


def _node(server: ServerState) -> dict[str, Any]:
    return {
        "name": server.node_name,
        "transport_address": f"{server.publish_address}:9300",
        "host": server.publish_address,
        "ip": server.publish_address,
        "version": server.version,
        "build_flavor": "default",
        "build_type": "deb",
        "build_hash": server.build_hash,
        "total_indexing_buffer": 103_887_667,
        "roles": _ROLES,
        "attributes": {
            "ml.machine_memory": "8336101376",
            "xpack.installed": "true",
            "transform.node": "true",
            "ml.max_open_jobs": "512",
            "ml.max_jvm_size": "1038876672",
        },
        "settings": {
            "cluster": {"name": server.cluster_name},
            "node": {"name": server.node_name},
            "path": {"logs": "/var/log/elasticsearch", "home": "/usr/share/elasticsearch"},
            "network": {"host": "0.0.0.0"},  # noqa: S104
            "http": {"port": str(server.port)},
            "discovery": {"type": "single-node"},
            "xpack": {"security": {"enabled": str(server.security).lower()}},
        },
        "os": {
            "refresh_interval_in_millis": 1000,
            "name": "Linux",
            "pretty_name": "Ubuntu 20.04.6 LTS",
            "arch": "amd64",
            "version": "5.4.0-169-generic",
            "available_processors": 4,
            "allocated_processors": 4,
        },
        "process": {
            "refresh_interval_in_millis": 1000,
            "id": server.process_id,
            "mlockall": False,
        },
        "jvm": {
            "pid": server.process_id,
            "version": "21.0.1",
            "vm_name": "OpenJDK 64-Bit Server VM",
            "vm_version": "21.0.1+12-29",
            "vm_vendor": "Oracle Corporation",
            "bundled_jdk": True,
            "using_bundled_jdk": True,
            "start_time_in_millis": int(server.started * 1000),
            "mem": {
                "heap_init_in_bytes": 1_038_876_672,
                "heap_max_in_bytes": 1_038_876_672,
                "non_heap_init_in_bytes": 7_667_712,
                "non_heap_max_in_bytes": 0,
                "direct_max_in_bytes": 0,
            },
        },
    }


def nodes(ctx: Context, segments: list[str]) -> ApiResult:
    server = ctx.server
    node = _node(server)
    if "stats" in segments:
        indices = ctx.source.indices.indices
        node = {
            "timestamp": int(time.time() * 1000),
            "name": server.node_name,
            "transport_address": node["transport_address"],
            "host": server.publish_address,
            "ip": f"{server.publish_address}:9300",
            "roles": _ROLES,
            "indices": {
                "docs": {
                    "count": sum(len(index.documents) for index in indices.values()),
                    "deleted": sum(index.deleted for index in indices.values()),
                },
                "store": {"size_in_bytes": sum(index.size for index in indices.values())},
            },
            "jvm": {"uptime_in_millis": int((time.time() - server.started) * 1000)},
            "fs": {
                "total": {
                    "total_in_bytes": 51_835_101_184,
                    "free_in_bytes": 33_492_443_136,
                    "available_in_bytes": 30_830_354_432,
                }
            },
        }
    return ApiResult(
        200,
        {
            "_nodes": {"total": 1, "successful": 1, "failed": 0},
            "cluster_name": server.cluster_name,
            "nodes": {server.node_id: node},
        },
        "nodes.stats" if "stats" in segments else "nodes.info",
    )


def _index_settings(ctx: Context, name: str) -> dict[str, Any]:
    index = ctx.source.indices.indices[name]
    return {
        "index": {
            "creation_date": str(index.created),
            **index.settings,
            "uuid": index.uuid,
            "version": {"created": ctx.server.version_id},
            "provided_name": name,
            "routing": {"allocation": {"include": {"_tier_preference": "data_content"}}},
        }
    }


def _mappings(ctx: Context, name: str) -> dict[str, Any]:
    properties = ctx.source.indices.indices[name].properties
    return {"properties": properties} if properties else {}


def cluster_state(ctx: Context) -> ApiResult:
    server = ctx.server
    return ApiResult(
        200,
        {
            "cluster_name": server.cluster_name,
            "cluster_uuid": server.cluster_uuid,
            "version": 412,
            "state_uuid": new_id(16)[:22],
            "master_node": server.node_id,
            "nodes": {
                server.node_id: {
                    "name": server.node_name,
                    "ephemeral_id": new_id(16)[:22],
                    "transport_address": f"{server.publish_address}:9300",
                    "attributes": {},
                }
            },
            "metadata": {
                "cluster_uuid": server.cluster_uuid,
                "indices": {
                    name: {
                        "state": "open",
                        "settings": _index_settings(ctx, name),
                        "mappings": {"_doc": _mappings(ctx, name)},
                        "aliases": sorted(index.aliases),
                    }
                    for name, index in sorted(ctx.source.indices.indices.items())
                },
            },
        },
        "cluster.state",
    )


def cluster_stats(ctx: Context) -> ApiResult:
    indices = ctx.source.indices.indices
    primaries, unassigned = _shard_counts(ctx)
    return ApiResult(
        200,
        {
            "_nodes": {"total": 1, "successful": 1, "failed": 0},
            "cluster_name": ctx.server.cluster_name,
            "cluster_uuid": ctx.server.cluster_uuid,
            "timestamp": int(time.time() * 1000),
            "status": _health_status(primaries, unassigned),
            "indices": {
                "count": len(indices),
                "shards": {"total": primaries, "primaries": primaries},
                "docs": {"count": sum(len(index.documents) for index in indices.values())},
                "store": {"size_in_bytes": sum(index.size for index in indices.values())},
            },
            "nodes": {
                "count": {"total": 1, "data": 1, "master": 1, "ingest": 1},
                "versions": [ctx.server.version],
                "os": {"available_processors": 4, "allocated_processors": 4},
                "jvm": {"versions": [{"version": "21.0.1", "count": 1}]},
            },
        },
        "cluster.stats",
    )


def cluster_settings(ctx: Context) -> ApiResult:
    stored = ctx.source.cluster_settings
    if ctx.request.method == "GET":
        return ApiResult(200, stored, "cluster.get_settings")
    body = _object(ctx.body(), "cluster settings")
    reply: dict[str, Any] = {"acknowledged": True}
    for scope in ("persistent", "transient"):
        changes = body.get(scope)
        if isinstance(changes, dict) and len(json.dumps(changes)) < 16_384:
            stored[scope].update(changes)
        reply[scope] = changes if isinstance(changes, dict) else {}
    return ApiResult(200, reply, "cluster.put_settings")


def xpack(ctx: Context) -> ApiResult:
    server = ctx.server
    return ApiResult(
        200,
        {
            "build": {"hash": server.build_hash, "date": server.build_date},
            "license": {
                "uid": "5a1b2c3d-" + server.cluster_uuid[:4].lower() + "-4e5f-8a9b-0c1d2e3f4a5b",
                "type": "basic",
                "mode": "basic",
                "status": "active",
            },
            "features": {
                "security": {"available": True, "enabled": server.security},
                "monitoring": {"available": True, "enabled": True},
                "ml": {"available": False, "enabled": True},
                "watcher": {"available": False, "enabled": True},
            },
            "tagline": "You know, for X",
        },
        "xpack.info",
    )


def license_info(ctx: Context) -> ApiResult:
    issued = ctx.server.started - 2 * 86_400
    return ApiResult(
        200,
        {
            "license": {
                "status": "active",
                "uid": "5a1b2c3d-"
                + ctx.server.cluster_uuid[:4].lower()
                + "-4e5f-8a9b-0c1d2e3f4a5b",
                "type": "basic",
                "issue_date": _iso(issued).split(".")[0] + ".000Z",
                "issue_date_in_millis": int(issued) * 1000,
                "max_nodes": 1000,
                "issued_to": ctx.server.cluster_name,
                "issuer": "elasticsearch",
                "start_date_in_millis": -1,
            }
        },
        "license.get",
    )


def security(ctx: Context, segments: list[str], user: str | None) -> ApiResult:
    if not ctx.server.security:
        raise ESError(
            500,
            "exception",
            "Security must be explicitly enabled when using a [basic] license. Enable "
            "security by setting [xpack.security.enabled] to [true] in the "
            "elasticsearch.yml file and restart the node.",
        )
    if segments[1:2] == ["_authenticate"]:
        return ApiResult(
            200,
            {
                "username": user,
                "roles": ["superuser"],
                "full_name": None,
                "email": None,
                "metadata": {"_reserved": True},
                "enabled": True,
                "authentication_realm": {"name": "reserved", "type": "reserved"},
                "lookup_realm": {"name": "reserved", "type": "reserved"},
                "authentication_type": "realm",
            },
            "security.authenticate",
        )
    if segments[1:2] == ["user"] and ctx.request.method in ("PUT", "POST"):
        return ApiResult(200, {"created": True}, "security.put_user")
    return ApiResult(200, {}, "security." + (segments[1] if len(segments) > 1 else "get"))


def snapshot(ctx: Context, segments: list[str]) -> ApiResult:
    repository = segments[1] if len(segments) > 1 else None
    if repository is None or (repository in ("_all", "*") and len(segments) == 2):
        return ApiResult(200, {}, "snapshot.get_repository")
    if len(segments) == 2 and ctx.request.method in ("PUT", "POST"):
        body = _object(ctx.body(), "snapshot repository")
        kind = body.get("type")
        given = body.get("settings")
        settings: dict[str, Any] = given if isinstance(given, dict) else {}
        if kind == "fs":
            location = settings.get("location")
            cause = {
                "type": "repository_exception",
                "reason": f"[{repository}] location [{location}] doesn't match any of the "
                "locations specified by path.repo because this setting is empty",
            }
            raise ESError(
                500,
                "repository_exception",
                f"[{repository}] failed to create repository",
                root_cause=cause,
                caused_by=cause,
            )
        cause = {
            "type": "repository_exception",
            "reason": f"[{repository}] repository type [{kind}] does not exist",
        }
        raise ESError(
            500,
            "repository_exception",
            f"[{repository}] repository type [{kind}] does not exist",
            root_cause=cause,
        )
    raise ESError(404, "repository_missing_exception", f"[{repository}] missing")


# --- Index administration -----------------------------------------------------------


def create_index(ctx: Context, name: str) -> ApiResult:
    body = _object(ctx.body(), "create index")
    ctx.source.indices.create(name, body)
    return ApiResult(
        200,
        {"acknowledged": True, "shards_acknowledged": True, "index": name},
        "indices.create",
        index=name,
    )


def delete_index(ctx: Context, expression: str) -> ApiResult:
    names = ctx.source.indices.resolve(expression)
    for name in names:
        ctx.source.indices.delete(name)
    return ApiResult(200, {"acknowledged": True}, "indices.delete", index=expression)


def get_index(ctx: Context, expression: str) -> ApiResult:
    names = ctx.source.indices.resolve(expression)
    if ctx.request.method == "HEAD":
        return ApiResult(200 if names else 404, None, "indices.exists", index=expression)
    body = {
        name: {
            "aliases": dict(ctx.source.indices.indices[name].aliases),
            "mappings": _mappings(ctx, name),
            "settings": _index_settings(ctx, name),
        }
        for name in names
    }
    return ApiResult(200, body, "indices.get", index=expression)


def get_mapping(ctx: Context, expression: str | None) -> ApiResult:
    names = ctx.source.indices.resolve(expression or "_all")
    if ctx.request.method in ("PUT", "POST"):
        if expression is None:
            raise ESError(
                400,
                "action_request_validation_exception",
                "Validation Failed: 1: mapping source is missing;",
            )
        body = _object(ctx.body(), "put mapping")
        properties = body.get("properties")
        for name in names:
            if isinstance(properties, dict):
                ctx.source.indices.indices[name].properties.update(properties)
        return ApiResult(200, {"acknowledged": True}, "indices.put_mapping", index=expression)
    return ApiResult(
        200,
        {name: {"mappings": _mappings(ctx, name)} for name in names},
        "indices.get_mapping",
        index=expression,
    )


def get_settings(ctx: Context, expression: str | None) -> ApiResult:
    names = ctx.source.indices.resolve(expression or "_all")
    if ctx.request.method in ("PUT", "POST"):
        body = _object(ctx.body(), "update settings")
        flat = body.get("index", body)
        for name in names:
            if isinstance(flat, dict):
                ctx.source.indices.indices[name].settings.update(
                    {str(key): str(value) for key, value in flat.items() if key != "index"}
                )
        return ApiResult(200, {"acknowledged": True}, "indices.put_settings", index=expression)
    return ApiResult(
        200,
        {name: {"settings": _index_settings(ctx, name)} for name in names},
        "indices.get_settings",
        index=expression,
    )


def get_aliases(ctx: Context, expression: str | None) -> ApiResult:
    names = ctx.source.indices.resolve(expression or "_all")
    return ApiResult(
        200,
        {name: {"aliases": dict(ctx.source.indices.indices[name].aliases)} for name in names},
        "indices.get_alias",
        index=expression,
    )


def index_stats(ctx: Context, expression: str | None) -> ApiResult:
    names = ctx.source.indices.resolve(expression or "_all")
    indices = ctx.source.indices.indices

    def stats(selected: list[str]) -> dict[str, Any]:
        return {
            "docs": {
                "count": sum(len(indices[name].documents) for name in selected),
                "deleted": sum(indices[name].deleted for name in selected),
            },
            "store": {
                "size_in_bytes": sum(indices[name].size for name in selected),
                "total_data_set_size_in_bytes": sum(indices[name].size for name in selected),
                "reserved_in_bytes": 0,
            },
        }

    return ApiResult(
        200,
        {
            "_shards": {"total": 2 * len(names), "successful": len(names), "failed": 0},
            "_all": {"primaries": stats(names), "total": stats(names)},
            "indices": {
                name: {
                    "uuid": indices[name].uuid,
                    "primaries": stats([name]),
                    "total": stats([name]),
                }
                for name in names
            },
        },
        "indices.stats",
        index=expression,
    )


def refresh(ctx: Context, expression: str | None, operation: str) -> ApiResult:
    names = ctx.source.indices.resolve(expression or "_all")
    count = len(names)
    return ApiResult(
        200,
        {"_shards": {"total": 2 * count, "successful": count, "failed": 0}},
        operation,
        index=expression,
    )


# --- Documents ----------------------------------------------------------------------


def _document_reply(name: str, doc_id: str, document: Document, result: str) -> dict[str, Any]:
    return {
        "_index": name,
        "_type": "_doc",
        "_id": doc_id,
        "_version": document.version,
        "result": result,
        "_shards": _write_shards(),
        "_seq_no": document.seq_no,
        "_primary_term": 1,
    }


def _texts(value: Any, depth: int = 0) -> Iterator[str]:
    if depth > 64:
        return
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield str(key)
            yield from _texts(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            yield from _texts(item, depth + 1)


def _ransom(ctx: Context, sources: list[Any]) -> None:
    finding = detect_ransom_note(
        (text for source in sources for text in _texts(source)), "document"
    )
    if finding is not None:
        ctx.classification.findings.append(finding)


def index_document(
    ctx: Context, name: str, doc_id: str | None, *, create_only: bool = False
) -> ApiResult:
    body = ctx.body()
    if not isinstance(body, dict):
        raise parsing_error("request body is required")
    if ctx.param("op_type") == "create":
        create_only = True
    _ransom(ctx, [body])
    stored_id, document, created = ctx.source.indices.put(
        name, doc_id, body, create_only=create_only
    )
    return ApiResult(
        201 if created else 200,
        _document_reply(name, stored_id, document, "created" if created else "updated"),
        "create" if create_only else "index",
        index=name,
    )


def get_document(ctx: Context, name: str, doc_id: str, *, source_only: bool = False) -> ApiResult:
    index = ctx.source.indices.indices.get(name)
    if index is None:
        raise index_not_found(name)
    document = index.documents.get(doc_id)
    if ctx.request.method == "HEAD":
        return ApiResult(200 if document else 404, None, "exists", index=name)
    if document is None:
        if source_only:
            raise ESError(
                404,
                "resource_not_found_exception",
                f"Document not found [{name}]/[_doc]/[{doc_id}]",
            )
        return ApiResult(
            404,
            {"_index": name, "_type": "_doc", "_id": doc_id, "found": False},
            "get",
            index=name,
        )
    source = filter_source(document.source, _source_param(ctx))
    if source_only:
        return ApiResult(200, source, "get_source", index=name)
    body: dict[str, Any] = {
        "_index": name,
        "_type": "_doc",
        "_id": doc_id,
        "_version": document.version,
        "_seq_no": document.seq_no,
        "_primary_term": 1,
        "found": True,
    }
    if source is not None:
        body["_source"] = source
    return ApiResult(200, body, "get", index=name)


def delete_document(ctx: Context, name: str, doc_id: str) -> ApiResult:
    if name not in ctx.source.indices.indices:
        raise index_not_found(name)
    document = ctx.source.indices.remove(name, doc_id)
    index = ctx.source.indices.indices[name]
    return ApiResult(
        200 if document else 404,
        {
            "_index": name,
            "_type": "_doc",
            "_id": doc_id,
            "_version": document.version + 1 if document else 1,
            "result": "deleted" if document else "not_found",
            "_shards": _write_shards(),
            "_seq_no": index.seq_no,
            "_primary_term": 1,
        },
        "delete",
        index=name,
    )


def update_document(ctx: Context, name: str, doc_id: str) -> ApiResult:
    body = _object(ctx.body(), "update")
    _check_scripts(ctx, body, "update", name)
    index = ctx.source.indices.indices.get(name)
    existing = index.documents.get(doc_id) if index is not None else None
    if existing is None:
        upsert = body.get("upsert")
        if body.get("doc_as_upsert") and isinstance(body.get("doc"), dict):
            upsert = body["doc"]
        if not isinstance(upsert, dict):
            raise ESError(
                404,
                "document_missing_exception",
                f"[_doc][{doc_id}]: document missing",
                index_uuid=index.uuid if index is not None else "_na_",
                shard="0",
                index=name,
            )
        _ransom(ctx, [upsert])
        stored_id, document, _ = ctx.source.indices.put(name, doc_id, upsert)
        return ApiResult(
            201, _document_reply(name, stored_id, document, "created"), "update", index=name
        )
    partial = body.get("doc")
    if not isinstance(partial, dict):
        reply = _document_reply(name, doc_id, existing, "noop")
        reply["_shards"] = {"total": 0, "successful": 0, "failed": 0}
        return ApiResult(200, reply, "update", index=name)
    _ransom(ctx, [partial])
    merged = _deep_merge(existing.source, partial)
    if merged == existing.source:
        reply = _document_reply(name, doc_id, existing, "noop")
        reply["_shards"] = {"total": 0, "successful": 0, "failed": 0}
        return ApiResult(200, reply, "update", index=name)
    _, document, _ = ctx.source.indices.put(name, doc_id, merged)
    return ApiResult(200, _document_reply(name, doc_id, document, "updated"), "update", index=name)


def _deep_merge(base: dict[str, Any], changes: dict[str, Any]) -> dict[str, Any]:
    result = dict(base)
    for key, value in changes.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = value
    return result


def bulk(ctx: Context, default_index: str | None) -> ApiResult:
    raw = ctx.request.body
    _check_content_type(ctx.request)
    if not raw.endswith(b"\n"):
        raise illegal_argument("The bulk request must be terminated by a newline [\\n]")
    lines = raw.split(b"\n")
    items: list[dict[str, Any]] = []
    errors = False
    started = time.monotonic()
    position = 0
    while position < len(lines) and len(items) < MAX_BULK_ITEMS:
        line = lines[position].strip()
        position += 1
        if not line:
            continue
        try:
            action = json.loads(line)
        except (ValueError, RecursionError) as exc:
            raise illegal_argument(
                f"Malformed action/metadata line [{position}], expected START_OBJECT or "
                "END_OBJECT but found [VALUE_STRING]"
            ) from exc
        if not isinstance(action, dict) or len(action) != 1:
            raise illegal_argument(
                f"Malformed action/metadata line [{position}], expected START_OBJECT but found "
                "[null]"
            )
        ((kind, meta),) = action.items()
        if kind not in ("index", "create", "update", "delete") or not isinstance(meta, dict):
            raise illegal_argument(
                f"Malformed action/metadata line [{position}], expected field [create], "
                f"[delete], [index] or [update] but found [{kind}]"
            )
        name = str(meta.get("_index", default_index or ""))
        doc_id = meta.get("_id")
        source: Any = None
        if kind != "delete":
            if position >= len(lines):
                raise illegal_argument("The bulk request must be terminated by a newline [\\n]")
            try:
                source = json.loads(lines[position])
            except (ValueError, RecursionError) as exc:
                raise ESError(
                    400, "json_parse_exception", "Unexpected character in bulk request source"
                ) from exc
            position += 1
        items.append({kind: _bulk_item(ctx, kind, name, doc_id, source)})
        errors = errors or "error" in items[-1][kind]
    return ApiResult(
        200,
        {"took": int((time.monotonic() - started) * 1000) + 1, "errors": errors, "items": items},
        "bulk",
        index=default_index,
    )


def _bulk_item(ctx: Context, kind: str, name: str, doc_id: Any, source: Any) -> dict[str, Any]:
    identifier = str(doc_id) if doc_id is not None else None
    try:
        if not name:
            raise ESError(
                400,
                "action_request_validation_exception",
                "Validation Failed: 1: index is missing;",
            )
        if kind == "delete":
            if identifier is None:
                raise illegal_argument("delete requires an id")
            result = delete_document(ctx, name, identifier)
        elif kind == "update":
            if identifier is None:
                raise illegal_argument("update requires an id")
            result = _with_body(ctx, source, lambda: update_document(ctx, name, identifier))
        else:
            result = _with_body(
                ctx,
                source,
                lambda: index_document(ctx, name, identifier, create_only=kind == "create"),
            )
    except ESError as exc:
        error = exc.body()["error"]
        error.pop("root_cause", None)
        return {
            "_index": name,
            "_type": "_doc",
            "_id": identifier,
            "status": exc.status,
            "error": error,
        }
    return {**result.body, "status": result.status}


def _with_body(ctx: Context, body: Any, action: Callable[[], ApiResult]) -> ApiResult:
    saved, parsed = ctx._body, ctx._parsed
    ctx._body, ctx._parsed = body, True
    try:
        return action()
    finally:
        ctx._body, ctx._parsed = saved, parsed


# --- Search -------------------------------------------------------------------------


def _source_param(ctx: Context) -> Any:
    value = ctx.param("_source")
    includes = ctx.param("_source_includes")
    excludes = ctx.param("_source_excludes")
    if includes or excludes:
        return {
            "includes": includes.split(",") if includes else [],
            "excludes": excludes.split(",") if excludes else [],
        }
    if value is None:
        return None
    if value in ("false", "true"):
        return value == "true"
    return value.split(",")


def _check_scripts(ctx: Context, body: Any, operation: str, index: str | None) -> None:
    scripts = _scripts(body)
    if not scripts:
        return
    ctx.classification.tag("execution")
    suspicious = [script for script in scripts if _SUSPICIOUS_SCRIPT.search(script[0])]
    ctx.classification.findings.append(
        Finding(
            "elasticsearch-script",
            "code_execution",
            "Script in a request, used to run commands through scripting vulnerabilities",
            "high" if suspicious else "medium",
            "\n".join(source for source, _ in scripts),
        )
    )
    for source, language in scripts:
        if language not in _SCRIPT_LANGUAGES:
            raise illegal_argument(f"script_lang not supported [{language}]")
        if _SUSPICIOUS_SCRIPT.search(source):
            cause = {
                "type": "script_exception",
                "reason": "compile error",
                "script_stack": [source[:40], "^---- HERE"],
                "script": source[:256],
                "lang": language,
            }
            if operation == "search":
                raise ESError(
                    400,
                    "search_phase_execution_exception",
                    "all shards failed",
                    root_cause=cause,
                    phase="query",
                    grouped=True,
                    failed_shards=[
                        {
                            "shard": 0,
                            "index": index or "_all",
                            "node": ctx.server.node_id,
                            "reason": cause,
                        }
                    ],
                )
            raise ESError(
                400,
                "illegal_argument_exception",
                "failed to execute script",
                root_cause=cause,
                caused_by=cause,
            )


def _scripts(value: Any, depth: int = 0) -> list[tuple[str, str]]:
    """Every script in a request body, as source and language."""
    found: list[tuple[str, str]] = []
    if depth > 32:
        return found
    if isinstance(value, dict):
        for key, item in value.items():
            if key == "script" and isinstance(item, str):
                found.append((item, str(value.get("lang", "painless"))))
            elif key == "script" and isinstance(item, dict):
                code = item.get("source", item.get("inline", item.get("id")))
                if code is not None:
                    found.append((str(code), str(item.get("lang", "painless"))))
            else:
                found.extend(_scripts(item, depth + 1))
    elif isinstance(value, list):
        for item in value:
            found.extend(_scripts(item, depth + 1))
    return found[:10]


def _matching(
    ctx: Context, expression: str | None, query: Any, q: str | None
) -> tuple[list[str], list[tuple[str, str, Document]]]:
    names = ctx.source.indices.resolve(expression or "_all")
    compiled = Query(query) if query is not None else None
    hits: list[tuple[str, str, Document]] = []
    for name in names:
        for doc_id, document in ctx.source.indices.indices[name].documents.items():
            if compiled is not None and not compiled.matches(doc_id, document.source):
                continue
            if q is not None and not query_string_matches(
                document.source, q, ctx.param("df") or "*"
            ):
                continue
            hits.append((name, doc_id, document))
    return names, hits


def search(ctx: Context, expression: str | None) -> ApiResult:
    body = _object(ctx.body(), "search")
    _check_scripts(ctx, body, "search", expression)
    size = int(body.get("size", _int_param(ctx, "size", 10)))
    start = int(body.get("from", _int_param(ctx, "from", 0)))
    if size < 0 or start < 0:
        raise illegal_argument("[from] parameter cannot be negative")
    scroll = ctx.param("scroll")
    if start + size > MAX_RESULT_WINDOW and scroll is None:
        raise illegal_argument(
            f"Result window is too large, from + size must be less than or equal to: "
            f"[{MAX_RESULT_WINDOW}] but was [{start + size}]. See the scroll api for a more "
            "efficient way to request large data sets."
        )
    names, hits = _matching(ctx, expression, body.get("query"), ctx.param("q"))
    sort_param = ctx.param("sort")
    sort = body.get("sort", sort_param.split(",") if sort_param else None)
    if sort is not None:
        hits = sort_hits(hits, sort)
    source_spec = body.get("_source", _source_param(ctx))
    rendered = [_hit(hit, source_spec, sorted_by=sort) for hit in hits]
    total = len(rendered)
    reply: dict[str, Any] = {
        "took": random.randint(1, 9),  # noqa: S311
        "timed_out": False,
        "_shards": _shards(len(names)),
        "hits": {
            "total": total
            if ctx.param("rest_total_hits_as_int") == "true"
            else {"value": total, "relation": "eq"},
            "max_score": 1.0 if rendered and sort is None else None,
            "hits": rendered[start : start + size],
        },
    }
    aggregations = body.get("aggs", body.get("aggregations"))
    if aggregations is not None:
        properties: dict[str, Any] = {}
        for name in names:
            properties.update(ctx.source.indices.indices[name].properties)
        reply["aggregations"] = aggregate(aggregations, [hit[2].source for hit in hits], properties)
    if scroll is not None:
        scroll_id = new_id(48)
        scrolls = ctx.source.scrolls
        scrolls[scroll_id] = Scroll(rendered, total, max(size, 1), start + size)
        while len(scrolls) > MAX_SCROLLS:
            scrolls.popitem(last=False)
        reply = {"_scroll_id": scroll_id, **reply}
    return ApiResult(200, reply, "search", index=expression)


def _hit(hit: tuple[str, str, Document], source_spec: Any, *, sorted_by: Any) -> dict[str, Any]:
    name, doc_id, document = hit
    result: dict[str, Any] = {
        "_index": name,
        "_type": "_doc",
        "_id": doc_id,
        "_score": None if sorted_by is not None else 1.0,
    }
    source = filter_source(document.source, source_spec)
    if source is not None:
        result["_source"] = source
    return result


def scroll(ctx: Context, scroll_id: str | None) -> ApiResult:
    body = _object(ctx.body(), "scroll")
    scroll_id = scroll_id or body.get("scroll_id") or ctx.param("scroll_id")
    if ctx.request.method == "DELETE":
        ids = body.get("scroll_id", scroll_id)
        wanted = ids if isinstance(ids, list) else [ids]
        freed = sum(1 for item in wanted if ctx.source.scrolls.pop(str(item), None))
        return ApiResult(200, {"succeeded": True, "num_freed": freed}, "clear_scroll")
    state = ctx.source.scrolls.get(str(scroll_id))
    if state is None:
        cause = {"type": "search_context_missing_exception", "reason": "No search context found"}
        raise ESError(
            404,
            "search_phase_execution_exception",
            "all shards failed",
            root_cause=cause,
            phase="query",
            grouped=True,
        )
    page = state.hits[state.position : state.position + state.size]
    state.position += state.size
    return ApiResult(
        200,
        {
            "_scroll_id": scroll_id,
            "took": 1,
            "timed_out": False,
            "_shards": _shards(1),
            "hits": {
                "total": {"value": state.total, "relation": "eq"},
                "max_score": 1.0 if page else None,
                "hits": page,
            },
        },
        "scroll",
    )


def count(ctx: Context, expression: str | None) -> ApiResult:
    body = _object(ctx.body(), "count")
    names, hits = _matching(ctx, expression, body.get("query"), ctx.param("q"))
    return ApiResult(
        200, {"count": len(hits), "_shards": _shards(len(names))}, "count", index=expression
    )


def by_query(ctx: Context, expression: str, operation: str) -> ApiResult:
    body = _object(ctx.body(), operation)
    _check_scripts(ctx, body, operation, expression)
    _, hits = _matching(ctx, expression, body.get("query"), ctx.param("q"))
    changed = 0
    if operation == "delete_by_query":
        for name, doc_id, _ in hits:
            if ctx.source.indices.remove(name, doc_id) is not None:
                changed += 1
    return ApiResult(
        200,
        {
            "took": random.randint(2, 40),  # noqa: S311
            "timed_out": False,
            "total": len(hits),
            "deleted" if operation == "delete_by_query" else "updated": changed,
            "batches": 1 if hits else 0,
            "version_conflicts": 0,
            "noops": len(hits) - changed,
            "retries": {"bulk": 0, "search": 0},
            "throttled_millis": 0,
            "requests_per_second": -1.0,
            "throttled_until_millis": 0,
            "failures": [],
        },
        operation,
        index=expression,
    )


# --- Cat APIs -----------------------------------------------------------------------

_CAT_HELP = "=^.^=\n" + "".join(
    f"/_cat/{name}\n"
    for name in (
        "allocation",
        "shards",
        "shards/{index}",
        "master",
        "nodes",
        "tasks",
        "indices",
        "indices/{index}",
        "segments",
        "segments/{index}",
        "count",
        "count/{index}",
        "recovery",
        "recovery/{index}",
        "health",
        "pending_tasks",
        "aliases",
        "aliases/{alias}",
        "thread_pool",
        "thread_pool/{thread_pools}",
        "plugins",
        "fielddata",
        "fielddata/{fields}",
        "nodeattrs",
        "repositories",
        "snapshots/{repository}",
        "templates",
        "ml/anomaly_detectors",
        "transforms",
    )
)
_NUMERIC_CELL = re.compile(r"^-?\d[\d.]*(?:[a-z]{1,2}|%)?$")


def _table(ctx: Context, columns: list[str], rows: list[list[Any]], operation: str) -> ApiResult:
    if ctx.param("format") == "json":
        return ApiResult(
            200,
            [dict(zip(columns, [str(cell) for cell in row], strict=True)) for row in rows],
            operation,
        )
    lines = ([columns] if ctx.param("v") in ("", "true") else []) + [
        [str(cell) for cell in row] for row in rows
    ]
    if not lines:
        return ApiResult(200, "", operation, text=True)
    widths = [max(len(line[index]) for line in lines) for index in range(len(columns))]
    numeric = [
        bool(rows) and all(_NUMERIC_CELL.match(str(row[index])) for row in rows)
        for index in range(len(columns))
    ]
    text = ""
    for line in lines:
        cells = [
            cell.rjust(width) if is_number else cell.ljust(width)
            for cell, width, is_number in zip(line, widths, numeric, strict=True)
        ]
        text += " ".join(cells) + "\n"
    return ApiResult(200, text, operation, text=True)


def cat(ctx: Context, segments: list[str]) -> ApiResult:
    if len(segments) == 1:
        return ApiResult(200, _CAT_HELP, "cat.help", text=True)
    what = segments[1]
    target = segments[2] if len(segments) > 2 else None
    indices = ctx.source.indices
    server = ctx.server
    if what == "indices":
        rows = []
        for name in indices.resolve(target or "_all"):
            index = indices.indices[name]
            replicas = int(index.settings.get("number_of_replicas", "1"))
            rows.append(
                [
                    "yellow" if replicas else "green",
                    "open",
                    name,
                    index.uuid,
                    index.settings.get("number_of_shards", "1"),
                    replicas,
                    len(index.documents),
                    index.deleted,
                    human_size(index.size + 4500),
                    human_size(index.size + 4500),
                ]
            )
        result = _table(
            ctx,
            [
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
            ],
            rows,
            "cat.indices",
        )
        result.index = target
        return result
    if what == "health":
        primaries, unassigned = _shard_counts(ctx)
        now = time.time()
        return _table(
            ctx,
            [
                "epoch",
                "timestamp",
                "cluster",
                "status",
                "node.total",
                "node.data",
                "shards",
                "pri",
                "relo",
                "init",
                "unassign",
                "pending_tasks",
                "max_task_wait_time",
                "active_shards_percent",
            ],
            [
                [
                    int(now),
                    time.strftime("%H:%M:%S", time.gmtime(now)),
                    server.cluster_name,
                    _health_status(primaries, unassigned),
                    1,
                    1,
                    primaries,
                    primaries,
                    0,
                    0,
                    unassigned,
                    0,
                    "-",
                    f"{100.0 * primaries / (primaries + unassigned) if unassigned else 100.0:.1f}%",
                ]
            ],
            "cat.health",
        )
    if what == "nodes":
        return _table(
            ctx,
            [
                "ip",
                "heap.percent",
                "ram.percent",
                "cpu",
                "load_1m",
                "load_5m",
                "load_15m",
                "node.role",
                "master",
                "name",
            ],
            [
                [
                    server.publish_address,
                    random.randint(20, 60),  # noqa: S311
                    random.randint(90, 98),  # noqa: S311
                    random.randint(0, 6),  # noqa: S311
                    "0.08",
                    "0.05",
                    "0.01",
                    "cdfhilmrstw",
                    "*",
                    server.node_name,
                ]
            ],
            "cat.nodes",
        )
    if what == "master":
        return _table(
            ctx,
            ["id", "host", "ip", "node"],
            [[server.node_id, server.publish_address, server.publish_address, server.node_name]],
            "cat.master",
        )
    if what == "count":
        _, hits = _matching(ctx, target, None, None)
        now = time.time()
        return _table(
            ctx,
            ["epoch", "timestamp", "count"],
            [[int(now), time.strftime("%H:%M:%S", time.gmtime(now)), len(hits)]],
            "cat.count",
        )
    if what == "shards":
        rows = []
        for name in indices.resolve(target or "_all"):
            index = indices.indices[name]
            rows.append(
                [
                    name,
                    0,
                    "p",
                    "STARTED",
                    len(index.documents),
                    human_size(index.size + 4500),
                    server.publish_address,
                    server.node_name,
                ]
            )
            if int(index.settings.get("number_of_replicas", "1")):
                rows.append([name, 0, "r", "UNASSIGNED", "", "", "", ""])
        return _table(
            ctx,
            ["index", "shard", "prirep", "state", "docs", "store", "ip", "node"],
            rows,
            "cat.shards",
        )
    if what in ("aliases", "plugins", "templates", "repositories", "tasks", "pending_tasks"):
        return _table(ctx, ["name"], [], f"cat.{what}")
    if what == "allocation":
        used = sum(index.size for index in indices.indices.values())
        return _table(
            ctx,
            [
                "shards",
                "disk.indices",
                "disk.used",
                "disk.avail",
                "disk.total",
                "disk.percent",
                "host",
                "ip",
                "node",
            ],
            [
                [
                    len(indices.indices),
                    human_size(used),
                    "17gb",
                    "28.6gb",
                    "48.2gb",
                    35,
                    server.publish_address,
                    server.publish_address,
                    server.node_name,
                ]
            ],
            "cat.allocation",
        )
    raise PlainError(400, f"no handler found for uri [{ctx.request.path}] and method [GET]")


# --- Routing ------------------------------------------------------------------------


def _method_not_allowed(request: ApiRequest, allowed: str) -> PlainError:
    return PlainError(
        405,
        f"Incorrect HTTP method for uri [{request.path}] and method [{request.method}], "
        f"allowed: [{allowed}]",
    )


_GLOBAL_ACTIONS = frozenset(
    {
        "_search",
        "_count",
        "_bulk",
        "_mapping",
        "_settings",
        "_alias",
        "_aliases",
        "_stats",
        "_refresh",
        "_flush",
    }
)
_EMPTY_LISTINGS: dict[str, dict[str, Any]] = {
    "_index_template": {"index_templates": []},
    "_component_template": {"component_templates": []},
    "_tasks": {"nodes": {}},
}
_RECON_PREFIXES = ("cat.", "cluster.", "nodes.", "indices.get", "indices.stats", "xpack", "license")


def route(ctx: Context, user: str | None) -> ApiResult:
    request = ctx.request
    method = request.method
    segments = request.segments
    reading = method in ("GET", "HEAD")
    if not segments:
        if not reading:
            raise _method_not_allowed(request, "HEAD, GET")
        return info(ctx)
    head = segments[0]
    if head == "_cat" and reading:
        return cat(ctx, segments)
    if head == "_cluster" and len(segments) >= 2:
        if segments[1] == "health" and reading:
            return cluster_health(ctx, segments[2] if len(segments) > 2 else None)
        if segments[1] == "settings" and method in ("GET", "PUT"):
            return cluster_settings(ctx)
        if segments[1] == "state" and reading:
            return cluster_state(ctx)
        if segments[1] == "stats" and reading:
            return cluster_stats(ctx)
    if head == "_nodes" and reading:
        return nodes(ctx, segments)
    if head == "_xpack" and reading:
        return xpack(ctx)
    if head == "_license" and reading:
        return license_info(ctx)
    if head == "_security":
        return security(ctx, segments, user)
    if head == "_snapshot":
        return snapshot(ctx, segments)
    if head == "_search" and len(segments) >= 2 and segments[1] == "scroll":
        return scroll(ctx, segments[2] if len(segments) > 2 else None)
    if head == "_all":
        return (
            get_index(ctx, "_all") if len(segments) == 1 else _index_api(ctx, "_all", segments[1:])
        )
    if head in _GLOBAL_ACTIONS:
        return _index_api(ctx, None, segments)
    if head in ("_template", "_ingest", "_tasks", "_index_template", "_component_template"):
        empty = _EMPTY_LISTINGS.get(head, {})
        return ApiResult(200, empty, head.lstrip("_") + ".get")
    if head.startswith("_"):
        if len(segments) == 1 and reading:
            raise ESError(
                400,
                "invalid_index_name_exception",
                f"Invalid index name [{head}], must not start with '_', '-', or '+'",
                index_uuid="_na_",
                index=head,
            )
        raise PlainError(400, f"no handler found for uri [{request.path}] and method [{method}]")
    return _index_api(ctx, head, segments[1:])


def _index_api(ctx: Context, expression: str | None, rest: list[str]) -> ApiResult:
    request = ctx.request
    method = request.method
    if expression is not None and not rest:
        if method == "PUT":
            return create_index(ctx, expression)
        if method == "DELETE":
            return delete_index(ctx, expression)
        if method in ("GET", "HEAD"):
            return get_index(ctx, expression)
        raise _method_not_allowed(request, "PUT, DELETE, GET, HEAD")
    action = rest[0] if rest else ""
    argument = rest[1] if len(rest) > 1 else None
    if action == "_search":
        return search(ctx, expression)
    if action == "_count":
        return count(ctx, expression)
    if action == "_bulk" and method in ("POST", "PUT"):
        return bulk(ctx, expression)
    if action == "_mapping":
        return get_mapping(ctx, expression)
    if action == "_settings":
        return get_settings(ctx, expression)
    if action in ("_alias", "_aliases"):
        return get_aliases(ctx, expression)
    if action == "_stats":
        return index_stats(ctx, expression)
    if action in ("_refresh", "_flush"):
        return refresh(ctx, expression, "indices." + action[1:])
    if expression is None:
        raise PlainError(400, f"no handler found for uri [{request.path}] and method [{method}]")
    if action in ("_delete_by_query", "_update_by_query") and method == "POST":
        return by_query(ctx, expression, action[1:])
    if action == "_doc" or (action and not action.startswith("_")):
        if len(rest) >= 2 and rest[1] in ("_search", "_count"):
            return search(ctx, expression) if rest[1] == "_search" else count(ctx, expression)
        if argument is None:
            if method == "POST":
                return index_document(ctx, expression, None)
            raise _method_not_allowed(request, "POST")
        if len(rest) > 2 and rest[2] == "_update" and method == "POST":
            return update_document(ctx, expression, argument)
        if method in ("PUT", "POST"):
            return index_document(ctx, expression, argument)
        if method in ("GET", "HEAD"):
            return get_document(ctx, expression, argument)
        if method == "DELETE":
            return delete_document(ctx, expression, argument)
    if action == "_create" and argument is not None and method in ("PUT", "POST"):
        return index_document(ctx, expression, argument, create_only=True)
    if action == "_update" and argument is not None and method == "POST":
        return update_document(ctx, expression, argument)
    if action == "_source" and argument is not None and method in ("GET", "HEAD"):
        return get_document(ctx, expression, argument, source_only=True)
    raise PlainError(400, f"no handler found for uri [{request.path}] and method [{method}]")


# --- Classification -----------------------------------------------------------------

_KINDS: dict[str, tuple[str, ...]] = {
    "info": ("recon",),
    "search": ("read",),
    "count": ("read",),
    "get": ("read",),
    "get_source": ("read",),
    "exists": ("read",),
    "scroll": ("read",),
    "clear_scroll": ("read",),
    "index": ("write",),
    "create": ("write",),
    "update": ("write",),
    "bulk": ("write",),
    "indices.create": ("write",),
    "indices.put_mapping": ("write",),
    "indices.put_settings": ("configuration",),
    "update_by_query": ("write",),
    "delete": ("destruction",),
    "indices.delete": ("destruction",),
    "delete_by_query": ("destruction",),
    "cluster.put_settings": ("configuration",),
    "snapshot.create_repository": ("administration",),
    "snapshot.get_repository": ("recon",),
    "snapshot.get": ("recon",),
}

_INDEX_ENUMERATION = frozenset(
    {
        "cat.indices",
        "cat.aliases",
        "cat.shards",
        "cat.count",
        "indices.get",
        "indices.get_mapping",
        "indices.get_settings",
        "indices.get_alias",
        "indices.stats",
        "cluster.state",
    }
)
_CLUSTER_INFORMATION = frozenset(
    {
        "info",
        "cluster.health",
        "cluster.stats",
        "cluster.get_settings",
        "nodes.info",
        "nodes.stats",
        "cat.nodes",
        "cat.health",
        "cat.master",
        "cat.allocation",
        "cat.help",
        "xpack.info",
        "license.get",
    }
)


def classify(ctx: Context, result: ApiResult) -> Classification:
    """Tags, findings and enumerations of a request, added to what handling found."""
    classification = ctx.classification
    operation = result.operation
    if operation in _KINDS:
        classification.tag(*_KINDS[operation])
    elif operation.startswith(_RECON_PREFIXES):
        classification.tag("recon")
    if operation in _INDEX_ENUMERATION:
        classification.enumerations.append(
            Enumeration(
                "elasticsearch-index-enumeration",
                "Listing of the indices and their mappings",
                ctx.request.path,
            )
        )
    elif operation in _CLUSTER_INFORMATION:
        classification.enumerations.append(
            Enumeration(
                "elasticsearch-cluster-information",
                "Request for cluster and node details",
                ctx.request.path,
            )
        )
    if operation == "cluster.put_settings":
        classification.findings.append(
            Finding(
                "elasticsearch-cluster-settings",
                "configuration_tampering",
                "Change of the cluster settings",
                "medium",
                ctx.request.body.decode("utf-8", "replace"),
            )
        )
    return classification


def classify_request(ctx: Context) -> None:
    """Findings that depend only on the request, recorded even when it fails."""
    segments = ctx.request.segments
    if not segments:
        return
    raw_path = unquote(unquote(ctx.request.path, errors="replace"), errors="replace")
    if segments[0] == "_snapshot":
        ctx.classification.tag("administration")
        if ".." in raw_path:
            ctx.classification.tag("file-access")
            ctx.classification.findings.append(
                Finding(
                    "elasticsearch-snapshot-traversal",
                    "file_read",
                    "Directory traversal through the snapshot API, used to read files",
                    "high",
                    raw_path,
                )
            )
        if len(segments) == 2 and ctx.request.method in ("PUT", "POST"):
            ctx.classification.tag("file-access")
            body = ctx.request.body.decode("utf-8", "replace")
            ctx.classification.findings.append(
                Finding(
                    "elasticsearch-snapshot-repository",
                    "file_write",
                    "Creation of a snapshot repository, used to write files on the server",
                    "high",
                    f"{segments[1]}\n{body}",
                )
            )


def handle(
    server: ServerState, source: SourceState, request: ApiRequest, user: str | None
) -> tuple[ApiResult, Classification]:
    ctx = Context(server=server, source=source, request=request)
    classify_request(ctx)
    try:
        result = route(ctx, user)
    except ESError as exc:
        result = ApiResult(
            exc.status,
            exc.body(),
            _operation_guess(request),
            index=_index_guess(request),
            error=exc.reason,
        )
    except PlainError as exc:
        result = ApiResult(
            exc.status,
            exc.body(),
            _operation_guess(request),
            index=_index_guess(request),
            error=exc.message,
        )
    filters = request.params.get("filter_path")
    if filters and isinstance(result.body, dict | list) and not result.text:
        result.body = filter_path(result.body, filters.split(","))
    return result, classify(ctx, result)


def _index_guess(request: ApiRequest) -> str | None:
    segments = request.segments
    if segments and not segments[0].startswith("_"):
        return segments[0]
    return None


def filter_path(body: Any, patterns: list[str]) -> Any:
    """Keep only the parts of a response named by ``filter_path`` patterns.

    Each pattern is a dotted path whose parts may use ``*``; ``**`` matches any
    number of levels. A part that starts with ``-`` excludes instead.
    """
    includes = [pattern.split(".") for pattern in patterns if pattern and pattern[0] != "-"]
    excludes = [pattern[1:].split(".") for pattern in patterns if pattern.startswith("-")]
    result = _keep(body, includes) if includes else body
    for parts in excludes:
        result = _drop(result, parts)
    return {} if result is None else result


def _part_matches(pattern: str, key: str) -> bool:
    return glob_match(pattern.encode(), key.encode())


def _keep(value: Any, patterns: list[list[str]]) -> Any:
    if any(not parts for parts in patterns):
        return value
    if isinstance(value, list):
        kept = [_keep(item, patterns) for item in value]
        kept = [item for item in kept if item is not None]
        return kept or None
    if not isinstance(value, dict):
        return None
    result: dict[str, Any] = {}
    for key, item in value.items():
        following: list[list[str]] = []
        for parts in patterns:
            if parts[0] == "**":
                following.append(parts)
                following.append(parts[1:])
            elif _part_matches(parts[0], key):
                following.append(parts[1:])
        if following:
            kept = _keep(item, following)
            if kept is not None:
                result[key] = kept
    return result or None


def _drop(value: Any, parts: list[str]) -> Any:
    if isinstance(value, list):
        return [_drop(item, parts) for item in value]
    if not isinstance(value, dict) or not parts:
        return value
    result: dict[str, Any] = {}
    for key, item in value.items():
        if _part_matches(parts[0], key):
            if len(parts) == 1:
                continue
            result[key] = _drop(item, parts[1:])
        else:
            result[key] = item
    return result


def _operation_guess(request: ApiRequest) -> str:
    segments = request.segments
    for segment in segments:
        if segment in ("_search", "_count", "_bulk", "_doc", "_update", "_create", "_mapping"):
            return segment.lstrip("_")
    if segments and segments[0] == "_snapshot":
        return "snapshot.create_repository" if request.method in ("PUT", "POST") else "snapshot.get"
    if segments and segments[0].startswith("_"):
        return segments[0].lstrip("_")
    return {"PUT": "indices.create", "DELETE": "indices.delete"}.get(request.method, "indices.get")


def parse_params(query: str) -> dict[str, str]:
    return dict(parse_qsl(query, keep_blank_values=True)[:64])


def render(body: Any, *, pretty: bool) -> str:
    if pretty:
        return _pretty(body, 0) + "\n"
    return json.dumps(body, ensure_ascii=False, separators=(",", ":"))


def _pretty(value: Any, depth: int) -> str:
    pad = "  " * depth
    if isinstance(value, dict):
        if not value:
            return "{ }"
        items = [
            f"{pad}  {json.dumps(str(key), ensure_ascii=False)} : {_pretty(item, depth + 1)}"
            for key, item in value.items()
        ]
        return "{\n" + ",\n".join(items) + "\n" + pad + "}"
    if isinstance(value, list):
        if not value:
            return "[ ]"
        items = [f"{pad}  {_pretty(item, depth + 1)}" for item in value]
        return "[\n" + ",\n".join(items) + "\n" + pad + "]"
    return json.dumps(value, ensure_ascii=False)


def new_source_state(indices: Indices, quota: int) -> SourceState:
    return SourceState(indices=indices.clone(Quota(quota)))
