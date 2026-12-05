"""MongoDB commands, answered the way a standalone MongoDB 6.0 server answers them."""

import datetime
import json
import random
import ssl
import time
import uuid
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from honeypot.deception.auth import CredentialRule, is_allowed
from honeypot.deception.database.common import (
    Classification,
    Enumeration,
    Finding,
    candidate_passwords,
    detect_ransom_note,
    login_allowed,
)
from honeypot.deception.database.mongodb.bson import (
    Binary,
    Code,
    DateTime,
    Int64,
    ObjectId,
    is_number,
    new_object_id,
    now,
)
from honeypot.deception.database.mongodb.query import (
    Matcher,
    Projection,
    QueryError,
    apply_update,
    bad_value,
    compare,
    equal,
    first_value,
    is_operator_update,
    lookup,
    shell,
    sort_documents,
    split_path,
    strings,
    upsert_seed,
)
from honeypot.deception.database.mongodb.store import (
    ID_INDEX,
    Collection,
    Store,
    check_collection_name,
    check_database_name,
    document_size,
)
from honeypot.deception.database.scram import (
    MECHANISMS,
    Conversation,
    ScramError,
    ScramServer,
    parse_client_first,
)

MAX_WIRE_VERSION = 17
MAX_BSON_SIZE = 16 * 1024 * 1024
MAX_MESSAGE_SIZE = 48_000_000
MAX_BATCH_BYTES = 4 * 1024 * 1024
DEFAULT_BATCH = 101
MAX_CURSORS = 64
MAX_USERS = 64
WILDCARD = "*"

# Fields drivers add to every command; left out of recorded statements.
_NOISE = frozenset(
    {"lsid", "$clusterTime", "$db", "$readPreference", "apiVersion", "apiStrict", "txnNumber"}
)


@dataclass
class ServerState:
    version: str
    git_version: str
    hostname: str
    os_name: str
    os_version: str
    process_id: int
    started: float
    port: int
    require_auth: bool
    credentials: tuple[CredentialRule, ...]
    process_object_id: ObjectId = field(default_factory=new_object_id)
    next_connection_id: int = 1
    scram: ScramServer = field(default_factory=ScramServer)


@dataclass
class Cursor:
    namespace: str
    documents: list[dict[str, Any]]
    position: int = 0


@dataclass
class SourceState:
    store: Store
    cursors: OrderedDict[int, Cursor] = field(default_factory=OrderedDict)
    parameters: dict[str, Any] = field(default_factory=dict)
    users: dict[str, dict[str, Any]] = field(default_factory=dict)
    passwords: dict[str, str] = field(default_factory=dict)
    """Passwords of the users created with ``createUser``, by ``<database>.<user>``."""


@dataclass
class ClientState:
    connection_id: int
    address: str
    port: int
    user: tuple[str, str] | None = None
    """User name and authentication database once logged in."""
    metadata_seen: bool = False
    conversation: Conversation | None = None


@dataclass(frozen=True)
class Login:
    mechanism: str
    username: str
    database: str
    password: str | None
    allowed: bool


@dataclass(frozen=True)
class ClientInfo:
    software: str
    detail: str | None


@dataclass
class Outcome:
    reply: dict[str, Any]
    operation: str
    classification: Classification
    login: Login | None = None
    client: ClientInfo | None = None
    record: bool = True


@dataclass
class Context:
    server: ServerState
    source: SourceState
    client: ClientState
    database: str
    login: Login | None = None
    client_info: ClientInfo | None = None


Handler = Callable[[Context, str, dict[str, Any]], dict[str, Any]]


@dataclass(frozen=True)
class Spec:
    handler: Handler
    kinds: tuple[str, ...]
    requires_auth: bool
    admin_only: bool


COMMANDS: dict[str, Spec] = {}


def command(
    *names: str, kinds: str = "", requires_auth: bool = True, admin_only: bool = False
) -> Callable[[Handler], Handler]:
    def register(handler: Handler) -> Handler:
        for name in names:
            COMMANDS[name] = Spec(handler, tuple(kinds.split()), requires_auth, admin_only)
        return handler

    return register


def error(code: int, code_name: str, message: str) -> dict[str, Any]:
    return {"ok": 0.0, "errmsg": message, "code": code, "codeName": code_name}


def unauthorized(message: str) -> QueryError:
    return QueryError(13, "Unauthorized", message)


def _batch_size(value: Any, default: int) -> int:
    if value is None:
        return default
    if not is_number(value) or value < 0:
        raise bad_value("batchSize value must be non-negative")
    return int(value)


def _collection_name(ctx: Context, name: str, body: dict[str, Any]) -> str:
    return check_collection_name(ctx.database, body.get(name))


def _namespace(ctx: Context, collection: str) -> str:
    return f"{ctx.database}.{collection}"


def _documents(ctx: Context, collection: str) -> list[dict[str, Any]]:
    found = ctx.source.store.collection(ctx.database, collection)
    return list(found.documents) if found is not None else []


def _filter(value: Any) -> Matcher:
    if value is None:
        value = {}
    if not isinstance(value, dict):
        raise QueryError(
            14, "TypeMismatch", "BSON field 'filter' is the wrong type, expected object"
        )
    return Matcher(value)


# --- Cursors ------------------------------------------------------------------------


def _next_batch(cursor: Cursor, size: int) -> list[dict[str, Any]]:
    batch: list[dict[str, Any]] = []
    used = 0
    limit = size or len(cursor.documents)
    while cursor.position < len(cursor.documents) and len(batch) < limit:
        document = cursor.documents[cursor.position]
        used += document_size(document)
        if batch and used > MAX_BATCH_BYTES:
            break
        batch.append(document)
        cursor.position += 1
    return batch


def _cursor_reply(
    ctx: Context,
    namespace: str,
    documents: list[dict[str, Any]],
    batch_size: int,
    *,
    single_batch: bool = False,
) -> dict[str, Any]:
    cursor = Cursor(namespace, documents)
    batch = _next_batch(cursor, batch_size)
    cursor_id = 0
    if cursor.position < len(documents) and not single_batch:
        cursor_id = random.getrandbits(62) + 1
        cursors = ctx.source.cursors
        cursors[cursor_id] = cursor
        while len(cursors) > MAX_CURSORS:
            cursors.popitem(last=False)
    return {"cursor": {"firstBatch": batch, "id": Int64(cursor_id), "ns": namespace}, "ok": 1.0}


@command("getMore", kinds="read")
def _get_more(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    cursor_id = body.get(name)
    if not isinstance(cursor_id, int) or isinstance(cursor_id, bool):
        raise QueryError(
            14, "TypeMismatch", "BSON field 'getMore.getMore' is the wrong type, expected type long"
        )
    collection = _collection_name(ctx, "collection", body)
    cursor = ctx.source.cursors.get(int(cursor_id))
    if cursor is None or cursor.namespace != _namespace(ctx, collection):
        raise QueryError(43, "CursorNotFound", f"cursor id {int(cursor_id)} not found")
    batch = _next_batch(cursor, _batch_size(body.get("batchSize"), 0))
    remaining = int(cursor_id)
    if cursor.position >= len(cursor.documents):
        del ctx.source.cursors[int(cursor_id)]
        remaining = 0
    return {
        "cursor": {"nextBatch": batch, "id": Int64(remaining), "ns": cursor.namespace},
        "ok": 1.0,
    }


@command("killCursors", kinds="read")
def _kill_cursors(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    _collection_name(ctx, name, body)
    ids = body.get("cursors")
    if not isinstance(ids, list):
        raise bad_value("BSON field 'killCursors.cursors' is missing but a required field")
    killed, missing = [], []
    for cursor_id in ids:
        if isinstance(cursor_id, int) and int(cursor_id) in ctx.source.cursors:
            del ctx.source.cursors[int(cursor_id)]
            killed.append(Int64(cursor_id))
        else:
            missing.append(cursor_id)
    return {
        "cursorsKilled": killed,
        "cursorsNotFound": missing,
        "cursorsAlive": [],
        "cursorsUnknown": [],
        "ok": 1.0,
    }


# --- Handshake and server information -----------------------------------------------


def user_exists(ctx: Context, username: str) -> bool:
    return bool(_scram_passwords(ctx.server.credentials, username)) or any(
        user["user"] == username for user in ctx.source.users.values()
    )


def _login_passwords(ctx: Context, username: str) -> list[str]:
    """Passwords to check a SCRAM login against; empty when there is no such user.

    A user created with ``createUser`` has its own password. A user of the credential
    rules is checked against the rules' passwords and common ones, so that a password
    tried against it is recorded even when the rules refuse it.
    """
    created = ctx.source.passwords.get(f"{ctx.database}.{username}")
    if created is not None:
        return [created]
    if not _scram_passwords(ctx.server.credentials, username):
        return []
    return candidate_passwords(ctx.server.credentials, username)


def _scram_passwords(rules: tuple[CredentialRule, ...], username: str) -> list[str]:
    """Exact passwords with which ``username`` can log in."""
    passwords: list[str] = []
    for rule in rules:
        if rule.password == WILDCARD or rule.username not in (WILDCARD, username):
            continue
        if rule.password not in passwords and is_allowed(rules, username, rule.password):
            passwords.append(rule.password)
    return passwords


@command("hello", "isMaster", "ismaster", requires_auth=False)
def _hello(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    metadata = body.get("client")
    if metadata is not None:
        if ctx.client.metadata_seen:
            raise QueryError(
                186,
                "ClientMetadataCannotBeMutated",
                "The client metadata document may only be sent in the first hello",
            )
        ctx.client.metadata_seen = True
        if isinstance(metadata, dict):
            ctx.client_info = _client_info(metadata)
    reply: dict[str, Any] = {}
    if body.get("helloOk") is True:
        reply["helloOk"] = True
    reply["isWritablePrimary" if name == "hello" else "ismaster"] = True
    reply.update(
        {
            "topologyVersion": {
                "processId": ctx.server.process_object_id,
                "counter": Int64(0),
            },
            "maxBsonObjectSize": MAX_BSON_SIZE,
            "maxMessageSizeBytes": MAX_MESSAGE_SIZE,
            "maxWriteBatchSize": 100_000,
            "localTime": now(),
            "logicalSessionTimeoutMinutes": 30,
            "connectionId": ctx.client.connection_id,
            "minWireVersion": 0,
            "maxWireVersion": MAX_WIRE_VERSION,
            "readOnly": False,
        }
    )
    mechs = body.get("saslSupportedMechs")
    if isinstance(mechs, str):
        _, _, username = mechs.partition(".")
        if user_exists(ctx, username):
            reply["saslSupportedMechs"] = list(MECHANISMS)
    reply["ok"] = 1.0
    return reply


def _client_info(metadata: dict[str, Any]) -> ClientInfo:
    driver = metadata.get("driver")
    software = ""
    if isinstance(driver, dict):
        software = f"{driver.get('name', '')} {driver.get('version', '')}".strip()
    details = []
    application = metadata.get("application")
    if isinstance(application, dict) and application.get("name"):
        details.append(f"application={application['name']}")
    system = metadata.get("os")
    if isinstance(system, dict):
        parts = [
            str(system.get(key)) for key in ("name", "type", "architecture") if system.get(key)
        ]
        if parts:
            details.append("os=" + " ".join(parts))
    if metadata.get("platform"):
        details.append(f"platform={metadata['platform']}")
    return ClientInfo(software or "unknown driver", "; ".join(details) or None)


def _build_info(server: ServerState) -> dict[str, Any]:
    numbers = [int(part) for part in server.version.split(".")]
    return {
        "version": server.version,
        "gitVersion": server.git_version,
        "modules": [],
        "allocator": "tcmalloc",
        "javascriptEngine": "mozjs",
        "sysInfo": "deprecated",
        "versionArray": [*numbers, 0],
        "openssl": {"running": ssl.OPENSSL_VERSION, "compiled": ssl.OPENSSL_VERSION},
        "buildEnvironment": {
            "distmod": "ubuntu" + server.os_version.replace(".", ""),
            "distarch": "x86_64",
            "cc": "/opt/mongodbtoolchain/v3/bin/gcc: gcc (GCC) 8.5.0",
            "target_arch": "x86_64",
            "target_os": "linux",
        },
        "bits": 64,
        "debug": False,
        "maxBsonObjectSize": MAX_BSON_SIZE,
        "storageEngines": ["devnull", "ephemeralForTest", "wiredTiger"],
    }


@command("buildInfo", "buildinfo", kinds="recon", requires_auth=False)
def _build_info_command(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    return {**_build_info(ctx.server), "ok": 1.0}


@command("ping", requires_auth=False)
def _ping(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    return {"ok": 1.0}


@command("whatsmyuri", requires_auth=False)
def _whatsmyuri(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    return {"you": f"{ctx.client.address}:{ctx.client.port}", "ok": 1.0}


@command("getFreeMonitoringStatus", kinds="recon", admin_only=True)
def _free_monitoring(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    return {"state": "undecided", "ok": 1.0}


def _uptime(server: ServerState) -> float:
    return max(0.0, time.time() - server.started)


@command("serverStatus", kinds="recon")
def _server_status(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    uptime = _uptime(ctx.server)
    return {
        "host": ctx.server.hostname,
        "version": ctx.server.version,
        "process": "mongod",
        "pid": Int64(ctx.server.process_id),
        "uptime": float(int(uptime)),
        "uptimeMillis": Int64(int(uptime * 1000)),
        "uptimeEstimate": Int64(int(uptime)),
        "localTime": now(),
        "asserts": {"regular": 0, "warning": 0, "msg": 0, "user": 41, "rollovers": 0},
        "connections": {
            "current": 3,
            "available": 51197,
            "totalCreated": ctx.server.next_connection_id - 1 + 214,
            "active": 1,
        },
        "storageEngine": {
            "name": "wiredTiger",
            "supportsCommittedReads": True,
            "persistent": True,
        },
        "ok": 1.0,
    }


@command("hostInfo", kinds="recon")
def _host_info(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    server = ctx.server
    return {
        "system": {
            "currentTime": now(),
            "hostname": server.hostname,
            "cpuAddrSize": 64,
            "memSizeMB": Int64(7951),
            "memLimitMB": Int64(7951),
            "numCores": 4,
            "cpuArch": "x86_64",
            "numaEnabled": False,
        },
        "os": {"type": "Linux", "name": server.os_name, "version": server.os_version},
        "extra": {
            "versionString": (
                f"Linux version 5.4.0-169-generic (buildd@lcy02-amd64-102) {server.os_name}"
            ),
            "libcVersion": "2.31",
            "kernelVersion": "5.4.0-169-generic",
            "cpuFrequencyMHz": "2294.608",
            "pageSize": Int64(4096),
            "numPages": 2035482,
            "maxOpenFiles": 64000,
        },
        "ok": 1.0,
    }


_COMMAND_LINE = {
    "config": "/etc/mongod.conf",
    "net": {"bindIp": "0.0.0.0", "port": 27017},  # noqa: S104
    "processManagement": {"timeZoneInfo": "/usr/share/zoneinfo"},
    "storage": {"dbPath": "/var/lib/mongodb", "journal": {"enabled": True}},
    "systemLog": {"destination": "file", "logAppend": True, "path": "/var/log/mongodb/mongod.log"},
}


def _command_line(server: ServerState) -> dict[str, Any]:
    parsed: dict[str, Any] = json.loads(json.dumps(_COMMAND_LINE))
    parsed["net"]["port"] = server.port
    if server.require_auth:
        parsed["security"] = {"authorization": "enabled"}
    return parsed


@command("getCmdLineOpts", kinds="recon", admin_only=True)
def _cmd_line(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    return {
        "argv": ["/usr/bin/mongod", "--config", "/etc/mongod.conf"],
        "parsed": _command_line(ctx.server),
        "ok": 1.0,
    }


def _log_line(at: float, severity: str, component: str, line_id: int, message: str) -> str:
    stamp = datetime.datetime.fromtimestamp(at, datetime.UTC).isoformat(timespec="milliseconds")
    entry = {
        "t": {"$date": stamp},
        "s": severity,
        "c": component,
        "id": line_id,
        "ctx": "initandlisten",
        "msg": message,
        "tags": ["startupWarnings"],
    }
    return json.dumps(entry, separators=(",", ":"))


def _startup_warnings(server: ServerState) -> list[str]:
    at = server.started + 0.4
    lines = [
        _log_line(
            at,
            "I",
            "STORAGE",
            22297,
            "Using the XFS filesystem is strongly recommended with the WiredTiger storage "
            "engine. See http://dochub.mongodb.org/core/prodnotes-filesystem",
        )
    ]
    if not server.require_auth:
        lines.append(
            _log_line(
                at + 0.6,
                "W",
                "CONTROL",
                22120,
                "Access control is not enabled for the database. Read and write access to "
                "data and configuration is unrestricted",
            )
        )
    return lines


@command("getLog", kinds="recon", admin_only=True)
def _get_log(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    which = body.get(name)
    if which == "*":
        return {"names": ["global", "startupWarnings"], "ok": 1.0}
    if which in ("startupWarnings", "global"):
        lines = _startup_warnings(ctx.server)
        return {"totalLinesWritten": len(lines), "log": lines, "ok": 1.0}
    if not isinstance(which, str):
        raise QueryError(
            14, "TypeMismatch", "Argument to getLog must be of type String; found 1 of type int"
        )
    raise bad_value(f"No log named '{which}'")


_PARAMETERS: dict[str, Any] = {
    "authenticationMechanisms": ["MONGODB-X509", "SCRAM-SHA-1", "SCRAM-SHA-256"],
    "featureCompatibilityVersion": {"version": "6.0"},
    "logLevel": 0,
    "quiet": False,
    "enableLocalhostAuthBypass": True,
    "notablescan": False,
    "cursorTimeoutMillis": Int64(600_000),
    "maxIncomingConnections": 51200,
    "diagnosticDataCollectionEnabled": True,
    "auditAuthorizationSuccess": False,
    "javascriptProtection": False,
    "ttlMonitorEnabled": True,
}


def _parameters(ctx: Context) -> dict[str, Any]:
    return {**_PARAMETERS, **ctx.source.parameters}


@command("getParameter", kinds="recon", admin_only=True)
def _get_parameter(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    parameters = _parameters(ctx)
    if body.get(name) == "*" or (
        isinstance(body.get(name), dict) and body[name].get("allParameters")
    ):
        return {**parameters, "ok": 1.0}
    found = {key: parameters[key] for key in body if key in parameters}
    if not found:
        raise QueryError(72, "InvalidOptions", "no option found to get")
    return {**found, "ok": 1.0}


@command("setParameter", kinds="configuration administration", admin_only=True)
def _set_parameter(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    parameters = _parameters(ctx)
    changes = {key: value for key, value in body.items() if key != name and key not in _NOISE}
    if not changes:
        raise QueryError(
            72, "InvalidOptions", "no option found to set, use help:true to see options "
        )
    reply: dict[str, Any] = {}
    for key, value in changes.items():
        if key not in parameters:
            raise QueryError(
                72,
                "InvalidOptions",
                f"attempted to set unrecognized parameter [{key}], use help:true to see options ",
            )
        reply["was"] = parameters[key]
        if len(ctx.source.parameters) < 64:
            ctx.source.parameters[key] = value
    return {**reply, "ok": 1.0}


@command("currentOp", kinds="recon", admin_only=True)
def _current_op(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    return {
        "inprog": [
            {
                "type": "op",
                "host": f"{ctx.server.hostname}:{ctx.server.port}",
                "desc": f"conn{ctx.client.connection_id}",
                "connectionId": ctx.client.connection_id,
                "client": f"{ctx.client.address}:{ctx.client.port}",
                "active": True,
                "currentOpTime": datetime.datetime.now(datetime.UTC).isoformat(
                    timespec="milliseconds"
                ),
                "opid": random.randint(10_000, 99_999),  # noqa: S311
                "op": "command",
                "ns": "admin.$cmd.aggregate",
                "command": {"currentOp": 1, "$db": "admin"},
            }
        ],
        "ok": 1.0,
    }


@command("killOp", kinds="administration", admin_only=True)
def _kill_op(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    return {"info": "attempting to kill op", "ok": 1.0}


@command("fsync", kinds="administration", admin_only=True)
def _fsync(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    if body.get("lock"):
        return {
            "info": "now locked against writes, use db.fsyncUnlock() to unlock",
            "lockCount": Int64(1),
            "seeAlso": "http://dochub.mongodb.org/core/fsynccommand",
            "ok": 1.0,
        }
    return {"numFiles": 1, "ok": 1.0}


@command("fsyncUnlock", kinds="administration", admin_only=True)
def _fsync_unlock(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    raise QueryError(125, "CommandFailed", "fsyncUnlock called when not locked")


@command("shutdown", kinds="administration destruction", admin_only=True)
def _shutdown(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    raise unauthorized("shutdown must run from localhost when running db without auth")


@command("replSetGetStatus", "replSetGetConfig", kinds="recon", admin_only=True)
def _repl_status(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    raise QueryError(76, "NoReplicationEnabled", "not running with --replSet")


@command("listCommands", kinds="recon", requires_auth=False)
def _list_commands(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    return {
        "commands": {
            command_name: {
                "help": "",
                "requiresAuth": spec.requires_auth,
                "secondaryOk": "read" in spec.kinds or "recon" in spec.kinds,
                "adminOnly": spec.admin_only,
                "apiVersions": [],
                "deprecatedApiVersions": [],
            }
            for command_name, spec in sorted(COMMANDS.items())
        },
        "ok": 1.0,
    }


@command("connectionStatus", kinds="recon", requires_auth=False)
def _connection_status(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    users, roles = [], []
    if ctx.client.user is not None:
        username, database = ctx.client.user
        users.append({"user": username, "db": database})
        roles.append({"role": "root", "db": "admin"})
    return {
        "authInfo": {"authenticatedUsers": users, "authenticatedUserRoles": roles},
        "ok": 1.0,
    }


# --- Sessions -----------------------------------------------------------------------


@command("startSession")
def _start_session(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    return {"id": {"id": Binary(4, uuid.uuid4().bytes)}, "timeoutMinutes": 30, "ok": 1.0}


@command("endSessions", "refreshSessions", "killSessions", "killAllSessions", requires_auth=False)
def _end_sessions(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    return {"ok": 1.0}


@command("logout", requires_auth=False)
def _logout(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    ctx.client.user = None
    return {"ok": 1.0}


# --- Authentication -----------------------------------------------------------------


def _auth_failed() -> QueryError:
    return QueryError(18, "AuthenticationFailed", "Authentication failed.")


def _payload(body: dict[str, Any]) -> bytes:
    payload = body.get("payload")
    if isinstance(payload, Binary):
        return payload.data
    if isinstance(payload, str):
        return payload.encode("utf-8", "surrogateescape")
    raise QueryError(
        14, "TypeMismatch", "BSON field 'saslStart.payload' is the wrong type, expected binData"
    )


@command("saslStart", requires_auth=False)
def _sasl_start(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    mechanism = body.get("mechanism")
    if mechanism not in MECHANISMS:
        raise QueryError(
            334,
            "MechanismUnavailable",
            f"Received authentication for mechanism {mechanism} which is not enabled",
        )
    try:
        first = parse_client_first(_payload(body))
    except ScramError as exc:
        raise QueryError(17, "ProtocolError", str(exc)) from exc
    passwords = _login_passwords(ctx, first.username)
    if not passwords:
        ctx.login = Login(str(mechanism), first.username, ctx.database, None, allowed=False)
        raise _auth_failed()
    conversation = ctx.server.scram.start(str(mechanism), first, ctx.database, passwords)
    ctx.client.conversation = conversation
    return {
        "conversationId": 1,
        "done": False,
        "payload": Binary(0, conversation.server_first.encode()),
        "ok": 1.0,
    }


@command("saslContinue", requires_auth=False)
def _sasl_continue(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    conversation = ctx.client.conversation
    if conversation is None:
        raise QueryError(17, "ProtocolError", "No SASL session state found")
    if conversation.finished:
        ctx.client.conversation = None
        return {"conversationId": 1, "done": True, "payload": Binary(0, b""), "ok": 1.0}
    try:
        result = ctx.server.scram.finish(conversation, _payload(body))
    except ScramError as exc:
        ctx.client.conversation = None
        raise QueryError(17, "ProtocolError", str(exc)) from exc
    if result is None:
        ctx.client.conversation = None
        ctx.login = Login(
            conversation.mechanism, conversation.username, conversation.database, None, False
        )
        raise _auth_failed()
    password, final = result
    created = ctx.source.passwords.get(f"{conversation.database}.{conversation.username}")
    if created is not None:
        allowed = password == created
    else:
        allowed = login_allowed(ctx.server.credentials, conversation.username, password)
    if not allowed:
        ctx.client.conversation = None
        ctx.login = Login(
            conversation.mechanism, conversation.username, conversation.database, password, False
        )
        raise _auth_failed()
    ctx.login = Login(
        conversation.mechanism, conversation.username, conversation.database, password, True
    )
    ctx.client.user = (conversation.username, conversation.database)
    conversation.finished = True
    return {"conversationId": 1, "done": False, "payload": Binary(0, final), "ok": 1.0}


@command("authenticate", requires_auth=False)
def _authenticate(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    mechanism = body.get("mechanism", "MONGODB-CR")
    if mechanism == "MONGODB-X509":
        raise QueryError(
            334,
            "MechanismUnavailable",
            "Received authentication for mechanism MONGODB-X509 which is not enabled",
        )
    raise bad_value(
        f"Unsupported mechanism '{mechanism}' on authentication database '{ctx.database}'"
    )


# --- Users --------------------------------------------------------------------------


def _user_document(username: str, database: str, roles: Any) -> dict[str, Any]:
    return {
        "_id": f"{database}.{username}",
        "userId": Binary(4, uuid.uuid4().bytes),
        "user": username,
        "db": database,
        "roles": roles if isinstance(roles, list) else [],
        "mechanisms": list(MECHANISMS),
    }


def _all_users(ctx: Context) -> dict[str, dict[str, Any]]:
    users: dict[str, dict[str, Any]] = {}
    for rule in ctx.server.credentials:
        if rule.allow and rule.username != WILDCARD and rule.password != WILDCARD:
            users.setdefault(
                f"admin.{rule.username}",
                _user_document(rule.username, "admin", [{"role": "root", "db": "admin"}]),
            )
    users.update(ctx.source.users)
    return users


@command("usersInfo", "rolesInfo", kinds="recon")
def _users_info(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    if name == "rolesInfo":
        return {"roles": [], "ok": 1.0}
    wanted = body.get(name)
    users = [user for user in _all_users(ctx).values() if user["db"] == ctx.database]
    if isinstance(wanted, str):
        users = [user for user in users if user["user"] == wanted]
    elif isinstance(wanted, dict) and "user" in wanted:
        users = [
            user
            for user in _all_users(ctx).values()
            if user["user"] == wanted.get("user") and user["db"] == wanted.get("db", ctx.database)
        ]
    elif isinstance(wanted, dict) and wanted.get("forAllDBs"):
        users = list(_all_users(ctx).values())
    return {"users": users, "ok": 1.0}


@command("createUser", kinds="administration")
def _create_user(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    username = body.get(name)
    if not isinstance(username, str) or not username:
        raise bad_value("User name must be a non-empty string")
    key = f"{ctx.database}.{username}"
    if key in _all_users(ctx):
        raise QueryError(51003, "Location51003", f'User "{username}@{ctx.database}" already exists')
    if len(ctx.source.users) >= MAX_USERS:
        raise QueryError(
            16550, "Location16550", "not authorized on admin to execute command { createUser }"
        )
    ctx.source.users[key] = _user_document(username, ctx.database, body.get("roles"))
    password = body.get("pwd")
    if isinstance(password, str):
        ctx.source.passwords[key] = password
    return {"ok": 1.0}


@command("updateUser", "grantRolesToUser", kinds="administration")
def _update_user(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    username = body.get(name)
    key = f"{ctx.database}.{username}"
    user = ctx.source.users.get(key)
    if user is None:
        if key in _all_users(ctx):
            return {"ok": 1.0}
        raise QueryError(
            11, "UserNotFound", f'Could not find user "{username}" for db "{ctx.database}"'
        )
    roles = body.get("roles")
    if isinstance(roles, list):
        user["roles"] = roles if name == "updateUser" else [*user["roles"], *roles]
    password = body.get("pwd")
    if name == "updateUser" and isinstance(password, str):
        ctx.source.passwords[key] = password
    return {"ok": 1.0}


@command("dropUser", kinds="administration destruction")
def _drop_user(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    username = body.get(name)
    key = f"{ctx.database}.{username}"
    ctx.source.passwords.pop(key, None)
    if ctx.source.users.pop(key, None) is None and key not in _all_users(ctx):
        raise QueryError(11, "UserNotFound", f"User '{username}@{ctx.database}' not found")
    return {"ok": 1.0}


# --- Databases and collections ------------------------------------------------------


@command("listDatabases", kinds="recon", admin_only=True)
def _list_databases(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    store = ctx.source.store
    entries: list[dict[str, Any]] = []
    for database in sorted(store.databases):
        size = max(store.database_size(database), 8192)
        entries.append({"name": database, "sizeOnDisk": Int64(size), "empty": False})
    matcher = _filter(body.get("filter"))
    entries = [entry for entry in entries if matcher.matches(entry)]
    if body.get("nameOnly"):
        return {"databases": [{"name": entry["name"]} for entry in entries], "ok": 1.0}
    total = sum(int(entry["sizeOnDisk"]) for entry in entries)
    return {
        "databases": entries,
        "totalSize": Int64(total),
        "totalSizeMb": Int64(total // (1024 * 1024)),
        "ok": 1.0,
    }


def _collection_info(name: str, collection: Collection, name_only: bool) -> dict[str, Any]:
    if name_only:
        return {"name": name, "type": "collection"}
    return {
        "name": name,
        "type": "collection",
        "options": dict(collection.options),
        "info": {"readOnly": False, "uuid": Binary(4, collection.uuid)},
        "idIndex": dict(ID_INDEX),
    }


@command("listCollections", kinds="recon")
def _list_collections(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    collections = ctx.source.store.databases.get(ctx.database, {})
    name_only = bool(body.get("nameOnly"))
    matcher = _filter(body.get("filter"))
    infos = [
        _collection_info(collection_name, collection, name_only)
        for collection_name, collection in sorted(collections.items())
    ]
    infos = [info for info in infos if matcher.matches(info)]
    options = body.get("cursor")
    cursor = options if isinstance(options, dict) else {}
    return _cursor_reply(
        ctx,
        f"{ctx.database}.$cmd.listCollections",
        infos,
        _batch_size(cursor.get("batchSize"), DEFAULT_BATCH),
    )


@command("create", kinds="write")
def _create(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    collection = _collection_name(ctx, name, body)
    if ctx.source.store.collection(ctx.database, collection) is not None:
        raise QueryError(
            48,
            "NamespaceExists",
            f"Collection already exists. NS: {_namespace(ctx, collection)}",
        )
    options = {
        key: value
        for key, value in body.items()
        if key not in _NOISE and key != name and key not in ("writeConcern", "comment")
    }
    ctx.source.store.create(ctx.database, collection, options)
    return {"ok": 1.0}


@command("drop", kinds="destruction")
def _drop(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    collection = _collection_name(ctx, name, body)
    dropped = ctx.source.store.drop(ctx.database, collection)
    if dropped is None:
        raise QueryError(26, "NamespaceNotFound", "ns not found")
    return {"nIndexesWas": len(dropped.indexes), "ns": _namespace(ctx, collection), "ok": 1.0}


@command("dropDatabase", kinds="destruction")
def _drop_database(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    ctx.source.store.drop_database(ctx.database)
    return {"dropped": ctx.database, "ok": 1.0}


@command("renameCollection", kinds="write", admin_only=True)
def _rename_collection(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    source, target = body.get(name), body.get("to")
    if not isinstance(source, str) or not isinstance(target, str):
        raise bad_value("'renameCollection' must be of type String")
    from_db, _, from_name = source.partition(".")
    to_db, _, to_name = target.partition(".")
    check_database_name(to_db)
    check_collection_name(to_db, to_name)
    store = ctx.source.store
    if store.collection(from_db, from_name) is None:
        raise QueryError(26, "NamespaceNotFound", "Source collection " + source + " does not exist")
    if store.collection(to_db, to_name) is not None:
        if not body.get("dropTarget"):
            raise QueryError(48, "NamespaceExists", "target namespace exists")
        store.drop(to_db, to_name)
    moved = store.drop(from_db, from_name)
    if moved is not None:
        created = store.create(to_db, to_name, moved.options)
        for document in moved.documents:
            store.insert(to_db, to_name, document)
        created.indexes = moved.indexes
    return {"ok": 1.0}


@command("createIndexes", kinds="write")
def _create_indexes(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    collection_name = _collection_name(ctx, name, body)
    indexes = body.get("indexes")
    if not isinstance(indexes, list) or not indexes:
        raise bad_value("Must specify at least one index to create")
    collection, created = ctx.source.store.ensure(ctx.database, collection_name)
    before = len(collection.indexes)
    for index in indexes:
        if not isinstance(index, dict) or not isinstance(index.get("key"), dict):
            raise QueryError(
                9, "FailedToParse", "The field 'key' must be an object, but got missing"
            )
        index_name = index.get("name") or "_".join(
            f"{key}_{value}" for key, value in index["key"].items()
        )
        if any(existing["name"] == index_name for existing in collection.indexes):
            continue
        if len(collection.indexes) >= 64:
            raise QueryError(
                67,
                "CannotCreateIndex",
                f"add index fails, too many indexes for {_namespace(ctx, collection_name)}",
            )
        collection.indexes.append(
            {"v": 2, "key": index["key"], "name": str(index_name)}
            | {key: value for key, value in index.items() if key not in ("v", "key", "name")}
        )
    reply: dict[str, Any] = {
        "numIndexesBefore": before,
        "numIndexesAfter": len(collection.indexes),
    }
    if before == len(collection.indexes):
        reply["note"] = "all indexes already exist"
    reply["createdCollectionAutomatically"] = created
    reply["ok"] = 1.0
    return reply


@command("listIndexes", kinds="recon")
def _list_indexes(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    collection_name = _collection_name(ctx, name, body)
    collection = ctx.source.store.collection(ctx.database, collection_name)
    if collection is None:
        raise QueryError(
            26, "NamespaceNotFound", f"ns does not exist: {_namespace(ctx, collection_name)}"
        )
    return _cursor_reply(
        ctx, _namespace(ctx, collection_name), [dict(index) for index in collection.indexes], 0
    )


@command("dropIndexes", "deleteIndexes", kinds="destruction")
def _drop_indexes(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    collection_name = _collection_name(ctx, name, body)
    collection = ctx.source.store.collection(ctx.database, collection_name)
    if collection is None:
        raise QueryError(
            26, "NamespaceNotFound", f"ns not found {_namespace(ctx, collection_name)}"
        )
    before = len(collection.indexes)
    wanted = body.get("index")
    if wanted == "*":
        collection.indexes = [dict(ID_INDEX)]
    else:
        kept = [
            index
            for index in collection.indexes
            if index["name"] == "_id_" or (index["name"] != wanted and index["key"] != wanted)
        ]
        if len(kept) == before:
            raise QueryError(27, "IndexNotFound", f"index not found with name [{wanted}]")
        collection.indexes = kept
    return {"nIndexesWas": before, "ok": 1.0}


@command("dbStats", kinds="recon")
def _db_stats(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    collections = ctx.source.store.databases.get(ctx.database, {})
    objects = sum(len(collection.documents) for collection in collections.values())
    data_size = sum(collection.size for collection in collections.values())
    indexes = sum(len(collection.indexes) for collection in collections.values())
    return {
        "db": ctx.database,
        "collections": Int64(len(collections)),
        "views": Int64(0),
        "objects": Int64(objects),
        "avgObjSize": data_size / objects if objects else 0,
        "dataSize": float(data_size),
        "storageSize": float(4096 * len(collections) + data_size),
        "indexes": Int64(indexes),
        "indexSize": float(4096 * indexes),
        "totalSize": float(4096 * (len(collections) + indexes) + data_size),
        "scaleFactor": Int64(1),
        "fsUsedSize": float(18_342_658_048),
        "fsTotalSize": float(51_835_101_184),
        "ok": 1.0,
    }


@command("collStats", kinds="recon")
def _coll_stats(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    collection_name = _collection_name(ctx, name, body)
    collection = ctx.source.store.collection(ctx.database, collection_name)
    if collection is None:
        raise QueryError(
            26,
            "NamespaceNotFound",
            f"Collection [{_namespace(ctx, collection_name)}] not found.",
        )
    count = len(collection.documents)
    return {
        "ns": _namespace(ctx, collection_name),
        "size": collection.size,
        "count": count,
        "avgObjSize": collection.size // count if count else 0,
        "storageSize": 4096 + collection.size,
        "freeStorageSize": 0,
        "capped": False,
        "nindexes": len(collection.indexes),
        "indexBuilds": [],
        "totalIndexSize": 4096 * len(collection.indexes),
        "indexSizes": {index["name"]: 4096 for index in collection.indexes},
        "scaleFactor": 1,
        "ok": 1.0,
    }


# --- Reads --------------------------------------------------------------------------


def _limit(value: Any, field_name: str) -> int:
    if value is None:
        return 0
    if not is_number(value):
        raise QueryError(
            14, "TypeMismatch", f"BSON field '{field_name}' is the wrong type, expected number"
        )
    return int(value)


def _query(
    documents: list[dict[str, Any]],
    *,
    matcher: Matcher,
    sort: Any = None,
    skip: int = 0,
    limit: int = 0,
) -> list[dict[str, Any]]:
    if skip < 0:
        raise bad_value("skip value must be non-negative")
    found = [document for document in documents if matcher.matches(document)]
    if sort is not None:
        found = sort_documents(found, sort)
    found = found[skip:]
    if limit:
        found = found[: abs(limit)]
    return found


@command("find", kinds="read")
def _find(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    collection = _collection_name(ctx, name, body)
    limit = _limit(body.get("limit"), "find.limit")
    if limit < 0:
        raise bad_value("LIMIT must be non-negative")
    found = _query(
        _documents(ctx, collection),
        matcher=_filter(body.get("filter")),
        sort=body.get("sort"),
        skip=_limit(body.get("skip"), "find.skip"),
        limit=limit,
    )
    projection = Projection(body.get("projection"))
    return _cursor_reply(
        ctx,
        _namespace(ctx, collection),
        [projection.apply(document) for document in found],
        _batch_size(body.get("batchSize"), DEFAULT_BATCH),
        single_batch=bool(body.get("singleBatch")),
    )


@command("count", kinds="read")
def _count(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    collection = _collection_name(ctx, name, body)
    found = _query(
        _documents(ctx, collection),
        matcher=_filter(body.get("query")),
        skip=_limit(body.get("skip"), "count.skip"),
        limit=_limit(body.get("limit"), "count.limit"),
    )
    return {"n": len(found), "ok": 1.0}


@command("distinct", kinds="read")
def _distinct(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    collection = _collection_name(ctx, name, body)
    key = body.get("key")
    if not isinstance(key, str):
        raise QueryError(
            40414, "Location40414", "BSON field 'distinct.key' is missing but a required field"
        )
    parts = split_path(key)
    values: list[Any] = []
    for document in _query(_documents(ctx, collection), matcher=_filter(body.get("query"))):
        for value in lookup(document, parts):
            for item in value if isinstance(value, list) else [value]:
                if not any(equal(item, present) for present in values):
                    values.append(item)
    return {"values": values, "ok": 1.0}


# Stages that are valid but not computed here: documents pass through unchanged.
_PASS_THROUGH_STAGES = frozenset(
    {
        "$lookup",
        "$graphLookup",
        "$facet",
        "$bucket",
        "$bucketAuto",
        "$replaceRoot",
        "$replaceWith",
        "$redact",
        "$sortByCount",
        "$densify",
        "$fill",
        "$setWindowFields",
        "$unionWith",
    }
)
_EMPTY_STAGES = frozenset(
    {
        "$collStats",
        "$indexStats",
        "$currentOp",
        "$listSessions",
        "$planCacheStats",
        "$out",
        "$merge",
    }
)


def _value_of(document: dict[str, Any], expression: Any) -> Any:
    if isinstance(expression, str) and expression.startswith("$"):
        return first_value(document, expression[1:])
    return expression


def _group(documents: list[dict[str, Any]], spec: Any) -> list[dict[str, Any]]:
    if not isinstance(spec, dict) or "_id" not in spec:
        raise QueryError(15955, "Location15955", "a group specification must include an _id")
    groups: list[tuple[Any, list[dict[str, Any]]]] = []
    for document in documents:
        key = _value_of(document, spec["_id"])
        for group_key, members in groups:
            if equal(group_key, key):
                members.append(document)
                break
        else:
            groups.append((key, [document]))
    results = []
    for key, members in groups:
        result: dict[str, Any] = {"_id": key}
        for field_name, accumulator in spec.items():
            if field_name == "_id":
                continue
            if not isinstance(accumulator, dict) or len(accumulator) != 1:
                raise QueryError(
                    40234,
                    "Location40234",
                    f"The field '{field_name}' must be an accumulator object",
                )
            ((operator, argument),) = accumulator.items()
            result[field_name] = _accumulate(operator, argument, members)
        results.append(result)
    return results


def _accumulate(operator: str, argument: Any, members: list[dict[str, Any]]) -> Any:
    values = [_value_of(member, argument) for member in members]
    numbers = [value for value in values if is_number(value)]
    if operator == "$sum":
        total = sum(numbers)
        return total if not isinstance(total, int) or -(2**31) <= total < 2**31 else Int64(total)
    if operator == "$avg":
        return sum(numbers) / len(numbers) if numbers else None
    if operator in ("$min", "$max"):
        present = [value for value in values if value is not None]
        if not present:
            return None
        chosen = present[0]
        for value in present[1:]:
            if (operator == "$max") == (compare(value, chosen) > 0):
                chosen = value
        return chosen
    if operator == "$first":
        return values[0] if values else None
    if operator == "$last":
        return values[-1] if values else None
    if operator == "$push":
        return values
    if operator == "$addToSet":
        unique: list[Any] = []
        for value in values:
            if not any(equal(value, present) for present in unique):
                unique.append(value)
        return unique
    if operator == "$count":
        return len(members)
    if operator == "$accumulator":
        return None
    raise QueryError(15952, "Location15952", f"unknown group operator '{operator}'")


def _unwind(documents: list[dict[str, Any]], spec: Any) -> list[dict[str, Any]]:
    path = spec.get("path") if isinstance(spec, dict) else spec
    keep_empty = isinstance(spec, dict) and bool(spec.get("preserveNullAndEmptyArrays"))
    if not isinstance(path, str) or not path.startswith("$"):
        raise QueryError(
            28818,
            "Location28818",
            "path option to $unwind stage should be prefixed with a '$'",
        )
    field_name = path[1:]
    results = []
    for document in documents:
        value = first_value(document, field_name)
        if isinstance(value, list) and value:
            for item in value:
                results.append({**document, field_name: item})
        elif isinstance(value, list) or value is None:
            if keep_empty:
                results.append(document)
        else:
            results.append(document)
    return results


def run_pipeline(documents: list[dict[str, Any]], pipeline: Any) -> list[dict[str, Any]]:
    if not isinstance(pipeline, list):
        raise QueryError(14, "TypeMismatch", "'pipeline' option must be specified as an array")
    results = documents
    for stage in pipeline:
        if not isinstance(stage, dict) or len(stage) != 1:
            raise QueryError(
                40323,
                "Location40323",
                "A pipeline stage specification object must contain exactly one field.",
            )
        ((stage_name, argument),) = stage.items()
        if stage_name == "$match":
            matcher = _filter(argument)
            results = [document for document in results if matcher.matches(document)]
        elif stage_name == "$sort":
            results = sort_documents(results, argument)
        elif stage_name == "$skip":
            results = results[max(0, _limit(argument, "$skip")) :]
        elif stage_name == "$limit":
            count = _limit(argument, "$limit")
            if count <= 0:
                raise QueryError(15958, "Location15958", "the limit must be positive")
            results = results[:count]
        elif stage_name == "$project":
            projection = Projection(argument)
            results = [projection.apply(document) for document in results]
        elif stage_name in ("$addFields", "$set") and isinstance(argument, dict):
            results = [
                {
                    **document,
                    **{key: _value_of(document, value) for key, value in argument.items()},
                }
                for document in results
            ]
        elif stage_name == "$unset":
            fields = [argument] if isinstance(argument, str) else list(argument)
            projection = Projection({str(field_name): 0 for field_name in fields})
            results = [projection.apply(document) for document in results]
        elif stage_name == "$count":
            if not isinstance(argument, str) or not argument:
                raise QueryError(
                    40156, "Location40156", "the count field must be a non-empty string"
                )
            results = [{argument: len(results)}] if results else []
        elif stage_name == "$group":
            results = _group(results, argument)
        elif stage_name == "$unwind":
            results = _unwind(results, argument)
        elif stage_name == "$sample":
            size = argument.get("size") if isinstance(argument, dict) else None
            if size is None or not is_number(size) or size < 0:
                raise QueryError(
                    28746, "Location28746", "size argument to $sample must be a number"
                )
            results = random.sample(results, min(int(size), len(results)))
        elif stage_name in _EMPTY_STAGES:
            results = []
        elif stage_name not in _PASS_THROUGH_STAGES:
            raise QueryError(
                40324, "Location40324", f"Unrecognized pipeline stage name: '{stage_name}'"
            )
    return results


@command("aggregate", kinds="read")
def _aggregate(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    target = body.get(name)
    cursor = body.get("cursor")
    if not isinstance(cursor, dict) and not body.get("explain"):
        raise QueryError(
            9,
            "FailedToParse",
            "The 'cursor' option is required, except for aggregate with the explain argument",
        )
    if target == 1:
        documents: list[dict[str, Any]] = []
        namespace = f"{ctx.database}.$cmd.aggregate"
    else:
        collection = check_collection_name(ctx.database, target)
        documents = _documents(ctx, collection)
        namespace = _namespace(ctx, collection)
    results = run_pipeline(documents, body.get("pipeline"))
    size = cursor.get("batchSize") if isinstance(cursor, dict) else None
    return _cursor_reply(ctx, namespace, results, _batch_size(size, DEFAULT_BATCH))


@command("explain", kinds="read")
def _explain(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    inner = body.get(name)
    if not isinstance(inner, dict) or not inner:
        raise bad_value("explain command requires a nested object")
    command_name = next(iter(inner))
    collection = inner.get(command_name)
    query = inner.get("filter", inner.get("query", {}))
    _filter(query)
    return {
        "explainVersion": "1",
        "queryPlanner": {
            "namespace": f"{ctx.database}.{collection}",
            "indexFilterSet": False,
            "parsedQuery": query,
            "maxIndexedOrSolutionsReached": False,
            "maxIndexedAndSolutionsReached": False,
            "maxScansToExplodeReached": False,
            "winningPlan": {"stage": "COLLSCAN", "direction": "forward"},
            "rejectedPlans": [],
        },
        "command": {**inner, "$db": ctx.database},
        "serverInfo": {
            "host": ctx.server.hostname,
            "port": ctx.server.port,
            "version": ctx.server.version,
            "gitVersion": ctx.server.git_version,
        },
        "ok": 1.0,
    }


@command("mapReduce", "mapreduce", kinds="execution")
def _map_reduce(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    _collection_name(ctx, name, body)
    out = body.get("out")
    if isinstance(out, dict) and out.get("inline"):
        return {"results": [], "ok": 1.0}
    if isinstance(out, str):
        return {"result": out, "ok": 1.0}
    raise bad_value("'out' has to be a string or an object")


# --- Writes -------------------------------------------------------------------------


def _write_error(index: int, exc: QueryError) -> dict[str, Any]:
    return {"index": index, "code": exc.code, "errmsg": exc.message}


def _write_reply(n: int, errors: list[dict[str, Any]], **extra: Any) -> dict[str, Any]:
    reply: dict[str, Any] = {"n": n, **extra}
    if errors:
        reply["writeErrors"] = errors
    reply["ok"] = 1.0
    return reply


def _array(body: dict[str, Any], name: str, field_name: str) -> list[Any]:
    items = body.get(field_name)
    if not isinstance(items, list):
        raise QueryError(
            40414,
            "Location40414",
            f"BSON field '{name}.{field_name}' is missing but a required field",
        )
    return items


@command("insert", kinds="write")
def _insert(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    collection = _collection_name(ctx, name, body)
    ordered = body.get("ordered", True) is not False
    inserted = 0
    errors: list[dict[str, Any]] = []
    for index, document in enumerate(_array(body, name, "documents")):
        try:
            if not isinstance(document, dict):
                raise bad_value("document to insert must be an object")
            ctx.source.store.insert(ctx.database, collection, document)
            inserted += 1
        except QueryError as exc:
            errors.append(_write_error(index, exc))
            if ordered:
                break
    return _write_reply(inserted, errors)


def _matching(collection: Collection | None, matcher: Matcher, sort: Any = None) -> list[int]:
    if collection is None:
        return []
    indexes = [
        index for index, document in enumerate(collection.documents) if matcher.matches(document)
    ]
    if sort is not None and indexes:
        order = sort_documents([collection.documents[index] for index in indexes], sort)
        position = {id(document): index for index, document in enumerate(collection.documents)}
        indexes = [position[id(document)] for document in order]
    return indexes


def _upsert(ctx: Context, collection: str, query: dict[str, Any], update: Any) -> dict[str, Any]:
    if isinstance(update, dict) and not is_operator_update(update):
        document = apply_update({}, update, inserting=True)
        if "_id" not in document and "_id" in query and not isinstance(query["_id"], dict):
            document = {"_id": query["_id"], **document}
    else:
        document = apply_update(upsert_seed(query), update, inserting=True)
    if "_id" not in document:
        document = {"_id": new_object_id(), **document}
    return ctx.source.store.insert(ctx.database, collection, document)


@command("update", kinds="write")
def _update(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    collection_name = _collection_name(ctx, name, body)
    ordered = body.get("ordered", True) is not False
    store = ctx.source.store
    matched = modified = 0
    upserted: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    for index, statement in enumerate(_array(body, name, "updates")):
        try:
            if not isinstance(statement, dict) or "q" not in statement or "u" not in statement:
                raise QueryError(
                    40414,
                    "Location40414",
                    "BSON field 'update.updates.q' is missing but a required field",
                )
            query, update = statement["q"], statement["u"]
            multi = bool(statement.get("multi"))
            if multi and isinstance(update, dict) and not is_operator_update(update):
                raise QueryError(
                    9, "FailedToParse", "multi update is not supported for replacement-style update"
                )
            matcher = _filter(query)
            collection = store.collection(ctx.database, collection_name)
            targets = _matching(collection, matcher)
            if not multi:
                targets = targets[:1]
            if collection is not None and targets:
                for target in targets:
                    old = collection.documents[target]
                    new = apply_update(old, update)
                    matched += 1
                    if new != old:
                        store.replace(collection, target, new)
                        modified += 1
            elif statement.get("upsert"):
                document = _upsert(ctx, collection_name, query, update)
                upserted.append({"index": index, "_id": document["_id"]})
        except QueryError as exc:
            errors.append(_write_error(index, exc))
            if ordered:
                break
    extra: dict[str, Any] = {"nModified": modified}
    if upserted:
        extra["upserted"] = upserted
    return _write_reply(matched + len(upserted), errors, **extra)


@command("delete", kinds="write")
def _delete(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    collection_name = _collection_name(ctx, name, body)
    ordered = body.get("ordered", True) is not False
    store = ctx.source.store
    removed = 0
    errors: list[dict[str, Any]] = []
    for index, statement in enumerate(_array(body, name, "deletes")):
        try:
            if not isinstance(statement, dict) or "q" not in statement:
                raise QueryError(
                    40414,
                    "Location40414",
                    "BSON field 'delete.deletes.q' is missing but a required field",
                )
            limit = statement.get("limit", 0)
            if limit not in (0, 1):
                raise QueryError(
                    9,
                    "FailedToParse",
                    f"The limit field in delete objects must be 0 or 1. Got {shell(limit)}",
                )
            collection = store.collection(ctx.database, collection_name)
            targets = _matching(collection, _filter(statement["q"]))
            if limit:
                targets = targets[:1]
            if collection is not None and targets:
                store.remove(collection, targets)
                removed += len(targets)
        except QueryError as exc:
            errors.append(_write_error(index, exc))
            if ordered:
                break
    return _write_reply(removed, errors)


@command("findAndModify", "findandmodify", kinds="write")
def _find_and_modify(ctx: Context, name: str, body: dict[str, Any]) -> dict[str, Any]:
    collection_name = _collection_name(ctx, name, body)
    store = ctx.source.store
    query = body.get("query") or {}
    remove, update = bool(body.get("remove")), body.get("update")
    if remove == (update is not None):
        raise QueryError(9, "FailedToParse", "Either an update or remove=true must be specified")
    collection = store.collection(ctx.database, collection_name)
    targets = _matching(collection, _filter(query), body.get("sort"))[:1]
    projection = Projection(body.get("fields"))
    last_error: dict[str, Any] = {"n": 0}
    value: dict[str, Any] | None = None
    if collection is not None and targets:
        old = collection.documents[targets[0]]
        if remove:
            store.remove(collection, targets)
            value = old
            last_error = {"n": 1}
        else:
            new = apply_update(old, update)
            store.replace(collection, targets[0], new)
            value = new if body.get("new") else old
            last_error = {"n": 1, "updatedExisting": True}
    elif not remove and body.get("upsert"):
        document = _upsert(ctx, collection_name, query, update)
        last_error = {"n": 1, "updatedExisting": False, "upserted": document["_id"]}
        value = document if body.get("new") else None
    return {
        "lastErrorObject": last_error,
        "value": projection.apply(value) if value is not None else None,
        "ok": 1.0,
    }


# --- Classification -----------------------------------------------------------------

_SCRIPT_KEYS = frozenset({"$where", "$function", "$accumulator"})
_MAX_SCAN_DEPTH = 64


def _scripts(value: Any, found: list[str], depth: int = 0) -> None:
    """Collect server-side JavaScript: ``$where``, ``$function``, ``$accumulator``, code."""
    if depth > _MAX_SCAN_DEPTH or len(found) >= 10:
        return
    if isinstance(value, Code):
        found.append(value.code)
    elif isinstance(value, dict):
        for key, item in value.items():
            if key in _SCRIPT_KEYS:
                code = item.get("body", item.get("accumulate")) if isinstance(item, dict) else item
                found.append(f"{key}: {_code_text(code)}")
            else:
                _scripts(item, found, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _scripts(item, found, depth + 1)


def _code_text(code: Any) -> str:
    if isinstance(code, Code):
        return code.code
    return code if isinstance(code, str) else shell(code)


_SERVER_INFORMATION = frozenset(
    {
        "buildInfo",
        "buildinfo",
        "serverStatus",
        "hostInfo",
        "getCmdLineOpts",
        "getLog",
        "getParameter",
        "currentOp",
        "listCommands",
        "getFreeMonitoringStatus",
        "replSetGetStatus",
    }
)


def classify(ctx: Context, name: str, body: dict[str, Any]) -> Classification:
    """Tags, findings and enumerations for one command, judged before it runs."""
    result = Classification()
    spec = COMMANDS.get(name)
    if spec is not None:
        result.tag(*spec.kinds)
    target = body.get(name)
    if name == "listDatabases":
        result.enumerations.append(
            Enumeration("mongodb-database-enumeration", "Listing of the databases", "databases")
        )
    elif name == "listCollections":
        result.enumerations.append(
            Enumeration(
                "mongodb-collection-enumeration",
                "Listing of the collections in a database",
                ctx.database,
            )
        )
    elif name in _SERVER_INFORMATION:
        result.enumerations.append(
            Enumeration("mongodb-server-information", "Request for server details", name)
        )
    elif name in ("usersInfo", "rolesInfo"):
        result.enumerations.append(
            Enumeration("mongodb-user-enumeration", "Listing of users or roles", ctx.database)
        )
    elif name in ("createUser", "updateUser", "grantRolesToUser"):
        password = body.get("pwd")
        roles = shell(body.get("roles", []))
        evidence = f"{target}@{ctx.database} roles={roles}"
        if isinstance(password, str):
            evidence += f" pwd={password}"
        result.findings.append(
            Finding(
                "mongodb-user-created",
                "persistence",
                "Creation of a database user or grant of roles, to keep access",
                "medium",
                evidence,
            )
        )
    elif name == "setParameter":
        result.findings.append(
            Finding(
                "mongodb-parameter-change",
                "configuration_tampering",
                "Change of a server parameter",
                "medium",
                shell({key: value for key, value in body.items() if key not in _NOISE}),
            )
        )
    elif name in ("delete", "drop", "dropDatabase") or (
        name in ("update", "findAndModify") and _bulk_destruction(body)
    ):
        result.tag("destruction")
    scripts: list[str] = []
    _scripts(body, scripts)
    if scripts:
        result.tag("execution")
        result.findings.append(
            Finding(
                "mongodb-server-side-javascript",
                "code_execution",
                "Server-side JavaScript in a query, aggregation or map-reduce",
                "high" if name in ("find", "aggregate", "mapReduce", "mapreduce") else "medium",
                "\n".join(scripts),
            )
        )
    if name in ("insert", "update", "findAndModify"):
        written = body.get("documents") if name == "insert" else body.get("updates")
        if name == "findAndModify":
            written = body.get("update")
        ransom = detect_ransom_note(strings(written), "document")
        if ransom is not None:
            result.findings.append(ransom)
    return result


def _bulk_destruction(body: dict[str, Any]) -> bool:
    updates = body.get("updates")
    if not isinstance(updates, list):
        return False
    return any(
        isinstance(update, dict) and update.get("q") == {} and update.get("multi")
        for update in updates
    )


def render(body: dict[str, Any]) -> str:
    return shell({key: value for key, value in body.items() if key not in _NOISE})


def run(ctx: Context, body: dict[str, Any]) -> Outcome:
    """Run one command and say how to record it."""
    name = next(iter(body), "")
    spec = COMMANDS.get(name)
    classification = classify(ctx, name, body) if spec is not None else Classification()
    try:
        if spec is None:
            raise QueryError(59, "CommandNotFound", f"no such command: '{name}'")
        if ctx.server.require_auth and spec.requires_auth and ctx.client.user is None:
            raise unauthorized(f"command {name} requires authentication")
        if spec.admin_only and ctx.database != "admin":
            raise unauthorized(f"{name} may only be run against the admin database.")
        if ctx.database not in ("admin", "config", "local"):
            check_database_name(ctx.database)
        reply = spec.handler(ctx, name, body)
    except QueryError as exc:
        reply = error(exc.code, exc.code_name, exc.message)
    return Outcome(
        reply=reply,
        operation=name,
        classification=classification,
        login=ctx.login,
        client=ctx.client_info,
        record=name not in ("saslStart", "saslContinue"),
    )


def reply_error(reply: dict[str, Any]) -> str | None:
    """The error a reply reports, if any, including the first write error."""
    if reply.get("ok") != 1.0:
        return str(reply.get("errmsg", ""))
    errors = reply.get("writeErrors")
    if isinstance(errors, list) and errors:
        return str(errors[0].get("errmsg", ""))
    return None


def startup_log(server: ServerState) -> dict[str, Any]:
    started = int(server.started * 1000)
    local = datetime.datetime.fromtimestamp(server.started, datetime.UTC)
    return {
        "_id": f"{server.hostname}-{started}",
        "hostname": server.hostname,
        "startTime": DateTime(started),
        "startTimeLocal": local.strftime("%a %b %d %H:%M:%S.") + f"{started % 1000:03d}",
        "cmdLine": _command_line(server),
        "pid": Int64(server.process_id),
        "buildinfo": _build_info(server),
    }


def new_server_state(
    *,
    version: str,
    git_version: str,
    hostname: str,
    os_name: str,
    os_version: str,
    uptime_days: float,
    port: int,
    require_auth: bool,
    credentials: tuple[CredentialRule, ...],
) -> ServerState:
    uptime = uptime_days * 86_400 + random.uniform(0, 3_600)  # noqa: S311
    return ServerState(
        version=version,
        git_version=git_version,
        hostname=hostname,
        os_name=os_name,
        os_version=os_version,
        process_id=random.randint(600, 1_400),  # noqa: S311
        started=time.time() - uptime,
        port=port,
        require_auth=require_auth,
        credentials=credentials,
    )
