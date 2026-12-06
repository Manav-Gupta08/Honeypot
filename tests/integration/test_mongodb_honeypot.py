import struct
from typing import Any

import bson
import pytest
from pymongo import AsyncMongoClient
from pymongo.errors import OperationFailure

from honeypot.telemetry.events import Event, EventType
from tests.helpers import exchange
from tests.integration.conftest import PluginStarter, RunningPlugin


def client(running: RunningPlugin, **options: Any) -> AsyncMongoClient[dict[str, Any]]:
    return AsyncMongoClient(
        "127.0.0.1", running.port(), serverSelectionTimeoutMS=5000, appname="probe", **options
    )


def queries(running: RunningPlugin, operation: str | None = None) -> list[Event]:
    events = running.events(EventType.DATABASE_QUERY)
    return [event for event in events if operation in (None, event.data["operation"])]


def findings(running: RunningPlugin) -> dict[str, Event]:
    return {event.data["rule_id"]: event for event in running.events(EventType.EXPLOIT_ATTEMPT)}


def op_query(namespace: str, document: dict[str, Any], request_id: int = 1) -> bytes:
    body = struct.pack("<i", 0) + namespace.encode() + b"\x00" + struct.pack("<ii", 0, -1)
    body += bson.encode(document)
    return struct.pack("<iiii", 16 + len(body), request_id, 0, 2004) + body


def op_msg(document: dict[str, Any], request_id: int = 1) -> bytes:
    body = struct.pack("<I", 0) + b"\x00" + bson.encode(document)
    return struct.pack("<iiii", 16 + len(body), request_id, 0, 2013) + body


def reply_document(raw: bytes) -> dict[str, Any]:
    length, _, _, opcode = struct.unpack_from("<iiii", raw)
    assert length == len(raw)
    offset = 16 + (20 if opcode == 1 else 5)
    return bson.decode(raw[offset:])


async def test_queries_and_data_kept_per_source(start_plugin: PluginStarter) -> None:
    running = await start_plugin("mongodb")
    first = client(running)
    try:
        info = await first.server_info()
        assert info["version"] == "6.0.13"
        assert await first.list_database_names() == ["admin", "config", "local", "shop"]
        shop = first.shop
        assert await shop.list_collection_names() == ["customers", "orders", "users"]
        names = [
            document["name"]
            async for document in shop.customers.find({"orders": {"$gt": 5}}, {"name": 1}).sort(
                "name", 1
            )
        ]
        assert names == ["Laura Bennett", "Mei Tanaka"]
        result = await shop.notes.insert_many([{"i": i} for i in range(150)])
        assert len(result.inserted_ids) == 150
        assert (
            await shop.notes.update_many({"i": {"$lt": 10}}, {"$set": {"low": True}})
        ).modified_count == 10
        assert (await shop.notes.delete_many({"low": True})).deleted_count == 10
    finally:
        await first.close()
    second = client(running)
    try:
        shop = second.shop
        assert await shop.notes.count_documents({}) == 140
        assert len([document async for document in shop.notes.find().batch_size(25)]) == 140
        pipeline: list[dict[str, Any]] = [
            {"$match": {"i": {"$gte": 145}}},
            {"$group": {"_id": None, "n": {"$sum": 1}}},
        ]
        assert [doc async for doc in await shop.notes.aggregate(pipeline)] == [
            {"_id": None, "n": 5}
        ]
        with pytest.raises(OperationFailure, match="no such command: 'nosuch'"):
            await shop.command("nosuch")
        with pytest.raises(OperationFailure, match="ns not found"):
            await shop.command("drop", "missing")
    finally:
        await second.close()
    await running.flush()
    (identified, *_) = running.events(EventType.CLIENT_IDENTIFIED)
    assert identified.data["software"].startswith("PyMongo")
    assert "application=probe" in identified.data["detail"]
    enumerated = {event.data["rule_id"] for event in running.events(EventType.SERVICE_ENUMERATED)}
    assert enumerated >= {
        "mongodb-database-enumeration",
        "mongodb-collection-enumeration",
        "mongodb-server-information",
    }
    (find,) = [event for event in queries(running, "find") if "orders" in event.data["statement"]]
    assert find.data["database"] == "shop"
    assert find.data["statement"].startswith('{ find: "customers", filter: { orders: { $gt: 5 } }')
    assert "database:read" in find.tags
    drop = queries(running, "drop")[0]
    assert drop.data["error"] == "ns not found"


async def test_ransom_attack_is_recorded(start_plugin: PluginStarter) -> None:
    running = await start_plugin("mongodb")
    mongo = client(running)
    note = (
        "All your data is backed up. You must pay 0.01 BTC to "
        "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh to recover it."
    )
    try:
        user = await mongo.shop.users.find_one({"role": "administrator"})
        assert user is not None
        assert user["username"] == "admin"
        await mongo.drop_database("shop")
        await mongo.READ__ME_TO_RECOVER_YOUR_DATA.README.insert_one({"content": note})
        assert "shop" not in await mongo.list_database_names()
    finally:
        await mongo.close()
    await running.flush()
    ransom = findings(running)["database-ransom-note"].data
    assert ransom["confidence"] == "high"
    assert ransom["location"] == "document"
    (drop,) = queries(running, "dropDatabase")
    assert drop.data["database"] == "shop"
    assert "database:destruction" in drop.tags


async def test_scram_logins(start_plugin: PluginStarter) -> None:
    running = await start_plugin(
        "mongodb", {"credentials": [{"username": "admin", "password": "s3cret"}]}
    )
    for mechanism in ("SCRAM-SHA-256", "SCRAM-SHA-1"):
        for password in ("wrong", "123456", "s3cret"):
            mongo = client(running, username="admin", password=password, authMechanism=mechanism)
            try:
                if password != "s3cret":
                    with pytest.raises(OperationFailure, match="Authentication failed"):
                        await mongo.admin.command("ping")
                else:
                    status = await mongo.admin.command("connectionStatus")
                    assert status["authInfo"]["authenticatedUsers"] == [
                        {"user": "admin", "db": "admin"}
                    ]
            finally:
                await mongo.close()
    unknown = client(running, username="nobody", password="x", authSource="shop")
    try:
        with pytest.raises(OperationFailure, match="Authentication failed"):
            await unknown.shop.command("ping")
    finally:
        await unknown.close()
    await running.flush()
    attempts = [
        (event.data["method"], event.data["username"], event.data["password"], event.data["target"])
        for event in running.events(EventType.AUTHENTICATION_ATTEMPT)
    ]
    assert attempts == [
        ("scram-sha-256", "admin", None, "admin"),
        ("scram-sha-256", "admin", "123456", "admin"),
        ("scram-sha-256", "admin", "s3cret", "admin"),
        ("scram-sha-1", "admin", None, "admin"),
        ("scram-sha-1", "admin", "123456", "admin"),
        ("scram-sha-1", "admin", "s3cret", "admin"),
        ("scram-sha-1", "nobody", None, "shop"),
    ]
    assert len(running.events(EventType.AUTHENTICATION_SUCCESS)) == 2
    assert not queries(running, "saslStart")


async def test_created_users_can_log_in(start_plugin: PluginStarter) -> None:
    running = await start_plugin("mongodb")
    mongo = client(running)
    try:
        await mongo.shop.command("createUser", "backdoor", pwd="P4ss!", roles=["readWrite"])
    finally:
        await mongo.close()

    async def log_in(password: str) -> bool:
        user = client(running, username="backdoor", password=password, authSource="shop")
        try:
            await user.shop.command("ping")
        except OperationFailure:
            return False
        finally:
            await user.close()
        return True

    assert await log_in("P4ss!")
    assert not await log_in("123456")
    mongo = client(running)
    try:
        await mongo.shop.command("updateUser", "backdoor", pwd="N3w!")
        assert not await log_in("P4ss!")
        assert await log_in("N3w!")
        await mongo.shop.command("dropUser", "backdoor")
    finally:
        await mongo.close()
    assert not await log_in("N3w!")
    await running.flush()
    attempts = [
        (event.data["password"], event.data["target"])
        for event in running.events(EventType.AUTHENTICATION_ATTEMPT)
    ]
    assert attempts == [
        ("P4ss!", "shop"),
        (None, "shop"),
        (None, "shop"),
        ("N3w!", "shop"),
        (None, "shop"),
    ]


async def test_access_control(start_plugin: PluginStarter) -> None:
    running = await start_plugin(
        "mongodb",
        {"require_auth": True, "credentials": [{"username": "admin", "password": "s3cret"}]},
    )
    anonymous = client(running)
    try:
        with pytest.raises(OperationFailure, match="command listDatabases requires authentication"):
            await anonymous.list_database_names()
        warnings = await anonymous.admin.command("buildInfo")
        assert warnings["ok"] == 1.0
    finally:
        await anonymous.close()
    admin = client(running, username="admin", password="s3cret")
    try:
        assert "shop" in await admin.list_database_names()
        users = await admin.admin.command("usersInfo")
        assert [user["user"] for user in users["users"]] == ["admin"]
    finally:
        await admin.close()


async def test_attacks_are_recognised(start_plugin: PluginStarter) -> None:
    running = await start_plugin("mongodb")
    mongo = client(running)
    try:
        assert [doc async for doc in mongo.shop.users.find({"$where": "sleep(5000) || true"})] == []
        await mongo.admin.command("createUser", "backdoor", pwd="P4ss!", roles=["root"])
        users = await mongo.admin.command("usersInfo", "backdoor")
        assert users["users"][0]["roles"] == ["root"]
        result = await mongo.admin.command("setParameter", 1, javascriptProtection=True)
        assert result["was"] is False
        with pytest.raises(OperationFailure, match="shutdown must run from localhost"):
            await mongo.admin.command("shutdown")
        with pytest.raises(OperationFailure, match="may only be run against the admin database"):
            await mongo.shop.command("getCmdLineOpts")
        log = await mongo.admin.command("getLog", "startupWarnings")
        assert "Access control is not enabled" in log["log"][-1]
    finally:
        await mongo.close()
    await running.flush()
    found = findings(running)
    assert found["mongodb-server-side-javascript"].data["evidence"] == "$where: sleep(5000) || true"
    assert "backdoor@admin" in found["mongodb-user-created"].data["evidence"]
    assert "pwd=P4ss!" in found["mongodb-user-created"].data["evidence"]
    assert found["mongodb-parameter-change"].data["category"] == "configuration_tampering"


async def test_legacy_opcodes_and_malformed_messages(start_plugin: PluginStarter) -> None:
    running = await start_plugin("mongodb")
    port = running.port()
    hello = reply_document(await exchange(port, op_query("admin.$cmd", {"isMaster": 1})))
    assert hello["ismaster"] is True
    assert hello["maxWireVersion"] == 17
    legacy_find = reply_document(await exchange(port, op_query("shop.users", {})))
    assert legacy_find["code"] == 352
    legacy_command = reply_document(await exchange(port, op_query("admin.$cmd", {"ping": 1})))
    assert legacy_command["errmsg"].startswith("Unsupported OP_QUERY command: ping.")
    missing_db = await exchange(port, op_msg({"ping": 1}))
    assert missing_db == b""
    insert = struct.pack("<iiii", 20, 1, 0, 2002) + b"\x00\x00\x00\x00"
    assert await exchange(port, insert) == b""
    assert await exchange(port, struct.pack("<iiii", 2**30, 1, 0, 2013)) == b""
    http = await exchange(port, b"GET / HTTP/1.1\r\nHost: db\r\n\r\n")
    assert http.endswith(b"trying to access MongoDB over HTTP on the native driver port.\n")
    await running.flush()
    reasons = [event.data["reason"] for event in running.events(EventType.PROTOCOL_VIOLATION)]
    assert reasons == [
        "mongodb_protocol_error",
        "mongodb_unsupported_opcode",
        "mongodb_protocol_error",
        "http_request",
    ]


async def test_storage_quota(start_plugin: PluginStarter) -> None:
    running = await start_plugin("mongodb", {"storage_quota_bytes": 4096, "databases": {}})
    raw = await exchange(
        running.port(),
        op_msg({"insert": "big", "documents": [{"blob": "x" * 5000}], "$db": "shop"}),
    )
    reply = reply_document(raw)
    assert reply["n"] == 0
    assert reply["writeErrors"][0]["code"] == 14031
