import struct
from typing import Any

import pytest

from honeypot.deception.database.mongodb.bson import (
    MAX_KEY,
    MIN_KEY,
    Binary,
    BSONError,
    Code,
    DateTime,
    Int64,
    ObjectId,
    Regex,
    Symbol,
    Timestamp,
    decode,
    encode,
    new_object_id,
)
from honeypot.deception.database.mongodb.query import (
    Matcher,
    Projection,
    QueryError,
    apply_update,
    compare,
    sort_documents,
    strings,
    upsert_seed,
)
from honeypot.deception.database.mongodb.wire import (
    HEADER,
    OP_MSG,
    OP_REPLY,
    WireError,
    build_msg,
    build_reply,
    parse_msg,
    parse_query,
)

# BSON


def test_bson_round_trips_every_supported_type() -> None:
    oid = new_object_id(1_000_000)
    document: dict[str, Any] = {
        "double": 1.5,
        "string": "héllo",
        "document": {"nested": [1, "two", None]},
        "binary": Binary(4, b"\x00\x01"),
        "oid": oid,
        "bool": True,
        "date": DateTime(1_000_000_000),
        "null": None,
        "regex": Regex("^a", "i"),
        "code": Code("return 1"),
        "scoped": Code("return x", {"x": 1}),
        "symbol": Symbol("sym"),
        "int32": 7,
        "timestamp": Timestamp(10, 2),
        "int64": Int64(7),
        "big": 2**40,
        "min": MIN_KEY,
        "max": MAX_KEY,
    }
    decoded = decode(encode(document))
    assert decoded == document
    assert isinstance(decoded["int64"], Int64)
    assert isinstance(decoded["big"], Int64)
    assert not isinstance(decoded["int32"], Int64)
    assert isinstance(decoded["symbol"], Symbol)
    assert decoded["min"] is MIN_KEY
    assert oid.generation_time == 1_000_000


def test_bson_encodes_small_documents_exactly() -> None:
    assert encode({"a": 1}) == b"\x0c\x00\x00\x00\x10a\x00\x01\x00\x00\x00\x00"
    assert str(ObjectId(bytes(range(12)))) == "000102030405060708090a0b"


@pytest.mark.parametrize(
    "data",
    [
        b"\x05\x00\x00",
        b"\x0c\x00\x00\x00\x10a\x00\x01\x00\x00\x00\x01",
        b"\x0d\x00\x00\x00\x02a\x00\x05\x00\x00\x00ab\x00",
        encode({"a": 1}) + b"\x00",
        b"\x08\x00\x00\x00\x99a\x00\x00",
    ],
)
def test_bson_refuses_malformed_documents(data: bytes) -> None:
    with pytest.raises(BSONError):
        decode(data)


def test_bson_refuses_deep_nesting_and_nul_keys() -> None:
    nested: dict[str, Any] = {}
    for _ in range(200):
        nested = {"a": nested}
    with pytest.raises(BSONError):
        encode(nested)
    with pytest.raises(BSONError):
        encode({"a\x00b": 1})


# Wire protocol


def test_parse_msg_merges_document_sequences() -> None:
    body = encode({"insert": "users", "$db": "shop"})
    items = encode({"name": "a"}) + encode({"name": "b"})
    identifier = b"documents\x00"
    sequence = struct.pack("<i", 4 + len(identifier) + len(items)) + identifier + items
    request = parse_msg(struct.pack("<I", 0) + b"\x00" + body + b"\x01" + sequence)
    assert request.database == "shop"
    assert request.document["documents"] == [{"name": "a"}, {"name": "b"}]
    assert not request.legacy
    assert not request.more_to_come


def test_parse_msg_reads_flags_and_skips_the_checksum() -> None:
    body = encode({"ping": 1, "$db": "admin"})
    request = parse_msg(struct.pack("<I", 3) + b"\x00" + body + b"\xde\xad\xbe\xef")
    assert request.more_to_come
    assert request.document["ping"] == 1


@pytest.mark.parametrize(
    "body",
    [
        b"\x00\x00",
        struct.pack("<I", 0) + b"\x00" + encode({"ping": 1}),
        struct.pack("<I", 4) + b"\x00" + encode({"ping": 1, "$db": "a"}),
        struct.pack("<I", 0) + b"\x07" + encode({"ping": 1, "$db": "a"}),
        struct.pack("<I", 0) + b"\x00" + encode({"$db": "a"}) * 2,
        struct.pack("<I", 0) + b"\x00" + b"\x05\x00\x00\x00\x01",
    ],
)
def test_parse_msg_refuses_malformed_messages(body: bytes) -> None:
    with pytest.raises(WireError):
        parse_msg(body)


def test_parse_query_unwraps_commands() -> None:
    query = encode({"$query": {"isMaster": 1}, "$readPreference": {"mode": "primary"}})
    body = struct.pack("<I", 0) + b"admin.$cmd\x00" + struct.pack("<ii", 0, -1) + query
    request = parse_query(body)
    assert request.database == "admin"
    assert request.collection == "$cmd"
    assert request.document == {"isMaster": 1}
    assert request.legacy


def test_built_replies_carry_their_header() -> None:
    message = build_msg(5, 9, {"ok": 1.0})
    length, request_id, response_to, opcode = HEADER.unpack_from(message)
    assert (length, request_id, response_to, opcode) == (len(message), 5, 9, OP_MSG)
    assert decode(message[HEADER.size + 5 :]) == {"ok": 1.0}
    reply = build_reply(6, 9, {"ok": 1.0})
    length, _, _, opcode = HEADER.unpack_from(reply)
    assert (length, opcode) == (len(reply), OP_REPLY)
    assert decode(reply[HEADER.size + 20 :]) == {"ok": 1.0}


# Queries

DOCUMENTS: list[dict[str, Any]] = [
    {"_id": 1, "name": "alice", "age": 31, "tags": ["admin", "ops"], "address": {"city": "Oslo"}},
    {"_id": 2, "name": "bob", "age": 25, "tags": ["dev"], "address": {"city": "Lyon"}},
    {"_id": 3, "name": "carol", "age": None, "tags": []},
]


def matching(query: dict[str, Any]) -> list[int]:
    matcher = Matcher(query)
    return [document["_id"] for document in DOCUMENTS if matcher.matches(document)]


@pytest.mark.parametrize(
    ("query", "expected"),
    [
        ({}, [1, 2, 3]),
        ({"name": "bob"}, [2]),
        ({"age": {"$gt": 26}}, [1]),
        ({"age": {"$gte": 25, "$lt": 31}}, [2]),
        ({"age": None}, [3]),
        ({"age": {"$ne": None}}, [1, 2]),
        ({"tags": "ops"}, [1]),
        ({"tags": {"$size": 0}}, [3]),
        ({"tags": {"$all": ["admin", "ops"]}}, [1]),
        ({"name": {"$in": ["alice", "carol"]}}, [1, 3]),
        ({"name": {"$nin": ["alice", "carol"]}}, [2]),
        ({"address.city": "Lyon"}, [2]),
        ({"address": {"$exists": False}}, [3]),
        ({"name": {"$regex": "^A", "$options": "i"}}, [1]),
        ({"name": Regex("o", "")}, [2, 3]),
        ({"$or": [{"name": "bob"}, {"age": {"$gt": 30}}]}, [1, 2]),
        ({"$nor": [{"name": "bob"}]}, [1, 3]),
        ({"age": {"$not": {"$gt": 26}}}, [2, 3]),
        ({"age": {"$type": "int"}}, [1, 2]),
        ({"age": {"$mod": [5, 0]}}, [2]),
    ],
)
def test_matcher(query: dict[str, Any], expected: list[int]) -> None:
    assert matching(query) == expected


def test_matcher_records_scripts_without_running_them() -> None:
    matcher = Matcher({"$where": "sleep(5000) || true"})
    assert matcher.scripts == [("$where", "sleep(5000) || true")]


def test_matcher_refuses_unknown_operators() -> None:
    with pytest.raises(QueryError) as info:
        Matcher({"age": {"$bogus": 1}})
    assert info.value.code == 2
    with pytest.raises(QueryError):
        Matcher([])


def test_compare_orders_values_across_types() -> None:
    assert compare(None, 1) < 0
    assert compare(1, 1.0) == 0
    assert compare(2, "a") < 0
    assert compare("b", "a") > 0
    assert compare({"a": 1}, [1]) < 0
    assert compare(MIN_KEY, None) < 0
    assert compare(MAX_KEY, "z") > 0


def test_sort_documents() -> None:
    names = [document["name"] for document in sort_documents(DOCUMENTS, {"age": -1})]
    assert names == ["alice", "bob", "carol"]
    with pytest.raises(QueryError):
        sort_documents(DOCUMENTS, {"age": 2})


def test_projection_includes_or_excludes() -> None:
    assert Projection({"name": 1}).apply(DOCUMENTS[0]) == {"_id": 1, "name": "alice"}
    assert Projection({"name": 1, "_id": 0}).apply(DOCUMENTS[0]) == {"name": "alice"}
    assert Projection({"address.city": 1}).apply(DOCUMENTS[0]) == {
        "_id": 1,
        "address": {"city": "Oslo"},
    }
    excluded = Projection({"tags": 0, "address": 0}).apply(DOCUMENTS[1])
    assert excluded == {"_id": 2, "name": "bob", "age": 25}
    with pytest.raises(QueryError):
        Projection({"name": 1, "age": 0})


def test_apply_update_operators() -> None:
    original = {"_id": 1, "count": 1, "tags": ["a"], "old": True}
    updated = apply_update(
        original,
        {
            "$inc": {"count": 2},
            "$push": {"tags": "b"},
            "$addToSet": {"tags": "a"},
            "$set": {"nested.value": 5},
            "$rename": {"old": "new"},
        },
    )
    assert updated == {
        "_id": 1,
        "count": 3,
        "tags": ["a", "b"],
        "nested": {"value": 5},
        "new": True,
    }
    assert original == {"_id": 1, "count": 1, "tags": ["a"], "old": True}
    assert apply_update(updated, {"$pull": {"tags": "a"}, "$unset": {"nested": ""}}) == {
        "_id": 1,
        "count": 3,
        "tags": ["b"],
        "new": True,
    }


def test_apply_update_replaces_documents_and_runs_pipelines() -> None:
    assert apply_update({"_id": 1, "a": 1}, {"b": 2}) == {"_id": 1, "b": 2}
    assert apply_update({"_id": 1, "a": 1}, [{"$set": {"b": 2}}, {"$unset": "a"}]) == {
        "_id": 1,
        "b": 2,
    }
    with pytest.raises(QueryError):
        apply_update({"_id": 1}, {"$inc": {"_id": 1}})


def test_upsert_seed_and_strings() -> None:
    seed = upsert_seed({"name": "dave", "age": {"$gt": 1}, "city": {"$eq": "Rome"}, "$or": []})
    assert seed == {"name": "dave", "city": "Rome"}
    assert list(strings({"note": ["pay", Binary(0, b"btc")]})) == ["note", "pay", "btc"]
