import datetime
from typing import Any

import pytest

from honeypot.deception.database.common import Quota
from honeypot.deception.database.elasticsearch.indices import (
    INDEX_OVERHEAD,
    Document,
    ESError,
    Indices,
    Query,
    aggregate,
    check_index_name,
    field_type,
    filter_source,
    index_not_found,
    merge_properties,
    query_string_matches,
    sort_hits,
    values_at,
)

SOURCES: dict[str, dict[str, Any]] = {
    "1": {"user": "alice", "age": 31, "role": "admin", "bio": "Loves Rust and Go"},
    "2": {"user": "bob", "age": 25, "role": "dev", "bio": "Writes Go services"},
    "3": {"user": "carol", "role": "dev", "address": {"city": "Oslo"}},
}


def matching(query: Any) -> list[str]:
    compiled = Query(query)
    return [doc_id for doc_id, source in SOURCES.items() if compiled.matches(doc_id, source)]


# Index names


@pytest.mark.parametrize("name", ["logs", "logs-2", ".kibana", "a_b"])
def test_check_index_name_accepts_valid_names(name: str) -> None:
    check_index_name(name)


@pytest.mark.parametrize(
    ("name", "reason"),
    [
        ("Logs", "must be lowercase"),
        ("_logs", "must not start with"),
        ("..", "must not be '.' or '..'"),
        ("a" * 256, "is too long"),
        ("a b,c", "must not contain the following characters [ , ,]"),
    ],
)
def test_check_index_name_refuses_invalid_names(name: str, reason: str) -> None:
    with pytest.raises(ESError) as info:
        check_index_name(name)
    assert info.value.status == 400
    assert info.value.kind == "invalid_index_name_exception"
    assert reason in info.value.reason


def test_error_bodies() -> None:
    body = index_not_found("missing").body()
    assert body["status"] == 404
    assert body["error"]["type"] == "index_not_found_exception"
    assert body["error"]["root_cause"][0]["resource.id"] == "missing"


# Mappings


def test_merge_properties_infers_types() -> None:
    properties: dict[str, Any] = {}
    merge_properties(
        properties,
        {
            "name": "a",
            "count": 1,
            "ratio": 0.5,
            "ok": True,
            "when": datetime.date.today().isoformat(),
            "inner": {"x": 1},
        },
    )
    assert properties["name"]["type"] == "text"
    assert properties["count"] == {"type": "long"}
    assert properties["ratio"] == {"type": "float"}
    assert properties["ok"] == {"type": "boolean"}
    assert properties["when"] == {"type": "date"}
    assert field_type(properties, "inner.x") == "long"
    assert field_type(properties, "name.keyword") == "keyword"
    assert field_type(properties, "missing") is None
    with pytest.raises(ESError, match="failed to parse field"):
        merge_properties(properties, {"count": "many"})


# Storage


def test_indices_store_documents_within_the_quota() -> None:
    indices = Indices(Quota(INDEX_OVERHEAD + 100))
    doc_id, document, created = indices.put("logs", "1", {"message": "hello"})
    assert (doc_id, document.version, created) == ("1", 1, True)
    _, document, created = indices.put("logs", "1", {"message": "hello again"})
    assert (document.version, created) == (2, False)
    with pytest.raises(ESError) as info:
        indices.put("logs", "1", {"message": "x"}, create_only=True)
    assert info.value.status == 409
    with pytest.raises(ESError) as info:
        indices.put("logs", "2", {"message": "x" * 200})
    assert info.value.status == 429
    assert indices.remove("logs", "1") is not None
    indices.delete("logs")
    assert indices.quota.used == 0


def test_indices_create_and_resolve() -> None:
    indices = Indices(Quota(1_000_000))
    indices.create("logs-a")
    indices.create("logs-b", {"aliases": {"current": {}}, "settings": {"number_of_shards": 3}})
    indices.create(".hidden")
    assert indices.indices["logs-b"].settings["number_of_shards"] == "3"
    with pytest.raises(ESError, match="already exists"):
        indices.create("logs-a")
    assert indices.resolve("_all") == ["logs-a", "logs-b"]
    assert indices.resolve("logs-*,-logs-a") == ["logs-b"]
    assert indices.resolve("current") == ["logs-b"]
    assert indices.resolve(".h*") == [".hidden"]
    assert indices.resolve("missing", allow_missing=True) == []
    with pytest.raises(ESError) as info:
        indices.resolve("missing")
    assert info.value.status == 404


def test_indices_clone_is_independent() -> None:
    indices = Indices(Quota(1_000_000))
    indices.put("logs", "1", {"tags": ["a"]})
    clone = indices.clone(Quota(1_000_000))
    clone.indices["logs"].documents["1"].source["tags"].append("b")
    assert indices.indices["logs"].documents["1"].source == {"tags": ["a"]}


# Queries


@pytest.mark.parametrize(
    ("query", "expected"),
    [
        (None, ["1", "2", "3"]),
        ({"match_all": {}}, ["1", "2", "3"]),
        ({"match_none": {}}, []),
        ({"term": {"role": "dev"}}, ["2", "3"]),
        ({"terms": {"user": ["alice", "carol"]}}, ["1", "3"]),
        ({"match": {"bio": "go"}}, ["1", "2"]),
        ({"match": {"bio": {"query": "rust go", "operator": "and"}}}, ["1"]),
        ({"range": {"age": {"gte": 26}}}, ["1"]),
        ({"exists": {"field": "address.city"}}, ["3"]),
        ({"prefix": {"user": "ca"}}, ["3"]),
        ({"wildcard": {"user": "*o*"}}, ["2", "3"]),
        ({"ids": {"values": ["2"]}}, ["2"]),
        (
            {"bool": {"must": [{"term": {"role": "dev"}}], "must_not": {"term": {"user": "bob"}}}},
            ["3"],
        ),
        ({"bool": {"should": [{"term": {"user": "bob"}}, {"term": {"age": 31}}]}}, ["1", "2"]),
        ({"query_string": {"query": "role:admin OR user:bob"}}, ["1", "2"]),
    ],
)
def test_query(query: Any, expected: list[str]) -> None:
    assert matching(query) == expected


def test_script_queries_match_nothing() -> None:
    assert matching({"script": {"script": {"source": "true"}}}) == []


def test_query_refuses_unknown_clauses() -> None:
    with pytest.raises(ESError) as info:
        Query({"no_such_query": {}})
    assert info.value.status == 400


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("*", True),
        ("alice", True),
        ("user:alice", True),
        ("user:al*", True),
        ("user:bob", False),
        ("role:admin AND age:31", True),
        ("role:admin AND age:30", False),
        ("-user:alice", False),
        ("NOT user:bob", True),
        ("bio:rust", True),
    ],
)
def test_query_string_matches(text: str, expected: bool) -> None:
    assert query_string_matches(SOURCES["1"], text) is expected


def test_values_at_flattens_arrays() -> None:
    source = {"items": [{"name": "a"}, {"name": ["b", "c"]}, {"other": 1}], "name": None}
    assert values_at(source, "items.name") == ["a", "b", "c"]
    assert values_at(source, "items.name.keyword") == ["a", "b", "c"]
    assert values_at(source, "name") == []


def test_sort_hits_puts_missing_values_last() -> None:
    hits = [("logs", doc_id, Document(source, 1, 0, 0)) for doc_id, source in SOURCES.items()]
    by_age = [hit[1] for hit in sort_hits(hits, [{"age": {"order": "desc"}}])]
    assert by_age == ["1", "2", "3"]
    by_user = [hit[1] for hit in sort_hits(hits, "user:desc")]
    assert by_user == ["3", "2", "1"]


def test_filter_source() -> None:
    source = {"user": "carol", "address": {"city": "Oslo", "zip": "0150"}, "secret": "x"}
    assert filter_source(source, None) is source
    assert filter_source(source, False) is None
    assert filter_source(source, ["user"]) == {"user": "carol"}
    assert filter_source(source, "address.city") == {"address": {"city": "Oslo"}}
    assert filter_source(source, {"excludes": ["secret", "address.zip"]}) == {
        "user": "carol",
        "address": {"city": "Oslo"},
    }


def test_aggregate() -> None:
    sources = list(SOURCES.values())
    properties: dict[str, Any] = {}
    for source in sources:
        merge_properties(properties, source)
    result = aggregate(
        {
            "roles": {"terms": {"field": "role.keyword"}},
            "average": {"avg": {"field": "age"}},
            "users": {"cardinality": {"field": "user.keyword"}},
        },
        sources,
        properties,
    )
    assert result["roles"]["buckets"] == [
        {"key": "dev", "doc_count": 2},
        {"key": "admin", "doc_count": 1},
    ]
    assert result["average"] == {"value": 28.0}
    assert result["users"] == {"value": 3}
    with pytest.raises(ESError, match="Text fields are not optimised"):
        aggregate({"roles": {"terms": {"field": "role"}}}, sources, properties)
