"""Indices, documents, mappings and the query DSL of the Elasticsearch honeypot.

Searches support the common query types, sorting, paging, source filtering and a
few aggregations. Text is matched on lowercase word tokens, close to what the
standard analyzer does. Scripts never run. Regular expressions and wildcards are
matched with the bounded glob matcher, so no pattern can make a search slow.
"""

import base64
import json
import os
import re
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any

from honeypot.deception.database.common import Quota, glob_match, regex_to_glob

INDEX_OVERHEAD = 1024
MAX_RESULT_WINDOW = 10_000
MAX_QUERY_DEPTH = 32
_TOKEN = re.compile(r"\w+")
_DATE = re.compile(
    r"^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?$"
)
_INVALID_INDEX_CHARS = frozenset('\\/*?"<>| ,#:')


class ESError(Exception):
    """An error answered the way Elasticsearch answers it.

    ``root_cause`` replaces the error itself as the root cause, for errors that wrap
    another one.
    """

    def __init__(
        self,
        status: int,
        kind: str,
        reason: str,
        *,
        root_cause: dict[str, Any] | None = None,
        **extra: Any,
    ) -> None:
        super().__init__(reason)
        self.status = status
        self.kind = kind
        self.reason = reason
        self.root_cause = root_cause
        self.extra = extra

    def body(self) -> dict[str, Any]:
        cause = {"type": self.kind, "reason": self.reason, **self.extra}
        root = self.root_cause or cause
        return {"error": {"root_cause": [root], **cause}, "status": self.status}


class PlainError(Exception):
    """An error that Elasticsearch reports as a bare message rather than an object."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message

    def body(self) -> dict[str, Any]:
        return {"error": self.message, "status": self.status}


def parsing_error(reason: str) -> ESError:
    return ESError(400, "parsing_exception", reason, line=1, col=1)


def illegal_argument(reason: str) -> ESError:
    return ESError(400, "illegal_argument_exception", reason)


def index_not_found(name: str) -> ESError:
    extra: dict[str, Any] = {
        "resource.type": "index_or_alias",
        "resource.id": name,
        "index_uuid": "_na_",
        "index": name,
    }
    return ESError(404, "index_not_found_exception", f"no such index [{name}]", **extra)


def new_id(size: int = 15) -> str:
    """A random identifier in the form Elasticsearch uses for documents and indices."""
    return base64.urlsafe_b64encode(os.urandom(size)).decode().rstrip("=")


def check_index_name(name: str) -> None:
    def invalid(why: str) -> ESError:
        return ESError(
            400,
            "invalid_index_name_exception",
            f"Invalid index name [{name}], {why}",
            index_uuid="_na_",
            index=name,
        )

    if name != name.lower():
        raise invalid("must be lowercase")
    if name[:1] in ("_", "-", "+"):
        raise invalid("must not start with '_', '-', or '+'")
    if name in ("", ".", "..") or len(name.encode()) > 255:
        raise invalid("must not be '.' or '..'" if name in (".", "..") else "is too long")
    bad = sorted(_INVALID_INDEX_CHARS.intersection(name))
    if bad:
        raise invalid(f"must not contain the following characters [{', '.join(bad)}]")


# --- Mappings -----------------------------------------------------------------------


def _infer(value: Any) -> dict[str, Any] | None:
    if isinstance(value, bool):
        return {"type": "boolean"}
    if isinstance(value, int):
        return {"type": "long"}
    if isinstance(value, float):
        return {"type": "float"}
    if isinstance(value, str):
        if _DATE.match(value):
            return {"type": "date"}
        return {"type": "text", "fields": {"keyword": {"type": "keyword", "ignore_above": 256}}}
    if isinstance(value, dict):
        properties: dict[str, Any] = {}
        merge_properties(properties, value)
        return {"properties": properties}
    if isinstance(value, list):
        for item in value:
            inferred = _infer(item)
            if inferred is not None:
                return inferred
    return None


def merge_properties(properties: dict[str, Any], source: dict[str, Any]) -> None:
    """Add fields seen for the first time to a mapping, as dynamic mapping does."""
    for name, value in source.items():
        if len(properties) >= 1000 and name not in properties:
            raise illegal_argument("Limit of total fields [1000] has been exceeded")
        existing = properties.get(name)
        if existing is None:
            inferred = _infer(value)
            if inferred is not None:
                properties[name] = inferred
        elif "properties" in existing and isinstance(value, dict):
            merge_properties(existing["properties"], value)
        else:
            _check_type(name, existing.get("type"), value)


def _check_type(name: str, kind: Any, value: Any) -> None:
    values = value if isinstance(value, list) else [value]
    for item in values:
        if item is None:
            continue
        ok = True
        if kind in ("long", "integer"):
            ok = isinstance(item, int) or (isinstance(item, str) and _is_number(item))
        elif kind == "float":
            ok = isinstance(item, int | float) or (isinstance(item, str) and _is_number(item))
        elif kind == "boolean":
            ok = isinstance(item, bool) or item in ("true", "false")
        if not ok:
            raise ESError(
                400,
                "mapper_parsing_exception",
                f"failed to parse field [{name}] of type [{kind}] in document",
            )


def _is_number(text: str) -> bool:
    try:
        float(text)
    except ValueError:
        return False
    return True


def field_type(properties: dict[str, Any], path: str) -> str | None:
    node: dict[str, Any] | None = {"properties": properties}
    parts = path.split(".")
    for index, part in enumerate(parts):
        if node is None:
            return None
        children = node.get("properties", {})
        if part in children:
            node = children[part]
        elif part in node.get("fields", {}) and index == len(parts) - 1:
            return str(node["fields"][part].get("type"))
        else:
            return None
    return str(node.get("type", "object")) if node is not None else None


# --- Storage ------------------------------------------------------------------------


@dataclass
class Document:
    source: dict[str, Any]
    version: int
    seq_no: int
    size: int


@dataclass
class Index:
    uuid: str = field(default_factory=lambda: new_id(16)[:22])
    created: int = field(default_factory=lambda: int(time.time() * 1000))
    documents: dict[str, Document] = field(default_factory=dict)
    properties: dict[str, Any] = field(default_factory=dict)
    settings: dict[str, Any] = field(
        default_factory=lambda: {"number_of_shards": "1", "number_of_replicas": "1"}
    )
    aliases: dict[str, Any] = field(default_factory=dict)
    size: int = 0
    seq_no: int = -1
    deleted: int = 0

    def copy(self) -> "Index":
        return Index(
            uuid=self.uuid,
            created=self.created,
            documents={
                key: Document(json.loads(json.dumps(doc.source)), doc.version, doc.seq_no, doc.size)
                for key, doc in self.documents.items()
            },
            properties=json.loads(json.dumps(self.properties)),
            settings=dict(self.settings),
            aliases=dict(self.aliases),
            size=self.size,
            seq_no=self.seq_no,
            deleted=self.deleted,
        )


def disk_full(index: str) -> ESError:
    return ESError(
        429,
        "cluster_block_exception",
        f"index [{index}] blocked by: [TOO_MANY_REQUESTS/12/disk usage exceeded flood-stage "
        "watermark, index has read-only-allow-delete block];",
    )


class Indices:
    """The indices one source address sees, within a storage quota."""

    def __init__(self, quota: Quota) -> None:
        self.quota = quota
        self.indices: dict[str, Index] = {}

    def clone(self, quota: Quota) -> "Indices":
        copy = Indices(quota)
        copy.indices = {name: index.copy() for name, index in self.indices.items()}
        return copy

    def create(self, name: str, body: dict[str, Any] | None = None) -> Index:
        check_index_name(name)
        if name in self.indices:
            raise ESError(
                400,
                "resource_already_exists_exception",
                f"index [{name}/{self.indices[name].uuid}] already exists",
                index_uuid=self.indices[name].uuid,
                index=name,
            )
        if not self.quota.charge(INDEX_OVERHEAD):
            raise disk_full(name)
        index = Index()
        body = body or {}
        settings = body.get("settings")
        if isinstance(settings, dict):
            flat = settings.get("index", settings)
            if isinstance(flat, dict):
                index.settings.update({str(key): str(value) for key, value in flat.items()})
        mappings = body.get("mappings")
        if isinstance(mappings, dict) and isinstance(mappings.get("properties"), dict):
            index.properties = json.loads(json.dumps(mappings["properties"]))
        aliases = body.get("aliases")
        if isinstance(aliases, dict):
            index.aliases = {str(key): {} for key in aliases}
        self.indices[name] = index
        return index

    def delete(self, name: str) -> None:
        index = self.indices.pop(name)
        self.quota.release(index.size + INDEX_OVERHEAD)

    def resolve(self, expression: str, *, allow_missing: bool = False) -> list[str]:
        """The names of the indices an expression such as ``logs-*,users`` refers to."""
        if expression in ("", "_all", "*"):
            return sorted(name for name in self.indices if not name.startswith("."))
        names: list[str] = []
        for part in expression.split(","):
            exclude = part.startswith("-") and len(part) > 1
            pattern = part[1:] if exclude else part
            if "*" in pattern:
                found = [
                    name
                    for name in sorted(self.indices)
                    if glob_match(pattern.encode(), name.encode())
                    and (pattern.startswith(".") or not name.startswith("."))
                ]
            else:
                found = [name for name, index in self.indices.items() if name == pattern]
                found += [name for name, index in self.indices.items() if pattern in index.aliases]
                if not found and not exclude and not allow_missing:
                    raise index_not_found(pattern)
            if exclude:
                names = [name for name in names if name not in found]
            else:
                names.extend(name for name in found if name not in names)
        return names

    def put(
        self, name: str, doc_id: str | None, source: dict[str, Any], *, create_only: bool = False
    ) -> tuple[str, Document, bool]:
        """Index a document; return its id, the stored document and whether it is new."""
        index = self.indices.get(name)
        if index is None:
            index = self.create(name)
        if doc_id is None:
            doc_id = new_id()
        if not doc_id or len(doc_id.encode()) > 512:
            raise ESError(
                400,
                "action_request_validation_exception",
                f"Validation Failed: 1: id [{doc_id}] is too long, must be no longer than 512 "
                f"bytes but was: {len(doc_id.encode())};",
            )
        existing = index.documents.get(doc_id)
        if existing is not None and create_only:
            raise ESError(
                409,
                "version_conflict_engine_exception",
                f"[{doc_id}]: version conflict, document already exists (current version "
                f"[{existing.version}])",
                index_uuid=index.uuid,
                shard="0",
                index=name,
            )
        merge_properties(index.properties, source)
        size = len(json.dumps(source, ensure_ascii=False).encode())
        previous = existing.size if existing is not None else 0
        if size > previous and not self.quota.charge(size - previous):
            raise disk_full(name)
        self.quota.release(previous - size)
        index.seq_no += 1
        document = Document(
            source=source,
            version=existing.version + 1 if existing is not None else 1,
            seq_no=index.seq_no,
            size=size,
        )
        index.documents[doc_id] = document
        index.size += size - previous
        return doc_id, document, existing is None

    def remove(self, name: str, doc_id: str) -> Document | None:
        index = self.indices.get(name)
        if index is None:
            return None
        document = index.documents.pop(doc_id, None)
        if document is not None:
            index.size -= document.size
            index.deleted += 1
            index.seq_no += 1
            self.quota.release(document.size)
        return document


# --- Queries ------------------------------------------------------------------------


def tokens(value: Any) -> list[str]:
    return _TOKEN.findall(str(value).lower())


def values_at(source: Any, path: str) -> list[Any]:
    """The values at a dotted path, with arrays flattened."""
    if path.endswith(".keyword"):
        path = path[: -len(".keyword")]
    current = [source]
    for part in path.split("."):
        following: list[Any] = []
        for value in current:
            if isinstance(value, dict) and part in value:
                following.append(value[part])
            elif isinstance(value, list):
                following.extend(
                    item[part] for item in value if isinstance(item, dict) and part in item
                )
        current = following
    flat: list[Any] = []
    for value in current:
        flat.extend(value if isinstance(value, list) else [value])
    return [value for value in flat if value is not None]


def _all_values(source: Any) -> Iterator[Any]:
    if isinstance(source, dict):
        for value in source.values():
            yield from _all_values(value)
    elif isinstance(source, list):
        for value in source:
            yield from _all_values(value)
    else:
        yield source


def _same(value: Any, wanted: Any, *, exact: bool) -> bool:
    if isinstance(value, bool) or isinstance(wanted, bool):
        return str(value).lower() == str(wanted).lower()
    if isinstance(value, int | float) and isinstance(wanted, int | float | str):
        try:
            return float(value) == float(wanted)
        except ValueError:
            return False
    if isinstance(value, str):
        if exact:
            return value == str(wanted)
        return value == str(wanted) or str(wanted) in tokens(value)
    return False


def _order(left: Any, right: Any) -> int:
    if isinstance(left, int | float) and isinstance(right, int | float):
        return (left > right) - (left < right)
    try:
        a, b = float(left), float(right)
    except (TypeError, ValueError):
        a_text, b_text = str(left), str(right)
        return (a_text > b_text) - (a_text < b_text)
    return (a > b) - (a < b)


def _clause_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _single(query: Any, name: str) -> tuple[str, Any]:
    if not isinstance(query, dict) or len(query) != 1:
        raise parsing_error(f"[{name}] query malformed, no start_object after query name")
    ((field_name, argument),) = query.items()
    return str(field_name), argument


class Query:
    """A compiled query. Scripts in it never run: a ``script`` query matches nothing."""

    def __init__(self, query: Any) -> None:
        self._query = {"match_all": {}} if query is None else query
        self._doc_id = ""
        self.matches("", {})

    def matches(self, doc_id: str, source: dict[str, Any]) -> bool:
        self._doc_id = doc_id
        return self._match(source, self._query, 0)

    def _match(self, source: dict[str, Any], query: Any, depth: int) -> bool:
        if depth > MAX_QUERY_DEPTH:
            raise parsing_error("query is too deeply nested")
        if not isinstance(query, dict) or len(query) != 1:
            raise parsing_error("[_na] query malformed, must start with start_object")
        ((kind, argument),) = query.items()
        if kind == "match_all":
            return True
        if kind == "match_none":
            return False
        if kind == "bool":
            return self._bool(source, argument, depth)
        if kind in ("constant_score",):
            inner = argument.get("filter") if isinstance(argument, dict) else None
            return self._match(source, inner, depth + 1)
        if kind in ("function_score", "boosting"):
            inner = (
                argument.get("query", argument.get("positive", {"match_all": {}}))
                if isinstance(argument, dict)
                else None
            )
            return self._match(source, inner or {"match_all": {}}, depth + 1)
        if kind == "dis_max":
            queries = argument.get("queries") if isinstance(argument, dict) else None
            results = [self._match(source, item, depth + 1) for item in _clause_list(queries)]
            return any(results)
        if kind == "script":
            return False
        if kind == "ids":
            wanted = argument.get("values") if isinstance(argument, dict) else None
            return self._doc_id in [str(item) for item in _clause_list(wanted)]
        if kind == "exists":
            name = argument.get("field") if isinstance(argument, dict) else None
            if not isinstance(name, str):
                raise parsing_error("[exists] must be provided with a [field]")
            return bool(values_at(source, name))
        if kind in ("query_string", "simple_query_string"):
            return self._query_string(source, argument)
        if kind == "multi_match":
            if not isinstance(argument, dict) or "query" not in argument:
                raise parsing_error("[multi_match] requires query value")
            fields = argument.get("fields") or ["*"]
            return any(self._text(source, str(name), argument["query"]) for name in fields)
        field_name, condition = _single(argument, kind)
        return self._field(source, kind, field_name, condition)

    def _bool(self, source: dict[str, Any], argument: Any, depth: int) -> bool:
        if not isinstance(argument, dict):
            raise parsing_error("[bool] query malformed, no start_object after query name")

        def run(name: str) -> list[bool]:
            return [
                self._match(source, item, depth + 1) for item in _clause_list(argument.get(name))
            ]

        must = run("must") + run("filter")
        should = run("should")
        must_not = run("must_not")
        minimum = argument.get("minimum_should_match")
        default = int(bool(should) and not must and not must_not)
        needed = minimum if isinstance(minimum, int) else default
        return all(must) and not any(must_not) and sum(should) >= needed

    def _field(self, source: dict[str, Any], kind: str, field_name: str, condition: Any) -> bool:
        if kind in ("match", "match_phrase", "match_phrase_prefix", "match_bool_prefix"):
            text = condition.get("query") if isinstance(condition, dict) else condition
            if kind == "match_phrase":
                return any(
                    str(text).lower() in str(value).lower()
                    for value in values_at(source, field_name)
                )
            operator = condition.get("operator", "or") if isinstance(condition, dict) else "or"
            return self._text(source, field_name, text, every=str(operator).lower() == "and")
        if kind == "term":
            wanted = condition.get("value") if isinstance(condition, dict) else condition
            exact = field_name.endswith(".keyword")
            return any(_same(value, wanted, exact=exact) for value in values_at(source, field_name))
        if kind == "terms":
            wanted_values = _clause_list(condition)
            exact = field_name.endswith(".keyword")
            return any(
                _same(value, wanted, exact=exact)
                for value in values_at(source, field_name)
                for wanted in wanted_values
            )
        if kind == "range":
            if not isinstance(condition, dict):
                raise parsing_error("[range] query malformed, no start_object after query name")
            return any(_in_range(value, condition) for value in values_at(source, field_name))
        if kind in ("prefix", "wildcard", "regexp"):
            pattern = condition.get("value") if isinstance(condition, dict) else condition
            if not isinstance(pattern, str):
                raise parsing_error(f"[{kind}] query does not support [{field_name}]")
            if kind == "prefix":
                glob = _escape_glob(pattern) + b"*"
            elif kind == "wildcard":
                glob = pattern.encode()
            else:
                translated = regex_to_glob(f"^{pattern}$", "")
                if translated is None:
                    return False
                glob = translated[0]
            return any(
                glob_match(glob, candidate.encode(), nocase=True)
                for value in values_at(source, field_name)
                for candidate in [str(value), *tokens(value)]
            )
        if kind == "fuzzy":
            wanted = condition.get("value") if isinstance(condition, dict) else condition
            return self._text(source, field_name, wanted)
        raise parsing_error(f"unknown query [{kind}]")

    def _text(
        self, source: dict[str, Any], field_name: str, text: Any, *, every: bool = False
    ) -> bool:
        wanted = tokens(text)
        if not wanted:
            return False
        if field_name in ("*", "_all"):
            present = {token for value in _all_values(source) for token in tokens(value)}
        else:
            present = {token for value in values_at(source, field_name) for token in tokens(value)}
        hits = [token in present for token in wanted]
        return all(hits) if every else any(hits)

    def _query_string(self, source: dict[str, Any], argument: Any) -> bool:
        text = argument.get("query") if isinstance(argument, dict) else None
        if not isinstance(text, str):
            raise parsing_error("[query_string] requires query value")
        default = argument.get("default_field", "*")
        return query_string_matches(source, text, str(default))


def _escape_glob(text: str) -> bytes:
    return "".join("\\" + char if char in "*?[]\\" else char for char in text).encode()


def _in_range(value: Any, condition: dict[str, Any]) -> bool:
    for operator, bound in condition.items():
        if operator in ("format", "time_zone", "boost", "relation"):
            continue
        order = _order(value, bound)
        if operator in ("gt", "from") and not order > 0:
            return False
        if operator == "gte" and not order >= 0:
            return False
        if operator in ("lt", "to") and not order < 0:
            return False
        if operator == "lte" and not order <= 0:
            return False
    return True


def query_string_matches(source: dict[str, Any], text: str, default_field: str = "*") -> bool:
    """Match a Lucene query string, as ``q=`` and ``query_string`` do, simplified.

    Terms are ``value`` or ``field:value`` with ``*`` and ``?`` wildcards; ``AND``,
    ``OR``, ``NOT`` and a leading ``-`` are honoured, without parentheses.
    """
    terms = text.split()
    if not terms or text.strip() == "*":
        return True
    results: list[bool] = []
    mode = "or"
    negate = False
    for term in terms:
        if term in ("AND", "&&"):
            mode = "and"
            continue
        if term in ("OR", "||"):
            continue
        if term in ("NOT", "!"):
            negate = True
            continue
        if term.startswith("-") and len(term) > 1:
            negate, term = True, term[1:]
        field_name, separator, value = term.partition(":")
        if not separator:
            field_name, value = default_field, term
        value = value.strip('"')
        matched = _term_matches(source, field_name, value)
        results.append(not matched if negate else matched)
        negate = False
    return all(results) if mode == "and" else any(results)


def _term_matches(source: dict[str, Any], field_name: str, value: str) -> bool:
    if field_name in ("*", "_all"):
        candidates = list(_all_values(source))
    else:
        candidates = values_at(source, field_name)
    if value == "*":
        return bool(candidates)
    glob = value.lower().encode() if any(char in value for char in "*?") else None
    for candidate in candidates:
        for piece in [str(candidate).lower(), *tokens(candidate)]:
            if glob is not None:
                if glob_match(glob, piece.encode()):
                    return True
            elif piece == value.lower():
                return True
    return False


def sort_hits(hits: list[tuple[str, str, Document]], sort: Any) -> list[tuple[str, str, Document]]:
    specs: list[tuple[str, bool]] = []
    for item in _clause_list(sort):
        if isinstance(item, str):
            name, _, order = item.partition(":")
            specs.append((name, order == "desc"))
        elif isinstance(item, dict) and len(item) == 1:
            ((name, options),) = item.items()
            order = options.get("order", "asc") if isinstance(options, dict) else options
            specs.append((str(name), str(order).lower() == "desc"))
        else:
            raise parsing_error("malformed sort format")
    result = list(hits)
    for name, descending in reversed(specs):
        if name in ("_score", "_doc"):
            continue
        present = [hit for hit in result if values_at(hit[2].source, name)]
        missing = [hit for hit in result if not values_at(hit[2].source, name)]
        present.sort(key=_sort_key(name), reverse=descending)
        result = present + missing
    return result


def _sort_key(name: str) -> Callable[[tuple[str, str, Document]], "_SortKey"]:
    def key(hit: tuple[str, str, Document]) -> _SortKey:
        return min(_SortKey(value) for value in values_at(hit[2].source, name))

    return key


class _SortKey:
    def __init__(self, value: Any) -> None:
        self.value = value

    def __lt__(self, other: "_SortKey") -> bool:
        return _order(self.value, other.value) < 0


def filter_source(source: dict[str, Any], spec: Any) -> dict[str, Any] | None:
    """Apply ``_source`` filtering: ``false``, a list of fields, or includes and excludes."""
    if spec is None or spec is True:
        return source
    if spec is False:
        return None
    includes: list[str] = []
    excludes: list[str] = []
    if isinstance(spec, str):
        includes = [spec]
    elif isinstance(spec, list):
        includes = [str(item) for item in spec]
    elif isinstance(spec, dict):
        includes = [str(item) for item in _clause_list(spec.get("includes", spec.get("include")))]
        excludes = [str(item) for item in _clause_list(spec.get("excludes", spec.get("exclude")))]
    return _filter(source, includes, excludes, "")


def _filter(
    source: dict[str, Any], includes: list[str], excludes: list[str], prefix: str
) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in source.items():
        path = f"{prefix}{key}"
        if any(glob_match(pattern.encode(), path.encode()) for pattern in excludes):
            continue
        if isinstance(value, dict):
            inner = _filter(value, includes, excludes, path + ".")
            included = not includes or any(
                glob_match(pattern.encode(), path.encode()) for pattern in includes
            )
            if included:
                result[key] = _filter(value, [], excludes, path + ".")
            elif inner:
                result[key] = inner
            continue
        if not includes or any(glob_match(pattern.encode(), path.encode()) for pattern in includes):
            result[key] = value
    return result


def aggregate(
    specs: Any, sources: list[dict[str, Any]], properties: dict[str, Any]
) -> dict[str, Any]:
    if not isinstance(specs, dict):
        raise parsing_error("Expected [START_OBJECT] under [aggs]")
    results: dict[str, Any] = {}
    for name, spec in specs.items():
        if not isinstance(spec, dict):
            raise parsing_error(f"Expected [START_OBJECT] under [{name}]")
        kinds = [key for key in spec if key not in ("aggs", "aggregations", "meta")]
        if len(kinds) != 1:
            raise parsing_error(f"Expected [START_OBJECT] under [{name}]")
        kind = kinds[0]
        options = spec[kind] if isinstance(spec[kind], dict) else {}
        field_name = str(options.get("field", ""))
        if field_name and field_type(properties, field_name) == "text":
            raise illegal_argument(
                f"Text fields are not optimised for operations that require per-document field "
                f"data like aggregations and sorting, so these operations are disabled by "
                f"default. Please use a keyword field instead. Alternatively, set "
                f"fielddata=true on [{field_name}] in order to load field data by uninverting "
                f"the inverted index. Note that this can use significant memory."
            )
        values = [value for source in sources for value in values_at(source, field_name)]
        numbers = [float(value) for value in values if isinstance(value, int | float)]
        if kind == "terms":
            counts: dict[str, tuple[Any, int]] = {}
            for value in values:
                key = json.dumps(value)
                counts[key] = (value, counts.get(key, (value, 0))[1] + 1)
            ordered = sorted(counts.values(), key=lambda item: (-item[1], str(item[0])))
            size = int(options.get("size", 10))
            buckets = [{"key": key, "doc_count": count} for key, count in ordered[:size]]
            results[name] = {
                "doc_count_error_upper_bound": 0,
                "sum_other_doc_count": sum(count for _, count in ordered[size:]),
                "buckets": buckets,
            }
        elif kind in ("avg", "sum", "min", "max"):
            metric: float | None
            if kind == "sum":
                metric = sum(numbers)
            elif not numbers:
                metric = None
            elif kind == "avg":
                metric = sum(numbers) / len(numbers)
            else:
                metric = min(numbers) if kind == "min" else max(numbers)
            results[name] = {"value": metric}
        elif kind == "value_count":
            results[name] = {"value": len(values)}
        elif kind == "cardinality":
            results[name] = {"value": len({json.dumps(value) for value in values})}
        else:
            results[name] = {}
    return results
