"""Query filters, sorting, projection and update operators over BSON documents.

This covers the operators that clients and attack tools commonly send. Regular
expressions are translated into glob patterns and matched with a bounded matcher, so
no pattern can make matching slow; a pattern that cannot be translated matches
nothing. Server-side JavaScript (``$where``) is never run and matches nothing.
"""

import copy
import functools
from collections.abc import Callable, Iterator
from typing import Any

from honeypot.deception.database.common import glob_match, regex_to_glob
from honeypot.deception.database.mongodb.bson import (
    MAX_KEY,
    MIN_KEY,
    UNDEFINED,
    Binary,
    Code,
    DateTime,
    Decimal128,
    Int64,
    ObjectId,
    Regex,
    Timestamp,
    is_number,
    now,
)

MAX_PATH_PARTS = 32


class QueryError(Exception):
    """A command error with the server's code and code name."""

    def __init__(self, code: int, code_name: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.code_name = code_name
        self.message = message


def bad_value(message: str) -> QueryError:
    return QueryError(2, "BadValue", message)


# --- Values -------------------------------------------------------------------------


def type_rank(value: Any) -> int:
    """The order MongoDB gives to values of different types."""
    if value is MIN_KEY:
        return 1
    if value is None or value is UNDEFINED:
        return 5
    if is_number(value) or isinstance(value, Decimal128):
        return 10
    if isinstance(value, str):
        return 15
    if isinstance(value, dict):
        return 20
    if isinstance(value, list):
        return 25
    if isinstance(value, Binary):
        return 30
    if isinstance(value, ObjectId):
        return 35
    if isinstance(value, bool):
        return 40
    if isinstance(value, DateTime):
        return 45
    if isinstance(value, Timestamp):
        return 47
    if isinstance(value, Regex):
        return 50
    if isinstance(value, Code):
        return 60
    if value is MAX_KEY:
        return 127
    return 100


def _sign(difference: float) -> int:
    return (difference > 0) - (difference < 0)


def compare(left: Any, right: Any) -> int:
    """Compare two values in MongoDB's order; negative, zero or positive."""
    rank = type_rank(left) - type_rank(right)
    if rank:
        return _sign(rank)
    if is_number(left) and is_number(right):
        return _sign(left - right)
    if isinstance(left, str) and isinstance(right, str):
        a, b = left.encode("utf-8", "surrogateescape"), right.encode("utf-8", "surrogateescape")
        return (a > b) - (a < b)
    if isinstance(left, dict) and isinstance(right, dict):
        for (left_key, left_value), (right_key, right_value) in zip(
            left.items(), right.items(), strict=False
        ):
            order = compare(left_value, right_value) or compare(left_key, right_key)
            if order:
                return order
        return _sign(len(left) - len(right))
    if isinstance(left, list) and isinstance(right, list):
        for left_item, right_item in zip(left, right, strict=False):
            order = compare(left_item, right_item)
            if order:
                return order
        return _sign(len(left) - len(right))
    if isinstance(left, DateTime) and isinstance(right, DateTime):
        return _sign(left.milliseconds - right.milliseconds)
    if isinstance(left, bool) and isinstance(right, bool):
        return _sign(int(left) - int(right))
    return _tuple_cmp(left, right)


def _tuple_cmp(left: Any, right: Any) -> int:
    a, b = _tuple(left), _tuple(right)
    return (a > b) - (a < b)


def _tuple(value: Any) -> tuple[Any, ...]:
    if isinstance(value, Binary):
        return (len(value.data), value.subtype, value.data)
    if isinstance(value, ObjectId | Decimal128):
        return (value.binary,)
    if isinstance(value, Timestamp):
        return (value.time, value.increment)
    if isinstance(value, Regex):
        return (value.pattern, value.options)
    if isinstance(value, Code):
        return (value.code,)
    return ()


def equal(left: Any, right: Any) -> bool:
    if type_rank(left) != type_rank(right):
        return False
    return compare(left, right) == 0


def type_name(value: Any) -> str:
    """The name the server gives to a value's type in error messages."""
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, Int64):
        return "long"
    if isinstance(value, int):
        return "int"
    if isinstance(value, float):
        return "double"
    if isinstance(value, str):
        return "string"
    if isinstance(value, dict):
        return "object"
    if isinstance(value, list):
        return "array"
    if value is None:
        return "null"
    return {
        Binary: "binData",
        ObjectId: "objectId",
        DateTime: "date",
        Timestamp: "timestamp",
        Regex: "regex",
        Decimal128: "decimal",
        Code: "javascript",
    }.get(type(value), "unknown")


_TYPE_ALIASES = {
    1: "double",
    2: "string",
    3: "object",
    4: "array",
    5: "binData",
    7: "objectId",
    8: "bool",
    9: "date",
    10: "null",
    11: "regex",
    13: "javascript",
    16: "int",
    17: "timestamp",
    18: "long",
    19: "decimal",
}


def shell(value: Any) -> str:
    """Render a value the way the server writes it in messages: ``{ a: 1, b: "x" }``."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, Int64):
        return str(int(value))
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return repr(value) if value != int(value) or abs(value) > 1e15 else str(int(value))
    if isinstance(value, str):
        return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'
    if isinstance(value, dict):
        if not value:
            return "{}"
        return "{ " + ", ".join(f"{key}: {shell(item)}" for key, item in value.items()) + " }"
    if isinstance(value, list):
        return "[ " + ", ".join(shell(item) for item in value) + " ]" if value else "[]"
    if value is None:
        return "null"
    if isinstance(value, ObjectId):
        return f"ObjectId('{value}')"
    if isinstance(value, DateTime):
        return f"new Date({value.milliseconds})"
    if isinstance(value, Binary):
        return f"BinData({value.subtype}, {value.data.hex().upper()})"
    if isinstance(value, Regex):
        return f"/{value.pattern}/{value.options}"
    if isinstance(value, Timestamp):
        return f"Timestamp({value.time}, {value.increment})"
    if isinstance(value, Code):
        return value.code
    return repr(value)


# --- Paths --------------------------------------------------------------------------


def split_path(path: str) -> list[str]:
    parts = path.split(".")
    if len(parts) > MAX_PATH_PARTS or any(not part for part in parts):
        raise bad_value(f"FieldPath field names may not be empty strings: {path!r}")
    return parts


def lookup(value: Any, parts: list[str]) -> list[Any]:
    """Every value at a dotted path, following arrays as the server does."""
    if not parts:
        return [value]
    head, rest = parts[0], parts[1:]
    if isinstance(value, dict):
        return lookup(value[head], rest) if head in value else []
    if isinstance(value, list):
        found: list[Any] = []
        if head.isdigit() and int(head) < len(value):
            found.extend(lookup(value[int(head)], rest))
        for item in value:
            if isinstance(item, dict):
                found.extend(lookup(item, parts))
        return found
    return []


def first_value(document: dict[str, Any], path: str) -> Any:
    found = lookup(document, split_path(path))
    return found[0] if found else None


# --- Regular expressions ------------------------------------------------------------


def regex_matches(regex: Regex, value: Any) -> bool:
    if isinstance(value, Regex):
        return value == regex
    if not isinstance(value, str):
        return False
    translated = regex_to_glob(regex.pattern, regex.options)
    if translated is None:
        return False
    glob, nocase = translated
    return glob_match(glob, value.encode("utf-8", "surrogateescape"), nocase=nocase)


# --- Filters ------------------------------------------------------------------------


class Matcher:
    """Matches documents against a filter.

    The filter is checked once when the matcher is made, so that errors are raised
    before any document is read. Server-side scripts found in it never run; they
    are listed in :attr:`scripts` as operator and code.
    """

    def __init__(self, query: Any) -> None:
        if not isinstance(query, dict):
            raise bad_value("query filter must be an object")
        self._query = query
        self.scripts: list[tuple[str, str]] = []
        self.matches({})

    def matches(self, document: dict[str, Any]) -> bool:
        return self._match_document(document, self._query)

    def _script(self, operator: str, code: Any) -> None:
        if isinstance(code, Code | str):
            text = code.code if isinstance(code, Code) else code
        else:
            text = shell(code)
        if (operator, text) not in self.scripts:
            self.scripts.append((operator, text))

    def _match_document(self, document: dict[str, Any], query: dict[str, Any]) -> bool:
        result = True
        for key, condition in query.items():
            if key.startswith("$"):
                matched = self._top_level(document, key, condition)
            else:
                matched = self._match_field(document, key, condition)
            result = result and matched
        return result

    def _top_level(self, document: dict[str, Any], operator: str, condition: Any) -> bool:
        if operator in ("$and", "$or", "$nor"):
            if not isinstance(condition, list) or not condition:
                raise bad_value(f"{operator} must be a nonempty array")
            if not all(isinstance(item, dict) for item in condition):
                raise bad_value(f"{operator} argument's entries must be objects")
            results = [self._match_document(document, item) for item in condition]
            if operator == "$and":
                return all(results)
            if operator == "$or":
                return any(results)
            return not any(results)
        if operator == "$where":
            self._script("$where", condition)
            return False
        if operator == "$expr":
            if isinstance(condition, dict) and "$function" in condition:
                function = condition["$function"]
                body = function.get("body") if isinstance(function, dict) else function
                self._script("$function", body)
            return False
        if operator == "$comment":
            return True
        if operator == "$text":
            return False
        raise bad_value(f"unknown top level operator: {operator}")

    def _match_field(self, document: dict[str, Any], path: str, condition: Any) -> bool:
        values = lookup(document, split_path(path))
        if isinstance(condition, dict) and condition and next(iter(condition)).startswith("$"):
            return self._all_operators(values, condition)
        if isinstance(condition, Regex):
            return _any_value(values, lambda value: regex_matches(condition, value))
        return _equals_any(values, condition)

    def _all_operators(self, values: list[Any], condition: dict[str, Any]) -> bool:
        # Every operator is evaluated, so that an invalid one is reported even after
        # one that does not match.
        results = [
            self._operator(values, operator, argument, condition)
            for operator, argument in condition.items()
        ]
        return all(results)

    def _operator(
        self, values: list[Any], operator: str, argument: Any, condition: dict[str, Any]
    ) -> bool:
        if operator == "$eq":
            return _equals_any(values, argument)
        if operator == "$ne":
            return not _equals_any(values, argument)
        if operator in ("$gt", "$gte", "$lt", "$lte"):
            return _any_value(values, lambda value: _ordered(operator, value, argument))
        if operator in ("$in", "$nin"):
            if not isinstance(argument, list):
                raise bad_value(f"{operator} needs an array")
            found = any(_in_item(values, item) for item in argument)
            return found if operator == "$in" else not found
        if operator == "$exists":
            return bool(values) == _truthy(argument)
        if operator == "$size":
            if not is_number(argument) or argument < 0 or argument != int(argument):
                raise bad_value("$size needs a number")
            return any(isinstance(value, list) and len(value) == argument for value in values)
        if operator == "$regex":
            options = condition.get("$options", "")
            if isinstance(argument, Regex):
                regex = Regex(argument.pattern, options or argument.options)
            elif isinstance(argument, str):
                regex = Regex(argument, options if isinstance(options, str) else "")
            else:
                raise bad_value("$regex has to be a string")
            return _any_value(values, lambda value: regex_matches(regex, value))
        if operator == "$options":
            if "$regex" not in condition:
                raise bad_value("$options needs a $regex")
            return True
        if operator == "$not":
            if isinstance(argument, Regex):
                return not _any_value(values, lambda value: regex_matches(argument, value))
            if not isinstance(argument, dict) or not argument:
                raise bad_value("$not needs a regex or a document")
            return not self._all_operators(values, argument)
        if operator == "$elemMatch":
            if not isinstance(argument, dict):
                raise bad_value("$elemMatch needs an Object")
            return any(
                isinstance(value, list) and any(self._elem_match(item, argument) for item in value)
                for value in values
            )
        if operator == "$all":
            if not isinstance(argument, list):
                raise bad_value("$all needs an array")
            return bool(argument) and all(_equals_any(values, item) for item in argument)
        if operator == "$type":
            wanted = argument if isinstance(argument, list) else [argument]
            names = {
                _TYPE_ALIASES.get(int(item), "") if is_number(item) else str(item)
                for item in wanted
            }
            return _any_value(
                values,
                lambda value: type_name(value) in names or ("number" in names and is_number(value)),
            )
        if operator == "$mod":
            if (
                not isinstance(argument, list)
                or len(argument) != 2
                or not all(is_number(item) for item in argument)
                or not int(argument[0])
            ):
                raise bad_value("malformed mod, needs to be an array of [divisor, remainder]")
            divisor, remainder = argument
            return _any_value(
                values,
                lambda value: is_number(value) and int(value) % int(divisor) == int(remainder),
            )
        if operator == "$where":
            self._script("$where", argument)
            return False
        if operator == "$comment":
            return True
        raise bad_value(f"unknown operator: {operator}")

    def _elem_match(self, item: Any, query: dict[str, Any]) -> bool:
        if (
            query
            and next(iter(query)).startswith("$")
            and next(iter(query))
            not in (
                "$and",
                "$or",
                "$nor",
            )
        ):
            return self._all_operators([item], query)
        return isinstance(item, dict) and self._match_document(item, query)


def _in_item(values: list[Any], item: Any) -> bool:
    if isinstance(item, Regex):
        return _any_value(values, lambda value: regex_matches(item, value))
    return _equals_any(values, item)


def _truthy(value: Any) -> bool:
    if is_number(value):
        return bool(value)
    return value is not False and value is not None


def _any_value(values: list[Any], predicate: Callable[[Any], bool]) -> bool:
    for value in values:
        if predicate(value):
            return True
        if isinstance(value, list) and any(predicate(item) for item in value):
            return True
    return False


def _equals_any(values: list[Any], wanted: Any) -> bool:
    if wanted is None and not values:
        return True
    return _any_value(values, lambda value: equal(value, wanted))


def _ordered(operator: str, value: Any, bound: Any) -> bool:
    if type_rank(value) != type_rank(bound):
        return False
    order = compare(value, bound)
    return {
        "$gt": order > 0,
        "$gte": order >= 0,
        "$lt": order < 0,
        "$lte": order <= 0,
    }[operator]


# --- Sorting and projection ---------------------------------------------------------


def sort_documents(documents: list[dict[str, Any]], spec: Any) -> list[dict[str, Any]]:
    if not isinstance(spec, dict):
        raise bad_value("Expected field sort to be of type object")
    if not spec:
        return list(documents)
    keys: list[tuple[list[str], int]] = []
    for path, direction in spec.items():
        if direction not in (1, -1):
            raise bad_value(f"Illegal key in $sort specification: {path}: {shell(direction)}")
        keys.append((split_path(path), int(direction)))

    def key_value(document: dict[str, Any], parts: list[str], direction: int) -> Any:
        found: list[Any] = []
        for value in lookup(document, parts):
            found.extend(value if isinstance(value, list) and value else [value])
        if not found:
            return None
        chosen = found[0]
        for value in found[1:]:
            if compare(value, chosen) * direction < 0:
                chosen = value
        return chosen

    def order(left: dict[str, Any], right: dict[str, Any]) -> int:
        for parts, direction in keys:
            result = compare(key_value(left, parts, direction), key_value(right, parts, direction))
            if result:
                return result * direction
        return 0

    return sorted(documents, key=functools.cmp_to_key(order))


def _path_tree(paths: list[list[str]]) -> dict[str, Any]:
    tree: dict[str, Any] = {}
    for parts in paths:
        node = tree
        for part in parts[:-1]:
            child = node.setdefault(part, {})
            if child is True:
                break
            node = child
        else:
            node[parts[-1]] = True
    return tree


def _include(value: Any, tree: dict[str, Any]) -> Any:
    if isinstance(value, list):
        return [_include(item, tree) for item in value if isinstance(item, dict | list)]
    if not isinstance(value, dict):
        return None
    result: dict[str, Any] = {}
    for key, item in value.items():
        if key not in tree:
            continue
        if tree[key] is True:
            result[key] = item
        elif isinstance(item, dict | list):
            result[key] = _include(item, tree[key])
    return result


def _exclude(value: Any, tree: dict[str, Any]) -> Any:
    if isinstance(value, list):
        return [_exclude(item, tree) for item in value]
    if not isinstance(value, dict):
        return value
    result: dict[str, Any] = {}
    for key, item in value.items():
        if key in tree:
            if tree[key] is True:
                continue
            result[key] = _exclude(item, tree[key])
        else:
            result[key] = item
    return result


class Projection:
    def __init__(self, spec: Any) -> None:
        if spec is None:
            spec = {}
        if not isinstance(spec, dict):
            raise bad_value("Expected field projection to be of type object")
        self._keep_id = True
        include: list[list[str]] = []
        exclude: list[list[str]] = []
        for path, flag in spec.items():
            wanted = _truthy(flag) if is_number(flag) or isinstance(flag, bool) else True
            if path == "_id":
                self._keep_id = wanted
                continue
            if include and not wanted:
                raise QueryError(
                    31254,
                    "Location31254",
                    f"Cannot do exclusion on field {path} in inclusion projection",
                )
            if exclude and wanted:
                raise QueryError(
                    31253,
                    "Location31253",
                    f"Cannot do inclusion on field {path} in exclusion projection",
                )
            (include if wanted else exclude).append(split_path(path))
        self._include = _path_tree(include) if include else None
        self._exclude = _path_tree(exclude)

    def apply(self, document: dict[str, Any]) -> dict[str, Any]:
        if self._include is not None:
            tree = dict(self._include)
            if self._keep_id:
                tree.setdefault("_id", True)
            projected: dict[str, Any] = _include(document, tree)
            return projected
        tree = dict(self._exclude)
        if not self._keep_id:
            tree["_id"] = True
        if not tree:
            return document
        excluded: dict[str, Any] = _exclude(document, tree)
        return excluded


# --- Updates ------------------------------------------------------------------------


def is_operator_update(update: dict[str, Any]) -> bool:
    return bool(update) and next(iter(update)).startswith("$")


def _parent(document: dict[str, Any], parts: list[str], create: bool) -> dict[str, Any] | None:
    node: Any = document
    for part in parts[:-1]:
        if isinstance(node, list) and part.isdigit():
            index = int(part)
            if index >= len(node):
                return None
            node = node[index]
            continue
        if not isinstance(node, dict):
            raise QueryError(
                28,
                "PathNotViable",
                f"Cannot create field '{part}' in element {{{parts[0]}: {shell(node)}}}",
            )
        if part not in node:
            if not create:
                return None
            node[part] = {}
        node = node[part]
    if isinstance(node, list):
        raise QueryError(
            28, "PathNotViable", f"Cannot create field '{parts[-1]}' in element {shell(node)}"
        )
    if not isinstance(node, dict):
        raise QueryError(
            28,
            "PathNotViable",
            f"Cannot create field '{parts[-1]}' in element {{{parts[-2]}: {shell(node)}}}",
        )
    return node


def _get(document: dict[str, Any], parts: list[str]) -> tuple[bool, Any]:
    parent = _parent(document, parts, create=False)
    if parent is None or parts[-1] not in parent:
        return False, None
    return True, parent[parts[-1]]


def _set(document: dict[str, Any], parts: list[str], value: Any) -> None:
    parent = _parent(document, parts, create=True)
    if parent is None:
        raise QueryError(
            28, "PathNotViable", f"Cannot create field '{parts[-1]}' past an array end"
        )
    parent[parts[-1]] = value


def _unset(document: dict[str, Any], parts: list[str]) -> None:
    parent = _parent(document, parts, create=False)
    if parent is not None:
        parent.pop(parts[-1], None)


def _each(argument: Any) -> list[Any]:
    if isinstance(argument, dict) and "$each" in argument:
        items = argument["$each"]
        if not isinstance(items, list):
            raise bad_value("The argument to $each must be an array")
        return list(items)
    return [argument]


def _arithmetic(operator: str, current: Any, argument: Any) -> Any:
    result = current + argument if operator == "$inc" else current * argument
    if isinstance(current, Int64) or isinstance(argument, Int64):
        return Int64(result) if isinstance(result, int) else result
    if isinstance(result, int) and not -(2**31) <= result < 2**31:
        return Int64(result)
    return result


def _apply_operator(
    document: dict[str, Any], operator: str, path: str, argument: Any, inserting: bool
) -> None:
    parts = split_path(path)
    if parts[0] == "_id" and operator != "$setOnInsert" and not inserting:
        raise QueryError(
            66,
            "ImmutableField",
            "Performing an update on the path '_id' would modify the immutable field '_id'",
        )
    exists, current = _get(document, parts)
    if operator == "$set" or (operator == "$setOnInsert" and inserting):
        _set(document, parts, copy.deepcopy(argument))
    elif operator == "$setOnInsert":
        return
    elif operator == "$unset":
        _unset(document, parts)
    elif operator in ("$inc", "$mul"):
        if not is_number(argument):
            raise QueryError(
                14,
                "TypeMismatch",
                f"Cannot {operator[1:]} with non-numeric argument: {{{path}: {shell(argument)}}}",
            )
        if not exists:
            _set(document, parts, argument if operator == "$inc" else argument * 0)
        elif not is_number(current):
            raise QueryError(
                14,
                "TypeMismatch",
                f"Cannot apply {operator} to a value of non-numeric type. "
                f"{{_id: {shell(document.get('_id'))}}} has the field '{parts[-1]}' of "
                f"non-numeric type {type_name(current)}",
            )
        else:
            _set(document, parts, _arithmetic(operator, current, argument))
    elif operator in ("$min", "$max"):
        if not exists or compare(argument, current) * (1 if operator == "$max" else -1) > 0:
            _set(document, parts, copy.deepcopy(argument))
    elif operator in ("$push", "$addToSet"):
        items = copy.deepcopy(_each(argument))
        if not exists:
            current = []
        elif not isinstance(current, list):
            raise bad_value(
                f"The field '{parts[-1]}' must be an array but is of type "
                f"{type_name(current)} in document {{_id: {shell(document.get('_id'))}}}"
            )
        else:
            current = list(current)
        for item in items:
            if operator == "$push" or not any(equal(item, present) for present in current):
                current.append(item)
        _set(document, parts, current)
    elif operator in ("$pull", "$pullAll"):
        if exists and isinstance(current, list):
            removed = argument if operator == "$pullAll" else [argument]
            if not isinstance(removed, list):
                raise bad_value("$pullAll requires an array argument")
            _set(document, parts, [item for item in current if not _pulled(item, removed)])
    elif operator == "$pop":
        if exists and isinstance(current, list) and current:
            _set(document, parts, current[1:] if argument == -1 else current[:-1])
    elif operator == "$rename":
        if not isinstance(argument, str) or not argument:
            raise bad_value(f"The 'to' field for $rename must be a string: {path}: {argument}")
        if exists:
            _unset(document, parts)
            _set(document, split_path(argument), current)
    elif operator == "$currentDate":
        stamp = now()
        if isinstance(argument, dict) and argument.get("$type") == "timestamp":
            _set(document, parts, Timestamp(stamp.milliseconds // 1000, 1))
        else:
            _set(document, parts, stamp)
    else:
        raise QueryError(
            9,
            "FailedToParse",
            f"Unknown modifier: {operator}. Expected a valid update modifier or "
            "pipeline-style update specified as an array",
        )


def _pulled(item: Any, removed: list[Any]) -> bool:
    for condition in removed:
        if isinstance(condition, dict) and isinstance(item, dict) and condition:
            if Matcher(condition).matches(item):
                return True
        elif isinstance(condition, dict) and condition and next(iter(condition)).startswith("$"):
            if Matcher({"v": condition}).matches({"v": item}):
                return True
        elif equal(item, condition):
            return True
    return False


def apply_update(
    document: dict[str, Any], update: Any, *, inserting: bool = False
) -> dict[str, Any]:
    """Return an updated copy of ``document``; the original is left unchanged."""
    if isinstance(update, list):
        result = copy.deepcopy(document)
        for stage in update:
            if not isinstance(stage, dict) or len(stage) != 1:
                raise bad_value(
                    "A pipeline stage specification object must contain exactly one field."
                )
            ((name, argument),) = stage.items()
            if name in ("$set", "$addFields") and isinstance(argument, dict):
                for path, value in argument.items():
                    _apply_operator(result, "$set", path, value, inserting)
            elif name in ("$unset", "$project") and isinstance(argument, list | str | dict):
                fields = [argument] if isinstance(argument, str) else list(argument)
                for path in fields:
                    _apply_operator(result, "$unset", str(path), "", inserting)
            else:
                raise QueryError(
                    40324, "Location40324", f"Unrecognized pipeline stage name: '{name}'"
                )
        return result
    if not isinstance(update, dict):
        raise QueryError(14, "TypeMismatch", "Update argument must be either an object or an array")
    if not is_operator_update(update):
        for key in update:
            if key.startswith("$"):
                raise bad_value(
                    f"The dollar ($) prefixed field '{key}' is not allowed in the context of "
                    "an update's replacement document."
                )
        replacement = copy.deepcopy(update)
        if "_id" in document:
            if "_id" in replacement and not equal(replacement["_id"], document["_id"]):
                raise QueryError(
                    66,
                    "ImmutableField",
                    "After applying the update, the (immutable) field '_id' was found to "
                    f"have been altered to _id: {shell(replacement['_id'])}",
                )
            replacement = {"_id": document["_id"], **replacement}
        return replacement
    result = copy.deepcopy(document)
    for operator, fields in update.items():
        if not operator.startswith("$"):
            raise QueryError(
                9,
                "FailedToParse",
                f"Unknown modifier: {operator}. Expected a valid update modifier or "
                "pipeline-style update specified as an array",
            )
        if not isinstance(fields, dict):
            raise QueryError(
                9,
                "FailedToParse",
                f"Modifiers operate on fields but we found type {type_name(fields)} instead. "
                f"For example: {{$mod: {{<field>: ...}}}} not {{{operator}: {shell(fields)}}}",
            )
        for path, argument in fields.items():
            _apply_operator(result, operator, path, argument, inserting)
    return result


def upsert_seed(query: dict[str, Any]) -> dict[str, Any]:
    """The fields an upsert copies from its filter: plain equality conditions."""
    seed: dict[str, Any] = {}
    for key, condition in query.items():
        if key.startswith("$"):
            continue
        if isinstance(condition, dict) and condition and next(iter(condition)).startswith("$"):
            if "$eq" in condition:
                _set(seed, split_path(key), copy.deepcopy(condition["$eq"]))
            continue
        if isinstance(condition, Regex):
            continue
        _set(seed, split_path(key), copy.deepcopy(condition))
    return seed


def strings(value: Any) -> Iterator[str]:
    """Every string inside a value, for scanning written data."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield key
            yield from strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from strings(item)
    elif isinstance(value, Binary):
        yield value.data.decode("utf-8", "replace")
