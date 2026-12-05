"""Execution of parsed SQL over a small in-memory catalog.

The engine evaluates queries, data changes and schema changes on the decoy tables of
one source address. What differs between MySQL and PostgreSQL (system tables,
functions, variables, error codes and messages) comes from a :class:`Dialect`.
Nothing is ever read from or written to the host: file and program access is
answered with the errors a locked-down server gives.
"""

import base64
import binascii
import copy
import dataclasses
import functools
import hashlib
import json
import math
import re
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any

from honeypot.deception.database.common import Quota, glob_match, regex_to_glob
from honeypot.deception.database.sql.parser import (
    Between,
    Binary,
    Case,
    Cast,
    Column,
    CreateDatabase,
    CreateTable,
    Delete,
    Describe,
    Drop,
    Expression,
    Function,
    InList,
    Insert,
    IsNull,
    Like,
    Literal,
    Parameter,
    Quantified,
    Select,
    Source,
    Star,
    Statement,
    Subquery,
    TableName,
    Truncate,
    Unary,
    Update,
    Use,
    Variable,
)

TABLE_OVERHEAD = 512
DATABASE_OVERHEAD = 256
MAX_ROWS_EXAMINED = 200_000
MAX_RESULT_ROWS = 10_000
MAX_SLEEP_SECONDS = 10.0
AGGREGATES = frozenset(
    {"count", "sum", "min", "max", "avg", "group_concat", "string_agg", "array_agg", "bool_or"}
)


class SQLError(Exception):
    """An error the client sees: a code (MySQL) or SQLSTATE and a message.

    PostgreSQL errors also carry a detail, a hint, the position in the statement the
    error refers to (counted in characters from one) and a severity.
    """

    def __init__(
        self,
        code: int,
        sqlstate: str,
        message: str,
        detail: str | None = None,
        *,
        hint: str | None = None,
        position: int | None = None,
        severity: str = "ERROR",
    ) -> None:
        super().__init__(message)
        self.code = code
        self.sqlstate = sqlstate
        self.message = message
        self.detail = detail
        self.hint = hint
        self.position = position
        self.severity = severity


@dataclass
class TableColumn:
    name: str
    type_name: str
    generated: bool = False
    not_null: bool = False
    primary: bool = False
    default: Any = None

    def copy(self) -> "TableColumn":
        return TableColumn(
            self.name, self.type_name, self.generated, self.not_null, self.primary, self.default
        )


@dataclass
class Table:
    columns: list[TableColumn]
    rows: list[list[Any]] = field(default_factory=list)
    size: int = 0
    next_id: int = 1

    def copy(self) -> "Table":
        return Table(
            [column.copy() for column in self.columns],
            copy.deepcopy(self.rows),
            self.size,
            self.next_id,
        )

    def index(self, name: str) -> int | None:
        lowered = name.lower()
        for position, column in enumerate(self.columns):
            if column.name.lower() == lowered:
                return position
        return None


def row_size(row: list[Any]) -> int:
    return len(json.dumps(row, default=str)) + 16


class Catalog:
    """Databases of tables, within a storage quota."""

    def __init__(self, quota: Quota) -> None:
        self.quota = quota
        self.databases: dict[str, dict[str, Table]] = {}

    def clone(self, quota: Quota) -> "Catalog":
        catalog = Catalog(quota)
        catalog.databases = {
            name: {table_name: table.copy() for table_name, table in tables.items()}
            for name, tables in self.databases.items()
        }
        return catalog

    def add_row(self, table: Table, row: list[Any], full: SQLError) -> None:
        size = row_size(row)
        if not self.quota.charge(size):
            raise full
        table.rows.append(row)
        table.size += size

    def remove_rows(self, table: Table, rows: list[int]) -> None:
        for position in sorted(rows, reverse=True):
            size = row_size(table.rows.pop(position))
            table.size -= size
            self.quota.release(size)

    def replace_row(self, table: Table, position: int, row: list[Any], full: SQLError) -> None:
        old, new = row_size(table.rows[position]), row_size(row)
        if new > old and not self.quota.charge(new - old):
            raise full
        self.quota.release(old - new)
        table.rows[position] = row
        table.size += new - old


@dataclass
class ResultColumn:
    name: str
    kind: str
    """``int``, ``float``, ``bool`` or ``text``."""
    table: str = ""
    database: str = ""
    type_name: str = ""
    """The declared type of a table column, empty for computed values."""
    hidden: bool = False
    """A system column, such as PostgreSQL's ``tableoid``, that ``*`` leaves out."""


@dataclass
class Result:
    columns: list[ResultColumn] | None = None
    """``None`` for a statement that returns no rows."""
    rows: list[list[Any]] = field(default_factory=list)
    affected: int = 0
    insert_id: int = 0
    tag: str = ""
    """PostgreSQL's command tag, such as ``SELECT 3`` or ``INSERT 0 1``."""
    warnings: int = 0


@dataclass
class SessionState:
    """What one connection has set: user, database and variables."""

    user: str
    database: str | None
    host: str
    connection_id: int
    variables: dict[str, Any] = field(default_factory=dict)
    settings: dict[str, Any] = field(default_factory=dict)
    in_transaction: bool = False
    sleep: float = 0.0
    """Seconds of ``SLEEP()`` asked for, slept after the statement is answered."""
    parameters: list[Any] = field(default_factory=list)
    """Values bound to the ``$1`` or ``?`` placeholders of the statement being run."""


class Dialect:
    """What differs between MySQL and PostgreSQL. Subclasses fill these in."""

    mysql = False
    case_insensitive_strings = False

    def __init__(self, catalog: Catalog) -> None:
        self.catalog = catalog

    # Errors
    def syntax_error(self, near: str) -> SQLError:
        raise NotImplementedError

    def no_database(self) -> SQLError:
        raise NotImplementedError

    def unknown_database(self, name: str) -> SQLError:
        raise NotImplementedError

    def unknown_table(self, database: str, name: str) -> SQLError:
        raise NotImplementedError

    def unknown_column(self, name: str, where: str) -> SQLError:
        raise NotImplementedError

    def unknown_function(self, name: str, arguments: list[Any], session: SessionState) -> SQLError:
        raise NotImplementedError

    def table_exists(self, name: str) -> SQLError:
        raise NotImplementedError

    def database_exists(self, name: str) -> SQLError:
        raise NotImplementedError

    def column_count(self) -> SQLError:
        raise NotImplementedError

    def not_null(self, table: str, column: str, *, omitted: bool) -> SQLError:
        raise NotImplementedError

    def duplicate_key(self, table: str, column: str, value: Any) -> SQLError:
        raise NotImplementedError

    def union_mismatch(self) -> SQLError:
        raise NotImplementedError

    def disk_full(self, table: str) -> SQLError:
        raise NotImplementedError

    def division_by_zero(self) -> Any:
        return None

    def read_only(self, database: str, session: SessionState) -> SQLError:
        raise NotImplementedError

    # Hooks
    def system_variable(self, name: str, session: SessionState) -> Any:
        raise NotImplementedError

    def call(self, name: str, arguments: list[Any], session: SessionState) -> Any:
        """A dialect function; :data:`NotImplemented` if there is none by that name."""
        return NotImplemented

    def system_table(
        self, schema: str | None, name: str, session: SessionState
    ) -> tuple[list[ResultColumn], list[list[Any]]] | None:
        """Rows of a catalog table such as ``information_schema.tables``."""
        return None

    def table_function(
        self, function: Function, arguments: list[Any], session: SessionState
    ) -> tuple[list[ResultColumn], list[list[Any]]]:
        raise self.unknown_function(function.name, arguments, session)

    def resolve_schema(self, schema: str | None, session: SessionState) -> str:
        """The database that holds a table named with ``schema``."""
        if schema is None:
            if session.database is None:
                raise self.no_database()
            return session.database
        return schema

    def is_system_schema(self, name: str) -> bool:
        return False

    def set_returning(self, name: str) -> bool:
        """Whether a function returns rows, so that it is a table even in a select list."""
        return False

    def cast(self, value: Any, type_name: str, session: SessionState) -> Any:
        """A cast to a type of the dialect's own; :data:`NotImplemented` for the others."""
        return NotImplemented

    def label(self, expression: Expression) -> str | None:
        """The name of a result column computed by ``expression``; ``None`` for the default."""
        return None

    def result_tag(self, verb: str, count: int) -> str:
        return f"{verb} {count}"


# --- Values -------------------------------------------------------------------------


class NamedOid(int):
    """An object identifier that prints as its object's name, as ``regclass`` values do."""

    label: str

    def __new__(cls, oid: int, label: str) -> "NamedOid":
        value = super().__new__(cls, oid)
        value.label = label
        return value

    def __str__(self) -> str:
        return self.label


def kind_of(value: Any) -> str:
    if isinstance(value, NamedOid):
        return "text"
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int):
        return "int"
    if isinstance(value, float):
        return "float"
    return "text"


def kind_of_type(type_name: str) -> str:
    lowered = type_name.lower()
    if lowered.endswith("[]"):
        return "text"
    if any(word in lowered for word in ("int", "serial")):
        return "int"
    if any(word in lowered for word in ("float", "double", "real", "decimal", "numeric")):
        return "float"
    if lowered in ("bool", "boolean"):
        return "bool"
    return "text"


def to_number(value: Any) -> float | int:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int | float):
        return value
    if value is None:
        return 0
    match = re.match(r"\s*[-+]?(\d+(\.\d*)?|\.\d+)([eE][-+]?\d+)?", str(value))
    if not match:
        return 0
    text = match.group(0)
    return float(text) if any(char in text for char in ".eE") else int(text)


def array_text(items: list[Any]) -> str:
    """PostgreSQL's text form of an array, such as ``{1,2,3}``."""
    parts = []
    for item in items:
        if item is None:
            parts.append("NULL")
            continue
        text = to_text(item) if not isinstance(item, bool) else ("t" if item else "f")
        if not text or any(char in text for char in ',{}" \\') or text.upper() == "NULL":
            text = '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'
        parts.append(text)
    return "{" + ",".join(parts) + "}"


def array_items(value: Any) -> list[Any]:
    """The items of an array in text form; a value that is not an array is one item."""
    if value is None:
        return []
    if isinstance(value, list | tuple):
        return list(value)
    text = to_text(value).strip()
    if not (text.startswith("{") and text.endswith("}")):
        return [value]
    items: list[Any] = []
    current: list[str] = []
    quoted = escaped = was_quoted = False
    for char in text[1:-1]:
        if escaped:
            current.append(char)
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == '"':
            quoted = not quoted
            was_quoted = True
        elif char == "," and not quoted:
            items.append(_array_item(current, was_quoted))
            current, was_quoted = [], False
        else:
            current.append(char)
    if current or was_quoted or items:
        items.append(_array_item(current, was_quoted))
    return items


def _array_item(chars: list[str], quoted: bool) -> Any:
    text = "".join(chars)
    if not quoted and text.upper() == "NULL":
        return None
    return text


def to_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, float):
        if math.isfinite(value) and value == int(value) and abs(value) < 1e15:
            return str(int(value))
        return repr(value)
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value)


def truthy(value: Any) -> bool | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in ("t", "true", "yes", "on"):
            return True
        if lowered in ("f", "false", "no", "off"):
            return False
    return to_number(value) != 0


def compare(left: Any, right: Any, *, nocase: bool) -> int | None:
    """Compare two values; ``None`` when either is NULL."""
    if left is None or right is None:
        return None
    numeric = isinstance(left, int | float | bool) or isinstance(right, int | float | bool)
    if numeric and _number_like(left) and _number_like(right):
        a, b = to_number(left), to_number(right)
        return (a > b) - (a < b)
    a_text, b_text = to_text(left), to_text(right)
    if nocase:
        a_text, b_text = a_text.casefold(), b_text.casefold()
    return (a_text > b_text) - (a_text < b_text)


def _number_like(value: Any) -> bool:
    return not isinstance(value, str) or _numeric_text(value)


def _numeric_text(text: str) -> bool:
    try:
        float(text)
    except ValueError:
        return False
    return True


def like(value: Any, pattern: Any, *, nocase: bool) -> bool | None:
    if value is None or pattern is None:
        return None
    glob: list[str] = []
    text = to_text(pattern)
    i = 0
    while i < len(text):
        char = text[i]
        if char == "\\" and i + 1 < len(text):
            glob.append("\\" + text[i + 1])
            i += 2
            continue
        if char == "%":
            glob.append("*")
        elif char == "_":
            glob.append("?")
        elif char in "*?[]\\":
            glob.append("\\" + char)
        else:
            glob.append(char)
        i += 1
    return glob_match("".join(glob).encode(), to_text(value).encode(), nocase=nocase)


# --- Evaluation ---------------------------------------------------------------------


@dataclass
class Frame:
    """The columns visible while evaluating one row."""

    names: list[tuple[str | None, str]]
    """Table alias (or name) and column name of each value."""
    values: list[Any]
    aliases: dict[str, Any] = field(default_factory=dict)
    group: list["Frame"] | None = None
    outer: "Frame | None" = None
    """The row of the enclosing query, which a correlated subquery can refer to."""


class Evaluator:
    def __init__(self, engine: "Engine", session: SessionState) -> None:
        self.engine = engine
        self.dialect = engine.dialect
        self.session = session
        self.nocase = self.dialect.case_insensitive_strings
        self.clause = "field list"
        """The clause being evaluated, which MySQL names in unknown column errors."""

    def value(self, expression: Expression, frame: Frame | None) -> Any:
        if isinstance(expression, Literal):
            return expression.value
        if isinstance(expression, Column):
            return self._column(expression, frame)
        if isinstance(expression, Variable):
            if expression.system:
                return self.dialect.system_variable(expression.name, self.session)
            return self.session.variables.get(expression.name.lower())
        if isinstance(expression, Parameter):
            return self._parameter(expression)
        if isinstance(expression, Unary):
            operand = self.value(expression.operand, frame)
            if expression.operator == "NOT":
                result = truthy(operand)
                return None if result is None else self._bool(not result)
            if operand is None:
                return None
            if expression.operator == "-":
                return -to_number(operand)
            return ~int(to_number(operand)) & 0xFFFFFFFFFFFFFFFF
        if isinstance(expression, Binary):
            return self._binary(expression, frame)
        if isinstance(expression, Function):
            if (
                expression.name == "exists"
                and len(expression.arguments) == 1
                and isinstance(expression.arguments[0], Subquery)
            ):
                inner = expression.arguments[0].select
                return self._bool(bool(self.engine.select(inner, self.session, frame).rows))
            if expression.name == "array":
                if len(expression.arguments) == 1 and isinstance(expression.arguments[0], Subquery):
                    inner = expression.arguments[0].select
                    rows = self.engine.select(inner, self.session, frame).rows
                    return array_text([row[0] if row else None for row in rows])
                return array_text([self.value(item, frame) for item in expression.arguments])
            return self._function(expression, frame)
        if isinstance(expression, Quantified):
            return self._quantified(expression, frame)
        if isinstance(expression, IsNull):
            return self._bool((self.value(expression.operand, frame) is None) != expression.negated)
        if isinstance(expression, InList):
            operand = self.value(expression.operand, frame)
            items: list[Any] = []
            for item in expression.items:
                if isinstance(item, Subquery):
                    items.extend(
                        row[0] for row in self.engine.select(item.select, self.session, frame).rows
                    )
                else:
                    items.append(self.value(item, frame))
            if operand is None:
                return None
            found = any(compare(operand, item, nocase=self.nocase) == 0 for item in items)
            return self._bool(found != expression.negated)
        if isinstance(expression, Between):
            operand = self.value(expression.operand, frame)
            low = compare(operand, self.value(expression.low, frame), nocase=self.nocase)
            high = compare(operand, self.value(expression.high, frame), nocase=self.nocase)
            if low is None or high is None:
                return None
            return self._bool((low >= 0 and high <= 0) != expression.negated)
        if isinstance(expression, Like):
            matched = like(
                self.value(expression.operand, frame),
                self.value(expression.pattern, frame),
                nocase=expression.insensitive,
            )
            return None if matched is None else self._bool(matched != expression.negated)
        if isinstance(expression, Cast):
            return self._cast(self.value(expression.operand, frame), expression.type_name)
        if isinstance(expression, Case):
            return self._case(expression, frame)
        if isinstance(expression, Subquery):
            rows = self.engine.select(expression.select, self.session, frame).rows
            return rows[0][0] if rows and rows[0] else None
        if isinstance(expression, Star):
            return 1
        raise self.dialect.syntax_error("")

    def _quantified(self, expression: Quantified, frame: Frame | None) -> Any:
        left = self.value(expression.left, frame)
        if isinstance(expression.right, Subquery):
            rows = self.engine.select(expression.right.select, self.session, frame).rows
            items = [row[0] if row else None for row in rows]
        else:
            items = array_items(self.value(expression.right, frame))
        results = [
            truthy(self._binary(Binary(expression.operator, Literal(left), Literal(item)), frame))
            for item in items
        ]
        if expression.quantifier == "ANY":
            found = True in results
            unknown = None in results
            return self._bool(True) if found else (None if unknown else self._bool(False))
        if False in results:
            return self._bool(False)
        return None if None in results else self._bool(True)

    def _parameter(self, parameter: Parameter) -> Any:
        """A bound parameter: ``$1`` and up, or the ``?`` placeholders, numbered ``?1`` and up."""
        position = int(parameter.name[1:]) - 1
        parameters = self.session.parameters
        return parameters[position] if 0 <= position < len(parameters) else None

    def _bool(self, value: bool) -> Any:
        return int(value) if self.dialect.mysql else value

    def _column(self, column: Column, frame: Frame | None) -> Any:
        lowered = column.name.lower()
        current = frame
        depth = 0
        while current is not None and depth < 64:
            if column.table is None and lowered in current.aliases and current is frame:
                return current.aliases[lowered]
            for position, (table, name) in enumerate(current.names):
                if name.lower() == lowered and (
                    column.table is None or (table or "").lower() == column.table.lower()
                ):
                    return current.values[position]
            current = current.outer
            depth += 1
        if (
            column.table is None
            and not self.dialect.mysql
            and column.name.lower()
            in (
                "current_user",
                "user",
                "session_user",
            )
        ):
            return self.session.user
        where = self.clause
        name = f"{column.table}.{column.name}" if column.table else column.name
        raise self.dialect.unknown_column(name, where)

    def _binary(self, expression: Binary, frame: Frame | None) -> Any:
        operator = expression.operator
        left = self.value(expression.left, frame)
        if operator in ("AND", "OR"):
            first = truthy(left)
            if operator == "AND" and first is False:
                return self._bool(False)
            if operator == "OR" and first is True:
                return self._bool(True)
            second = truthy(self.value(expression.right, frame))
            if operator == "AND":
                if second is False:
                    return self._bool(False)
                return None if first is None or second is None else self._bool(True)
            if second is True:
                return self._bool(True)
            return None if first is None or second is None else self._bool(False)
        right = self.value(expression.right, frame)
        if operator == "<=>":
            if left is None or right is None:
                return self._bool(left is None and right is None)
            return self._bool(compare(left, right, nocase=self.nocase) == 0)
        if operator in ("=", "<>", "<", "<=", ">", ">="):
            order = compare(left, right, nocase=self.nocase)
            if order is None:
                return None
            return self._bool(
                {
                    "=": order == 0,
                    "<>": order != 0,
                    "<": order < 0,
                    "<=": order <= 0,
                    ">": order > 0,
                    ">=": order >= 0,
                }[operator]
            )
        if left is None or right is None:
            return None
        if operator == "||":
            return to_text(left) + to_text(right)
        a, b = to_number(left), to_number(right)
        if operator == "+":
            return a + b
        if operator == "-":
            return a - b
        if operator == "*":
            return a * b
        if operator in ("/", "DIV", "%", "MOD"):
            if b == 0:
                return self.dialect.division_by_zero()
            if operator == "/":
                return (
                    a / b
                    if self.dialect.mysql or isinstance(a, float) or isinstance(b, float)
                    else int(a / b)
                )
            if operator == "DIV":
                return int(a // b)
            return (
                math.fmod(a, b)
                if isinstance(a, float) or isinstance(b, float)
                else int(math.fmod(a, b))
            )
        integer_a, integer_b = int(a), int(b)
        if operator == "&":
            return integer_a & integer_b
        if operator == "|":
            return integer_a | integer_b
        if operator == "^":
            return integer_a ^ integer_b if self.dialect.mysql else a**b
        if operator == "<<":
            return (integer_a << min(integer_b, 64)) & 0xFFFFFFFFFFFFFFFF
        if operator == ">>":
            return integer_a >> min(integer_b, 64)
        raise self.dialect.syntax_error(operator)

    def _cast(self, value: Any, type_name: str) -> Any:
        if value is None:
            return None
        special = self.dialect.cast(value, type_name, self.session)
        if special is not NotImplemented:
            return special
        if type_name.endswith("[]"):
            element = type_name[:-2]
            return array_text([self._cast(item, element) for item in array_items(value)])
        kind = kind_of_type(type_name)
        if type_name.startswith(("signed", "unsigned")):
            kind = "int"
        if kind == "int":
            return int(to_number(value))
        if kind == "float":
            return float(to_number(value))
        if kind == "bool":
            return truthy(value)
        return to_text(value)

    def _case(self, expression: Case, frame: Frame | None) -> Any:
        operand = self.value(expression.operand, frame) if expression.operand else None
        for condition, result in expression.branches:
            if expression.operand is not None:
                matched = compare(operand, self.value(condition, frame), nocase=self.nocase) == 0
            else:
                matched = truthy(self.value(condition, frame)) is True
            if matched:
                return self.value(result, frame)
        return self.value(expression.default, frame) if expression.default else None

    def _function(self, function: Function, frame: Frame | None) -> Any:
        name = function.name.split(".")[-1]
        if name in AGGREGATES:
            return self._aggregate(function, name, frame)
        arguments = [self.value(argument, frame) for argument in function.arguments]
        result = self.dialect.call(name, arguments, self.session)
        if result is not NotImplemented:
            return result
        result = self._builtin(name, arguments)
        if result is NotImplemented:
            raise self.dialect.unknown_function(function.name, arguments, self.session)
        return result

    def _aggregate(self, function: Function, name: str, frame: Frame | None) -> Any:
        members = (
            frame.group
            if frame is not None and frame.group is not None
            else ([frame] if frame is not None else [])
        )
        if function.arguments and isinstance(function.arguments[0], Star):
            values: list[Any] = [1] * len(members)
        else:
            argument = function.arguments[0] if function.arguments else Literal(None)
            values = [self.value(argument, member) for member in members]
            values = [value for value in values if value is not None]
        if function.distinct:
            unique: list[Any] = []
            for value in values:
                if not any(compare(value, seen, nocase=self.nocase) == 0 for seen in unique):
                    unique.append(value)
            values = unique
        if name == "count":
            return len(values)
        if not values:
            return None
        if name == "sum":
            return sum(to_number(value) for value in values)
        if name == "avg":
            return sum(to_number(value) for value in values) / len(values)
        if name in ("min", "max"):
            chosen = values[0]
            for value in values[1:]:
                order = compare(value, chosen, nocase=self.nocase) or 0
                if (order < 0) == (name == "min") and order != 0:
                    chosen = value
            return chosen
        if name == "bool_or":
            return any(truthy(value) for value in values)
        separator = ","
        if name == "string_agg" and len(function.arguments) > 1 and members:
            separator = to_text(self.value(function.arguments[1], members[0]))
        if name == "array_agg":
            return "{" + ",".join(to_text(value) for value in values) + "}"
        return separator.join(to_text(value) for value in values)

    def _builtin(self, name: str, arguments: list[Any]) -> Any:
        functions: dict[str, Callable[[list[Any]], Any]] = _BUILTINS
        handler = functions.get(name)
        if handler is None:
            if name in ("~", "~*"):
                return self._regex(arguments, nocase=name == "~*" or self.nocase)
            if name in ("sleep", "pg_sleep"):
                seconds = max(0.0, float(to_number(arguments[0]))) if arguments else 0.0
                self.session.sleep = min(MAX_SLEEP_SECONDS, self.session.sleep + seconds)
                return 0 if self.dialect.mysql else ""
            if name == "benchmark":
                return 0
            return NotImplemented
        if any(argument is None for argument in arguments) and name not in _NULL_TOLERANT:
            return None
        return handler(arguments)

    def _regex(self, arguments: list[Any], *, nocase: bool) -> Any:
        """Match a regular expression, as far as it translates into a glob pattern.

        Patterns are not run by a backtracking engine, so none can make matching slow.
        Patterns too complex to translate match nothing.
        """
        if len(arguments) != 2 or arguments[0] is None or arguments[1] is None:
            return None
        translated = regex_to_glob(to_text(arguments[1]), "i" if nocase else "")
        if translated is None:
            return self._bool(False)
        glob, insensitive = translated
        text = to_text(arguments[0]).encode("utf-8", "surrogateescape")
        return self._bool(glob_match(glob, text, nocase=insensitive))


def _substring(arguments: list[Any]) -> Any:
    text = to_text(arguments[0])
    start = int(to_number(arguments[1])) if len(arguments) > 1 else 1
    length = int(to_number(arguments[2])) if len(arguments) > 2 else len(text)
    if start < 0:
        start = len(text) + start + 1
    begin = max(start - 1, 0)
    return text[begin : begin + max(length, 0)]


def _hex(arguments: list[Any]) -> Any:
    value = arguments[0]
    if isinstance(value, int | float) and not isinstance(value, bool):
        return format(int(value), "X")
    return to_text(value).encode("utf-8", "surrogateescape").hex().upper()


def _unhex(arguments: list[Any]) -> Any:
    try:
        return bytes.fromhex(to_text(arguments[0])).decode("utf-8", "surrogateescape")
    except ValueError:
        return None


def _from_base64(arguments: list[Any]) -> Any:
    try:
        return base64.b64decode(to_text(arguments[0]), validate=True).decode("utf-8", "replace")
    except (binascii.Error, ValueError):
        return None


_BUILTINS: dict[str, Callable[[list[Any]], Any]] = {
    "concat": lambda a: "".join(to_text(v) for v in a),
    "concat_ws": lambda a: to_text(a[0]).join(to_text(v) for v in a[1:] if v is not None),
    "lower": lambda a: to_text(a[0]).lower(),
    "lcase": lambda a: to_text(a[0]).lower(),
    "upper": lambda a: to_text(a[0]).upper(),
    "ucase": lambda a: to_text(a[0]).upper(),
    "length": lambda a: len(to_text(a[0]).encode()),
    "octet_length": lambda a: len(to_text(a[0]).encode()),
    "char_length": lambda a: len(to_text(a[0])),
    "character_length": lambda a: len(to_text(a[0])),
    "substring": _substring,
    "substr": _substring,
    "mid": _substring,
    "left": lambda a: to_text(a[0])[: max(int(to_number(a[1])), 0)],
    "right": lambda a: to_text(a[0])[-int(to_number(a[1])) :] if int(to_number(a[1])) > 0 else "",
    "replace": lambda a: to_text(a[0]).replace(to_text(a[1]), to_text(a[2])),
    "reverse": lambda a: to_text(a[0])[::-1],
    "repeat": lambda a: to_text(a[0]) * min(max(int(to_number(a[1])), 0), 10_000),
    "trim": lambda a: to_text(a[-1]).strip(),
    "ltrim": lambda a: to_text(a[0]).lstrip(),
    "rtrim": lambda a: to_text(a[0]).rstrip(),
    "ifnull": lambda a: a[0] if a[0] is not None else a[1],
    "nvl": lambda a: a[0] if a[0] is not None else a[1],
    "coalesce": lambda a: next((v for v in a if v is not None), None),
    "nullif": lambda a: None if compare(a[0], a[1], nocase=False) == 0 else a[0],
    "if": lambda a: a[1] if truthy(a[0]) else a[2],
    "greatest": lambda a: max(a, key=to_number),
    "least": lambda a: min(a, key=to_number),
    "abs": lambda a: abs(to_number(a[0])),
    "floor": lambda a: math.floor(to_number(a[0])),
    "ceil": lambda a: math.ceil(to_number(a[0])),
    "ceiling": lambda a: math.ceil(to_number(a[0])),
    "round": lambda a: round(to_number(a[0]), int(to_number(a[1])) if len(a) > 1 else 0),
    "rand": lambda a: 0.4170220047,
    "random": lambda a: 0.4170220047,
    "pi": lambda a: math.pi,
    "md5": lambda a: hashlib.md5(to_text(a[0]).encode(), usedforsecurity=False).hexdigest(),
    "sha1": lambda a: hashlib.sha1(to_text(a[0]).encode(), usedforsecurity=False).hexdigest(),
    "sha": lambda a: hashlib.sha1(to_text(a[0]).encode(), usedforsecurity=False).hexdigest(),
    "sha2": lambda a: hashlib.new(
        f"sha{int(to_number(a[1])) or 256}"
        if int(to_number(a[1])) in (0, 224, 256, 384, 512)
        else "sha256",
        to_text(a[0]).encode(),
    ).hexdigest(),
    "hex": _hex,
    "unhex": _unhex,
    "ascii": lambda a: ord(to_text(a[0])[0]) if to_text(a[0]) else 0,
    "ord": lambda a: ord(to_text(a[0])[0]) if to_text(a[0]) else 0,
    "char": lambda a: "".join(chr(int(to_number(v)) % 0x110000) for v in a),
    "chr": lambda a: chr(int(to_number(a[0])) % 0x110000),
    "instr": lambda a: to_text(a[0]).find(to_text(a[1])) + 1,
    "locate": lambda a: to_text(a[1]).find(to_text(a[0])) + 1,
    "strpos": lambda a: to_text(a[0]).find(to_text(a[1])) + 1,
    "lpad": lambda a: to_text(a[0]).rjust(int(to_number(a[1])), (to_text(a[2]) or " ")[0])[
        : int(to_number(a[1]))
    ],
    "rpad": lambda a: to_text(a[0]).ljust(int(to_number(a[1])), (to_text(a[2]) or " ")[0])[
        : int(to_number(a[1]))
    ],
    "row": lambda a: ",".join(to_text(v) for v in a),
    "exists": lambda a: a[0] is not None,
    "unix_timestamp": lambda a: int(time.time()),
    "extract": lambda a: a[-1],
    "to_base64": lambda a: base64.b64encode(to_text(a[0]).encode()).decode(),
    "from_base64": _from_base64,
}
_NULL_TOLERANT = frozenset({"concat_ws", "ifnull", "nvl", "coalesce", "nullif", "if", "row"})


# --- Execution ----------------------------------------------------------------------


@dataclass
class Relation:
    names: list[tuple[str | None, str]]
    columns: list[ResultColumn]
    rows: list[list[Any]]


class Engine:
    def __init__(self, dialect: Dialect) -> None:
        self.dialect = dialect
        self.catalog = dialect.catalog

    # Tables

    def table(self, name: TableName, session: SessionState) -> tuple[str, Table]:
        database = self.dialect.resolve_schema(name.schema, session)
        tables = self.catalog.databases.get(database)
        if tables is None:
            if self.dialect.mysql:
                raise self.dialect.unknown_database(database)
            raise self.dialect.unknown_table(database, name.name)
        table = self._find(tables, name.name)
        if table is None:
            raise self.dialect.unknown_table(database, name.name)
        return database, table

    def writable(self, name: TableName, session: SessionState) -> tuple[str, Table]:
        """A table that may be changed: system schemas are refused before the lookup."""
        database = self.dialect.resolve_schema(name.schema, session)
        if self.dialect.is_system_schema(database):
            raise self.dialect.read_only(database, session)
        return self.table(name, session)

    def _find(self, tables: dict[str, Table], name: str) -> Table | None:
        if name in tables:
            return tables[name]
        if not self.dialect.mysql:
            return None
        lowered = name.lower()
        return next((table for key, table in tables.items() if key.lower() == lowered), None)

    def _relation(self, source: Source, session: SessionState, outer: Frame | None) -> Relation:
        label, columns, rows = self._source_rows(source, session, outer)
        # Column aliases, as in ``AS t(a, b)``, rename the first columns.
        columns = [
            dataclasses.replace(column, name=source.columns[position])
            if position < len(source.columns)
            else column
            for position, column in enumerate(columns)
        ]
        return Relation([(label, column.name) for column in columns], columns, rows)

    def _source_rows(
        self, source: Source, session: SessionState, outer: Frame | None
    ) -> tuple[str | None, list[ResultColumn], list[list[Any]]]:
        alias = source.alias
        if source.query is not None:
            result = self.select(source.query, session, outer)
            return alias, result.columns or [], result.rows
        if source.function is not None:
            evaluator = Evaluator(self, session)
            arguments = [evaluator.value(argument, outer) for argument in source.function.arguments]
            columns, rows = self.dialect.table_function(source.function, arguments, session)
            if source.ordinality:
                columns = [*columns, ResultColumn("ordinality", "int", type_name="bigint")]
                rows = [[*row, position] for position, row in enumerate(rows, start=1)]
            return alias or source.function.name.rsplit(".", 1)[-1], columns, rows
        name = source.table
        if name is None:
            raise self.dialect.syntax_error("")
        label = alias or name.name
        system = self.dialect.system_table(name.schema, name.name, session)
        if system is not None:
            columns, rows = system
            return label, columns, rows
        database, table = self.table(name, session)
        columns = [
            ResultColumn(
                column.name,
                kind_of_type(column.type_name),
                name.name,
                database,
                column.type_name,
            )
            for column in table.columns
        ]
        return label, columns, [list(row) for row in table.rows]

    # Queries

    def select(self, select: Select, session: SessionState, outer: Frame | None = None) -> Result:
        if not select.sources and len(select.items) == 1:
            expression, alias = select.items[0]
            if isinstance(expression, Function) and self.dialect.set_returning(expression.name):
                source = Source(None, expression, alias)
                select = dataclasses.replace(select, items=((Star(), None),), sources=(source,))
        evaluator = Evaluator(self, session)
        names: list[tuple[str | None, str]] = []
        source_columns: list[ResultColumn] = []
        rows: list[list[Any]] = [[]]
        for source in select.sources:
            relation = self._relation(source, session, outer)
            names += relation.names
            source_columns += relation.columns
            if len(rows) * max(len(relation.rows), 1) > MAX_ROWS_EXAMINED:
                raise SQLError(
                    1104, "42000", "The SELECT would examine more than MAX_JOIN_SIZE rows"
                )
            if source.condition is None:
                rows = [left + right for left in rows for right in relation.rows]
                continue
            evaluator.clause = "on clause"
            joined: list[list[Any]] = []
            used: set[int] = set()
            for left in rows:
                matched = False
                for position, right in enumerate(relation.rows):
                    combined = left + right
                    frame = Frame(names, combined, outer=outer)
                    if truthy(evaluator.value(source.condition, frame)) is True:
                        joined.append(combined)
                        matched = True
                        used.add(position)
                if not matched and source.join in ("LEFT", "FULL"):
                    joined.append(left + [None] * len(relation.names))
            if source.join in ("RIGHT", "FULL"):
                # Rows of the joined relation that matched nothing, with the left side null.
                padding = [None] * (len(names) - len(relation.names))
                joined += [
                    padding + right
                    for position, right in enumerate(relation.rows)
                    if position not in used
                ]
            rows = joined
        frames = [Frame(names, row, outer=outer) for row in rows]
        if select.where is not None:
            evaluator.clause = "where clause"
            frames = [
                frame for frame in frames if truthy(evaluator.value(select.where, frame)) is True
            ]
        items = self._expand(select, names, source_columns)
        grouped = bool(select.group_by) or any(_has_aggregate(expr) for expr, _, _ in items)
        if grouped:
            evaluator.clause = "group statement"
            frames = self._group(select, frames, evaluator, outer)
            if select.having is not None:
                evaluator.clause = "having clause"
                frames = [
                    frame
                    for frame in frames
                    if truthy(evaluator.value(select.having, frame)) is True
                ]
        elif not select.sources:
            frames = [Frame([], [], outer=outer)] if select.where is None or frames else []
        output: list[tuple[list[Any], Frame]] = []
        evaluator.clause = "field list"
        for frame in frames:
            values = []
            for expression, alias, _ in items:
                value = evaluator.value(expression, frame)
                values.append(value)
                if alias:
                    frame.aliases[alias.lower()] = value
            output.append((values, frame))
        if select.distinct:
            unique: list[tuple[list[Any], Frame]] = []
            seen: set[str] = set()
            for values, frame in output:
                key = json.dumps(values, default=str)
                if key not in seen:
                    seen.add(key)
                    unique.append((values, frame))
            output = unique
        result_rows = [values for values, _ in output]
        if select.union is not None:
            other = self.select(select.union, session)
            if len(other.columns or []) != len(items):
                raise self.dialect.union_mismatch()
            result_rows += other.rows
            output += [(values, Frame([], values)) for values in other.rows]
        if select.order_by:
            evaluator.clause = "order clause"
            output = self._order(select, output, items, evaluator)
            result_rows = [values for values, _ in output]
        offset = int(to_number(evaluator.value(select.offset, None))) if select.offset else 0
        limit = int(to_number(evaluator.value(select.limit, None))) if select.limit else None
        result_rows = result_rows[offset:]
        if limit is not None:
            result_rows = result_rows[: max(limit, 0)]
        result_rows = result_rows[:MAX_RESULT_ROWS]
        columns = []
        for index, (expression, alias, column) in enumerate(items):
            if column is not None:
                label = expression.name if isinstance(expression, Column) else column.name
                columns.append(
                    ResultColumn(
                        alias or label,
                        column.kind,
                        column.table,
                        column.database,
                        column.type_name,
                    )
                )
                continue
            sample = next((row[index] for row in result_rows if row[index] is not None), None)
            label = alias or self._label(expression)
            if not alias and self.dialect.mysql and index < len(select.texts):
                label = select.texts[index]
            columns.append(ResultColumn(label, kind_of(sample) if sample is not None else "null"))
        return Result(columns, result_rows, tag=self.dialect.result_tag("SELECT", len(result_rows)))

    def _expand(
        self, select: Select, names: list[tuple[str | None, str]], columns: list[ResultColumn]
    ) -> list[tuple[Expression, str | None, ResultColumn | None]]:
        items: list[tuple[Expression, str | None, ResultColumn | None]] = []
        for expression, alias in select.items:
            if isinstance(expression, Star):
                matched = [
                    (Column(table, name), None, columns[position])
                    for position, (table, name) in enumerate(names)
                    if not columns[position].hidden
                    and (
                        expression.table is None
                        or (table or "").lower() == expression.table.lower()
                    )
                ]
                if not matched and expression.table is not None:
                    raise self.dialect.unknown_table("", expression.table)
                if not select.sources:
                    if self.dialect.mysql:
                        raise SQLError(1096, "HY000", "No tables used")
                    raise SQLError(0, "42601", "SELECT * with no tables specified is not valid")
                items.extend(matched)
                continue
            column = None
            if isinstance(expression, Column):
                for position, (table, name) in enumerate(names):
                    if name.lower() == expression.name.lower() and (
                        expression.table is None
                        or (table or "").lower() == expression.table.lower()
                    ):
                        column = columns[position]
                        break
            items.append((expression, alias, column))
        return items

    def _group(
        self, select: Select, frames: list[Frame], evaluator: Evaluator, outer: Frame | None
    ) -> list[Frame]:
        if not select.group_by:
            names = frames[0].names if frames else []
            values = frames[0].values if frames else [None] * len(names)
            return [Frame(names, values, group=frames, outer=outer)]
        groups: dict[str, list[Frame]] = {}
        for frame in frames:
            key = json.dumps(
                [
                    self._group_value(expression, frame, select, evaluator)
                    for expression in select.group_by
                ],
                default=str,
            )
            groups.setdefault(key, []).append(frame)
        return [
            Frame(members[0].names, members[0].values, group=members, outer=outer)
            for members in groups.values()
        ]

    def _group_value(
        self, expression: Expression, frame: Frame, select: Select, evaluator: Evaluator
    ) -> Any:
        if isinstance(expression, Literal) and isinstance(expression.value, int):
            position = expression.value - 1
            if 0 <= position < len(select.items):
                return evaluator.value(select.items[position][0], frame)
        return evaluator.value(expression, frame)

    def _order(
        self,
        select: Select,
        output: list[tuple[list[Any], Frame]],
        items: list[tuple[Expression, str | None, ResultColumn | None]],
        evaluator: Evaluator,
    ) -> list[tuple[list[Any], Frame]]:
        def keys(entry: tuple[list[Any], Frame]) -> list[Any]:
            values, frame = entry
            result = []
            for expression, _ in select.order_by:
                if isinstance(expression, Literal) and isinstance(expression.value, int):
                    position = expression.value - 1
                    result.append(values[position] if 0 <= position < len(values) else None)
                    continue
                if isinstance(expression, Column) and expression.table is None:
                    lowered = expression.name.lower()
                    labels = [(alias or self._label(item)).lower() for item, alias, _ in items]
                    if lowered in labels:
                        result.append(values[labels.index(lowered)])
                        continue
                try:
                    result.append(evaluator.value(expression, frame))
                except SQLError:
                    result.append(None)
            return result

        def order(left: tuple[list[Any], Frame], right: tuple[list[Any], Frame]) -> int:
            for (_, descending), a, b in zip(select.order_by, keys(left), keys(right), strict=True):
                if a is None and b is None:
                    continue
                if a is None or b is None:
                    result = -1 if a is None else 1
                else:
                    result = compare(a, b, nocase=evaluator.nocase) or 0
                if result:
                    return -result if descending else result
            return 0

        return sorted(output, key=functools.cmp_to_key(order))

    def _label(self, expression: Expression) -> str:
        custom = self.dialect.label(expression)
        if custom is not None:
            return custom
        if isinstance(expression, Column):
            return expression.name
        if isinstance(expression, Function):
            return expression.name
        if isinstance(expression, Variable):
            return ("@@" if expression.system else "@") + expression.name
        if isinstance(expression, Literal):
            return "NULL" if expression.value is None else to_text(expression.value)
        if isinstance(expression, Cast):
            return self._label(expression.operand)
        return "?column?"

    # Changes

    def _full(self, table: str) -> SQLError:
        return self.dialect.disk_full(table)

    def insert(self, insert: Insert, session: SessionState) -> Result:
        _, table = self.writable(insert.table, session)
        evaluator = Evaluator(self, session)
        if insert.select is not None:
            rows = self.select(insert.select, session).rows
        else:
            rows = [[evaluator.value(value, None) for value in row] for row in insert.rows]
        positions: list[int] = []
        for name in insert.columns:
            position = table.index(name)
            if position is None:
                raise self.dialect.unknown_column(name, "field list")
            positions.append(position)
        if not positions:
            positions = list(range(len(table.columns)))
        first_id = 0
        inserted: list[list[Any]] = []
        for values in rows:
            if len(values) != len(positions):
                raise self.dialect.column_count()
            row: list[Any] = [None] * len(table.columns)
            for position, value in zip(positions, values, strict=True):
                row[position] = value
            for position, column in enumerate(table.columns):
                if row[position] is None and column.generated:
                    row[position] = table.next_id
                    first_id = first_id or table.next_id
                    table.next_id += 1
                    continue
                if row[position] is None and position not in positions:
                    row[position] = column.default
                if row[position] is None and column.not_null:
                    raise self.dialect.not_null(
                        insert.table.name, column.name, omitted=position not in positions
                    )
                if column.generated and isinstance(row[position], int):
                    table.next_id = max(table.next_id, row[position] + 1)
            duplicate = next(
                (
                    column
                    for position, column in enumerate(table.columns)
                    if column.primary
                    and any(
                        compare(existing[position], row[position], nocase=self.dialect.mysql) == 0
                        for existing in table.rows
                    )
                ),
                None,
            )
            if duplicate is not None:
                if insert.ignore:
                    continue
                position = table.columns.index(duplicate)
                raise self.dialect.duplicate_key(insert.table.name, duplicate.name, row[position])
            self.catalog.add_row(table, row, self._full(insert.table.name))
            inserted.append(row)
        verb = "INSERT 0" if not self.dialect.mysql else "INSERT"
        tag = f"{verb} {len(inserted)}"
        if not insert.returning:
            return Result(affected=len(inserted), insert_id=first_id, tag=tag)
        columns, values = self._returning(insert, table, inserted, session)
        return Result(columns, values, affected=len(inserted), insert_id=first_id, tag=tag)

    def _returning(
        self, insert: Insert, table: Table, rows: list[list[Any]], session: SessionState
    ) -> tuple[list[ResultColumn], list[list[Any]]]:
        """The ``RETURNING`` list of an insert, evaluated over the rows it added."""
        label = insert.table.name
        names: list[tuple[str | None, str]] = [(label, column.name) for column in table.columns]
        evaluator = Evaluator(self, session)
        columns: list[ResultColumn] = []
        values: list[list[Any]] = [[] for _ in rows]
        for expression, alias in insert.returning:
            if isinstance(expression, Star):
                for position, column in enumerate(table.columns):
                    columns.append(
                        ResultColumn(
                            column.name,
                            kind_of_type(column.type_name),
                            type_name=column.type_name,
                        )
                    )
                    for row, value in zip(rows, values, strict=True):
                        value.append(row[position])
                continue
            for row, value in zip(rows, values, strict=True):
                value.append(evaluator.value(expression, Frame(names, row)))
            found = table.index(expression.name) if isinstance(expression, Column) else None
            if found is not None:
                column = table.columns[found]
                columns.append(
                    ResultColumn(
                        alias or column.name,
                        kind_of_type(column.type_name),
                        type_name=column.type_name,
                    )
                )
                continue
            sample = next((value[-1] for value in values if value[-1] is not None), None)
            kind = kind_of(sample) if sample is not None else "null"
            columns.append(ResultColumn(alias or self._label(expression), kind))
        return columns, values

    def update(self, update: Update, session: SessionState) -> Result:
        _, table = self.writable(update.table, session)
        evaluator = Evaluator(self, session)
        names: list[tuple[str | None, str]] = [
            (update.table.name, column.name) for column in table.columns
        ]
        changed = 0
        for position, row in enumerate(list(table.rows)):
            frame = Frame(names, row)
            if (
                update.where is not None
                and truthy(evaluator.value(update.where, frame)) is not True
            ):
                continue
            new = list(row)
            for name, expression in update.assignments:
                index = table.index(name)
                if index is None:
                    raise self.dialect.unknown_column(name, "field list")
                new[index] = evaluator.value(expression, frame)
            if new != row:
                self.catalog.replace_row(table, position, new, self._full(update.table.name))
                changed += 1
        return Result(affected=changed, tag=f"UPDATE {changed}")

    def delete(self, delete: Delete, session: SessionState) -> Result:
        _, table = self.writable(delete.table, session)
        evaluator = Evaluator(self, session)
        names: list[tuple[str | None, str]] = [
            (delete.table.name, column.name) for column in table.columns
        ]
        doomed = [
            position
            for position, row in enumerate(table.rows)
            if delete.where is None
            or truthy(evaluator.value(delete.where, Frame(names, row))) is True
        ]
        self.catalog.remove_rows(table, doomed)
        return Result(affected=len(doomed), tag=f"DELETE {len(doomed)}")

    def create_database(self, statement: CreateDatabase, session: SessionState) -> Result:
        if (
            self.dialect.is_system_schema(statement.name)
            or statement.name in self.catalog.databases
        ):
            if statement.if_not_exists:
                return Result(warnings=1, tag="CREATE DATABASE")
            raise self.dialect.database_exists(statement.name)
        if not self.catalog.quota.charge(DATABASE_OVERHEAD):
            raise self._full(statement.name)
        self.catalog.databases[statement.name] = {}
        return Result(affected=1, tag="CREATE DATABASE")

    def create_table(self, statement: CreateTable, session: SessionState) -> Result:
        database = self.dialect.resolve_schema(statement.table.schema, session)
        if self.dialect.is_system_schema(database):
            raise self.dialect.read_only(database, session)
        tables = self.catalog.databases.get(database)
        if tables is None:
            raise self.dialect.unknown_database(database)
        if self._find(tables, statement.table.name) is not None:
            if statement.if_not_exists:
                return Result(warnings=1, tag="CREATE TABLE")
            raise self.dialect.table_exists(statement.table.name)
        if not self.catalog.quota.charge(TABLE_OVERHEAD):
            raise self._full(statement.table.name)
        columns = [
            TableColumn(
                column.name,
                column.type_name,
                column.generated,
                column.not_null,
                column.primary,
                column.default,
            )
            for column in statement.columns
        ]
        rows: list[list[Any]] = []
        if statement.select is not None:
            result = self.select(statement.select, session)
            columns += [
                TableColumn(column.name, column.type_name or column.kind)
                for column in result.columns or []
            ]
            rows = result.rows
        table = Table(columns)
        tables[statement.table.name] = table
        for row in rows:
            self.catalog.add_row(table, row, self._full(statement.table.name))
        tag = "CREATE TABLE" if statement.select is None else f"SELECT {len(rows)}"
        return Result(affected=len(rows), tag=tag)

    def drop(self, statement: Drop, session: SessionState) -> Result:
        dropped = 0
        for name in statement.names:
            if statement.kind == "DATABASE":
                if self.dialect.is_system_schema(name):
                    raise self.dialect.read_only(name, session)
                tables = self.catalog.databases.pop(name, None)
                if tables is None:
                    if statement.if_exists:
                        continue
                    raise self.dialect.unknown_database(name)
                for table in tables.values():
                    self.catalog.quota.release(table.size + TABLE_OVERHEAD)
                self.catalog.quota.release(DATABASE_OVERHEAD)
                dropped += len(tables)
                if session.database == name and self.dialect.mysql:
                    session.database = None
                continue
            schema, _, table_name = name.rpartition(".")
            database = self.dialect.resolve_schema(schema or None, session)
            tables = self.catalog.databases.get(database, {})
            key = next(
                (
                    key
                    for key in tables
                    if key == table_name
                    or (self.dialect.mysql and key.lower() == table_name.lower())
                ),
                None,
            )
            if key is None:
                if statement.if_exists:
                    continue
                raise self.dialect.unknown_table(database, table_name)
            table = tables.pop(key)
            self.catalog.quota.release(table.size + TABLE_OVERHEAD)
        tag = f"DROP {statement.kind}"
        return Result(affected=dropped, tag=tag)

    def truncate(self, statement: Truncate, session: SessionState) -> Result:
        _, table = self.writable(statement.table, session)
        self.catalog.remove_rows(table, list(range(len(table.rows))))
        return Result(tag="TRUNCATE TABLE")

    def describe(self, statement: Describe, session: SessionState) -> Result:
        _, table = self.table(statement.table, session)
        columns = [
            ResultColumn(name, "text")
            for name in ("Field", "Type", "Null", "Key", "Default", "Extra")
        ]
        rows = [
            [
                column.name,
                column.type_name,
                "NO" if column.not_null else "YES",
                "PRI" if column.primary else "",
                None if column.default is None else to_text(column.default),
                "auto_increment" if column.generated else "",
            ]
            for column in table.columns
        ]
        return Result(columns, rows)

    def use(self, statement: Use, session: SessionState) -> Result:
        if statement.database not in self.catalog.databases and not self.dialect.is_system_schema(
            statement.database
        ):
            raise self.dialect.unknown_database(statement.database)
        session.database = statement.database
        return Result()

    def execute(self, statement: Statement, session: SessionState) -> Result | None:
        """Run the statements the engine handles itself; ``None`` for the others."""
        if isinstance(statement, Select):
            return self.select(statement, session)
        if isinstance(statement, Insert):
            return self.insert(statement, session)
        if isinstance(statement, Update):
            return self.update(statement, session)
        if isinstance(statement, Delete):
            return self.delete(statement, session)
        if isinstance(statement, CreateDatabase):
            return self.create_database(statement, session)
        if isinstance(statement, CreateTable):
            return self.create_table(statement, session)
        if isinstance(statement, Drop) and statement.kind in ("DATABASE", "TABLE"):
            return self.drop(statement, session)
        if isinstance(statement, Truncate):
            return self.truncate(statement, session)
        if isinstance(statement, Describe):
            return self.describe(statement, session)
        if isinstance(statement, Use):
            return self.use(statement, session)
        return None


def _has_aggregate(expression: Expression) -> bool:
    if isinstance(expression, Function):
        if expression.name in AGGREGATES:
            return True
        return any(_has_aggregate(argument) for argument in expression.arguments)
    if isinstance(expression, Binary):
        return _has_aggregate(expression.left) or _has_aggregate(expression.right)
    if isinstance(expression, Unary | Cast):
        return _has_aggregate(expression.operand)
    if isinstance(expression, Case):
        parts = [expression.default, expression.operand]
        parts += [item for branch in expression.branches for item in branch]
        return any(_has_aggregate(part) for part in parts if part is not None)
    return False


def expressions(statement: Any) -> Iterator[Any]:
    """Every expression and statement node inside a parsed statement."""
    stack = [statement]
    seen = 0
    while stack and seen < 100_000:
        node = stack.pop()
        seen += 1
        yield node
        if isinstance(node, tuple | list):
            stack.extend(node)
        elif hasattr(node, "__dataclass_fields__"):
            stack.extend(getattr(node, name) for name in node.__dataclass_fields__)
