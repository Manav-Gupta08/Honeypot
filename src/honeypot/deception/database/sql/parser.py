"""A parser for the SQL that clients and attack tools send to MySQL and PostgreSQL.

It covers queries, data changes, schema changes and the administrative statements
attacks rely on. Statements outside that subset are kept as :class:`Other` with
their leading keywords, so they can still be recorded and answered.
"""

import dataclasses
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from honeypot.deception.database.sql.lexer import Kind, LexError, Token, tokenize

MAX_DEPTH = 64


class ParseError(Exception):
    """SQL the parser does not accept, with the text from where it stopped."""

    def __init__(self, near: str, position: int) -> None:
        super().__init__(near)
        self.near = near
        self.position = position


# --- Expressions --------------------------------------------------------------------


@dataclass(frozen=True)
class Literal:
    value: Any


@dataclass(frozen=True)
class Column:
    table: str | None
    name: str


@dataclass(frozen=True)
class Star:
    table: str | None = None


@dataclass(frozen=True)
class Variable:
    name: str
    system: bool


@dataclass(frozen=True)
class Parameter:
    name: str


@dataclass(frozen=True)
class Unary:
    operator: str
    operand: "Expression"


@dataclass(frozen=True)
class Binary:
    operator: str
    left: "Expression"
    right: "Expression"


@dataclass(frozen=True)
class Function:
    name: str
    arguments: tuple["Expression", ...]
    distinct: bool = False


@dataclass(frozen=True)
class InList:
    operand: "Expression"
    items: tuple["Expression", ...]
    negated: bool


@dataclass(frozen=True)
class Between:
    operand: "Expression"
    low: "Expression"
    high: "Expression"
    negated: bool


@dataclass(frozen=True)
class IsNull:
    operand: "Expression"
    negated: bool


@dataclass(frozen=True)
class Like:
    operand: "Expression"
    pattern: "Expression"
    negated: bool
    insensitive: bool


@dataclass(frozen=True)
class Cast:
    operand: "Expression"
    type_name: str


@dataclass(frozen=True)
class Case:
    operand: "Expression | None"
    branches: tuple[tuple["Expression", "Expression"], ...]
    default: "Expression | None"


@dataclass(frozen=True)
class Subquery:
    select: "Select"


@dataclass(frozen=True)
class Quantified:
    """``left op ANY (...)`` or ``left op ALL (...)``, over a subquery or an array."""

    operator: str
    quantifier: str
    """``ANY`` or ``ALL``; ``SOME`` is read as ``ANY``."""
    left: "Expression"
    right: "Expression"


Expression = (
    Literal
    | Column
    | Star
    | Variable
    | Parameter
    | Unary
    | Binary
    | Function
    | InList
    | Between
    | IsNull
    | Like
    | Cast
    | Case
    | Subquery
    | Quantified
)


# --- Statements ---------------------------------------------------------------------


@dataclass(frozen=True)
class TableName:
    schema: str | None
    name: str

    def __str__(self) -> str:
        return f"{self.schema}.{self.name}" if self.schema else self.name


@dataclass(frozen=True)
class Source:
    """A table, table function or subquery in ``FROM``, with its alias and join."""

    table: TableName | None
    function: Function | None
    alias: str | None
    join: str = ""
    """``LEFT`` for a left join, otherwise empty."""
    columns: tuple[str, ...] = ()
    """Column aliases, as in ``unnest(keys) AS s(attnum)``."""
    ordinality: bool = False
    """``WITH ORDINALITY``: a table function's rows are numbered in an extra column."""
    condition: "Expression | None" = None
    """The ``ON`` condition that joins this source to the ones before it."""
    query: "Select | None" = None


@dataclass(frozen=True)
class Select:
    items: tuple[tuple[Expression, str | None], ...]
    sources: tuple[Source, ...] = ()
    where: Expression | None = None
    group_by: tuple[Expression, ...] = ()
    having: Expression | None = None
    order_by: tuple[tuple[Expression, bool], ...] = ()
    limit: Expression | None = None
    offset: Expression | None = None
    distinct: bool = False
    into: tuple[str, str] | None = None
    """``("outfile" | "dumpfile" | "variable", target)``."""
    union: "Select | None" = None
    texts: tuple[str, ...] = ()
    """The text of each item as written, which MySQL uses to name result columns."""


@dataclass(frozen=True)
class Insert:
    table: TableName
    columns: tuple[str, ...]
    rows: tuple[tuple[Expression, ...], ...]
    select: Select | None = None
    replace: bool = False
    ignore: bool = False
    """``INSERT IGNORE`` or ``ON CONFLICT DO NOTHING``: rows with a duplicate key are skipped."""
    returning: tuple[tuple[Expression, str | None], ...] = ()


@dataclass(frozen=True)
class Update:
    table: TableName
    assignments: tuple[tuple[str, Expression], ...]
    where: Expression | None


@dataclass(frozen=True)
class Delete:
    table: TableName
    where: Expression | None


@dataclass(frozen=True)
class ColumnDefinition:
    name: str
    type_name: str
    """The type as written, lower case, such as ``varchar(255)`` or ``int(10) unsigned``."""
    generated: bool = False
    """``AUTO_INCREMENT``, ``SERIAL`` or an identity column."""
    not_null: bool = False
    primary: bool = False
    default: Any = None


@dataclass(frozen=True)
class CreateTable:
    table: TableName
    columns: tuple[ColumnDefinition, ...]
    if_not_exists: bool
    select: Select | None = None


@dataclass(frozen=True)
class CreateDatabase:
    name: str
    if_not_exists: bool


@dataclass(frozen=True)
class Drop:
    kind: str
    """``TABLE``, ``DATABASE``, ``SCHEMA``, ``VIEW``, ``USER``, ``FUNCTION`` and so on."""
    names: tuple[str, ...]
    if_exists: bool
    cascade: bool = False


@dataclass(frozen=True)
class Truncate:
    table: TableName


@dataclass(frozen=True)
class Use:
    database: str


@dataclass(frozen=True)
class Show:
    """MySQL's ``SHOW``: what is shown, an optional ``FROM`` target and ``LIKE`` pattern."""

    what: str
    target: str | None = None
    like: str | None = None
    where: Expression | None = None
    full: bool = False
    scope: str | None = None


@dataclass(frozen=True)
class Describe:
    table: TableName


@dataclass(frozen=True)
class SetStatement:
    assignments: tuple[tuple[str, str | None, Expression], ...]
    """Name, scope (``GLOBAL``, ``SESSION``, ``LOCAL``, ``PERSIST`` or none) and value."""


@dataclass(frozen=True)
class Transaction:
    action: str


@dataclass(frozen=True)
class Copy:
    """PostgreSQL's ``COPY``: table or query, direction and source or target."""

    table: TableName | None
    query: Select | None
    direction: str
    """``FROM`` or ``TO``."""
    target: str
    """``STDIN``, ``STDOUT``, ``PROGRAM`` or ``FILE``."""
    argument: str | None


@dataclass(frozen=True)
class LoadData:
    path: str
    local: bool
    table: TableName | None


@dataclass(frozen=True)
class Other:
    """A statement kept as text: its leading keywords and the words in it."""

    keywords: tuple[str, ...]
    strings: tuple[str, ...]
    """String literals in the statement, such as paths, passwords and code."""
    words: tuple[str, ...]


Statement = (
    Select
    | Insert
    | Update
    | Delete
    | CreateTable
    | CreateDatabase
    | Drop
    | Truncate
    | Use
    | Show
    | Describe
    | SetStatement
    | Transaction
    | Copy
    | LoadData
    | Other
)


_RESERVED_ALIAS = frozenset(
    {
        "FROM",
        "WHERE",
        "GROUP",
        "ORDER",
        "LIMIT",
        "OFFSET",
        "HAVING",
        "UNION",
        "INTO",
        "JOIN",
        "INNER",
        "LEFT",
        "RIGHT",
        "CROSS",
        "FULL",
        "OUTER",
        "ON",
        "USING",
        "NATURAL",
        "FOR",
        "PROCEDURE",
        "WINDOW",
        "AND",
        "OR",
        "LOCK",
        "SET",
        "VALUES",
        "RETURNING",
    }
)
# Keywords that end an expression and can never be a bare column name.
_CLAUSE_KEYWORDS = frozenset(
    {"FROM", "WHERE", "GROUP", "HAVING", "ORDER", "LIMIT", "UNION", "INTO", "JOIN", "ON", "USING"}
)


class Parser:
    def __init__(self, sql: str, *, mysql: bool) -> None:
        self.sql = sql
        self.mysql = mysql
        try:
            self.tokens = tokenize(sql, mysql=mysql)
        except LexError as exc:
            raise ParseError(sql[exc.position :], exc.position) from exc
        self.index = 0
        self.depth = 0
        self.placeholders = 0

    # Token helpers

    @property
    def token(self) -> Token:
        return self.tokens[self.index]

    def peek(self, offset: int = 1) -> Token:
        return self.tokens[min(self.index + offset, len(self.tokens) - 1)]

    def advance(self) -> Token:
        token = self.token
        if token.kind is not Kind.END:
            self.index += 1
        return token

    def error(self) -> ParseError:
        return ParseError(self.sql[self.token.position :], self.token.position)

    def accept(self, *words: str) -> bool:
        if self.token.is_word(*words):
            self.advance()
            return True
        return False

    def accept_operator(self, operator: str) -> bool:
        if self.token.kind is Kind.OPERATOR and self.token.text == operator:
            self.advance()
            return True
        return False

    def expect(self, *words: str) -> None:
        if not self.accept(*words):
            raise self.error()

    def expect_operator(self, operator: str) -> None:
        if not self.accept_operator(operator):
            raise self.error()

    def identifier(self) -> str:
        token = self.token
        if token.kind is Kind.QUOTED:
            self.advance()
            return token.text
        if token.kind is Kind.WORD:
            self.advance()
            return token.text if self.mysql else token.text.lower()
        if token.kind is Kind.STRING and self.mysql:
            self.advance()
            return token.text
        raise self.error()

    def table_name(self) -> TableName:
        first = self.identifier()
        if self.accept_operator("."):
            return TableName(first, self.identifier())
        return TableName(None, first)

    def at_end(self) -> bool:
        return self.token.kind is Kind.END or (
            self.token.kind is Kind.OPERATOR and self.token.text == ";"
        )

    # Statements

    def statement(self) -> Statement:
        token = self.token
        if token.kind is Kind.OPERATOR and token.text == "(":
            result: Statement = self.select()
        elif token.kind is not Kind.WORD:
            raise self.error()
        else:
            keyword = token.text.upper()
            handlers: dict[str, Callable[[], Statement]] = {
                "SELECT": self.select,
                "WITH": self.other,
                "INSERT": self.insert,
                "REPLACE": self.insert,
                "UPDATE": self.update,
                "DELETE": self.delete,
                "CREATE": self.create,
                "DROP": self.drop,
                "TRUNCATE": self.truncate,
                "USE": self.use,
                "SHOW": self.show,
                "DESCRIBE": self.describe,
                "DESC": self.describe,
                "SET": self.set_statement,
                "BEGIN": self.transaction,
                "START": self.transaction,
                "COMMIT": self.transaction,
                "ROLLBACK": self.transaction,
                "COPY": self.copy,
                "LOAD": self.load_data,
                "VALUES": self.select,
            }
            if keyword == "START" and not self.peek().is_word("TRANSACTION"):
                # START SLAVE, START REPLICA and the like are not transactions.
                handlers["START"] = self.other
            result = handlers.get(keyword, self.other)()
        if not self.at_end():
            raise self.error()
        return result

    def other(self) -> Other:
        keywords: list[str] = []
        strings: list[str] = []
        words: list[str] = []
        while not self.at_end():
            token = self.advance()
            if token.kind is Kind.WORD:
                if len(keywords) < 4 and not strings and len(words) == len(keywords):
                    keywords.append(token.text.upper())
                words.append(token.text)
            elif token.kind in (Kind.STRING, Kind.QUOTED):
                strings.append(token.text)
                words.append(token.text)
            elif token.kind is Kind.HEX:
                strings.append(_hex_text(token.text))
        return Other(tuple(keywords), tuple(strings), tuple(words))

    def select(self) -> Select:
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise self.error()
        if self.accept_operator("("):
            inner = self.select()
            self.expect_operator(")")
            self.depth -= 1
            return inner
        if self.accept("VALUES"):
            values = self.values()
            self.depth -= 1
            return values
        self.expect("SELECT")
        distinct = self.accept("DISTINCT")
        self.accept("ALL", "SQL_CALC_FOUND_ROWS", "SQL_NO_CACHE", "HIGH_PRIORITY", "STRAIGHT_JOIN")
        items: list[tuple[Expression, str | None]] = []
        texts: list[str] = []
        # PostgreSQL allows an empty select list, as in ``SELECT FROM t``.
        empty = not self.mysql and (
            self.token.kind is Kind.END
            or (self.token.kind is Kind.OPERATOR and self.token.text in (";", ")"))
            or self.token.is_word(*_CLAUSE_KEYWORDS, "OFFSET")
        )
        while not empty:
            start = self.token.position
            expression = self.expression()
            texts.append(self.sql[start : self.token.position].strip())
            alias = None
            if self.accept("AS") or self._alias_follows():
                alias = self.alias_name()
            elif self.token.kind is Kind.STRING and self.mysql:
                alias = self.advance().text
            items.append((expression, alias))
            if not self.accept_operator(","):
                break
        into = self.into()
        sources: list[Source] = []
        where = having = limit = offset = None
        group_by: list[Expression] = []
        order_by: list[tuple[Expression, bool]] = []
        if self.accept("FROM"):
            sources = self.sources()
        if self.accept("WHERE"):
            where = self.expression()
        if self.accept("GROUP"):
            self.expect("BY")
            group_by = self.expression_list()
        if self.accept("HAVING"):
            having = self.expression()
        union = None
        if self.accept("UNION"):
            self.accept("ALL", "DISTINCT")
            union = self.select()
        if self.accept("ORDER"):
            self.expect("BY")
            while True:
                expression = self.expression()
                descending = False
                if self.accept("DESC"):
                    descending = True
                else:
                    self.accept("ASC")
                if self.accept("NULLS"):
                    self.expect("FIRST", "LAST")
                order_by.append((expression, descending))
                if not self.accept_operator(","):
                    break
        if self.accept("LIMIT"):
            limit = self.expression()
            if self.accept_operator(","):
                offset, limit = limit, self.expression()
            elif self.accept("OFFSET"):
                offset = self.expression()
        if self.accept("OFFSET"):
            offset = self.expression()
            self.accept("ROW", "ROWS")
        if self.accept("FOR"):
            self.expect("UPDATE", "SHARE")
        into = into or self.into()
        self.depth -= 1
        return Select(
            tuple(items),
            tuple(sources),
            where,
            tuple(group_by),
            having,
            tuple(order_by),
            limit,
            offset,
            distinct,
            into,
            union,
            tuple(texts),
        )

    def alias_name(self) -> str:
        token = self.token
        if token.kind in (Kind.STRING, Kind.QUOTED):
            self.advance()
            return token.text
        if token.kind is Kind.WORD:
            self.advance()
            return token.text if self.mysql else token.text.lower()
        raise self.error()

    def into(self) -> tuple[str, str] | None:
        if not self.accept("INTO"):
            return None
        if self.accept("OUTFILE", "DUMPFILE"):
            kind = self.tokens[self.index - 1].text.lower()
            token = self.advance()
            if token.kind is not Kind.STRING:
                raise self.error()
            while not self.at_end() and not self.token.is_word("FROM", "WHERE"):
                self.advance()
            return kind, token.text
        token = self.advance()
        return "variable", token.text

    def values(self) -> Select:
        """A ``VALUES`` list, as the union of one select per row."""
        rows: list[list[Expression]] = []
        while True:
            self.expect_operator("(")
            rows.append(self.expression_list())
            self.expect_operator(")")
            if not self.accept_operator(","):
                break
        union: Select | None = None
        if self.accept("UNION"):
            self.accept("ALL", "DISTINCT")
            union = self.select()
        for row in reversed(rows):
            if len(row) != len(rows[0]):
                raise self.error()
            items = tuple(
                (expression, f"column{position}")
                for position, expression in enumerate(row, start=1)
            )
            union = Select(items, union=union)
        if union is None:
            raise self.error()
        return union

    def sources(self) -> list[Source]:
        sources = [self.source()]
        while True:
            if self.accept_operator(","):
                sources.append(self.source())
                continue
            if self.token.is_word("JOIN", "INNER", "LEFT", "RIGHT", "CROSS", "FULL", "NATURAL"):
                kind = ""
                while self.accept("INNER", "LEFT", "RIGHT", "CROSS", "FULL", "OUTER", "NATURAL"):
                    word = self.tokens[self.index - 1].text.upper()
                    # MySQL has no full outer join.
                    if word in ("LEFT", "RIGHT") or (word == "FULL" and not self.mysql):
                        kind = word
                self.expect("JOIN")
                source = self.source()
                condition: Expression | None = None
                if self.accept("ON"):
                    condition = self.expression()
                elif self.accept("USING"):
                    previous = sources[-1]
                    left = previous.alias or (previous.table.name if previous.table else None)
                    right = source.alias or (source.table.name if source.table else None)
                    self.expect_operator("(")
                    for name in self.expression_list():
                        if not isinstance(name, Column):
                            raise self.error()
                        equal = Binary("=", Column(left, name.name), Column(right, name.name))
                        condition = equal if condition is None else Binary("AND", condition, equal)
                    self.expect_operator(")")
                sources.append(dataclasses.replace(source, join=kind, condition=condition))
                continue
            return sources

    def source(self) -> Source:
        if self.token.kind is Kind.OPERATOR and self.token.text == "(":
            if not self.peek().is_word("SELECT", "VALUES"):
                raise self.error()
            self.advance()
            query = self.select()
            self.expect_operator(")")
            self.accept("AS")
            if not self._alias_follows():
                raise self.error()
            derived = self.alias_name()
            columns = self._column_aliases(derived=True)
            return Source(None, None, derived, columns=columns, query=query)
        name = self.table_name()
        function = None
        table: TableName | None = name
        if self.accept_operator("("):
            arguments = [] if self.accept_operator(")") else self.expression_list()
            if arguments:
                self.expect_operator(")")
            function = Function(str(name).lower(), tuple(arguments))
            table = None
        ordinality = False
        if (
            function is not None
            and self.token.is_word("WITH")
            and self.peek().is_word("ORDINALITY")
        ):
            self.advance()
            self.advance()
            ordinality = True
        alias = None
        names: tuple[str, ...] = ()
        if self.accept("AS") or self._alias_follows():
            alias = self.alias_name()
            names = self._column_aliases()
        return Source(table, function, alias, columns=names, ordinality=ordinality)

    def _column_aliases(self, *, derived: bool = False) -> tuple[str, ...]:
        """The column names after a table alias, as in ``AS t(a, b)``.

        MySQL takes them only after a derived table.
        """
        names: list[str] = []
        if (derived or not self.mysql) and self.accept_operator("("):
            names.append(self.identifier())
            while self.accept_operator(","):
                names.append(self.identifier())
            self.expect_operator(")")
        return tuple(names)

    def _alias_follows(self) -> bool:
        return self.token.kind in (Kind.WORD, Kind.QUOTED) and not self.token.is_word(
            *_RESERVED_ALIAS
        )

    def insert(self) -> Insert:
        replace = self.advance().text.upper() == "REPLACE"
        ignore = False
        while self.accept("IGNORE", "LOW_PRIORITY", "DELAYED", "HIGH_PRIORITY"):
            ignore = ignore or self.tokens[self.index - 1].text.upper() == "IGNORE"
        self.accept("INTO")
        table = self.table_name()
        columns: list[str] = []
        if (
            self.token.kind is Kind.OPERATOR
            and self.token.text == "("
            and not self.peek().is_word("SELECT")
        ):
            self.advance()
            columns.append(self.identifier())
            while self.accept_operator(","):
                columns.append(self.identifier())
            self.expect_operator(")")
        if self.token.is_word("SELECT") or (
            self.token.kind is Kind.OPERATOR and self.token.text == "("
        ):
            select = self.select()
            return Insert(table, tuple(columns), (), select, replace, ignore)
        if self.accept("SET") and self.mysql:
            assignments = self.assignments()
            return Insert(
                table,
                tuple(name for name, _ in assignments),
                (tuple(value for _, value in assignments),),
                None,
                replace,
                ignore,
            )
        self.expect("VALUES", "VALUE")
        rows: list[tuple[Expression, ...]] = []
        while True:
            self.expect_operator("(")
            rows.append(tuple(self.expression_list()))
            self.expect_operator(")")
            if not self.accept_operator(","):
                break
        if self.accept("ON"):
            words: list[str] = []
            while not self.at_end() and not self.token.is_word("RETURNING"):
                words.append(self.advance().text.upper())
            ignore = ignore or words[-2:] == ["DO", "NOTHING"]
        returning: list[tuple[Expression, str | None]] = []
        if self.accept("RETURNING"):
            while True:
                expression = self.expression()
                alias = None
                if self.accept("AS") or self._alias_follows():
                    alias = self.alias_name()
                returning.append((expression, alias))
                if not self.accept_operator(","):
                    break
        return Insert(table, tuple(columns), tuple(rows), None, replace, ignore, tuple(returning))

    def assignments(self) -> list[tuple[str, Expression]]:
        assignments: list[tuple[str, Expression]] = []
        while True:
            name = self.identifier()
            if self.accept_operator("."):
                name = self.identifier()
            self.expect_operator("=")
            assignments.append((name, self.expression()))
            if not self.accept_operator(","):
                return assignments

    def update(self) -> Update:
        self.advance()
        self.accept("LOW_PRIORITY", "IGNORE")
        table = self.table_name()
        if self.token.kind in (Kind.WORD, Kind.QUOTED) and not self.token.is_word("SET"):
            self.alias_name()
        self.expect("SET")
        assignments = self.assignments()
        where = self.expression() if self.accept("WHERE") else None
        if self.accept("LIMIT"):
            self.expression()
        return Update(table, tuple(assignments), where)

    def delete(self) -> Delete:
        self.advance()
        self.accept("LOW_PRIORITY", "QUICK", "IGNORE")
        self.expect("FROM")
        table = self.table_name()
        where = self.expression() if self.accept("WHERE") else None
        if self.accept("LIMIT"):
            self.expression()
        return Delete(table, where)

    def create(self) -> Statement:
        start = self.index
        self.advance()
        if not self.accept("TEMPORARY") and not self.mysql:
            self.accept("TEMP", "UNLOGGED")
        if self.accept("DATABASE") or (self.mysql and self.accept("SCHEMA")):
            if_not_exists = self._if_not_exists()
            name = self.identifier()
            while not self.at_end():
                self.advance()
            return CreateDatabase(name, if_not_exists)
        if self.accept("TABLE"):
            if_not_exists = self._if_not_exists()
            table = self.table_name()
            if self.accept("AS") or self.token.is_word("SELECT"):
                return CreateTable(table, (), if_not_exists, self.select())
            columns = self.column_definitions()
            while not self.at_end():
                if self.token.is_word("AS", "SELECT"):
                    self.accept("AS")
                    return CreateTable(table, columns, if_not_exists, self.select())
                self.advance()
            return CreateTable(table, columns, if_not_exists)
        self.index = start
        return self.other()

    def _if_not_exists(self) -> bool:
        if self.accept("IF"):
            self.expect("NOT")
            self.expect("EXISTS")
            return True
        return False

    def column_definitions(self) -> tuple[ColumnDefinition, ...]:
        self.expect_operator("(")
        columns: list[ColumnDefinition] = []
        primary: list[str] = []
        while True:
            if self.token.is_word("PRIMARY") and self.peek().is_word("KEY"):
                self.advance()
                self.advance()
                if self.accept_operator("("):
                    primary.append(self.identifier())
                    self._skip_group()
                    while self.accept_operator(","):
                        primary.append(self.identifier())
                        self._skip_group()
                    self.expect_operator(")")
                self._skip_group()
            elif self.token.is_word(
                "KEY", "INDEX", "UNIQUE", "CONSTRAINT", "FOREIGN", "CHECK", "FULLTEXT", "SPATIAL"
            ):
                self._skip_group()
            else:
                columns.append(self.column_definition())
            if not self.accept_operator(","):
                break
        self.expect_operator(")")
        keys = {name.lower() for name in primary}
        return tuple(
            ColumnDefinition(
                column.name,
                column.type_name,
                column.generated,
                column.not_null or column.name.lower() in keys,
                column.primary or column.name.lower() in keys,
                column.default,
            )
            for column in columns
        )

    def column_definition(self) -> ColumnDefinition:
        name = self.identifier()
        type_name = self.identifier().lower()
        while self.token.is_word("PRECISION", "VARYING", "UNSIGNED", "ZEROFILL", "SIGNED"):
            type_name += " " + self.advance().text.lower()
        if self.token.kind is Kind.OPERATOR and self.token.text == "(":
            start = self.token.position
            self.advance()
            self._skip_parenthesised()
            end = self.token.position
            self.expect_operator(")")
            type_name += self.sql[start : end + 1].replace(" ", "").lower()
            while self.token.is_word("UNSIGNED", "ZEROFILL", "SIGNED"):
                type_name += " " + self.advance().text.lower()
        if self.accept_operator("["):
            self.expect_operator("]")
            type_name += "[]"
        generated = type_name in ("serial", "bigserial", "smallserial", "serial4", "serial8")
        not_null = primary = False
        default: Any = None
        while not self.at_end() and not (
            self.token.kind is Kind.OPERATOR and self.token.text in (",", ")")
        ):
            if self.accept("AUTO_INCREMENT", "IDENTITY", "AUTOINCREMENT"):
                generated = True
            elif self.token.is_word("NOT") and self.peek().is_word("NULL"):
                self.advance()
                self.advance()
                not_null = True
            elif self.token.is_word("PRIMARY") and self.peek().is_word("KEY"):
                self.advance()
                self.advance()
                primary = not_null = True
            elif self.accept("DEFAULT"):
                value = self._unary()
                default = value.value if isinstance(value, Literal) else None
            elif self.token.kind is Kind.OPERATOR and self.token.text == "(":
                self.advance()
                self._skip_parenthesised()
                self.expect_operator(")")
            else:
                self.advance()
        return ColumnDefinition(name, type_name, generated, not_null, primary, default)

    def _skip_parenthesised(self) -> None:
        """Skip to the parenthesis that closes the one just read, commas included."""
        depth = 0
        while not self.at_end():
            token = self.token
            if token.kind is Kind.OPERATOR and token.text == "(":
                depth += 1
            elif token.kind is Kind.OPERATOR and token.text == ")":
                if depth == 0:
                    return
                depth -= 1
            self.advance()

    def _skip_group(self) -> None:
        """Skip to the next comma or closing parenthesis at this level."""
        depth = 0
        while not self.at_end():
            token = self.token
            if token.kind is Kind.OPERATOR and token.text == "(":
                depth += 1
            elif token.kind is Kind.OPERATOR and token.text == ")":
                if depth == 0:
                    return
                depth -= 1
            elif token.kind is Kind.OPERATOR and token.text == "," and depth == 0:
                return
            self.advance()

    def drop(self) -> Statement:
        start = self.index
        self.advance()
        self.accept("TEMPORARY")
        token = self.token
        if not token.is_word("TABLE", "DATABASE", "SCHEMA", "VIEW"):
            self.index = start
            return self.other()
        kind = self.advance().text.upper()
        if_exists = False
        if self.accept("IF"):
            self.expect("EXISTS")
            if_exists = True
        names = [str(self.table_name())]
        while self.accept_operator(","):
            names.append(str(self.table_name()))
        cascade = self.accept("CASCADE")
        self.accept("RESTRICT")
        return Drop(
            "DATABASE" if kind == "SCHEMA" and self.mysql else kind,
            tuple(names),
            if_exists,
            cascade,
        )

    def truncate(self) -> Truncate:
        self.advance()
        self.accept("TABLE")
        table = self.table_name()
        while not self.at_end():
            self.advance()
        return Truncate(table)

    def use(self) -> Use:
        self.advance()
        return Use(self.identifier())

    def show(self) -> Statement:
        self.advance()
        full = self.accept("FULL")
        scope = None
        if self.accept("GLOBAL", "SESSION"):
            scope = self.tokens[self.index - 1].text.upper()
        words: list[str] = []
        while self.token.kind is Kind.WORD and not self.token.is_word(
            "FROM", "IN", "LIKE", "WHERE", "FOR"
        ):
            words.append(self.advance().text.upper())
            if len(words) == 2 and words[0] == "CREATE":
                break
        if not words:
            raise self.error()
        what = " ".join(words)
        target = None
        like = None
        where = None
        if what.startswith("CREATE ") and not self.at_end():
            target = str(self.table_name())
        if self.accept("FOR"):
            target = self.advance().text
            while not self.at_end():
                self.advance()
        if self.accept("FROM", "IN"):
            target = str(self.table_name())
            if self.accept("FROM", "IN"):
                target = f"{self.identifier()}.{target}"
        if self.accept("LIKE"):
            token = self.advance()
            if token.kind is not Kind.STRING:
                raise self.error()
            like = token.text
        elif self.accept("WHERE"):
            where = self.expression()
        if (
            what not in _SHOW_WITHOUT_TARGET
            and not what.startswith("CREATE")
            and target is None
            and not self.at_end()
        ):
            target = str(self.table_name())
        return Show(what, target, like, where, full, scope)

    def describe(self) -> Statement:
        self.advance()
        if self.token.is_word("SELECT"):
            self.select()
            return Other(("EXPLAIN",), (), ())
        table = self.table_name()
        while not self.at_end():
            self.advance()
        return Describe(table)

    def set_statement(self) -> Statement:
        start = self.index
        self.advance()
        if self.token.is_word(
            "NAMES", "CHARACTER", "CHARSET", "PASSWORD", "TRANSACTION", "ROLE", "DEFAULT"
        ) or (
            self.token.is_word("SESSION")
            and self.peek().is_word("CHARACTERISTICS", "AUTHORIZATION")
        ):
            self.index = start
            return self.other()
        assignments: list[tuple[str, str | None, Expression]] = []
        while True:
            scope = None
            if self.accept("GLOBAL", "SESSION", "LOCAL", "PERSIST", "PERSIST_ONLY"):
                scope = self.tokens[self.index - 1].text.upper()
            token = self.advance()
            if token.kind is Kind.VARIABLE:
                name = token.text
            elif token.kind in (Kind.WORD, Kind.QUOTED):
                name = token.text
                while self.accept_operator("."):
                    name += "." + self.advance().text
            else:
                raise self.error()
            if not (self.accept_operator("=") or self.accept_operator(":=") or self.accept("TO")):
                raise self.error()
            if self.token.is_word("DEFAULT"):
                self.advance()
                value: Expression = Literal("DEFAULT")
            else:
                value = self.expression()
            assignments.append((name, scope, value))
            if not self.accept_operator(","):
                return SetStatement(tuple(assignments))

    def transaction(self) -> Transaction:
        action = self.advance().text.upper()
        while not self.at_end():
            self.advance()
        return Transaction("BEGIN" if action == "START" else action)

    def copy(self) -> Statement:
        start = self.index
        self.advance()
        table = None
        query = None
        if self.accept_operator("("):
            query = self.select()
            self.expect_operator(")")
        else:
            table = self.table_name()
            if self.accept_operator("("):
                self.expression_list()
                self.expect_operator(")")
        if not self.accept("FROM", "TO"):
            self.index = start
            return self.other()
        direction = self.tokens[self.index - 1].text.upper()
        argument = None
        if self.accept("STDIN", "STDOUT"):
            target = self.tokens[self.index - 1].text.upper()
        elif self.accept("PROGRAM"):
            target = "PROGRAM"
            token = self.advance()
            if token.kind is not Kind.STRING:
                raise self.error()
            argument = token.text
        else:
            token = self.advance()
            if token.kind is not Kind.STRING:
                raise self.error()
            target, argument = "FILE", token.text
        while not self.at_end():
            self.advance()
        return Copy(table, query, direction, target, argument)

    def load_data(self) -> Statement:
        start = self.index
        self.advance()
        if not self.accept("DATA", "XML"):
            self.index = start
            return self.other()
        self.accept("LOW_PRIORITY", "CONCURRENT")
        local = self.accept("LOCAL")
        self.expect("INFILE")
        token = self.advance()
        if token.kind is not Kind.STRING:
            raise self.error()
        table = None
        while not self.at_end():
            if self.accept("TABLE"):
                table = self.table_name()
                continue
            self.advance()
        return LoadData(token.text, local, table)

    # Expressions

    def expression_list(self) -> list[Expression]:
        items = [self.expression()]
        while self.accept_operator(","):
            items.append(self.expression())
        return items

    def expression(self) -> Expression:
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise self.error()
        try:
            return self._or()
        finally:
            self.depth -= 1

    def _or(self) -> Expression:
        left = self._and()
        while self.accept("OR", "XOR") or (self.mysql and self.accept_operator("||")):
            left = Binary("OR", left, self._and())
        return left

    def _and(self) -> Expression:
        left = self._not()
        while self.accept("AND") or self.accept_operator("&&"):
            left = Binary("AND", left, self._not())
        return left

    def _not(self) -> Expression:
        if self.accept("NOT") or self.accept_operator("!"):
            return Unary("NOT", self._not())
        return self._comparison()

    def _comparison(self) -> Expression:
        left = self._additive()
        while True:
            token = self.token
            if token.kind is Kind.OPERATOR and token.text in (
                "=",
                "<>",
                "!=",
                "<",
                "<=",
                ">",
                ">=",
                "<=>",
            ):
                self.advance()
                operator = "<>" if token.text == "!=" else token.text
                if self.token.is_word("ANY", "ALL", "SOME") and self.peek().text == "(":
                    quantifier = "ALL" if self.advance().text.upper() == "ALL" else "ANY"
                    self.expect_operator("(")
                    if self.token.is_word("SELECT"):
                        right: Expression = Subquery(self.select())
                    else:
                        right = self.expression()
                    self.expect_operator(")")
                    left = Quantified(operator, quantifier, left, right)
                    continue
                left = Binary(operator, left, self._additive())
                continue
            if token.is_word("OPERATOR") and self.peek().text == "(" and not self.mysql:
                left = self._operator(left)
                continue
            negated = False
            if token.is_word("NOT") and self.peek().is_word(
                "IN", "LIKE", "ILIKE", "BETWEEN", "REGEXP", "RLIKE"
            ):
                self.advance()
                negated = True
            if self.accept("IS"):
                is_negated = self.accept("NOT")
                if self.accept("NULL"):
                    left = IsNull(left, is_negated)
                elif self.accept("TRUE", "FALSE"):
                    value = self.tokens[self.index - 1].text.upper() == "TRUE"
                    comparison: Expression = Binary("=", left, Literal(value))
                    left = Unary("NOT", comparison) if is_negated else comparison
                elif self.accept("DISTINCT"):
                    self.expect("FROM")
                    comparison = Binary("<=>", left, self._additive())
                    left = comparison if is_negated else Unary("NOT", comparison)
                else:
                    raise self.error()
                continue
            if self.accept("IN"):
                self.expect_operator("(")
                if self.token.is_word("SELECT"):
                    items: list[Expression] = [Subquery(self.select())]
                else:
                    items = self.expression_list()
                self.expect_operator(")")
                left = InList(left, tuple(items), negated)
                continue
            if self.accept("LIKE", "ILIKE"):
                insensitive = self.tokens[self.index - 1].text.upper() == "ILIKE" or self.mysql
                left = Like(left, self._additive(), negated, insensitive)
                if self.accept("ESCAPE"):
                    self._additive()
                continue
            if (
                not self.mysql
                and token.kind is Kind.OPERATOR
                and token.text in ("~", "~*", "!~", "!~*")
            ):
                self.advance()
                operator = token.text.lstrip("!")
                comparison = Function(operator, (left, self._additive()))
                left = Unary("NOT", comparison) if token.text.startswith("!") else comparison
                continue
            if self.accept("REGEXP", "RLIKE"):
                pattern = self._additive()
                comparison = Function("~*", (left, pattern))
                left = Unary("NOT", comparison) if negated else comparison
                continue
            if self.accept("BETWEEN"):
                low = self._additive()
                self.expect("AND")
                left = Between(left, low, self._additive(), negated)
                continue
            if negated:
                raise self.error()
            return left

    def _operator(self, left: Expression) -> Expression:
        """PostgreSQL's ``OPERATOR(pg_catalog.~)``: an operator named with its schema."""
        self.advance()
        self.expect_operator("(")
        if self.token.kind is Kind.WORD and self.peek().text == ".":
            self.advance()
            self.advance()
        token = self.advance()
        self.expect_operator(")")
        operator = token.text
        if token.kind is Kind.OPERATOR and operator in ("~", "~*", "!~", "!~*"):
            comparison = Function(operator.lstrip("!"), (left, self._additive()))
            return Unary("NOT", comparison) if operator.startswith("!") else comparison
        if token.kind is Kind.OPERATOR and operator in ("=", "<>", "!=", "<", "<=", ">", ">="):
            return Binary("<>" if operator == "!=" else operator, left, self._additive())
        raise self.error()

    def _additive(self) -> Expression:
        left = self._multiplicative()
        while (
            self.token.kind is Kind.OPERATOR
            and self.token.text in ("+", "-", "||", "&", "|", "<<", ">>", "^")
            and not (self.token.text == "||" and self.mysql)
        ):
            operator = self.advance().text
            left = Binary(operator, left, self._multiplicative())
        return left

    def _multiplicative(self) -> Expression:
        left = self._unary()
        while (
            self.token.kind is Kind.OPERATOR and self.token.text in ("*", "/", "%")
        ) or self.token.is_word("DIV", "MOD"):
            operator = self.advance().text.upper()
            left = Binary(operator, left, self._unary())
        return left

    def _unary(self) -> Expression:
        if self.accept_operator("-"):
            return Unary("-", self._unary())
        if self.accept_operator("+"):
            return self._unary()
        if self.accept_operator("~"):
            return Unary("~", self._unary())
        if self.mysql and self.accept("BINARY"):
            return self._unary()
        operand = self._primary()
        while self.accept_operator("::"):
            operand = Cast(operand, self._type_name())
        if self.accept("COLLATE"):
            self.advance()
            while self.accept_operator("."):
                self.advance()
        return operand

    def _type_name(self) -> str:
        name = self.identifier().lower()
        while self.accept_operator("."):
            # A schema-qualified type, such as pg_catalog.regclass.
            name = self.identifier().lower()
        while self.token.kind is Kind.WORD and self.token.is_word("PRECISION", "VARYING"):
            name += " " + self.advance().text.lower()
        if self.accept_operator("("):
            self.expression_list()
            self.expect_operator(")")
        if self.accept_operator("["):
            self.expect_operator("]")
            name += "[]"
        return name

    def _primary(self) -> Expression:
        token = self.token
        if token.kind is Kind.NUMBER:
            self.advance()
            return Literal(
                float(token.text) if any(c in token.text for c in ".eE") else int(token.text)
            )
        if token.kind is Kind.STRING:
            self.advance()
            text = token.text
            while self.token.kind is Kind.STRING and self.mysql:
                text += self.advance().text
            return Literal(text)
        if token.kind is Kind.HEX:
            self.advance()
            return Literal(_hex_text(token.text))
        if token.kind is Kind.VARIABLE:
            self.advance()
            system = token.text.startswith("@@")
            name = token.text.lstrip("@")
            for scope in ("global.", "session.", "local."):
                if name.lower().startswith(scope):
                    name = name[len(scope) :]
            return Variable(name.lower() if system else name, system)
        if token.kind is Kind.PARAMETER:
            self.advance()
            return Parameter(token.text)
        if token.kind is Kind.OPERATOR and token.text == "?":
            # Numbered in the order they appear, as drivers bind them.
            self.advance()
            self.placeholders += 1
            return Parameter(f"?{self.placeholders}")
        if token.kind is Kind.OPERATOR and token.text == "(":
            self.advance()
            if self.token.is_word("SELECT"):
                select = self.select()
                self.expect_operator(")")
                return Subquery(select)
            inner = self.expression()
            if self.accept_operator(","):
                items = [inner, *self.expression_list()]
                self.expect_operator(")")
                return Function("row", tuple(items))
            self.expect_operator(")")
            return inner
        if token.kind is Kind.OPERATOR and token.text == "*":
            self.advance()
            return Star()
        if token.is_word("NULL"):
            self.advance()
            return Literal(None)
        if token.is_word("TRUE", "FALSE"):
            self.advance()
            return Literal(token.text.upper() == "TRUE")
        if token.is_word("CASE"):
            return self._case()
        if token.is_word("CAST", "CONVERT") and self.peek().text == "(":
            self.advance()
            self.advance()
            operand = self.expression()
            if self.accept("AS") or self.accept_operator(","):
                type_name = self._type_name()
            else:
                self.expect("USING")
                type_name = "char"
                self.advance()
            self.expect_operator(")")
            return Cast(operand, type_name)
        if token.is_word("ARRAY") and not self.mysql and self.peek().text in ("(", "["):
            self.advance()
            if self.accept_operator("("):
                select = self.select()
                self.expect_operator(")")
                return Function("array", (Subquery(select),))
            self.expect_operator("[")
            items = [] if self.token.text == "]" else self.expression_list()
            self.expect_operator("]")
            return Function("array", tuple(items))
        if token.is_word("EXISTS") and self.peek().text == "(":
            self.advance()
            self.advance()
            select = self.select()
            self.expect_operator(")")
            return Function("exists", (Subquery(select),))
        if token.is_word("INTERVAL"):
            self.advance()
            value = self._additive()
            self.advance()
            return value
        if token.is_word("DATE", "TIMESTAMP", "TIME") and self.peek().kind is Kind.STRING:
            self.advance()
            return Literal(self.advance().text)
        if token.kind in (Kind.WORD, Kind.QUOTED):
            if token.is_word(*_CLAUSE_KEYWORDS, "SELECT"):
                raise self.error()
            name = self.identifier()
            if (
                token.kind is Kind.WORD
                and self.token.kind is Kind.OPERATOR
                and self.token.text == "("
            ):
                return self._function(name, token)
            if (
                token.kind is Kind.WORD
                and token.text.upper() in _NILADIC
                and not (self.mysql and token.text.upper() == "USER")
            ):
                return Function(token.text.lower(), ())
            if self.accept_operator("."):
                if self.accept_operator("*"):
                    return Star(name)
                second = self.identifier()
                if self.accept_operator("."):
                    if self.accept_operator("*"):
                        return Star(second)
                    return Column(second, self.identifier())
                if self.token.kind is Kind.OPERATOR and self.token.text == "(":
                    return self._function(f"{name}.{second}", token)
                return Column(name, second)
            return Column(None, name)
        raise self.error()

    def _function(self, name: str, token: Token) -> Expression:
        self.expect_operator("(")
        lowered = name.lower()
        distinct = self.accept("DISTINCT")
        arguments: list[Expression] = []
        if not self.accept_operator(")"):
            if lowered in ("extract", "position", "trim", "substring") and not self.mysql:
                while not (self.token.kind is Kind.OPERATOR and self.token.text == ")"):
                    if self.at_end():
                        raise self.error()
                    if self.token.kind in (Kind.WORD,) and self.token.is_word(
                        "FROM", "IN", "FOR", "BOTH", "LEADING", "TRAILING"
                    ):
                        self.advance()
                        continue
                    arguments.append(self.expression())
                    self.accept_operator(",")
                self.expect_operator(")")
            else:
                arguments = self.expression_list()
                if self.accept("SEPARATOR"):
                    self.advance()
                if self.accept("ORDER"):
                    self.expect("BY")
                    self.expression_list()
                    self.accept("ASC", "DESC")
                if lowered == "char" and self.accept("USING"):
                    self.advance()
                self.expect_operator(")")
        if self.accept("OVER"):
            self.expect_operator("(")
            self._skip_group()
            self.expect_operator(")")
        del token
        return Function(lowered, tuple(arguments), distinct)

    def _case(self) -> Expression:
        self.expect("CASE")
        operand = None if self.token.is_word("WHEN") else self.expression()
        branches: list[tuple[Expression, Expression]] = []
        while self.accept("WHEN"):
            condition = self.expression()
            self.expect("THEN")
            branches.append((condition, self.expression()))
        default = self.expression() if self.accept("ELSE") else None
        self.expect("END")
        return Case(operand, tuple(branches), default)


_NILADIC = frozenset(
    {
        "CURRENT_USER",
        "CURRENT_DATE",
        "CURRENT_TIME",
        "CURRENT_TIMESTAMP",
        "CURRENT_SCHEMA",
        "CURRENT_CATALOG",
        "SESSION_USER",
        "LOCALTIME",
        "LOCALTIMESTAMP",
        "USER",
    }
)
_SHOW_WITHOUT_TARGET = frozenset(
    {
        "DATABASES",
        "SCHEMAS",
        "TABLES",
        "VARIABLES",
        "STATUS",
        "PROCESSLIST",
        "GRANTS",
        "ENGINES",
        "WARNINGS",
        "ERRORS",
        "PLUGINS",
        "PRIVILEGES",
        "MASTER STATUS",
        "SLAVE STATUS",
        "REPLICA STATUS",
        "BINARY LOGS",
        "MASTER LOGS",
        "CHARACTER SET",
        "CHARSET",
        "COLLATION",
        "TABLE STATUS",
        "TRIGGERS",
        "EVENTS",
        "PROCEDURE STATUS",
        "FUNCTION STATUS",
        "OPEN TABLES",
        "ENGINE INNODB STATUS",
    }
)


def _hex_text(digits: str) -> str:
    if len(digits) % 2:
        digits = "0" + digits
    try:
        return bytes.fromhex(digits).decode("utf-8", "surrogateescape")
    except ValueError:
        return ""


def parse(sql: str, *, mysql: bool) -> Statement:
    """Parse one statement; raise :class:`ParseError` at the first unexpected token."""
    return Parser(sql, mysql=mysql).statement()
