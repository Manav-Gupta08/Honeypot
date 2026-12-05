"""Decoy tables of the SQL honeypots, as configured and as loaded into a catalog.

A table is configured as its column definitions, written the way ``CREATE TABLE``
writes them, and its rows. The definitions are parsed with the server's own SQL
dialect, so an invalid seed is reported at startup instead of misbehaving later.
"""

from typing import Any

from pydantic import Field

from honeypot.config.models import StrictModel
from honeypot.deception.database.common import Quota
from honeypot.deception.database.sql.engine import Catalog, Table, TableColumn, row_size
from honeypot.deception.database.sql.parser import ColumnDefinition, CreateTable, ParseError, parse

Scalar = str | int | float | bool | None
MAX_SEED_BYTES = 1024 * 1024
MAX_NAME_LENGTH = 64


class SeedTable(StrictModel):
    columns: dict[str, str] = Field(min_length=1, max_length=256)
    """Column names and definitions, such as ``int(11) NOT NULL AUTO_INCREMENT``."""
    rows: list[list[Scalar]] = Field(default_factory=list)
    """Rows, each with one value per column in order."""


Databases = dict[str, dict[str, SeedTable]]


def _quote(name: str, *, mysql: bool) -> str:
    if mysql:
        return "`" + name.replace("`", "``") + "`"
    return '"' + name.replace('"', '""') + '"'


def parse_columns(table: SeedTable, *, mysql: bool) -> tuple[ColumnDefinition, ...]:
    """Parse a table's column definitions; raise :class:`ValueError` if one is invalid."""
    definitions = ", ".join(
        f"{_quote(name, mysql=mysql)} {definition}" for name, definition in table.columns.items()
    )
    try:
        statement = parse(f"CREATE TABLE seed ({definitions})", mysql=mysql)
    except ParseError as exc:
        raise ValueError(f"invalid column definition near {exc.near[:40]!r}") from exc
    if not isinstance(statement, CreateTable) or len(statement.columns) != len(table.columns):
        raise ValueError("columns must be plain column definitions")
    return statement.columns


def check_databases(databases: Databases, *, mysql: bool, reserved: frozenset[str]) -> None:
    """Check seed databases; raise :class:`ValueError` describing the first problem."""
    size = sum(
        len(table.model_dump_json()) for tables in databases.values() for table in tables.values()
    )
    if size > MAX_SEED_BYTES:
        raise ValueError("databases may hold at most 1 MiB in total")
    for database, tables in databases.items():
        if not database or len(database) > MAX_NAME_LENGTH or "\x00" in database:
            raise ValueError(f"invalid database name {database!r}")
        if database.lower() in reserved:
            raise ValueError(f"database {database!r} is part of every server")
        for name, table in tables.items():
            if not name or len(name) > MAX_NAME_LENGTH or "\x00" in name:
                raise ValueError(f"invalid table name {name!r} in database {database!r}")
            try:
                parse_columns(table, mysql=mysql)
            except ValueError as exc:
                raise ValueError(f"table {database}.{name}: {exc}") from exc
            for row in table.rows:
                if len(row) != len(table.columns):
                    raise ValueError(
                        f"table {database}.{name}: every row needs {len(table.columns)} values"
                    )


def load_catalog(databases: Databases, *, mysql: bool) -> Catalog:
    """Build the catalog every source address starts from."""
    catalog = Catalog(Quota(2**62))
    for database, tables in databases.items():
        catalog.databases[database] = {}
        for name, seed in tables.items():
            columns = [
                TableColumn(
                    column.name,
                    column.type_name,
                    column.generated,
                    column.not_null,
                    column.primary,
                    column.default,
                )
                for column in parse_columns(seed, mysql=mysql)
            ]
            table = Table(columns)
            for values in seed.rows:
                row: list[Any] = list(values)
                table.rows.append(row)
                table.size += row_size(row)
                for position, column in enumerate(columns):
                    value = row[position]
                    if column.generated and isinstance(value, int) and not isinstance(value, bool):
                        table.next_id = max(table.next_id, value + 1)
            catalog.databases[database][name] = table
    return catalog


_CUSTOMERS = [
    [1, "Laura", "Bennett", "laura.bennett@example.com", "+1-202-555-0143", "Portland", "business"],
    [2, "Omar", "Haddad", "omar.haddad@example.com", "+1-202-555-0178", "Denver", "free"],
    [3, "Mei", "Tanaka", "mei.tanaka@example.com", "+1-202-555-0110", "Austin", "business"],
    [4, "Lucas", "Moreau", "lucas.moreau@example.com", "+1-202-555-0191", "Boston", "pro"],
]
_ORDERS = [
    [10231, 1, 84.5, "shipped"],
    [10232, 3, 19.99, "paid"],
    [10233, 2, 240.0, "pending"],
    [10234, 4, 57.25, "shipped"],
]
_USERS = [
    [
        1,
        "admin",
        "it@example.com",
        "$2y$10$Q3m0qJ8yGd1vYbq1x0e9AeZ0yq5kq4mFQ2v1kq0tP6WmVYb8i3n5e",
        "administrator",
    ],
    [
        2,
        "support",
        "support@example.com",
        "$2y$10$4xvHf2l2mJw7w1eS0sYk0O7f8x1q3n2mWb6PzQ3u1sVt9cR0aL2yK",
        "support",
    ],
]


def _rows(rows: list[list[Any]]) -> list[list[Scalar]]:
    return [list(row) for row in rows]


def default_mysql_databases() -> Databases:
    return {
        "shop": {
            "customers": SeedTable(
                columns={
                    "id": "int(11) NOT NULL AUTO_INCREMENT PRIMARY KEY",
                    "first_name": "varchar(64) NOT NULL",
                    "last_name": "varchar(64) NOT NULL",
                    "email": "varchar(255) NOT NULL",
                    "phone": "varchar(32) DEFAULT NULL",
                    "city": "varchar(64) DEFAULT NULL",
                    "plan": "varchar(16) NOT NULL DEFAULT 'free'",
                },
                rows=_rows(_CUSTOMERS),
            ),
            "orders": SeedTable(
                columns={
                    "id": "int(11) NOT NULL AUTO_INCREMENT PRIMARY KEY",
                    "customer_id": "int(11) NOT NULL",
                    "total": "decimal(10,2) NOT NULL",
                    "status": "varchar(16) NOT NULL DEFAULT 'pending'",
                },
                rows=_rows(_ORDERS),
            ),
            "users": SeedTable(
                columns={
                    "id": "int(11) NOT NULL AUTO_INCREMENT PRIMARY KEY",
                    "username": "varchar(64) NOT NULL",
                    "email": "varchar(255) NOT NULL",
                    "password_hash": "varchar(255) NOT NULL",
                    "role": "varchar(32) NOT NULL DEFAULT 'customer'",
                },
                rows=_rows(_USERS),
            ),
        }
    }


def default_postgresql_databases() -> Databases:
    return {
        "shop": {
            "customers": SeedTable(
                columns={
                    "id": "serial PRIMARY KEY",
                    "first_name": "character varying(64) NOT NULL",
                    "last_name": "character varying(64) NOT NULL",
                    "email": "character varying(255) NOT NULL",
                    "phone": "character varying(32)",
                    "city": "character varying(64)",
                    "plan": "character varying(16) NOT NULL DEFAULT 'free'",
                },
                rows=_rows(_CUSTOMERS),
            ),
            "orders": SeedTable(
                columns={
                    "id": "serial PRIMARY KEY",
                    "customer_id": "integer NOT NULL",
                    "total": "numeric(10,2) NOT NULL",
                    "status": "character varying(16) NOT NULL DEFAULT 'pending'",
                },
                rows=_rows(_ORDERS),
            ),
            "users": SeedTable(
                columns={
                    "id": "serial PRIMARY KEY",
                    "username": "character varying(64) NOT NULL",
                    "email": "character varying(255) NOT NULL",
                    "password_hash": "character varying(255) NOT NULL",
                    "role": "character varying(32) NOT NULL DEFAULT 'customer'",
                },
                rows=_rows(_USERS),
            ),
        }
    }
