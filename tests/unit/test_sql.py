import time
from typing import Any

import pytest

from honeypot.deception.database.common import Quota
from honeypot.deception.database.mysql.dialect import MySQLDialect, default_accounts
from honeypot.deception.database.mysql.dialect import ServerState as MySQLServer
from honeypot.deception.database.mysql.dialect import SourceState as MySQLSource
from honeypot.deception.database.mysql.settings import MySQLSettings
from honeypot.deception.database.mysql.statements import Executor as MySQLExecutor
from honeypot.deception.database.postgresql.dialect import (
    PostgreSQLDialect,
    Role,
    ServerState,
    SourceState,
)
from honeypot.deception.database.postgresql.settings import PostgreSQLSettings
from honeypot.deception.database.postgresql.statements import Executed, Executor
from honeypot.deception.database.sql.engine import SessionState, array_items, array_text
from honeypot.deception.database.sql.lexer import Kind, LexError, split_statements, tokenize
from honeypot.deception.database.sql.parser import (
    Binary,
    Column,
    Function,
    Insert,
    ParseError,
    Quantified,
    Select,
    parse,
)
from honeypot.deception.database.sql.seed import load_catalog


def postgresql() -> Executor:
    settings = PostgreSQLSettings()
    server = ServerState(
        settings=settings, started=time.time() - 100, tls=False, postgres_hash="md5", next_pid=100
    )
    catalog = load_catalog(settings.databases, mysql=False).clone(Quota(1_000_000))
    source = SourceState(catalog=catalog, roles={"postgres": Role("postgres", superuser=True)})
    session = SessionState(user="postgres", database="shop", host="198.51.100.7", connection_id=1)
    return Executor(PostgreSQLDialect(server, source), session)


def mysql() -> MySQLExecutor:
    settings = MySQLSettings()
    server = MySQLServer(
        settings=settings, started=time.time() - 100, server_uuid="u", root_hash="*0", tls=False
    )
    catalog = load_catalog(settings.databases, mysql=True).clone(Quota(1_000_000))
    source = MySQLSource(catalog=catalog, accounts=default_accounts("*0"))
    session = SessionState(user="root", database=None, host="198.51.100.7", connection_id=9)
    return MySQLExecutor(MySQLDialect(server, source), session)


def rows(executor: Executor, sql: str) -> tuple[list[str], list[list[Any]]]:
    executed = executor.execute(sql)
    reply = executed.reply
    assert reply.error is None, reply.error.message
    assert reply.result is not None
    assert reply.result.columns is not None
    return [column.name for column in reply.result.columns], reply.result.rows


def error(executed: Executed) -> tuple[str, str]:
    assert executed.reply.error is not None
    return executed.reply.error.sqlstate, executed.reply.error.message


# Lexer


def test_tokenize_mysql_quoting_and_comments() -> None:
    tokens = tokenize("SELECT `a``b`, 'it''s', \"x\" -- c\n/* d */ # e\n", mysql=True)
    assert [(token.kind, token.text) for token in tokens] == [
        (Kind.WORD, "SELECT"),
        (Kind.QUOTED, "a`b"),
        (Kind.OPERATOR, ","),
        (Kind.STRING, "it's"),
        (Kind.OPERATOR, ","),
        (Kind.STRING, "x"),
        (Kind.END, ""),
    ]


def test_tokenize_postgresql_strings_and_operators() -> None:
    tokens = tokenize(
        'SELECT "a""b", $$x;y$$, $t$z$t$, E\'a\\nb\', $1, x::int, a ~* b', mysql=False
    )
    assert [(token.kind, token.text) for token in tokens if token.text != ","] == [
        (Kind.WORD, "SELECT"),
        (Kind.QUOTED, 'a"b'),
        (Kind.STRING, "x;y"),
        (Kind.STRING, "z"),
        (Kind.STRING, "a\nb"),
        (Kind.PARAMETER, "$1"),
        (Kind.WORD, "x"),
        (Kind.OPERATOR, "::"),
        (Kind.WORD, "int"),
        (Kind.WORD, "a"),
        (Kind.OPERATOR, "~*"),
        (Kind.WORD, "b"),
        (Kind.END, ""),
    ]


def test_tokenize_mysql_literals_and_variables() -> None:
    tokens = tokenize("SELECT 0x41, X'42', @a, @@global.version, 1.5e3", mysql=True)
    assert [(token.kind, token.text) for token in tokens if token.text != ","] == [
        (Kind.WORD, "SELECT"),
        (Kind.HEX, "41"),
        (Kind.HEX, "42"),
        (Kind.VARIABLE, "@a"),
        (Kind.VARIABLE, "@@global.version"),
        (Kind.NUMBER, "1.5e3"),
        (Kind.END, ""),
    ]


@pytest.mark.parametrize(
    ("sql", "message", "position"),
    [("SELECT 'open", "unterminated quoted string", 12), ("SELECT /* x", "comment", 7)],
)
def test_tokenize_reports_unterminated_text(sql: str, message: str, position: int) -> None:
    with pytest.raises(LexError, match=message) as info:
        tokenize(sql, mysql=False)
    assert info.value.position == position


def test_split_statements_ignores_quoted_semicolons() -> None:
    assert split_statements("SELECT 1; SELECT ';';;", mysql=True) == ["SELECT 1", "SELECT ';'"]
    assert split_statements("DO $$BEGIN; END$$; SELECT 1", mysql=False) == [
        "DO $$BEGIN; END$$",
        "SELECT 1",
    ]


# Parser


def test_parse_quantified_comparison() -> None:
    statement = parse("SELECT a FROM t WHERE b = ANY(ARRAY[1,2])", mysql=False)
    assert isinstance(statement, Select)
    assert isinstance(statement.where, Quantified)
    assert statement.where.quantifier == "ANY"
    assert isinstance(statement.where.right, Function)
    assert statement.where.right.name == "array"


def test_parse_join_using_builds_an_equality() -> None:
    statement = parse("SELECT * FROM a LEFT JOIN b USING (id)", mysql=False)
    assert isinstance(statement, Select)
    joined = statement.sources[1]
    assert joined.join == "LEFT"
    assert joined.condition == Binary("=", Column("a", "id"), Column("b", "id"))


def test_parse_returning_and_operator_syntax() -> None:
    statement = parse("INSERT INTO t (a) VALUES (1) RETURNING id AS x", mysql=False)
    assert isinstance(statement, Insert)
    assert statement.returning == ((Column(None, "id"), "x"),)
    where = parse("SELECT 1 FROM t WHERE a OPERATOR(pg_catalog.~) '^x'", mysql=False)
    assert isinstance(where, Select)
    assert isinstance(where.where, Function)
    assert where.where.name == "~"


@pytest.mark.parametrize(
    ("sql", "mysql_dialect"),
    [
        ("SELECT FROM t", True),
        ("SELECT 1 FROM", False),
        ("SELECT a FROM t WHERE", False),
        ("SELECT 1 FROM t AS x(a)", True),
    ],
)
def test_parse_errors(sql: str, mysql_dialect: bool) -> None:
    with pytest.raises(ParseError):
        parse(sql, mysql=mysql_dialect)


def test_array_text_round_trips() -> None:
    items = ["a", "b c", None, 'q"', "", "NULL"]
    text = array_text(items)
    assert text == '{a,"b c",NULL,"q\\"","","NULL"}'
    assert array_items(text) == items
    assert array_items("{}") == []
    assert array_items("plain") == ["plain"]


# Queries, run as the PostgreSQL decoy runs them


def test_left_join_keeps_rows_without_a_match() -> None:
    executor = postgresql()
    rows(
        executor,
        "INSERT INTO customers (first_name, last_name, email, plan) "
        "VALUES ('Eve', 'Moss', 'eve@example.com', 'free') RETURNING id",
    )
    names, result = rows(
        executor,
        "SELECT c.first_name, count(o.id) AS orders FROM customers c "
        "LEFT JOIN orders o ON o.customer_id = c.id GROUP BY c.first_name ORDER BY orders, 1",
    )
    assert names == ["first_name", "orders"]
    assert len(result) == 5
    assert result[0] == ["Eve", 0]
    inner = "SELECT c.id FROM customers c JOIN orders o ON o.customer_id = c.id"
    assert len(rows(executor, inner)[1]) == 4


def test_right_and_full_joins_keep_rows_without_a_match() -> None:
    executor = postgresql()
    executor.execute("DELETE FROM orders WHERE customer_id = 2")
    executor.execute("INSERT INTO orders (customer_id, total, status) VALUES (99, 5, 'paid')")
    right = (
        "SELECT c.id, o.customer_id FROM orders o "
        "RIGHT JOIN customers c ON o.customer_id = c.id ORDER BY c.id"
    )
    assert rows(executor, right)[1] == [[1, 1], [2, None], [3, 3], [4, 4]]
    full = "SELECT c.id, o.customer_id FROM customers c FULL JOIN orders o ON o.customer_id = c.id"
    assert rows(executor, full)[1] == [[1, 1], [2, None], [3, 3], [4, 4], [None, 99]]


def test_correlated_subqueries_and_exists() -> None:
    executor = postgresql()
    names, result = rows(
        executor,
        "SELECT id, (SELECT count(*) FROM orders o WHERE o.customer_id = c.id), "
        "EXISTS (SELECT 1 FROM orders o WHERE o.customer_id = c.id) FROM customers c ORDER BY id",
    )
    assert names == ["id", "count", "exists"]
    assert [row[1] > 0 for row in result] == [row[2] for row in result]


@pytest.mark.parametrize(
    ("sql", "expected"),
    [
        ("SELECT id FROM customers WHERE id = ANY(ARRAY[1,3])", [[1], [3]]),
        (
            "SELECT id FROM customers WHERE id > ALL(SELECT id FROM customers WHERE id < 3)",
            [[3], [4]],
        ),
        ("VALUES (1, 'a'), (2, 'b')", [[1, "a"], [2, "b"]]),
        ("SELECT * FROM (VALUES (1, 'a'), (2, 'b')) AS t(x, y) WHERE x > 1", [[2, "b"]]),
        ("SELECT n FROM (SELECT id FROM customers) t(n) ORDER BY n DESC LIMIT 2", [[4], [3]]),
        ("SELECT ARRAY(SELECT id FROM customers ORDER BY id DESC)", [["{4,3,2,1}"]]),
        (
            "SELECT x, ordinality FROM unnest(ARRAY['a','b']) WITH ORDINALITY AS u(x)",
            [["a", 1], ["b", 2]],
        ),
        ("SELECT x FROM generate_series(1, 3) AS g(x)", [[1], [2], [3]]),
        ("WITH big AS (SELECT * FROM orders WHERE total > 50) SELECT count(*) FROM big", [[3]]),
        ("SELECT '{1,2}'::int[], '{a,NULL}'::text[]", [["{1,2}", "{a,NULL}"]]),
        ("SELECT FROM customers WHERE id > 2", [[], []]),
    ],
)
def test_postgresql_queries(sql: str, expected: list[list[Any]]) -> None:
    assert rows(postgresql(), sql)[1] == expected


def test_postgresql_names_result_columns_as_postgresql_does() -> None:
    names, _ = rows(
        postgresql(),
        "SELECT 'abc', 1, '5'::int, 1::text, true, NULL, CASE WHEN true THEN 1 END, "
        "'1.5'::double precision, 'x'::varchar(3), '{1}'::int[], id::text, upper(email), "
        "(SELECT max(id) AS top FROM orders), ARRAY[1] FROM customers",
    )
    assert names == [
        "?column?",
        "?column?",
        "int4",
        "text",
        "bool",
        "?column?",
        "case",
        "float8",
        "varchar",
        "int4",
        "id",
        "upper",
        "top",
        "array",
    ]


def test_insert_returning_assigns_serial_ids() -> None:
    executor = postgresql()
    names, result = rows(
        executor,
        "INSERT INTO customers (first_name, last_name, email, plan) "
        "VALUES ('Eve', 'Moss', 'eve@example.com', 'free') RETURNING id, first_name",
    )
    assert names == ["id", "first_name"]
    assert result == [[5, "Eve"]]
    assert rows(executor, "SELECT count(*) FROM customers")[1] == [[5]]


@pytest.mark.parametrize(
    ("sql", "sqlstate", "message"),
    [
        ("SELECT 1/0", "22012", "division by zero"),
        ("SELECT nope FROM customers", "42703", 'column "nope" does not exist'),
        ("SELECT * FROM missing", "42P01", 'relation "missing" does not exist'),
        ("SELECT *", "42601", "SELECT * with no tables specified is not valid"),
        ("SELECT 1 FROM", "42601", "syntax error at end of input"),
    ],
)
def test_postgresql_errors(sql: str, sqlstate: str, message: str) -> None:
    assert error(postgresql().execute(sql)) == (sqlstate, message)


def test_failed_transactions_ignore_commands_until_rollback() -> None:
    executor = postgresql()
    executor.execute("BEGIN")
    executor.execute("SELECT 1/0")
    assert error(executor.execute("SELECT 1"))[0] == "25P02"
    executor.execute("ROLLBACK")
    assert rows(executor, "SELECT 1")[1] == [[1]]


# Classification


@pytest.mark.parametrize(
    ("sql", "tags", "rule"),
    [
        ("COPY (SELECT 1) TO PROGRAM 'id'", {"database:execution"}, "postgresql-command-execution"),
        ("SELECT pg_read_file('/etc/passwd')", {"database:file-access"}, "postgresql-file-read"),
        (
            "ALTER SYSTEM SET archive_command = 'nc x 1'",
            {"database:configuration", "database:execution"},
            "postgresql-configuration-change",
        ),
        (
            "CREATE ROLE evil SUPERUSER LOGIN PASSWORD 'x'",
            {"database:administration"},
            "postgresql-account-change",
        ),
    ],
)
def test_postgresql_findings(sql: str, tags: set[str], rule: str) -> None:
    classification = postgresql().execute(sql).classification
    assert tags <= classification.tags
    assert rule in [finding.rule_id for finding in classification.findings]


@pytest.mark.parametrize(
    ("sql", "rule"),
    [
        ("SELECT usename, passwd FROM pg_shadow", "postgresql-user-enumeration"),
        ("SELECT version()", "postgresql-server-information"),
        ("SHOW data_directory", "postgresql-server-information"),
        ("SELECT table_name FROM information_schema.tables", "postgresql-schema-enumeration"),
    ],
)
def test_postgresql_enumeration(sql: str, rule: str) -> None:
    classification = postgresql().execute(sql).classification
    assert "database:recon" in classification.tags
    assert [enumeration.rule_id for enumeration in classification.enumerations] == [rule]


def test_client_settings_are_not_enumeration() -> None:
    classification = postgresql().execute("SHOW application_name").classification
    assert classification.enumerations == []
    assert "database:recon" not in classification.tags


def test_destruction_is_tagged() -> None:
    assert "database:destruction" in postgresql().execute("DROP TABLE orders").classification.tags


# The MySQL decoy


def test_mysql_queries_and_enumeration() -> None:
    executor = mysql()
    (databases,) = executor.run("SHOW DATABASES", multi_statements=False)
    assert ["shop"] in databases.reply.result.rows
    assert [e.rule_id for e in databases.classification.enumerations] == [
        "mysql-schema-enumeration"
    ]
    use, tables = executor.run("USE shop; SHOW TABLES", multi_statements=True)
    assert use.reply.error is None
    assert tables.reply.result.rows == [["customers"], ["orders"], ["users"]]
    (count,) = executor.run("SELECT COUNT(*), 1+1, 'a' FROM customers", multi_statements=False)
    assert [column.name for column in count.reply.result.columns or []] == [
        "COUNT(*)",
        "1+1",
        "'a'",
    ]
    assert count.reply.result.rows == [[4, 2, "a"]]


def test_mysql_derived_table_column_names() -> None:
    (executed,) = mysql().run("SELECT * FROM (SELECT 1, 2) AS t(a, b)", multi_statements=False)
    assert [column.name for column in executed.reply.result.columns or []] == ["a", "b"]


@pytest.mark.parametrize(
    ("sql", "code"),
    [
        ("SELECT *", 1096),
        ("SELECT FROM mysql.user", 1064),
        ("SELECT 1 UNION SELECT 2, 3", 1222),
        ("SELECT 1 INTO OUTFILE '/var/www/html/x.php'", 1290),
        ("START SLAVE", 1200),
    ],
)
def test_mysql_errors(sql: str, code: int) -> None:
    (executed,) = mysql().run(sql, multi_statements=False)
    assert executed.reply.error is not None
    assert executed.reply.error.code == code


@pytest.mark.parametrize(
    ("sql", "rule"),
    [
        ("SELECT LOAD_FILE('/etc/passwd')", "mysql-file-read"),
        ("SELECT 1 INTO OUTFILE '/var/www/html/x.php'", "mysql-file-write"),
    ],
)
def test_mysql_findings(sql: str, rule: str) -> None:
    (executed,) = mysql().run(sql, multi_statements=False)
    assert "database:file-access" in executed.classification.tags
    assert [finding.rule_id for finding in executed.classification.findings] == [rule]
