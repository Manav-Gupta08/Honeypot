"""Tokens of SQL text, as MySQL and PostgreSQL read them."""

from dataclasses import dataclass
from enum import Enum


class Kind(Enum):
    WORD = "word"
    QUOTED = "quoted"
    """An identifier in backquotes (MySQL) or double quotes (PostgreSQL)."""
    STRING = "string"
    NUMBER = "number"
    HEX = "hex"
    VARIABLE = "variable"
    """``@name`` or ``@@name``; the text keeps the at signs."""
    PARAMETER = "parameter"
    OPERATOR = "operator"
    END = "end"


@dataclass(frozen=True)
class Token:
    kind: Kind
    text: str
    position: int

    def is_word(self, *words: str) -> bool:
        return self.kind is Kind.WORD and self.text.upper() in words


class LexError(Exception):
    def __init__(self, message: str, position: int) -> None:
        super().__init__(message)
        self.position = position


_OPERATORS = (
    "<=>",
    "::",
    "<>",
    "!=",
    "<=",
    ">=",
    "||",
    "&&",
    "->>",
    "->",
    ":=",
    "<<",
    ">>",
)
# PostgreSQL's regular expression match operators.
_POSTGRESQL_OPERATORS = ("!~*", "!~", "~*")
_SINGLE = set("()+-*/%=<>,.;:!~^&|[]?")
MAX_TOKENS = 20_000


def tokenize(sql: str, *, mysql: bool) -> list[Token]:
    """Split SQL into tokens, dropping comments. ``mysql`` selects MySQL's quoting rules."""
    tokens: list[Token] = []
    i = 0
    length = len(sql)
    while i < length:
        if len(tokens) > MAX_TOKENS:
            raise LexError("statement is too long", i)
        char = sql[i]
        if char.isspace():
            i += 1
            continue
        if sql.startswith("--", i) and (not mysql or i + 2 >= length or sql[i + 2].isspace()):
            end = sql.find("\n", i)
            i = length if end < 0 else end + 1
            continue
        if char == "#" and mysql:
            end = sql.find("\n", i)
            i = length if end < 0 else end + 1
            continue
        if sql.startswith("/*", i):
            end = sql.find("*/", i + 2)
            if end < 0:
                raise LexError("unterminated comment", i)
            body = sql[i + 2 : end]
            # MySQL runs the text of /*! ... */ comments as part of the statement.
            if mysql and body.startswith("!"):
                digits = 1
                while digits < len(body) and body[digits].isdigit():
                    digits += 1
                inner = tokenize(body[digits:], mysql=True)
                tokens.extend(
                    Token(token.kind, token.text, i + token.position) for token in inner[:-1]
                )
            i = end + 2
            continue
        start = i
        if char in "'\"`" or (char in "eE" and sql.startswith("'", i + 1) and not mysql):
            escapes = mysql or char in "eE"
            if char in "eE":
                i += 1
                char = "'"
            text, i = _quoted(sql, i, char, escapes=escapes and char != "`")
            if char == "'" or (char == '"' and mysql):
                tokens.append(Token(Kind.STRING, text, start))
            else:
                tokens.append(Token(Kind.QUOTED, text, start))
            continue
        if char == "$" and not mysql:
            if i + 1 < length and sql[i + 1].isdigit():
                end = i + 1
                while end < length and sql[end].isdigit():
                    end += 1
                tokens.append(Token(Kind.PARAMETER, sql[i:end], start))
                i = end
                continue
            close = sql.find("$", i + 1)
            tag = sql[i : close + 1] if close > 0 else ""
            if tag and all(part.isalnum() or part == "_" for part in tag[1:-1]):
                end = sql.find(tag, close + 1)
                if end < 0:
                    raise LexError("unterminated dollar-quoted string", i)
                tokens.append(Token(Kind.STRING, sql[close + 1 : end], start))
                i = end + len(tag)
                continue
        if char in "xX" and sql.startswith("'", i + 1):
            end = sql.find("'", i + 2)
            if end < 0:
                raise LexError("unterminated hex literal", i)
            tokens.append(Token(Kind.HEX, sql[i + 2 : end], start))
            i = end + 1
            continue
        if char == "0" and sql[i + 1 : i + 2] in ("x", "X") and mysql:
            end = i + 2
            while end < length and sql[end] in "0123456789abcdefABCDEF":
                end += 1
            if end > i + 2:
                tokens.append(Token(Kind.HEX, sql[i + 2 : end], start))
                i = end
                continue
        if char.isdigit() or (char == "." and i + 1 < length and sql[i + 1].isdigit()):
            end = i
            seen_dot = False
            while end < length and (sql[end].isdigit() or (sql[end] == "." and not seen_dot)):
                seen_dot = seen_dot or sql[end] == "."
                end += 1
            exponent = sql[end + 1 : end + 3].lstrip("+-")[:1]
            if end < length and sql[end] in "eE" and exponent.isdigit():
                end += 2 if sql[end + 1] in "+-" else 1
                while end < length and sql[end].isdigit():
                    end += 1
            if end < length and (sql[end].isalpha() or sql[end] == "_") and mysql:
                # MySQL reads 1abc as an identifier.
                while end < length and (sql[end].isalnum() or sql[end] in "_$"):
                    end += 1
                tokens.append(Token(Kind.WORD, sql[i:end], start))
            else:
                tokens.append(Token(Kind.NUMBER, sql[i:end], start))
            i = end
            continue
        if char == "@" and mysql:
            end = i + 1
            while end < length and sql[end] == "@":
                end += 1
            prefix = sql[i:end]
            if end < length and sql[end] in "'\"`":
                text, end = _quoted(sql, end, sql[end], escapes=sql[end] != "`")
                tokens.append(Token(Kind.VARIABLE, prefix + text, start))
                i = end
                continue
            while end < length and (sql[end].isalnum() or sql[end] in "_$."):
                end += 1
            tokens.append(Token(Kind.VARIABLE, sql[i:end], start))
            i = end
            continue
        if char.isalpha() or char == "_" or ord(char) > 127:
            end = i + 1
            while end < length and (sql[end].isalnum() or sql[end] in "_$" or ord(sql[end]) > 127):
                end += 1
            tokens.append(Token(Kind.WORD, sql[i:end], start))
            i = end
            continue
        candidates = _OPERATORS if mysql else _POSTGRESQL_OPERATORS + _OPERATORS
        operator = next((op for op in candidates if sql.startswith(op, i)), None)
        if operator is not None:
            tokens.append(Token(Kind.OPERATOR, operator, start))
            i += len(operator)
            continue
        if char in _SINGLE:
            tokens.append(Token(Kind.OPERATOR, char, start))
            i += 1
            continue
        raise LexError(f"unexpected character {char!r}", i)
    tokens.append(Token(Kind.END, "", length))
    return tokens


_ESCAPES = {"0": "\x00", "b": "\b", "n": "\n", "r": "\r", "t": "\t", "Z": "\x1a"}


def _quoted(sql: str, i: int, quote: str, *, escapes: bool) -> tuple[str, int]:
    parts: list[str] = []
    i += 1
    while i < len(sql):
        char = sql[i]
        if char == "\\" and escapes and i + 1 < len(sql):
            following = sql[i + 1]
            parts.append(_ESCAPES.get(following, following))
            i += 2
            continue
        if char == quote:
            if sql.startswith(quote, i + 1):
                parts.append(quote)
                i += 2
                continue
            return "".join(parts), i + 1
        parts.append(char)
        i += 1
    raise LexError("unterminated quoted string", i)


def split_statements(sql: str, *, mysql: bool) -> list[str]:
    """Split text holding several statements on the semicolons between them."""
    tokens = tokenize(sql, mysql=mysql)
    statements: list[str] = []
    start = 0
    for token in tokens:
        if token.kind is Kind.OPERATOR and token.text == ";":
            text = sql[start : token.position].strip()
            if text:
                statements.append(text)
            start = token.position + 1
    rest = sql[start:].strip()
    if rest:
        statements.append(rest)
    return statements
